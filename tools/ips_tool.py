#!/usr/bin/env python3
"""IPS patch applier for 《魔神轉生》 (Majin Tensei) Chinese patches.

Record layout (standard IPS):
    3 bytes offset (24-bit big-endian, ABSOLUTE address in the target ROM)
    2 bytes length
    N bytes data
    length == 0 means an RLE record: 2 bytes count + 1 byte value
    file starts with "PATCH" and ends with "EOF"

The patches write past the end of the original 1.5 MB cartridge image: the
translation adds a 65c816 dynamic font engine plus the Chinese glyph tiles in
extra ROM banks, so the patched ROM grows to 4 MB (0x400000).

Offsets in these patches are absolute file offsets, not deltas from the
previous record.

No third-party dependencies -- python3 only.

Usage:
    python3 ips_tool.py apply  <base.sfc> <patch.ips> <out.sfc>
    python3 ips_tool.py info   <patch.ips>
    python3 ips_tool.py verify <rom.sfc>
    python3 ips_tool.py run    [manifest.json] [--yes] [--output-all]

Manifest-driven batch run (see tools/ips_manifest.json for a working example):

    {
      "defaults": { ...entry fields applied to every entry... },
      "entries": [
        {
          "name":         "mesen-headerless",   // label shown in output (optional)
          "source":       "base rom path",      // absolute, or relative to the manifest file
          "ips":          "patch path",
          "output":       "result.sfc",         // optional; omitted => auto-named (see suffix)
          "suffix":       "_Mesen",             // optional; omitted => "_" + ips file stem
          "header_bytes": 512,                  // optional; prepended to source before patching
          "pad_to":       4194304,              // optional; grow result to at least this size
          "verify":       {"size": 4194304, "crc32": "5D8CB7AC", "sha1": "..."},  // checked on source BEFORE patching
          "expect":       {"size": 4194304, "crc32": "8CB75DC8", "sha1": "..."}   // checked on result AFTER patching
        }
      ]
    }
    (The // comments above are documentation only -- a real manifest is plain JSON.)

    Auto output name = <source dir>/<source stem><suffix><source ext>.
    Every verify/expect field is optional: "size" is decimal, "crc32"/"sha1" are hex.
    A source mismatch asks before patching and defaults to No; --yes answers yes to
    all prompts. Exit status is 0 only when every entry passes its checks.

    Auto-detection: without a path, run picks up the *.json manifests sitting next
    to ips_tool.py. Several of them => a selection prompt whose default is the
    highest top-level "priority" (integer, default 0, higher wins); --yes answers
    that prompt with the highest priority, and --output-all runs every detected
    manifest instead of choosing one (--yes also silences the per-entry mismatch
    prompts). With an explicit path these flags only affect the per-entry prompts.
"""
import hashlib
import json
import os
import sys
import zlib

# The patches write up to offset 0x3FFFFF, so the patched image is 4 MB.
TARGET_SIZE = 4 * 1024 * 1024

BASE_CRC32 = 0x5415B5E9
BASE_SIZE = 1572864

# Manifest schema: the accepted entry keys and verification criteria. Anything
# else is rejected at load time so a typo cannot silently skip a check.
ENTRY_KEYS = {"name", "source", "ips", "output", "suffix",
              "header_bytes", "pad_to", "verify", "expect"}
CRITERIA_KEYS = {"size", "crc32", "sha1"}


def parse_ips(path):
    d = open(path, "rb").read()
    if d[:5] != b"PATCH":
        raise ValueError("not an IPS file: missing PATCH magic")
    recs = []
    i = 5
    while i < len(d):
        if d[i:i + 3] == b"EOF":
            break
        off = int.from_bytes(d[i:i + 3], "big")
        size = int.from_bytes(d[i + 3:i + 5], "big")
        i += 5
        if size == 0:
            cnt = int.from_bytes(d[i:i + 2], "big")
            val = d[i + 2]
            i += 3
            recs.append((off, cnt, val, True))
        else:
            data = d[i:i + size]
            i += size
            recs.append((off, size, data, False))
    return d, recs


def apply_ips(base, recs, pad_to=TARGET_SIZE):
    out = bytearray(base)
    for off, size, payload, is_rle in recs:
        if is_rle:
            data = bytes([payload]) * size
        else:
            data = payload
        end = off + len(data)
        if len(out) < end:
            out.extend(b"\x00" * (end - len(out)))
        out[off:end] = data
    if pad_to and len(out) < pad_to:
        out.extend(b"\x00" * (pad_to - len(out)))
    return bytes(out)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_criterion(value, hex_mode):
    """Manifest values arrive as JSON numbers or strings; hash fields are hex."""
    if isinstance(value, bool):
        raise ValueError("invalid criterion value: %r" % (value,))
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if hex_mode:
        return int(text, 16)
    return int(text, 16, 0) if text[:2].lower() == "0x" else int(text, 10)


def check_data(data, criteria):
    """Return human-readable mismatches; an empty list means every criterion held."""
    problems = []
    if "size" in criteria:
        expected = _parse_criterion(criteria["size"], hex_mode=False)
        if len(data) != expected:
            problems.append("size: expected %d, got %d" % (expected, len(data)))
    if "crc32" in criteria:
        expected = _parse_criterion(criteria["crc32"], hex_mode=True)
        actual = zlib.crc32(data) & 0xFFFFFFFF
        if actual != expected:
            problems.append("crc32: expected %08X, got %08X" % (expected, actual))
    if "sha1" in criteria:
        expected = _parse_criterion(criteria["sha1"], hex_mode=True)
        actual = hashlib.sha1(data).hexdigest().upper()
        if int(actual, 16) != expected:
            problems.append("sha1: expected %040X, got %s" % (expected, actual))
    return problems


def confirm(question):
    """Default to No so an accidental Enter never applies a mismatched ROM."""
    try:
        answer = input("%s [y/N] " % question)
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.strip().lower() in ("y", "yes")


def load_manifest(path):
    """Parse a manifest file and hand it to the single schema validator."""
    with open(path, encoding="utf-8") as f:
        manifest = json.load(f)
    return validate_manifest(manifest, path)


def validate_manifest(manifest, path):
    """Validate the manifest schema; relative paths resolve against its directory."""
    if not isinstance(manifest, dict):
        raise ValueError("top level must be an object")
    unknown = set(manifest) - {"defaults", "entries", "priority"}
    if unknown:
        raise ValueError("unknown top-level keys: %s" % ", ".join(sorted(unknown)))
    priority = manifest.get("priority", 0)
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise ValueError("'priority' must be an integer")

    defaults = manifest.get("defaults", {})
    entries = manifest.get("entries")
    if not isinstance(defaults, dict):
        raise ValueError("'defaults' must be an object")
    if not isinstance(entries, list) or not entries:
        raise ValueError("'entries' must be a non-empty array")
    unknown = set(defaults) - ENTRY_KEYS
    if unknown:
        raise ValueError("unknown keys in defaults: %s" % ", ".join(sorted(unknown)))

    base_dir = os.path.dirname(os.path.abspath(path))
    loaded = []
    for i, raw in enumerate(entries):
        if not isinstance(raw, dict):
            raise ValueError("entries[%d] must be an object" % i)
        entry = dict(defaults, **raw)  # entry-level fields win over defaults
        unknown = set(entry) - ENTRY_KEYS
        if unknown:
            raise ValueError("entries[%d] unknown keys: %s"
                             % (i, ", ".join(sorted(unknown))))
        for key in ("source", "ips"):
            if not entry.get(key):
                raise ValueError("entries[%d] missing '%s'" % (i, key))
        for key in ("verify", "expect"):
            criteria = entry.get(key, {})
            if not isinstance(criteria, dict):
                raise ValueError("entries[%d].%s must be an object" % (i, key))
            unknown = set(criteria) - CRITERIA_KEYS
            if unknown:
                raise ValueError("entries[%d].%s unknown criteria: %s"
                                 % (i, key, ", ".join(sorted(unknown))))
        for key in ("header_bytes", "pad_to"):
            value = entry.get(key)
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, int) or value < 0):
                raise ValueError("entries[%d].%s must be a non-negative integer"
                                 % (i, key))
        loaded.append(entry)
    return base_dir, loaded, priority


def resolve_path(base_dir, path):
    return path if os.path.isabs(path) else os.path.join(base_dir, path)


def auto_output_path(source_path, ips_path, suffix):
    """Keep the source's directory and extension; only the stem gains a suffix."""
    if suffix is None:
        suffix = "_" + os.path.splitext(os.path.basename(ips_path))[0]
    stem, ext = os.path.splitext(os.path.basename(source_path))
    return os.path.join(os.path.dirname(source_path), stem + suffix + ext)


def cmd_info(path):
    d, recs = parse_ips(path)
    maxend = 0
    for off, size, payload, is_rle in recs:
        end = off + (size if is_rle else len(payload))
        if end > maxend:
            maxend = end
    print("file      : %s" % path)
    print("size      : %d bytes" % len(d))
    print("sha256    : %s" % sha256_of(path))
    print("records   : %d" % len(recs))
    print("max offset: 0x%X (patched ROM size >= %d bytes)" % (maxend, maxend))
    print("magic     : %r ... %r" % (d[:5], d[-3:]))


def cmd_apply(base_path, patch_path, out_path):
    base = open(base_path, "rb").read()
    crc = zlib.crc32(base) & 0xFFFFFFFF
    if crc != BASE_CRC32 or len(base) != BASE_SIZE:
        print("WARNING: base ROM does not look like the expected clean JP dump")
        print("         size=%d crc32=%08X (expected size=%d crc32=%08X)"
              % (len(base), crc, BASE_SIZE, BASE_CRC32))
    _, recs = parse_ips(patch_path)
    out = apply_ips(base, recs)
    with open(out_path, "wb") as f:
        f.write(out)
    print("wrote %s (%d bytes)" % (out_path, len(out)))
    print("crc32   : %08X" % (zlib.crc32(out) & 0xFFFFFFFF))
    print("sha256  : %s" % hashlib.sha256(out).hexdigest())


def cmd_verify(path):
    d = open(path, "rb").read()
    print("size   : %d bytes" % len(d))
    print("crc32  : %08X" % (zlib.crc32(d) & 0xFFFFFFFF))
    print("sha256 : %s" % hashlib.sha256(d).hexdigest())


def detect_manifests():
    """Find manifest files next to this script.

    Returns (found, problems): found holds (path, priority) sorted highest
    priority first; problems holds (filename, error) for JSON files that look
    like a manifest but fail validation.
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    found = []
    problems = []
    for filename in sorted(os.listdir(script_dir)):
        if not filename.lower().endswith(".json"):
            continue
        path = os.path.join(script_dir, filename)
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            continue  # not JSON at all, so not one of our manifests
        if not isinstance(raw, dict) or "entries" not in raw:
            continue  # plain JSON owned by something else
        try:
            _, _, priority = validate_manifest(raw, path)
        except ValueError as exc:
            problems.append((filename, str(exc)))
            continue
        found.append((path, priority))
    found.sort(key=lambda item: (-item[1], os.path.basename(item[0])))
    return found, problems


def choose_manifests(found, assume_yes, output_all):
    """Return the manifest paths to run, or None when selection was aborted."""
    if output_all:
        return [path for path, _ in found]
    if assume_yes or len(found) == 1:
        return [found[0][0]]  # already sorted highest priority first

    print("Multiple manifests detected:")
    for index, (path, priority) in enumerate(found, 1):
        print("  [%d] %s (priority %d)"
              % (index, os.path.basename(path), priority))
    while True:
        try:
            answer = input("Select manifest [1-%d] (Enter = %d): "
                           % (len(found), 1))
        except (EOFError, KeyboardInterrupt):
            print()
            print("aborted: no selection given; use --yes for the highest priority")
            return None
        answer = answer.strip()
        if answer == "":
            return [found[0][0]]
        if answer.isdigit() and 1 <= int(answer) <= len(found):
            return [found[int(answer) - 1][0]]
        print("enter a number between 1 and %d" % len(found))


def run_manifest(manifest_path, assume_yes):
    try:
        base_dir, entries, _ = load_manifest(manifest_path)
    except (OSError, ValueError) as exc:
        print("manifest error: %s: %s" % (manifest_path, exc))
        return 0, 1, 0

    passed = failed = skipped = 0
    for entry in entries:
        label = entry.get("name") or os.path.basename(entry["ips"])
        source_path = resolve_path(base_dir, entry["source"])
        ips_path = resolve_path(base_dir, entry["ips"])

        # The same bytes feed both verification and patching, so the source is
        # read once and checked before anything is written.
        try:
            with open(source_path, "rb") as f:
                source_data = f.read()
        except OSError as exc:
            print("[FAIL] %s: cannot read source: %s" % (label, exc))
            failed += 1
            continue

        problems = check_data(source_data, entry.get("verify") or {})
        entry_failed = bool(problems)
        if problems:
            print("[FAIL] %s: source does not match the manifest:" % label)
            for problem in problems:
                print("       - %s" % problem)
            # Patching the wrong dump is exactly the failure this check exists
            # for, so an override has to be an explicit yes.
            if not assume_yes and not confirm("apply '%s' anyway?" % label):
                print("[SKIP] %s" % label)
                skipped += 1
                continue

        try:
            _, records = parse_ips(ips_path)
        except (OSError, ValueError) as exc:
            print("[FAIL] %s: cannot read ips: %s" % (label, exc))
            failed += 1
            continue

        header_bytes = entry.get("header_bytes", 0)
        if header_bytes:
            # Headered IPS offsets count the copier header, so a headerless
            # source has to gain one before those offsets line up.
            source_data = b"\x00" * header_bytes + source_data
        output_data = apply_ips(source_data, records, entry.get("pad_to"))

        output_path = entry.get("output")
        if output_path:
            output_path = resolve_path(base_dir, output_path)
        else:
            output_path = auto_output_path(source_path, ips_path, entry.get("suffix"))
        # Overwriting the source would destroy the only clean copy of the ROM.
        if (os.path.normcase(os.path.abspath(output_path))
                == os.path.normcase(os.path.abspath(source_path))):
            print("[FAIL] %s: output would overwrite the source ROM" % label)
            failed += 1
            continue

        try:
            with open(output_path, "wb") as f:
                f.write(output_data)
        except OSError as exc:
            print("[FAIL] %s: cannot write output: %s" % (label, exc))
            failed += 1
            continue
        print("[OK] %s: wrote %s (%d bytes, crc32=%08X)"
              % (label, output_path, len(output_data),
                 zlib.crc32(output_data) & 0xFFFFFFFF))

        problems = check_data(output_data, entry.get("expect") or {})
        if problems:
            print("[FAIL] %s: output does not match the manifest:" % label)
            for problem in problems:
                print("       - %s" % problem)
            entry_failed = True
        if entry_failed:
            failed += 1
        else:
            passed += 1

    return passed, failed, skipped


def cmd_run(manifest_arg, assume_yes, output_all):
    if manifest_arg:
        targets = [manifest_arg]
    else:
        found, problems = detect_manifests()
        for filename, error in problems:
            print("[WARN] %s skipped: %s" % (filename, error))
        if not found:
            print("no manifest detected next to %s" % os.path.basename(__file__))
            return 1
        targets = choose_manifests(found, assume_yes, output_all)
        if targets is None:
            return 1

    passed = failed = skipped = 0
    for manifest_path in targets:
        if len(targets) > 1:
            print("== %s ==" % os.path.basename(manifest_path))
        manifest_passed, manifest_failed, manifest_skipped = run_manifest(
            manifest_path, assume_yes)
        passed += manifest_passed
        failed += manifest_failed
        skipped += manifest_skipped

    print("summary: %d ok, %d failed, %d skipped" % (passed, failed, skipped))
    return 0 if failed == 0 and skipped == 0 else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    cmd = argv[1]
    if cmd == "apply" and len(argv) == 5:
        cmd_apply(argv[2], argv[3], argv[4])
        return 0
    if cmd == "info" and len(argv) == 3:
        cmd_info(argv[2])
        return 0
    if cmd == "verify" and len(argv) == 3:
        cmd_verify(argv[2])
        return 0
    if cmd == "run":
        flags = [arg for arg in argv[2:] if arg.startswith("--")]
        paths = [arg for arg in argv[2:] if not arg.startswith("--")]
        unknown = [flag for flag in flags
                   if flag not in ("--yes", "--output-all")]
        if unknown or len(paths) > 1:
            if unknown:
                print("unknown option(s): %s" % ", ".join(unknown))
            if len(paths) > 1:
                print("run takes at most one manifest path")
            print(__doc__)
            return 1
        return cmd_run(paths[0] if paths else None,
                       assume_yes="--yes" in flags,
                       output_all="--output-all" in flags)
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
