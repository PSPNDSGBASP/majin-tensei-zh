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
    python3 ips_tool.py run    <input-file> [manifest.json] [--yes] [--output-all]
    python3 ips_tool.py run    <manifest.json> [--yes] [--output-all]
    python3 ips_tool.py run    --search [<input-file>] [--yes] [--output-all]

Manifest layout (see tools/ips_manifest.json for a working example):

    {
      "defaults": { ...entry fields applied to every entry... },
      "entries": [
        {
          "name":         "mesen-headerless",   // label shown in output (optional)
          "priority":     40,                   // optional; order among matches (higher first), falls back to the manifest's priority
          "source":       "base rom path",      // build mode: the ROM this entry patches; may be omitted when only run from an input file
          "ips":          "patch path",
          "output":       "result.sfc",         // optional; omitted => auto-named (see suffix)
          "suffix":       "_Mesen",             // optional; omitted => "_" + ips file stem
          "header_bytes": 512,                  // escape hatch: prepend unless the data already carries that header
          "pad_to":       4194304,              // optional; grow result to at least this size
          "verify":       {"size": 4194304, "crc32": "5D8CB7AC", "sha1": "..."},  // the input facts this entry matches; also pre-checked before build-mode patching
          "expect":       {"size": 4194304, "crc32": "8CB75DC8", "sha1": "..."},  // checked on result AFTER patching
          "ips_verify":   {"size": 2714117, "sha256": "..."}                      // checked on the ips file itself BEFORE applying
        }
      ]
    }
    (The // comments above are documentation only -- a real manifest is plain JSON.)

    Default job of a manifest: given an INPUT file, find the entry(ies) whose
    "verify" matches that file's size/crc32/sha1 -- the same facts a README
    lists to recognise a source dump -- and apply that entry's ips to the input.
    Several matches => a selection prompt ordered by priority (entry "priority",
    falling back to the manifest's; highest first; Enter and --yes take the top
    match, --output-all takes every match in that order). No match => the input's
    facts and each entry's expectations are printed, exit 1. Without a manifest
    path the single *.json manifest next to ips_tool.py is used; several of them
    require an explicit path or --search. Auto output names base themselves on
    the input file.

    Build mode (a manifest path and no input file): every entry patches its own
    "source" -- the manifest works as a compile script. Here "verify" is checked
    before patching; a mismatch asks (defaults to No) and --yes forces it. A
    forced entry counts as failed: forcing exists only as an escape hatch to
    apply anyway and boot the game to verify by hand.

    "header_bytes" is the same kind of escape hatch: N zero bytes are prepended
    so a headerless base can be force-patched with a headered IPS, unless the
    data already carries that header (size % 0x8000 == N), which keeps a
    headered input from being double-headed. The intended pairing stays
    headerless input -> headerless IPS, headered input -> headered IPS.

    Every verify/expect/ips_verify field is optional: "size" is decimal,
    "crc32"/"sha1"/"sha256" are hex. An ips_verify mismatch asks before
    applying (defaults to No); --yes forces it and the entry counts as failed.
    Exit status is 0 only when every entry passes its checks.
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
ENTRY_KEYS = {"name", "source", "ips", "output", "suffix", "priority",
              "header_bytes", "pad_to", "verify", "expect", "ips_verify"}
CRITERIA_KEYS = {"size", "crc32", "sha1", "sha256"}


def parse_ips(path):
    with open(path, "rb") as f:
        return parse_ips_data(f.read())


def parse_ips_data(d):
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
    if "sha256" in criteria:
        expected = _parse_criterion(criteria["sha256"], hex_mode=True)
        actual = hashlib.sha256(data).hexdigest().upper()
        if int(actual, 16) != expected:
            problems.append("sha256: expected %064X, got %s"
                            % (expected, actual))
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
        # source may be omitted: --input supplies the base ROM instead, so it
        # is only required for runs that patch an entry's own source.
        if not entry.get("ips"):
            raise ValueError("entries[%d] missing 'ips'" % i)
        for key in ("verify", "expect", "ips_verify"):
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
        if "priority" in entry and (isinstance(entry["priority"], bool)
                                    or not isinstance(entry["priority"], int)):
            raise ValueError("entries[%d].priority must be an integer" % i)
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
        source_value = entry.get("source")
        if not source_value:
            # Without --input nothing supplies the base ROM to patch.
            print("[FAIL] %s: no source; run it with --input <file>" % label)
            failed += 1
            continue
        source_path = resolve_path(base_dir, source_value)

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

        status = apply_entry(entry, base_dir, source_data, source_path, label,
                             assume_yes)
        if status == "ok" and not entry_failed:
            passed += 1
        else:
            failed += 1

    return passed, failed, skipped


def apply_entry(entry, base_dir, source_data, source_path, label, assume_yes):
    """Patch source_data with the entry's ips and verify the result.

    Returns "ok", "failed" or "forced" (an ips mismatch was overridden, which
    still counts as a failed verification). source_data is only read, so the
    caller keeps a usable base for further entries.
    """
    ips_path = resolve_path(base_dir, entry["ips"])
    try:
        with open(ips_path, "rb") as f:
            ips_data = f.read()
    except OSError as exc:
        print("[FAIL] %s: cannot read ips: %s" % (label, exc))
        return "failed"

    # The patch file is part of the contract: a stale or corrupted IPS would
    # silently produce a wrong ROM, so it is checked before anything is written.
    problems = check_data(ips_data, entry.get("ips_verify") or {})
    ips_forced = bool(problems)
    if problems:
        print("[FAIL] %s: ips does not match the manifest:" % label)
        for problem in problems:
            print("       - %s" % problem)
        if not assume_yes and not confirm("apply '%s' anyway?" % label):
            return "failed"

    try:
        _, records = parse_ips_data(ips_data)
    except ValueError as exc:
        print("[FAIL] %s: bad ips: %s" % (label, exc))
        return "failed"

    header_bytes = entry.get("header_bytes", 0)
    # Escape hatch: a headerless base gains the copier header the headered IPS
    # offsets assume, while data that already carries one (size % 0x8000 == N)
    # passes through so the header is never doubled.
    if header_bytes and len(source_data) % 0x8000 != header_bytes:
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
        return "failed"

    try:
        with open(output_path, "wb") as f:
            f.write(output_data)
    except OSError as exc:
        print("[FAIL] %s: cannot write output: %s" % (label, exc))
        return "failed"
    print("[OK] %s: wrote %s (%d bytes, crc32=%08X)"
          % (label, output_path, len(output_data),
             zlib.crc32(output_data) & 0xFFFFFFFF))

    problems = check_data(output_data, entry.get("expect") or {})
    if problems:
        print("[FAIL] %s: output does not match the manifest:" % label)
        for problem in problems:
            print("       - %s" % problem)
        return "failed"
    return "forced" if ips_forced else "ok"


def cmd_run(manifest_arg, search, assume_yes, output_all):
    if manifest_arg:
        targets = [manifest_arg]
    else:
        # Only reachable with --search; main() rejects the bare form.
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


def describe_criteria(criteria):
    """One-line summary of a verify block, for the no-match diagnosis."""
    if not criteria:
        return "no verify criteria"
    parts = []
    if "size" in criteria:
        parts.append("size=%s" % criteria["size"])
    if "crc32" in criteria:
        parts.append("crc32=%s" % criteria["crc32"])
    if "sha1" in criteria:
        parts.append("sha1=%s" % criteria["sha1"])
    if "sha256" in criteria:
        parts.append("sha256=%s" % criteria["sha256"])
    return " ".join(parts)


def cmd_input_run(input_path, manifest_arg, search, assume_yes, output_all):
    """Match an input file against entry verify criteria, then patch the matches."""
    try:
        with open(input_path, "rb") as f:
            input_data = f.read()
    except OSError as exc:
        print("cannot read input: %s" % exc)
        return 1

    if manifest_arg:
        manifest_paths = [manifest_arg]
    else:
        found, problems = detect_manifests()
        for filename, problem in problems:
            print("[WARN] %s skipped: %s" % (filename, problem))
        if search:
            if not found:
                print("no manifest detected next to %s"
                      % os.path.basename(__file__))
                return 1
            manifest_paths = [path for path, _ in found]
        elif len(found) == 1:
            manifest_paths = [found[0][0]]
        elif not found:
            print("no manifest detected next to %s" % os.path.basename(__file__))
            return 1
        else:
            print("several manifests detected; pass a manifest path "
                  "or use --search")
            return 1

    loaded = []
    for manifest_path in manifest_paths:
        try:
            base_dir, entries, priority = load_manifest(manifest_path)
        except (OSError, ValueError) as exc:
            if search:
                print("[WARN] %s skipped: %s"
                      % (os.path.basename(manifest_path), exc))
                continue
            print("manifest error: %s: %s" % (manifest_path, exc))
            return 1
        loaded.append((manifest_path, base_dir, priority, entries))

    # The input's actual size/crc32/sha1 decide which entries expect exactly
    # this dump -- the same facts a README lists to identify a source ROM.
    # Each match carries its effective priority: the entry's own "priority"
    # when set, otherwise the manifest's, highest first.
    candidates = []
    for manifest_order, (manifest_path, base_dir, manifest_priority,
                         entries) in enumerate(loaded):
        for entry_index, entry in enumerate(entries):
            criteria = entry.get("verify") or {}
            if not criteria or check_data(input_data, criteria):
                continue
            priority = entry.get("priority")
            if priority is None:
                priority = manifest_priority
            candidates.append((priority, manifest_order, entry_index,
                               manifest_path, base_dir, entry))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))

    if not candidates:
        print("[FAIL] %s matches no entry:" % input_path)
        print("       input: size=%d crc32=%08X sha1=%s"
              % (len(input_data), zlib.crc32(input_data) & 0xFFFFFFFF,
                 hashlib.sha1(input_data).hexdigest()))
        for manifest_path, base_dir, priority, entries in loaded:
            for entry in entries:
                label = entry.get("name") or os.path.basename(entry["ips"])
                print("       %s expects %s"
                      % (label, describe_criteria(entry.get("verify") or {})))
        return 1

    multi_manifest = len({item[3] for item in candidates}) > 1
    if output_all:
        chosen = candidates
    elif assume_yes or len(candidates) == 1:
        # candidates are sorted highest priority first, so the first is the
        # pick --yes would make.
        chosen = [candidates[0]]
    else:
        print("Input matches %d entries:" % len(candidates))
        for index, candidate in enumerate(candidates, 1):
            priority, manifest_order, entry_index, manifest_path, base_dir, \
                entry = candidate
            label = entry.get("name") or os.path.basename(entry["ips"])
            detail = "%s, priority %d" % (os.path.basename(entry["ips"]),
                                          priority)
            if multi_manifest:
                detail = "%s, %s" % (detail, os.path.basename(manifest_path))
            print("  [%d] %s (%s)" % (index, label, detail))
        while True:
            try:
                answer = input("Select entry [1-%d] (Enter = 1): "
                               % len(candidates))
            except (EOFError, KeyboardInterrupt):
                print()
                print("aborted: no selection given; "
                      "use --yes for the highest priority")
                return 1
            answer = answer.strip()
            if answer == "":
                chosen = [candidates[0]]
                break
            if answer.isdigit() and 1 <= int(answer) <= len(candidates):
                chosen = [candidates[int(answer) - 1]]
                break
            print("enter a number between 1 and %d" % len(candidates))

    passed = failed = 0
    for priority, manifest_order, entry_index, manifest_path, base_dir, entry \
            in chosen:
        label = entry.get("name") or os.path.basename(entry["ips"])
        if multi_manifest:
            label = "%s (%s)" % (label, os.path.basename(manifest_path))
        if apply_entry(entry, base_dir, input_data, input_path, label,
                       assume_yes) == "ok":
            passed += 1
        else:
            failed += 1

    print("summary: %d ok, %d failed, %d skipped" % (passed, failed, 0))
    return 0 if failed == 0 else 1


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
        flags = set()
        positionals = []
        error = None
        for arg in argv[2:]:
            if arg in ("--yes", "--output-all", "--search"):
                flags.add(arg)
            elif arg.startswith("--"):
                error = "unknown option: %s" % arg
                break
            else:
                positionals.append(arg)
        # A .json path is a manifest; anything else is the input ROM to match.
        if error is None and len(positionals) > 2:
            error = "run takes at most one input file and one manifest path"
        manifests = [p for p in positionals if p.lower().endswith(".json")]
        inputs = [p for p in positionals if not p.lower().endswith(".json")]
        if error is None and (len(manifests) > 1 or len(inputs) > 1):
            error = "run takes at most one input file and one manifest path"
        manifest_arg = None
        input_path = None
        if error is None:
            manifest_arg = manifests[0] if manifests else None
            input_path = inputs[0] if inputs else None
            if manifest_arg and "--search" in flags:
                error = "--search cannot be combined with a manifest path"
            elif not input_path and not manifest_arg and "--search" not in flags:
                error = "give an input file, a manifest path, or --search"
        if error:
            print(error)
            print(__doc__)
            return 1
        if input_path:
            return cmd_input_run(input_path, manifest_arg,
                                 search="--search" in flags,
                                 assume_yes="--yes" in flags,
                                 output_all="--output-all" in flags)
        return cmd_run(manifest_arg, search="--search" in flags,
                       assume_yes="--yes" in flags,
                       output_all="--output-all" in flags)
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
