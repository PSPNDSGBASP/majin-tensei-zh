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
"""
import hashlib
import os
import sys
import zlib

# The patches write up to offset 0x3FFFFF, so the patched image is 4 MB.
TARGET_SIZE = 4 * 1024 * 1024

BASE_CRC32 = 0x5415B5E9
BASE_SIZE = 1572864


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


def apply_ips(base, recs):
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
    if len(out) < TARGET_SIZE:
        out.extend(b"\x00" * (TARGET_SIZE - len(out)))
    return bytes(out)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
