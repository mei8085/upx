#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tamper_packed.py - deterministic tampering helper for the UPX ELF
round-trip integration suite.

The integrity-consistency test needs a *known-bad* packed file.  Flipping
an arbitrary byte is unreliable: a packed ELF contains page-aligned
segment padding that is never decompressed, so a flip there leaves the
archive valid (observed: a mid-file flip produced a byte-identical
unpacked image and `upx -t` still reported [OK]).

This helper instead mutates the UPX PackHeader checksum field, located
structurally as the byte at ``last "UPX!" magic + 8`` (the PackHeader
starts with the 4-byte magic followed by version/format/method/level and
then the checksum bytes).  On the supported UPX 5.x output this makes
both ``upx -t`` and ``upx -d`` fail with a "header corrupted" diagnostic,
which lets the suite assert that the integrity gate and the unpack path
agree on rejecting tampered archives.

Usage:
    python3 -I tamper_packed.py <packed_in> <tampered_out>
"""

import sys


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: tamper_packed.py <packed_in> <tampered_out>\n")
        return 2
    src, dst = argv[1], argv[2]
    with open(src, "rb") as f:
        data = bytearray(f.read())

    magic = b"UPX!"
    off = data.rfind(magic)
    if off < 0:
        sys.stderr.write(f"no UPX! PackHeader magic found in {src}\n")
        return 3
    target = off + 8  # checksum/header field area
    if target >= len(data):
        sys.stderr.write("PackHeader too close to EOF\n")
        return 4

    original = data[target]
    data[target] ^= 0xFF
    if data[target] == original:
        # XOR 0xFF always changes a byte; this is a defensive check.
        sys.stderr.write("mutation did not change the byte\n")
        return 5

    with open(dst, "wb") as f:
        f.write(data)
    print(f"tampered {src} -> {dst}: flipped byte at offset {target} "
          f"(last UPX! magic at {off}, byte 0x{original:02x} -> 0x{data[target]:02x})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
