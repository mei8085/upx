#!/usr/bin/env python3
## vim:set ts=4 sw=4 et:
"""
Generate locally-built malformed ELF packed fixtures for the UPX
compressed-block contract tests.

Every variant is derived from a legitimate UPX-packed ELF fixture by
mutating a single, well-defined format boundary of the compressed block
structure (l_info / p_info / b_info / trailing pack header / payload),
or by replacing the whole file with non-interpret-able data.

Layout of a packed Linux ELF (see src/p_unix.h and src/p_lx_elf.cpp):

    ... ELF headers and loader stub ...
    l_info      (12 bytes) at overlay_offset - 12
    p_info      (12 bytes) at overlay_offset
    b_info      (12 bytes) first compressed block header
    <compressed payload ... more b_info blocks ...>
    ... loader tables ...
    PackHeader  (32 bytes)
    overlay_offset (4 bytes, little-endian u32 at EOF)

Only the Python standard library is used; run with "python3 -I" so that
the current directory cannot inject modules.
"""

import os
import struct
import sys

UPX_MAGIC_LE32 = 0x21585055  # "UPX!", see src/conf.h
SIZEOF_INFO = 12             # l_info, p_info and b_info are 12 bytes
SIZEOF_PACK_HEADER = 32


def read_file(path):
    with open(path, "rb") as f:
        return bytearray(f.read())


def write_file(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def overlay_offset(data):
    """The trailing u32 of a packed file points at the compressed data."""
    if len(data) < 4:
        raise ValueError("file too small to contain an overlay offset")
    return struct.unpack_from("<I", data, len(data) - 4)[0]


def check_legitimate(data, label):
    """Fail fast if the source fixture does not match the documented layout."""
    ov = overlay_offset(data)
    if ov + SIZEOF_INFO + SIZEOF_INFO > len(data):
        raise SystemExit("%s: overlay_offset %d outside file" % (label, ov))
    magic = struct.unpack_from("<I", data, ov - SIZEOF_INFO + 4)[0]
    if magic != UPX_MAGIC_LE32:
        raise SystemExit("%s: missing UPX! l_info magic at %d" % (label, ov))
    sz_unc, sz_cpr = struct.unpack_from("<II", data, ov + SIZEOF_INFO)
    if sz_unc == 0 or sz_cpr == 0:
        raise SystemExit("%s: first b_info has zero sizes" % label)
    return ov


def mutate(src_path, out_dir):
    data = read_file(src_path)
    label = os.path.basename(src_path)
    ov = check_legitimate(data, label)
    made = []

    def emit(name, buf):
        path = os.path.join(out_dir, name)
        write_file(path, buf)
        made.append(name)

    # 1. l_info.l_magic destroyed: the loader anchor cannot be interpreted.
    d = bytearray(data)
    d[ov - 12 + 4:ov - 12 + 8] = b"XXXX"
    emit("linfo_magic_bad.upx", d)

    # 2. p_info.p_filesize implausibly large (bounds check in unpack()).
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 4, 0x7FFFFFFF)
    emit("pinfo_filesize_huge.upx", d)

    # 3. p_info.p_blocksize implausibly large (allocation/size check).
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 8, 0x7FFFFFFF)
    emit("pinfo_blocksize_huge.upx", d)

    # 4. p_info.p_blocksize zero (first block header then reads as invalid).
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 8, 0)
    emit("pinfo_blocksize_zero.upx", d)

    # 5. first b_info.sz_cpr == 0: a block claiming no compressed bytes.
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 12 + 4, 0)
    emit("binfo_szcpr_zero.upx", d)

    # 6. first b_info.sz_unc == 0: a block producing no output.
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 12, 0)
    emit("binfo_szunc_zero.upx", d)

    # 7. first b_info.sz_cpr reaches past end of file.
    d = bytearray(data)
    struct.pack_into("<I", d, ov + 12 + 4, len(data) + 100000)
    emit("binfo_szcpr_overflow.upx", d)

    # 8. unknown compression method id in first b_info.b_method.
    d = bytearray(data)
    d[ov + 12 + 8] = 0xC8
    emit("binfo_method_unknown.upx", d)

    # 9. overlay_offset points beyond EOF (find_overlay_offset check).
    d = bytearray(data)
    struct.pack_into("<I", d, len(data) - 4, len(data) + 128)
    emit("overlay_offset_beyond_eof.upx", d)

    # 10. trailing PackHeader zeroed: file no longer identifies as packed.
    d = bytearray(data)
    ph_off = len(d) - 4 - SIZEOF_PACK_HEADER
    d[ph_off:ph_off + SIZEOF_PACK_HEADER] = b"\x00" * SIZEOF_PACK_HEADER
    emit("packheader_zeroed.upx", d)

    # 11. compressed payload of the first block flipped: structure parses,
    #     decompression must fail on the data itself.
    d = bytearray(data)
    payload = ov + 24
    d[payload + 10] ^= 0xFF
    d[payload + 20] ^= 0xAA
    emit("payload_flipped.upx", d)

    # 12. truncation above the 512-byte minimum, losing the trailing header.
    cut = min(len(data) - 1, max(600, ov + 200))
    emit("truncated_tail.upx", bytes(data[:cut]))

    # 13. valid ELF magic but otherwise empty content: no packed structure.
    emit("elf_magic_only.upx", b"\x7fELF" + b"\x00" * 600)

    # 14. random bytes with no recognizable format at all.
    emit("random_garbage.upx", os.urandom(600))

    return made


def main(argv):
    if len(argv) < 3 or not argv[1] or not argv[2]:
        raise SystemExit("usage: %s <packed-fixture> <output-dir>" % argv[0])
    names = mutate(argv[1], argv[2])
    for name in names:
        print(name)


if __name__ == "__main__":
    main(sys.argv)
