#!/usr/bin/env python3
"""annotate_imp.py -- decode UPX's preprocessed import stream (x0.imp) and
cross-reference its offsets against the generated packed import blob
(x1.imp / oimpdlls) captured from an instrumented UPX build.

Format of the preprocessed import stream (see PeFile::processImports0 and
PeFile::rebuildImports in src/pefile.cpp):

  repeated per original DLL (records are in the SORTED DLL order):
    u32 dll_name_offset_in_oimpdlls   (ImportLinker getAddress(dll), blob-relative)
    u32 original_IAT_RVA_minus_rvamin (destination slots in the decompressed image)
    repeated per imported function, in ORIGINAL thunk order:
      tag 0x01 : followed by NUL-terminated function name bytes
      tag 0xff : followed by u16 ordinal
      tag 0xfe : followed by u32 offset of a pre-resolved kernel32-ordinal thunk
                 inside oimpdlls (Windows loader resolves it via the packed table)
    u8 0x00   : end-of-DLL separator
  u32 0x00000000 : end of stream
"""
import struct
import sys


def cstr(buf, off, maxlen=64):
    end = buf.find(b"\x00", off)
    if end < 0 or end - off > maxlen:
        return None
    return buf[off:end].decode("ascii", "replace")


def main(x0_path, x1_path, blob_rva=0x16000):
    x0 = open(x0_path, "rb").read()
    x1 = open(x1_path, "rb").read() if x1_path else b""
    out = []
    out.append("x0.imp (preprocessed imports): %d bytes" % len(x0))
    out.append("x1.imp (oimpdlls / packed import directory blob): %d bytes" % len(x1))
    out.append("")
    p = 0
    dll_idx = 0
    while p + 8 <= len(x0):
        dll_off, iat_rel = struct.unpack_from("<II", x0, p)
        if dll_off == 0:
            out.append("[end of stream] final u32=0 at offset 0x%x" % p)
            break
        p += 8
        dll_name = cstr(x1, dll_off) if x1 else None
        iat_rva = iat_rel + 0x1000  # rvamin for the fixture (first section RVA)
        out.append("DLL#%d  x0_off=0x%03x" % (dll_idx, p - 8))
        out.append("   dll_name_ptr: u32=0x%08x -> x1+0x%03x = %r" % (dll_off, dll_off, dll_name))
        out.append("   original IAT destination: stored=0x%08x (+rvamin 0x1000) -> RVA 0x%08x"
                   % (iat_rel, iat_rva))
        nfunc = 0
        while p < len(x0) and x0[p] != 0:
            tag = x0[p]
            rec_off = p
            p += 1
            if tag == 0x01:
                end = x0.find(b"\x00", p)
                name = x0[p:end].decode("ascii", "replace")
                out.append("   [%2d] TAG=0x01 NAME  %-24r (name bytes @x0+0x%03x, %d+NUL)"
                           % (nfunc, name, p, len(name)))
                p = end + 1
            elif tag == 0xFF:
                ordv = struct.unpack_from("<H", x0, p)[0]
                out.append("   [%2d] TAG=0xff ORDINAL %d (u16 @x0+0x%03x)" % (nfunc, ordv, p))
                p += 2
            elif tag == 0xFE:
                thunk_off = struct.unpack_from("<I", x0, p)[0]
                # in x1 the thunk slot holds the relocated ordinal value
                slot_val = struct.unpack_from("<I", x1, thunk_off)[0] if x1 and thunk_off + 4 <= len(x1) else None
                out.append("   [%2d] TAG=0xfe K32ORD thunk_ref=0x%08x -> x1+0x%03x slot=0x%08x"
                           % (nfunc, thunk_off, thunk_off, slot_val or 0))
                p += 4
            else:
                out.append("   [%2d] UNKNOWN TAG=0x%02x at x0+0x%03x" % (nfunc, tag, rec_off))
                break
            nfunc += 1
        sep = x0[p] if p < len(x0) else -1
        out.append("   end-of-DLL separator byte @x0+0x%03x = 0x%02x ; %d function record(s)"
                   % (p, sep, nfunc))
        p += 1  # skip separator
        dll_idx += 1
    out.append("")
    out.append("Consumed %d / %d bytes of x0.imp" % (p, len(x0)))

    # Cross-check: parse x1 as the packed import directory (descriptors at 0).
    if x1:
        out.append("")
        out.append("x1.imp descriptor walk (the table the Windows loader reads):")
        o = 0
        di = 0
        while o + 20 <= len(x1):
            oft, tds, fwd, name_rva, ft = struct.unpack_from("<IIIII", x1, o)
            if oft == 0 and name_rva == 0 and ft == 0:
                out.append("  desc#%d @x1+0x%03x: NULL terminator" % (di, o))
                break
            name_off = name_rva - blob_rva
            dname = cstr(x1, name_off)
            out.append("  desc#%d @x1+0x%03x %-14s OFT=0x%08x NameRVA=0x%08x(x1+0x%03x) FT=0x%08x"
                       % (di, o, dname, oft, name_rva, name_off, ft))
            o += 20
            di += 1
    print("\n".join(out))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "",
         int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x16000)
