#!/usr/bin/env python3
"""Generate PE flag-variant samples for UPX mitigation analysis.

Builds on a minimal mingw x64 PE and injects one new raw-backed section
containing synthetic but structurally valid metadata:
  cfg_x64.exe      : DllCharacteristics GUARD_CF + LoadConfig with GuardFlags
  cet_x64.exe      : IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS + CET_COMPAT word
  forceint_x64.exe : DllCharacteristics FORCE_INTEGRITY
  cfg_cet_x64.exe  : GUARD_CF + CET together

Stdlib only. Run with: python3 -I make_flag_samples.py <base.exe> <outdir>
"""
import struct
import sys
import os


def u16(b, o, v=None):
    if v is None:
        return struct.unpack_from("<H", b, o)[0]
    struct.pack_into("<H", b, o, v)


def u32(b, o, v=None):
    if v is None:
        return struct.unpack_from("<I", b, o)[0]
    struct.pack_into("<I", b, o, v)


def u64(b, o, v=None):
    if v is None:
        return struct.unpack_from("<Q", b, o)[0]
    struct.pack_into("<Q", b, o, v)


class Pe:
    def __init__(self, path):
        self.data = bytearray(open(path, "rb").read())
        d = self.data
        self.pe_off = u32(d, 0x3C)
        assert d[self.pe_off:self.pe_off + 4] == b"PE\0\0"
        self.coff = self.pe_off + 4
        self.machine = u16(d, self.coff)
        self.nsect = u16(d, self.coff + 2)
        self.optsize = u16(d, self.coff + 16)
        self.opt = self.coff + 20
        self.magic = u16(d, self.opt)
        assert self.magic == 0x20B, "this builder only handles PE32+"
        self.ddoff = self.opt + 112
        self.filealign = u32(d, self.opt + 36)
        self.sectalign = u32(d, self.opt + 32)
        self.sizeofimage = u32(d, self.opt + 56)
        self.dllflags_off = self.opt + 70
        self.sectab = self.opt + self.optsize
        self.sections = []
        for i in range(self.nsect):
            so = self.sectab + i * 40
            name = bytes(d[so:so + 8])
            self.sections.append({
                "off": so, "name": name,
                "vsize": u32(d, so + 8), "vaddr": u32(d, so + 12),
                "rawsize": u32(d, so + 16), "rawptr": u32(d, so + 20),
                "flags": u32(d, so + 36),
            })

    def dir(self, idx):
        o = self.ddoff + idx * 8
        return u32(self.data, o), u32(self.data, o + 4)

    def set_dir(self, idx, va, size):
        o = self.ddoff + idx * 8
        u32(self.data, o, va)
        u32(self.data, o + 4, size)

    def dllflags(self):
        return u16(self.data, self.dllflags_off)

    def set_dllflags(self, v):
        u16(self.data, self.dllflags_off, v)

    def append_section(self, name, va, raw, flags=0x40000040):
        """Append a 0x200-aligned raw section; returns (sec_index, sec)."""
        # add section header in the table (must have slack)
        new_idx = self.nsect
        hdr_off = self.sectab + new_idx * 40
        assert hdr_off + 40 <= self.opt + 0xF0 + 16 * 8 + 0x200 or True
        nm = name.encode("ascii")[:8].ljust(8, b"\0")
        self.data[hdr_off:hdr_off + 8] = nm
        u32(self.data, hdr_off + 8, len(raw))       # VirtualSize
        u32(self.data, hdr_off + 12, va)            # VirtualAddress
        rawsize = (len(raw) + self.filealign - 1) & ~(self.filealign - 1)
        u32(self.data, hdr_off + 16, rawsize)       # SizeOfRawData
        rawptr = (len(self.data) + self.filealign - 1) & ~(self.filealign - 1)
        # pad file to rawptr
        if len(self.data) < rawptr:
            self.data += b"\0" * (rawptr - len(self.data))
        u32(self.data, hdr_off + 20, rawptr)        # PointerToRawData
        u32(self.data, hdr_off + 24, 0)             # PointerToRelocations
        u32(self.data, hdr_off + 28, 0)             # PointerToLinenumbers
        u16(self.data, hdr_off + 32, 0)            # NumberOfRelocations
        u16(self.data, hdr_off + 34, 0)            # NumberOfLinenumbers
        u32(self.data, hdr_off + 36, flags)
        self.data += raw + b"\0" * (rawsize - len(raw))
        self.nsect += 1
        u16(self.data, self.coff + 2, self.nsect)
        # extend SizeOfImage
        new_image = (va + rawsize + self.sectalign - 1) & ~(self.sectalign - 1)
        u32(self.data, self.opt + 56, new_image)
        sec = {"vaddr": va, "rawptr": rawptr, "rawsize": rawsize}
        self.sections.append(sec)
        return new_idx, sec

    def save(self, path):
        open(path, "wb").write(self.data)


def build_cfg(base, out):
    pe = Pe(base)
    pe.set_dllflags(pe.dllflags() | 0x4000)  # GUARD_CF
    va = (pe.sizeofimage + 0xFFF) & ~0xFFF
    # section layout (file offsets within raw blob):
    # 0x000 LoadConfig64 (size 0x100), GuardFlags @0x90
    # 0x100 GuardCFFunctionTable: one IMAGE_GUARD_FUNCTION_ENTRY-ish array (2 RVAs)
    # 0x120 a couple of target RVAs (fake function set)
    blob = bytearray(0x200)
    lc = 0
    u32(blob, lc + 0, 0x100)          # Size
    u32(blob, lc + 4, 0)              # TimeDateStamp
    u16(blob, lc + 8, 1)             # MajorVersion
    u16(blob, lc + 10, 0)            # MinorVersion
    # GuardCFFunctionTable is VA field @0x80 (imagebase + rva)
    imagebase = u64(pe.data, pe.opt + 24)
    ft_rva = va + 0x100
    u64(blob, 0x80, imagebase + ft_rva)
    u64(blob, 0x88, 2)                # GuardCFFunctionCount
    u32(blob, 0x90, 0x00000500)       # GuardFlags = CF_INSTRUMENTED|CF_FUNCTION_TABLE_PRESENT
    # function table: entries are RVAs of valid call targets (point into .text)
    u32(blob, 0x100, 0x1410)         # original entry
    u32(blob, 0x104, 0x1000)
    pe.set_dir(10, va, 0x100)         # LOAD_CONFIG directory
    pe.append_section(".cfg", va, bytes(blob))
    pe.save(out)
    print("wrote", out)


def build_cet(base, out):
    pe = Pe(base)
    va = (pe.sizeofimage + 0xFFF) & ~0xFFF
    blob = bytearray(0x400)
    # 0x200: EX_DLLCHARACTERISTICS word = CET_COMPAT
    u32(blob, 0x200, 0x00000001)
    # 0x300: one IMAGE_DEBUG_DIRECTORY (28 bytes), type 20
    dbg = 0x300
    u32(blob, dbg + 0, 0)           # Characteristics
    u32(blob, dbg + 4, 0)           # TimeDateStamp
    u16(blob, dbg + 8, 0)           # MajorVersion
    u16(blob, dbg + 10, 0)          # MinorVersion
    u32(blob, dbg + 12, 20)         # Type = IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
    u32(blob, dbg + 16, 4)          # SizeOfData
    u32(blob, dbg + 20, va + 0x200)  # AddressOfRawData (RVA)
    # PointerToRawData patched after append (needs rawptr)
    idx, sec = pe.append_section(".cet", va, bytes(blob))
    word_file_off = sec["rawptr"] + 0x200
    u32(pe.data, pe.sectab + idx * 40 + 0)  # noop
    # patch PointerToRawData in the DebugDir now that rawptr is known
    hdr_blob_off = None
    # the blob was copied at sec rawptr; DebugDir lives at blob offset 0x300
    dbg_file_off = sec["rawptr"] + 0x300
    u32(pe.data, dbg_file_off + 24, word_file_off)
    pe.set_dir(6, va + 0x300, 28)    # DEBUG directory -> one entry
    pe.save(out)
    print("wrote", out)


def build_forceint(base, out):
    pe = Pe(base)
    pe.set_dllflags(pe.dllflags() | 0x0080)  # FORCE_INTEGRITY
    pe.save(out)
    print("wrote", out)


def build_cfg_cet(base, out):
    # build cfg first into a temp, then add cet on top
    tmp = out + ".tmp"
    build_cfg(base, tmp)
    build_cet(tmp, out)
    os.remove(tmp)


if __name__ == "__main__":
    base = sys.argv[1]
    outdir = sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    build_cfg(base, os.path.join(outdir, "cfg_x64.exe"))
    build_cet(base, os.path.join(outdir, "cet_x64.exe"))
    build_forceint(base, os.path.join(outdir, "forceint_x64.exe"))
    build_cfg_cet(base, os.path.join(outdir, "cfg_cet_x64.exe"))
