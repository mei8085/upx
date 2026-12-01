#!/usr/bin/env python3
"""pe_lab.py -- controlled PE sample builder and import-table dumper for the
UPX PE import-evidence report.

Subcommands:
  build <spec.json> <out.exe>      build a minimal but structurally valid PE
  parse <pe-file> [--raw]          dump headers/sections/data-dirs/imports

The builder deliberately creates a *declared* import set that exercises every
UPX import-transformation branch: by-name and by-ordinal imports, mixed
name/ordinal DLLs, short/long names, a single-import DLL, and kernel32
ordinals.  It also emits real call-site instructions (call [IAT slot]) so the
relationship between import descriptors and code references is observable.

Only the Python standard library is used.
"""
import json
import struct
import sys
import os

# ---------------------------------------------------------------------------
# PE constants
# ---------------------------------------------------------------------------
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_LINE_NUMS_STRIPPED = 0x0004
IMAGE_FILE_LOCAL_SYMS_STRIPPED = 0x0008
IMAGE_FILE_32BIT_MACHINE = 0x0100
IMAGE_FILE_DLL = 0x2000
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
DIR_EXPORT, DIR_IMPORT, DIR_RESOURCE, DIR_EXCEPTION = 0, 1, 2, 3
DIR_SECURITY, DIR_BASERELOC, DIR_DEBUG, DIR_IAT = 4, 5, 6, 12
DIR_BOUND_IMPORT, DIR_DELAY_IMPORT = 11, 13
REL_BASED_HIGHLOW = 3
REL_BASED_DIR64 = 10
REL_BASED_ABSOLUTE = 0


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]


# ---------------------------------------------------------------------------
# Minimal PE writer
# ---------------------------------------------------------------------------
class Section:
    def __init__(self, name, rva, data, flags, align_file=0x200):
        self.name = name.encode().ljust(8, b"\x00")[:8]
        self.rva = rva
        self.data = data
        self.vsize = len(data)
        self.flags = flags
        self.raw_size = (len(data) + align_file - 1) & ~(align_file - 1)
        self.raw_ptr = 0  # filled later


class PEBuilder:
    FILE_ALIGN = 0x200
    SECT_ALIGN = 0x1000
    HEADERS_SIZE = 0x400
    PE_OFF = 0x80

    def __init__(self, bits=32, dll=False, imagebase=None, subsystem=IMAGE_SUBSYSTEM_WINDOWS_CUI):
        self.bits = bits
        self.dll = dll
        self.imagebase = imagebase or (0x140000000 if bits == 64 else 0x00400000)
        self.subsystem = subsystem
        self.sections = []
        self.import_spec = []  # list of (dll, [entries]); entry: ("name", str) | ("ord", n)
        self.calls = []        # (dll_index, func_index) call sites to emit
        self.extra_relocs = [] # (rva_of_disp_field, type)
        self.filler_kb = 64    # extra compressible section so ratio check passes

    def add_section(self, name, rva, data, flags):
        s = Section(name, rva, bytearray(data) if isinstance(data, bytearray) else bytes(data), flags)
        self.sections.append(s)
        return s

    # -- rdata layout -------------------------------------------------------
    def build_imports(self):
        """Build .rdata contents: descriptors, ILT/IAT, hint/name records,
        DLL names.  Returns (rdata_bytes, iat_slots) where iat_slots maps
        (dll_idx, func_idx) -> IAT slot RVA."""
        thunk = 4 if self.bits == 32 else 8
        ord_mask = (1 << 31) if self.bits == 32 else (1 << 63)
        rdata = bytearray()

        def alloc(n, align=1):
            nonlocal rdata
            if align > 1:
                pad = (-len(rdata)) & (align - 1)
                rdata += b"\x00" * pad
            off = len(rdata)
            rdata += b"\x00" * n
            return off

        rdata_rva = 0x2000  # fixed layout (see build())
        iat_slots = {}

        # We need RVAs for everything; use offsets within rdata and convert.
        def rva(off): return rdata_rva + off

        # 1) DLL name strings
        dll_name_off = []
        for dll, entries in self.import_spec:
            off = alloc(len(dll) + 1)
            rdata[off:off + len(dll)] = dll.encode("ascii")
            dll_name_off.append(off)

        # 2) IMAGE_IMPORT_BY_NAME records (hint word + name + NUL), 2-aligned
        name_rec_off = []  # per (dll, func)
        for di, (dll, entries) in enumerate(self.import_spec):
            recs = []
            for ei, (kind, val) in enumerate(entries):
                if kind == "name":
                    nb = val.encode("ascii") + b"\x00"
                    off = alloc(2 + len(nb), align=2)
                    struct.pack_into("<H", rdata, off, 0)  # hint = 0
                    rdata[off + 2:off + 2 + len(nb)] = nb
                    recs.append(off)
                else:
                    recs.append(None)
            name_rec_off.append(recs)

        # 3) ILT (OriginalFirstThunk) arrays and IAT (FirstThunk) arrays
        ilt_off = []
        iat_off = []
        for di, (dll, entries) in enumerate(self.import_spec):
            n = len(entries)
            ilt = alloc((n + 1) * thunk, align=thunk)
            iat = alloc((n + 1) * thunk, align=thunk)
            ilt_off.append(ilt)
            iat_off.append(iat)
            for ei, (kind, val) in enumerate(entries):
                if kind == "name":
                    target = rva(name_rec_off[di][ei])
                else:
                    target = ord_mask | (val & 0xFFFF)
                if self.bits == 32:
                    struct.pack_into("<I", rdata, ilt + ei * 4, target)
                    struct.pack_into("<I", rdata, iat + ei * 4, target)
                else:
                    struct.pack_into("<Q", rdata, ilt + ei * 8, target)
                    struct.pack_into("<Q", rdata, iat + ei * 8, target)
                iat_slots[(di, ei)] = rva(iat + ei * thunk)
            # null terminator already zero
        iat_start_rva = rva(iat_off[0])
        iat_end_rva = rva(iat_off[-1] + (len(self.import_spec[-1][1]) + 1) * thunk)

        # 4) Import descriptors (20 bytes each) + null terminator
        desc = alloc((len(self.import_spec) + 1) * 20, align=4)
        for di, (dll, entries) in enumerate(self.import_spec):
            base = desc + di * 20
            # IMAGE_IMPORT_DESCRIPTOR: OFT, TimeDateStamp, ForwarderChain, Name, FirstThunk
            struct.pack_into("<I", rdata, base + 0, rva(ilt_off[di]))   # OriginalFirstThunk
            struct.pack_into("<I", rdata, base + 4, 0)                  # TimeDateStamp
            struct.pack_into("<I", rdata, base + 8, 0)                  # ForwarderChain
            struct.pack_into("<I", rdata, base + 12, rva(dll_name_off[di]))  # Name
            struct.pack_into("<I", rdata, base + 16, rva(iat_off[di]))  # FirstThunk
        import_dir_rva = rva(desc)
        import_dir_size = (len(self.import_spec) + 1) * 20

        info = {
            "rdata": bytes(rdata),
            "import_dir_rva": import_dir_rva,
            "import_dir_size": import_dir_size,
            "iat_rva": iat_start_rva,
            "iat_size": iat_end_rva - iat_start_rva,
            "iat_slots": iat_slots,
        }
        return info

    # -- .text code with call sites ----------------------------------------
    def build_text(self, iat_slots):
        code = bytearray()
        text_rva = 0x1000

        def emit(b):
            code.extend(b)

        for (di, ei) in self.calls:
            slot_rva = iat_slots[(di, ei)]
            instr_rva = text_rva + len(code)
            if self.bits == 32:
                # FF 15 <abs VA>  call dword ptr [ImageBase + IAT_RVA]
                disp_field_rva = instr_rva + 2
                emit(b"\xFF\x15")
                emit(struct.pack("<I", self.imagebase + slot_rva))
                self.extra_relocs.append((disp_field_rva, REL_BASED_HIGHLOW))
            else:
                # FF 15 <rel32>  call qword ptr [rip + disp32]
                disp_field_rva = instr_rva + 2
                next_instr_rva = instr_rva + 6
                disp = slot_rva - next_instr_rva
                emit(b"\xFF\x15")
                emit(struct.pack("<i", disp))
        emit(b"\xC3")  # ret
        # pad to a full raw page-ish 0x200 with int3
        if len(code) < 0x200:
            code += b"\xCC" * (0x200 - len(code))
        return bytes(code)

    def build_reloc(self):
        """Build .reloc section from self.extra_relocs."""
        blocks = {}
        for rva, typ in self.extra_relocs:
            page = rva & ~0xFFF
            off = rva & 0xFFF
            blocks.setdefault(page, []).append((off, typ))
        out = bytearray()
        for page in sorted(blocks):
            entries = []
            for off, typ in sorted(blocks[page]):
                entries.append((typ << 12) | off)
            if len(entries) % 2:
                entries.append(REL_BASED_ABSOLUTE << 12)
            size = 8 + 2 * len(entries)
            out += struct.pack("<II", page, size)
            for e in entries:
                out += struct.pack("<H", e)
        return bytes(out)

    def build(self, out_path):
        info = self.build_imports()
        text = self.build_text(info["iat_slots"])
        reloc = self.build_reloc()

        text_rva = 0x1000
        rdata_rva = 0x2000
        reloc_rva = 0x3000
        filler_rva = 0x4000

        def pad_file(d):
            n = len(d)
            ps = (n + self.FILE_ALIGN - 1) & ~(self.FILE_ALIGN - 1)
            return d + b"\x00" * (ps - n)

        self.add_section(".text", text_rva, pad_file(text),
                         IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)
        self.add_section(".rdata", rdata_rva, pad_file(info["rdata"]),
                         IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)
        self.add_section(".reloc", reloc_rva, pad_file(reloc),
                         IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)
        if self.filler_kb:
            unit = b"UPX-PE-IMPORT-EVIDENCE-FILLER-0123456789ABCDEF\r\n"
            flen = self.filler_kb * 1024
            filler = (unit * (flen // len(unit) + 1))[:flen]
            self.add_section(".fill", filler_rva, pad_file(filler),
                            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ)

        nsec = len(self.sections)
        # assign raw pointers tightly packed at FileAlign
        raw = self.HEADERS_SIZE
        for s in self.sections:
            s.raw_ptr = raw
            raw += s.raw_size
        file_size = raw

        # -- DOS header -----------------------------------------------------
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, self.PE_OFF)  # e_lfanew
        # minimal DOS stub message at 0x40
        msg = b"This program cannot be run in DOS mode.\r\n$"
        dos[0x40:0x40 + len(msg)] = msg

        # -- PE signature + COFF header ------------------------------------
        pe = bytearray()
        pe += b"PE\x00\x00"
        machine = IMAGE_FILE_MACHINE_I386 if self.bits == 32 else IMAGE_FILE_MACHINE_AMD64
        chars = IMAGE_FILE_EXECUTABLE_IMAGE
        if self.bits == 32:
            chars |= IMAGE_FILE_32BIT_MACHINE
        if self.dll:
            chars |= IMAGE_FILE_DLL
        opt_size = 0xE0 if self.bits == 32 else 0xF0
        coff = struct.pack("<HHIIIHH",
                           machine,          # Machine
                           nsec,             # NumberOfSections
                           0x67000000,       # TimeDateStamp (fixed-ish)
                           0,                # PointerToSymbolTable
                           0,                # NumberOfSymbols
                           opt_size,         # SizeOfOptionalHeader
                           chars)            # Characteristics
        pe += coff

        # -- Optional header -------------------------------------------------
        opt = bytearray(opt_size)
        init_data_size = sum(s.raw_size for s in self.sections
                             if not (s.flags & IMAGE_SCN_CNT_CODE))
        size_of_image = max(s.rva + ((s.vsize + self.SECT_ALIGN - 1) & ~(self.SECT_ALIGN - 1))
                            for s in self.sections)
        if self.bits == 32:
            struct.pack_into("<H", opt, 0, 0x010B)  # Magic PE32
            opt[2] = 14  # MajorLinkerVersion
            opt[3] = 0
            struct.pack_into("<I", opt, 4, self.sections[0].raw_size)   # SizeOfCode
            struct.pack_into("<I", opt, 8, init_data_size)  # SizeOfInitializedData
            struct.pack_into("<I", opt, 12, 0)        # SizeOfUninitializedData
            entry_rva = text_rva
            struct.pack_into("<I", opt, 16, entry_rva)  # AddressOfEntryPoint
            struct.pack_into("<I", opt, 20, text_rva)    # BaseOfCode
            struct.pack_into("<I", opt, 24, rdata_rva)   # BaseOfData
            struct.pack_into("<I", opt, 28, self.imagebase)  # ImageBase
            struct.pack_into("<I", opt, 32, self.SECT_ALIGN)
            struct.pack_into("<I", opt, 36, self.FILE_ALIGN)
            struct.pack_into("<HH", opt, 40, 6, 0)   # OS version
            struct.pack_into("<HH", opt, 44, 0, 0)   # Image version
            struct.pack_into("<HH", opt, 48, 6, 0)   # Subsystem version
            struct.pack_into("<I", opt, 52, 0)       # Win32VersionValue
            struct.pack_into("<I", opt, 56, size_of_image)
            struct.pack_into("<I", opt, 60, self.HEADERS_SIZE)  # SizeOfHeaders
            struct.pack_into("<I", opt, 64, 0)       # CheckSum
            struct.pack_into("<H", opt, 68, self.subsystem)
            struct.pack_into("<H", opt, 70, 0x0100)  # DllCharacteristics = NX_COMPAT
            struct.pack_into("<I", opt, 72, 0x100000)  # SizeOfStackReserve
            struct.pack_into("<I", opt, 76, 0x1000)
            struct.pack_into("<I", opt, 80, 0x100000)  # SizeOfHeapReserve
            struct.pack_into("<I", opt, 84, 0x1000)
            struct.pack_into("<I", opt, 88, 0)       # LoaderFlags
            struct.pack_into("<I", opt, 92, 16)      # NumberOfRvaAndSizes
            dd_off = 96
        else:
            struct.pack_into("<H", opt, 0, 0x020B)  # Magic PE32+
            opt[2] = 14
            struct.pack_into("<I", opt, 4, self.sections[0].raw_size)
            struct.pack_into("<I", opt, 8, init_data_size)
            struct.pack_into("<I", opt, 12, 0)
            entry_rva = text_rva
            struct.pack_into("<I", opt, 16, entry_rva)
            struct.pack_into("<I", opt, 20, text_rva)  # BaseOfCode
            # no BaseOfData in PE32+
            struct.pack_into("<Q", opt, 24, self.imagebase)
            struct.pack_into("<I", opt, 32, self.SECT_ALIGN)
            struct.pack_into("<I", opt, 36, self.FILE_ALIGN)
            struct.pack_into("<HH", opt, 40, 6, 0)
            struct.pack_into("<HH", opt, 44, 0, 0)
            struct.pack_into("<HH", opt, 48, 6, 0)
            struct.pack_into("<I", opt, 52, 0)
            struct.pack_into("<I", opt, 56, size_of_image)
            struct.pack_into("<I", opt, 60, self.HEADERS_SIZE)
            struct.pack_into("<I", opt, 64, 0)
            struct.pack_into("<H", opt, 68, self.subsystem)
            struct.pack_into("<H", opt, 70, 0x0100)  # NX_COMPAT (no DYNAMIC_BASE)
            struct.pack_into("<Q", opt, 72, 0x100000)
            struct.pack_into("<Q", opt, 80, 0x1000)
            struct.pack_into("<Q", opt, 88, 0x100000)
            struct.pack_into("<Q", opt, 96, 0x1000)
            struct.pack_into("<I", opt, 104, 0)      # LoaderFlags
            struct.pack_into("<I", opt, 108, 16)     # NumberOfRvaAndSizes
            dd_off = 112

        # data directories
        def set_dd(idx, rva, size):
            struct.pack_into("<II", opt, dd_off + idx * 8, rva, size)

        set_dd(DIR_IMPORT, info["import_dir_rva"], info["import_dir_size"])
        set_dd(DIR_BASERELOC, reloc_rva, len(reloc))
        set_dd(DIR_IAT, info["iat_rva"], info["iat_size"])
        pe += opt

        # -- section headers -------------------------------------------------
        for s in self.sections:
            sh = bytearray(40)
            sh[0:8] = s.name
            struct.pack_into("<I", sh, 8, s.vsize)       # VirtualSize
            struct.pack_into("<I", sh, 12, s.rva)        # VirtualAddress
            struct.pack_into("<I", sh, 16, s.raw_size)   # SizeOfRawData
            struct.pack_into("<I", sh, 20, s.raw_ptr)    # PointerToRawData
            struct.pack_into("<I", sh, 36, s.flags)       # Characteristics
            pe += sh

        assert len(dos) == self.PE_OFF
        blob = bytearray()
        blob += dos
        blob += pe
        # pad headers to HEADERS_SIZE
        if len(blob) > self.HEADERS_SIZE:
            raise RuntimeError("headers too big: %d" % len(blob))
        blob += b"\x00" * (self.HEADERS_SIZE - len(blob))
        # section raw data
        for s in self.sections:
            assert len(blob) == s.raw_ptr, (hex(len(blob)), hex(s.raw_ptr), s.name)
            blob += s.data
            if len(s.data) < s.raw_size:
                blob += b"\x00" * (s.raw_size - len(s.data))

        with open(out_path, "wb") as f:
            f.write(blob)
        return {
            "path": out_path,
            "size": len(blob),
            "imagebase": self.imagebase,
            "bits": self.bits,
            "imports": [(d, [list(e) for e in es]) for d, es in self.import_spec],
            "iat_slots": {f"{k[0]}:{k[1]}": v for k, v in info["iat_slots"].items()},
        }


# ---------------------------------------------------------------------------
# PE parser / dumper (file-based, RVA->offset via sections)
# ---------------------------------------------------------------------------
class PEReader:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.b = f.read()
        b = self.b
        if b[:2] != b"MZ":
            raise ValueError("not MZ")
        self.pe_off = u32(b, 0x3C)
        if b[self.pe_off:self.pe_off + 4] != b"PE\x00\x00":
            raise ValueError("not PE")
        o = self.pe_off + 4
        self.machine = u16(b, o)
        self.nsec = u16(b, o + 2)
        self.timestamp = u32(b, o + 4)
        self.opt_size = u16(b, o + 16)
        self.coff_chars = u16(b, o + 18)
        self.opt_off = o + 20
        magic = u16(b, self.opt_off)
        self.bits = 32 if magic == 0x10B else 64 if magic == 0x20B else 0
        if self.bits == 32:
            self.entry = u32(b, self.opt_off + 16)
            self.imagebase = u32(b, self.opt_off + 28)
            self.sect_align = u32(b, self.opt_off + 32)
            self.file_align = u32(b, self.opt_off + 36)
            self.size_image = u32(b, self.opt_off + 56)
            self.size_headers = u32(b, self.opt_off + 60)
            self.subsystem = u16(b, self.opt_off + 68)
            self.dllchars = u16(b, self.opt_off + 70)
            self.ndd = u32(b, self.opt_off + 92)
            self.dd_off = self.opt_off + 96
        else:
            self.entry = u32(b, self.opt_off + 16)
            self.imagebase = u64(b, self.opt_off + 24)
            self.sect_align = u32(b, self.opt_off + 32)
            self.file_align = u32(b, self.opt_off + 36)
            self.size_image = u32(b, self.opt_off + 56)
            self.size_headers = u32(b, self.opt_off + 60)
            self.subsystem = u16(b, self.opt_off + 68)
            self.dllchars = u16(b, self.opt_off + 70)
            self.ndd = u32(b, self.opt_off + 108)
            self.dd_off = self.opt_off + 112
        self.thunk = 4 if self.bits == 32 else 8
        self.ord_mask = (1 << 31) if self.bits == 32 else (1 << 63)
        self.sections = []
        sh = self.opt_off + self.opt_size
        for i in range(self.nsec):
            name = b[sh:sh + 8].split(b"\x00")[0].decode("ascii", "replace")
            vsize = u32(b, sh + 8)
            vaddr = u32(b, sh + 12)
            rawsize = u32(b, sh + 16)
            rawptr = u32(b, sh + 20)
            chars = u32(b, sh + 36)
            self.sections.append(dict(name=name, vsize=vsize, vaddr=vaddr,
                                      rawsize=rawsize, rawptr=rawptr, chars=chars))
            sh += 40
        self.dd = []
        for i in range(16):
            rva = u32(b, self.dd_off + i * 8)
            size = u32(b, self.dd_off + i * 8 + 4)
            self.dd.append((rva, size))

    def rva2off(self, rva):
        for s in self.sections:
            if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
                return s["rawptr"] + (rva - s["vaddr"])
        # headers
        if rva < self.size_headers:
            return rva
        return None

    def cstr_at_rva(self, rva):
        off = self.rva2off(rva)
        if off is None:
            return None
        end = self.b.index(b"\x00", off)
        return self.b[off:end].decode("ascii", "replace")

    def read_thunk(self, rva):
        off = self.rva2off(rva)
        if off is None:
            return None
        if self.thunk == 4:
            return u32(self.b, off)
        return u64(self.b, off)

    def dump_imports(self):
        lines = []
        imp_rva, imp_size = self.dd[DIR_IMPORT]
        lines.append("Import directory: RVA=0x%08x size=0x%x (%d bytes)" % (imp_rva, imp_size, imp_size))
        if imp_rva == 0:
            lines.append("  <no import directory>")
            return "\n".join(lines)
        off = self.rva2off(imp_rva)
        idx = 0
        while True:
            base = off + idx * 20
            oft = u32(self.b, base + 0)
            tds = u32(self.b, base + 4)
            fwd = u32(self.b, base + 8)
            name_rva = u32(self.b, base + 12)
            ft = u32(self.b, base + 16)
            if oft == 0 and name_rva == 0 and ft == 0:
                lines.append("  [null descriptor terminator at desc#%d]" % idx)
                break
            dll = self.cstr_at_rva(name_rva)
            lines.append("  DLL#%d %s" % (idx, dll))
            lines.append("      desc RVA=0x%08x  OFT(ILT)=0x%08x  NameRVA=0x%08x  FirstThunk(IAT)=0x%08x"
                         % (imp_rva + idx * 20, oft, name_rva, ft))
            if tds or fwd:
                lines.append("      TimeDateStamp=0x%08x ForwarderChain=%d" % (tds, fwd))
            # walk ILT if present else IAT
            thunk_rva = oft if oft else ft
            which = "ILT(OFT)" if oft else "IAT(FT, OFT=0)"
            j = 0
            while True:
                v = self.read_thunk(thunk_rva + j * self.thunk)
                if v == 0:
                    lines.append("      [%s #%d] null terminator" % (which, j))
                    break
                iat_slot_rva = ft + j * self.thunk
                if v & self.ord_mask:
                    ordv = v & 0xFFFF
                    lines.append("      %s[%2d] ORDINAL %-5d  thunk=0x%0*x  IAT_slot=0x%08x"
                                 % (which, j, ordv, self.thunk * 2, v, iat_slot_rva))
                else:
                    hint_off = self.rva2off(v)
                    hint = u16(self.b, hint_off) if hint_off is not None else -1
                    nm = self.cstr_at_rva(v + 2)
                    lines.append("      %s[%2d] NAME %-28s hint=%-3d thunkRVA=0x%08x IAT_slot=0x%08x"
                                 % (which, j, repr(nm), hint, v, iat_slot_rva))
                j += 1
            idx += 1
        iat_rva, iat_size = self.dd[DIR_IAT]
        lines.append("IAT data directory: RVA=0x%08x size=0x%x" % (iat_rva, iat_size))
        return "\n".join(lines)

    def dump(self, raw=False):
        out = []
        mach = {0x14C: "i386", 0x8664: "AMD64", 0x1C0: "ARM", 0xAA64: "ARM64"}.get(self.machine, hex(self.machine))
        kind = "PE32+" if self.bits == 64 else "PE32"
        out.append("== %s ==" % self.path)
        out.append("size=%d machine=%s(%#x) %s chars=%#06x %s subsystem=%d dllchar=%#06x"
                   % (len(self.b), mach, self.machine, kind, self.coff_chars,
                      "DLL" if self.coff_chars & IMAGE_FILE_DLL else "EXE",
                      self.subsystem, self.dllchars))
        out.append("entry RVA=0x%x imagebase=%#x sectAlign=0x%x fileAlign=0x%x sizeImage=0x%x hdrSize=0x%x"
                   % (self.entry, self.imagebase, self.sect_align, self.file_align,
                      self.size_image, self.size_headers))
        names = ["EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
                 "DEBUG", "ARCH", "GLOBALPTR", "TLS", "LOADCFG", "BOUNDIMPORT", "IAT",
                 "DELAYIMPORT", "CLR", "RSVD"]
        for i, (rva, size) in enumerate(self.dd):
            if rva or size:
                out.append("  DD[%-2d %-13s] RVA=0x%08x size=0x%x" % (i, names[i], rva, size))
        if self.dd[DIR_SECURITY][0]:
            out.append("  DD[SECURITY] is a FILE POINTER (not RVA): off=0x%x size=0x%x"
                       % self.dd[DIR_SECURITY])
        out.append("Sections:")
        for s in self.sections:
            out.append("  %-8s vaddr=0x%08x vsize=0x%06x rawptr=0x%08x rawsize=0x%06x flags=%#010x"
                       % (s["name"], s["vaddr"], s["vsize"], s["rawptr"], s["rawsize"], s["chars"]))
        out.append(self.dump_imports())
        if raw:
            out.append("--- first 512 bytes of import-directory region (hex) ---")
            irva, isz = self.dd[DIR_IMPORT]
            off = self.rva2off(irva)
            if off is not None:
                region = self.b[off:off + min(isz or 256, 512)]
                for i in range(0, len(region), 16):
                    chunk = region[i:i + 16]
                    hexs = " ".join("%02x" % c for c in chunk)
                    asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
                    out.append("  %08x  %-47s  %s" % (irva + i, hexs, asc))
        return "\n".join(out)


# ---------------------------------------------------------------------------
# Specs
# ---------------------------------------------------------------------------
def rich_spec():
    """The deterministic import set used by sample32/sample64."""
    return [
        ("KERNEL32.DLL", [
            ("name", "CreateFileA"),
            ("name", "WriteFile"),
            ("name", "CloseHandle"),
            ("name", "GetTickCount"),
            ("ord", 7),          # exercises kernel32-ordinal special path
        ]),
        ("USER32.DLL", [
            ("name", "RegisterClassExA"),
            ("name", "DispatchMessageA"),
            ("name", "TranslateMessage"),
            ("name", "PeekMessageA"),
            ("name", "SetTimer"),   # shortest name -> packed representative
            ("name", "MessageBoxA"),
        ]),
        ("WS2_32.DLL", [
            ("name", "WSAStartup"),
            ("name", "socket"),
            ("name", "connect"),
            ("name", "send"),
            ("ord", 16),          # mixed DLL with ordinal -> representative = ordinal
        ]),
        ("ADVAPI32.dll", [
            ("name", "RegOpenKeyExA"),
            ("name", "RegQueryValueExA"),
            ("name", "RegCloseKey"),  # shortest -> representative
        ]),
        ("OLE32.DLL", [
            ("name", "CoInitialize"),  # single import -> representative is itself
        ]),
        ("SHELL32.dll", [
            ("ord", 0x0100),
            ("ord", 0x0101),      # ordinal-only -> representative = last ordinal
        ]),
    ]


def main(argv):
    if len(argv) >= 2 and argv[1] == "build":
        spec_path, out_path = argv[2], argv[3]
        with open(spec_path) as f:
            spec = json.load(f)
        b = PEBuilder(bits=spec.get("bits", 32), dll=spec.get("dll", False),
                      imagebase=spec.get("imagebase"),
                      subsystem=spec.get("subsystem", IMAGE_SUBSYSTEM_WINDOWS_CUI))
        b.filler_kb = spec.get("filler_kb", 64)
        b.import_spec = [(d, [(e[0], e[1]) for e in entries]) for d, entries in spec["imports"]]
        b.calls = [tuple(c) for c in spec.get("calls", [])]
        meta = b.build(out_path)
        meta_path = out_path + ".meta.json"
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=2)
        print("wrote %s (%d bytes); meta -> %s" % (out_path, meta["size"], meta_path))
        return 0
    if len(argv) >= 3 and argv[1] == "parse":
        path = argv[2]
        raw = "--raw" in argv
        r = PEReader(path)
        print(r.dump(raw=raw))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
