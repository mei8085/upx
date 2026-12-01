#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_reject_fixtures.py - generate local ELF input materials that violate
UPX's ELF loading-constraint checks in deterministic, named ways.

These are *test materials*, not programs: each file is a minimal,
well-formed-enough ELF64 header/program-header skeleton whose layout
deliberately breaks one contract that UPX's PackLinuxElf64::canPack()
enforces before compression.  The integration suite asserts that UPX
rejects each file with a clear diagnostic instead of treating the mere
fact that a compressor ran as "supported".

All files are padded to at least 4096 bytes so that UPX's initial
MAX_ELF_HDR_64 read succeeds and the rejection comes from the named
layout check (not from a short-read IOException that the packer
iterator silently skips).

Usage:
    python3 -I gen_reject_fixtures.py <out_dir> [positive_fixture_dir]

The optional second argument is the directory containing the compiled
positive fixtures; when present, a byte-mutated truncation material is
generated from pie-dynamic there.

The script writes the materials and a machine-readable MANIFEST.reject
with lines:  name<TAB>filename<TAB>expected_regex<TAB>reason
"""

import os
import struct
import sys

# ELF constants (little-endian, 64-bit)
EI_NIDENT = 16
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
OSABI_SYSV = 0

ET_EXEC = 2
ET_DYN = 3

EM_X86_64 = 62

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551

PF_X = 1
PF_W = 2
PF_R = 4

EHDR64_SIZE = 64
PHDR64_SIZE = 56
MIN_FILE = 4096


def elf64_header(e_type: int, e_phoff: int, e_phnum: int,
                 e_machine: int = EM_X86_64, entry: int = 0x401000,
                 e_ehsize: int = EHDR64_SIZE) -> bytes:
    ident = bytearray(EI_NIDENT)
    ident[0:4] = b"\x7fELF"
    ident[4] = ELFCLASS64
    ident[5] = ELFDATA2LSB
    ident[6] = EV_CURRENT
    ident[7] = OSABI_SYSV
    # ident[8..15] zero (padding / ABI version)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        bytes(ident),
        e_type,          # e_type
        e_machine,       # e_machine
        EV_CURRENT,      # e_version
        entry,           # e_entry
        e_phoff,         # e_phoff
        0,               # e_shoff (no section headers)
        0,               # e_flags
        e_ehsize,        # e_ehsize
        PHDR64_SIZE,    # e_phentsize
        e_phnum,         # e_phnum
        0,               # e_shentsize
        0,               # e_shnum
        0,               # e_shstrndx
    )
    if len(ehdr) != EHDR64_SIZE:
        raise AssertionError("Elf64_Ehdr packing has wrong size")
    return ehdr


def phdr64(p_type: int, p_flags: int, p_offset: int, p_vaddr: int,
           p_filesz: int, p_memsz: int = None, p_align: int = 0x1000,
           p_paddr: int = None) -> bytes:
    if p_memsz is None:
        p_memsz = p_filesz
    if p_paddr is None:
        p_paddr = p_vaddr
    ph = struct.pack(
        "<IIQQQQQQ",
        p_type,          # p_type
        p_flags,         # p_flags
        p_offset,        # p_offset
        p_vaddr,         # p_vaddr
        p_paddr,         # p_paddr
        p_filesz,        # p_filesz
        p_memsz,         # p_memsz
        p_align,         # p_align
    )
    if len(ph) != PHDR64_SIZE:
        raise AssertionError("Elf64_Phdr packing has wrong size")
    return ph


def material(blobs, out_path: str, pad_to: int = MIN_FILE) -> None:
    """Concatenate header/phdr blobs and zero-pad to at least pad_to."""
    data = b"".join(blobs)
    if len(data) < pad_to:
        data += b"\x00" * (pad_to - len(data))
    with open(out_path, "wb") as f:
        f.write(data)


def write_manifest(out_dir: str, rows):
    path = os.path.join(out_dir, "MANIFEST.reject")
    with open(path, "w", encoding="utf-8") as f:
        f.write("# name\tfile\texpected_regex\treason\n")
        for row in rows:
            f.write("\t".join(row) + "\n")
    return path


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: gen_reject_fixtures.py <out_dir> [positive_dir]\n")
        return 2
    out_dir = os.path.abspath(argv[1])
    pos_dir = os.path.abspath(argv[2]) if len(argv) >= 3 else None
    os.makedirs(out_dir, exist_ok=True)

    rows = []

    # 1) First PT_LOAD does not start at file offset 0: the ELF/Phdr
    #    headers would not be covered by any loadable segment, so the
    #    kernel loader contract cannot be preserved by a packer that
    #    rebuilds the layout.  Pad past p_offset+p_filesz so the
    #    segment-bounds check does not fire first.
    name = "neg-first-load-offset"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_EXEC, EHDR64_SIZE, 1, entry=0x401000)
    ph = phdr64(PT_LOAD, PF_R | PF_X,
                p_offset=0x1000, p_vaddr=0x400000,
                p_filesz=0x100, p_memsz=0x100, p_align=0x1000)
    material([eh, ph], path, pad_to=8192)
    rows.append((name, os.path.basename(path),
                 r"first PT_LOAD\.p_offset != 0",
                 "first PT_LOAD must cover ELF/Phdr at offset 0"))

    # 2) PT_LOAD range runs past EOF: the declared file image cannot be
    #    loaded from the file.
    name = "neg-bad-phdr-size"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_EXEC, EHDR64_SIZE, 1, entry=0x401000)
    ph = phdr64(PT_LOAD, PF_R | PF_X,
                p_offset=0x0, p_vaddr=0x400000,
                p_filesz=0x10000, p_memsz=0x10000, p_align=0x1000)
    material([eh, ph], path, pad_to=8192)
    rows.append((name, os.path.basename(path),
                 r"bad sizes Phdr\[0\]",
                 "PT_LOAD p_offset+p_filesz exceeds file size"))

    # 3) e_phoff points past the Ehdr (non-contiguous Ehdr/Phdr):
    #    UPX requires the program headers immediately after the Ehdr.
    #    Depending on the validation entry point this is reported as
    #    "bad e_phoff" (early header gate) or "non-contiguous Ehdr/Phdr".
    name = "neg-noncontiguous-phdr"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_EXEC, 0x80, 1, entry=0x401000)
    # Phdr is placed at offset 0x80 by the concatenation + explicit blob.
    gap = b"\x00" * (0x80 - EHDR64_SIZE)
    ph = phdr64(PT_LOAD, PF_R | PF_X,
                p_offset=0x0, p_vaddr=0x400000,
                p_filesz=0x200, p_memsz=0x200, p_align=0x1000)
    material([eh, gap, ph], path)
    rows.append((name, os.path.basename(path),
                 r"bad e_phoff|non-contiguous Ehdr/Phdr",
                 "e_phoff != sizeof(Elf64_Ehdr)"))

    # 4) ET_DYN with no executable PT_LOAD: the resulting process could
    #    never enter user code through a loadable executable segment.
    #    Pad past the second segment's range so check_pt_load passes and
    #    the dedicated PF_X constraint check is reached.
    name = "neg-no-exec-load"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_DYN, EHDR64_SIZE, 2, entry=0x1000)
    ph0 = phdr64(PT_LOAD, PF_R,
                 p_offset=0x0, p_vaddr=0x0,
                 p_filesz=0x200, p_memsz=0x200, p_align=0x1000)
    ph1 = phdr64(PT_LOAD, PF_R | PF_W,
                 p_offset=0x1000, p_vaddr=0x1000,
                 p_filesz=0x100, p_memsz=0x100, p_align=0x1000)
    material([eh, ph0, ph1], path, pad_to=8192)
    rows.append((name, os.path.basename(path),
                 r"No PT_LOAD has \(p_flags & PF_X\)",
                 "no executable loadable segment"))

    # 4b) e_phnum == 0: an ELF executable without any program header
    #     cannot describe a loadable layout at all.
    name = "neg-zero-phnum"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_EXEC, EHDR64_SIZE, 0, entry=0x401000)
    material([eh], path)
    rows.append((name, os.path.basename(path),
                 r"0==e_phnum|e_phnum must be >= 2|bad e_phoff",
                 "e_phnum == 0"))

    # 5) e_ehsize is wrong: the ELF header itself is malformed.
    name = "neg-bad-ehsize"
    path = os.path.join(out_dir, name + ".elf")
    eh = elf64_header(ET_EXEC, EHDR64_SIZE, 1, e_ehsize=63)
    ph = phdr64(PT_LOAD, PF_R | PF_X,
                p_offset=0x0, p_vaddr=0x400000,
                p_filesz=0x200, p_memsz=0x200, p_align=0x1000)
    material([eh, ph], path)
    rows.append((name, os.path.basename(path),
                 r"invalid Ehdr e_ehsize",
                 "e_ehsize != sizeof(Elf64_Ehdr)"))

    # 6) Plain non-ELF bytes: no ELF packer can claim the file.
    name = "neg-not-elf"
    path = os.path.join(out_dir, name + ".bin")
    with open(path, "wb") as f:
        f.write(b"this is definitely not an ELF executable\n"
                b"just a plain text input for the packer selector\n")
        f.write(b"\x00" * 4096)
    rows.append((name, os.path.basename(path),
                r"UnknownExecutableFormat|unknown executable format|not supported|NotPacked",
                "no ELF magic / no packer format matches"))

    # 7) Truncated real ELF (generated only if positive fixtures exist):
    #    cuts a linked layout mid-segment so a PT_LOAD range is invalid.
    if pos_dir and os.path.isdir(pos_dir):
        src = os.path.join(pos_dir, "pie-dynamic")
        if os.path.isfile(src):
            with open(src, "rb") as f:
                raw = f.read()
            cut = max(4096, len(raw) // 2)
            name = "neg-truncated-real"
            path = os.path.join(out_dir, name + ".elf")
            with open(path, "wb") as f:
                f.write(raw[:cut])
            rows.append((name, os.path.basename(path),
                        r"bad e_shoff|bad e_phoff|bad PT_LOAD phdr|bad sizes Phdr|UnknownExecutableFormat",
                        "real PIE binary truncated mid-layout"))

    manifest = write_manifest(out_dir, rows)
    print(f"generated {len(rows)} rejection materials in {out_dir}")
    print(f"manifest: {manifest}")
    for row in rows:
        print(f"  - {row[0]}: {row[1]} (expect /{row[2]}/)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
