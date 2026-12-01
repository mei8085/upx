#!/usr/bin/env python3
"""Minimal stdlib-only PE inspector for UPX mitigation analysis.

Usage: python3 -I peinfo.py <pe-file> [--json]
Prints header flags, data directories, sections, LoadConfig GuardFlags,
CET ExDllCharacteristics, and Authenticode certificate directory info.
"""
import struct
import sys
import json

DLL_BITS = [
    (0x0020, "HIGH_ENTROPY_VA"),
    (0x0040, "DYNAMIC_BASE (ASLR)"),
    (0x0080, "FORCE_INTEGRITY"),
    (0x0100, "NX_COMPAT (DEP)"),
    (0x0200, "NO_ISOLATION"),
    (0x0400, "NO_SEH"),
    (0x0800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF (CFG)"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
]

FILE_BITS = [
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0010, "AGGRESSIVE_WS_TRIM"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
]

DIR_NAMES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG",
    "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED15",
]

SECT_BITS = [
    (0x00000020, "CNT_CODE"),
    (0x00000040, "CNT_INITIALIZED_DATA"),
    (0x00000080, "CNT_UNINITIALIZED_DATA"),
    (0x02000000, "MEM_DISCARDABLE"),
    (0x04000000, "MEM_NOT_CACHED"),
    (0x08000000, "MEM_NOT_PAGED"),
    (0x10000000, "MEM_SHARED"),
    (0x20000000, "MEM_EXECUTE"),
    (0x40000000, "MEM_READ"),
    (0x80000000, "MEM_WRITE"),
]

GUARD_BITS = [
    (0x00000100, "CF_INSTRUMENTED"),
    (0x00000200, "CFW_INSTRUMENTED"),
    (0x00000400, "CF_FUNCTION_TABLE_PRESENT"),
    (0x00000800, "SECURITY_COOKIE_UNUSED"),
    (0x00001000, "PROTECT_DELAYLOAD_IAT"),
    (0x00002000, "DELAYLOAD_IAT_OWN_SECTION"),
    (0x00004000, "CF_EXPORT_SUPPRESSION_PRESENT"),
    (0x00008000, "CF_EXPORT_SUPPRESSION_ENABLED"),
    (0x00010000, "CF_LONGJUMP_TABLE_PRESENT"),
    (0x00020000, "RF_INSTRUMENTED"),
    (0x00040000, "RF_ENABLE"),
    (0x00080000, "RF_STRICT"),
    (0x00100000, "CF_HYBRID_METADATA_PRESENT"),
]


def decode_bits(value, table):
    return [name for bit, name in table if value & bit]


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def analyze(path):
    data = open(path, "rb").read()
    r = {"path": path, "size": len(data)}
    if data[:2] != b"MZ":
        r["error"] = "not MZ"
        return r
    pe_off = u32(data, 0x3C)
    r["pe_offset"] = pe_off
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        r["error"] = "bad PE signature"
        return r
    coff = pe_off + 4
    machine = u16(data, coff)
    nsect = u16(data, coff + 2)
    optsze = u16(data, coff + 16)
    characteristics = u16(data, coff + 18)
    opt = coff + 20
    magic = u16(data, opt)
    r["machine"] = "0x%04x" % machine
    r["sections_count"] = nsect
    r["opt_header_size"] = optsze
    r["file_characteristics"] = characteristics
    r["file_flags"] = decode_bits(characteristics, FILE_BITS)
    if magic == 0x10B:
        bits = 32
        r["pe_format"] = "PE32"
        entry = u32(data, opt + 16)
        imagebase = u32(data, opt + 28)
        sect_align = u32(data, opt + 32)
        file_align = u32(data, opt + 36)
        dllflags_off = opt + 70
        dd_off = opt + 96
        size_of_image = u32(data, opt + 56)
    elif magic == 0x20B:
        bits = 64
        r["pe_format"] = "PE32+"
        entry = u32(data, opt + 16)
        imagebase = u64(data, opt + 24)
        sect_align = u32(data, opt + 32)
        file_align = u32(data, opt + 36)
        dllflags_off = opt + 70
        dd_off = opt + 112
        size_of_image = u32(data, opt + 56)
    else:
        r["error"] = "unknown optional magic 0x%x" % magic
        return r
    r["bits"] = bits
    r["entry_rva"] = "0x%x" % entry
    r["image_base"] = "0x%x" % imagebase
    r["section_alignment"] = sect_align
    r["file_alignment"] = file_align
    r["size_of_image"] = size_of_image
    dllflags = u16(data, dllflags_off)
    r["dll_characteristics"] = dllflags
    r["dll_flags"] = decode_bits(dllflags, DLL_BITS)

    ddirs = []
    for i in range(16):
        va = u32(data, dd_off + i * 8)
        sz = u32(data, dd_off + i * 8 + 4)
        if va or sz:
            ddirs.append({"index": i, "name": DIR_NAMES[i], "rva_or_offset": va, "size": sz})
    r["data_directories"] = ddirs

    sec_off = opt + optsze
    sections = []
    last_raw_end = 0
    for i in range(nsect):
        so = sec_off + i * 40
        name = data[so:so + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vsize = u32(data, so + 8)
        vaddr = u32(data, so + 12)
        rawsize = u32(data, so + 16)
        rawptr = u32(data, so + 20)
        flags = u32(data, so + 36)
        end = rawptr + rawsize
        if end > last_raw_end:
            last_raw_end = end
        sections.append({
            "name": name, "vaddr": "0x%x" % vaddr, "vsize": vsize,
            "rawptr": "0x%x" % rawptr, "rawsize": rawsize,
            "flags": "0x%08x" % flags, "flags_decoded": decode_bits(flags, SECT_BITS),
        })
    r["sections"] = sections
    r["last_section_raw_end"] = last_raw_end
    r["trailing_bytes_after_raw"] = len(data) - last_raw_end

    # Security (Authenticode) directory: VA field is a FILE OFFSET.
    sec_dir = next((d for d in ddirs if d["name"] == "SECURITY"), None)
    if sec_dir and sec_dir["rva_or_offset"] and sec_dir["size"]:
        off = sec_dir["rva_or_offset"]
        certs = []
        pos = off
        end = off + sec_dir["size"]
        while pos + 8 <= end and pos + 8 <= len(data):
            dwlen = u32(data, pos)
            if dwlen < 8 or pos + dwlen > len(data):
                break
            rev = u16(data, pos + 4)
            ctype = u16(data, pos + 6)
            certs.append({
                "offset": "0x%x" % pos, "length": dwlen,
                "revision": "0x%04x" % rev, "type": "0x%04x" % ctype,
                "type_name": {0x0001: "WIN_CERT_TYPE_X509", 0x0002: "WIN_CERT_TYPE_PKCS_SIGNED_DATA",
                              0x0003: "WIN_CERT_TYPE_RESERVED_1", 0x0004: "WIN_CERT_TYPE_TLS"}.get(ctype, "?"),
            })
            pos += (dwlen + 8) & ~7  # WIN_CERTIFICATE entries are 8-byte aligned
        r["authenticode"] = {"dir_offset": "0x%x" % off, "dir_size": sec_dir["size"], "certs": certs}
    else:
        r["authenticode"] = None

    # LoadConfig -> GuardFlags at UPX's gfpos formula.
    lc = next((d for d in ddirs if d["name"] == "LOAD_CONFIG"), None)
    if lc and lc["rva_or_offset"]:
        lc_rva = lc["rva_or_offset"]
        # translate RVA to file offset via sections
        lc_off = None
        for s in sections:
            va = int(s["vaddr"], 16)
            vs = s["vsize"]
            rp = int(s["rawptr"], 16)
            rs = s["rawsize"]
            if va <= lc_rva < va + max(vs, rs):
                lc_off = rp + (lc_rva - va)
                break
        gfpos = 14 * (8 if bits == 64 else 4) + 6 * 4 + 4 * 2
        info = {"rva": "0x%x" % lc_rva, "size_dir": lc["size"], "guard_flags_offset_in_lc": gfpos}
        if lc_off is not None and lc_off + gfpos + 4 <= len(data):
            gf = u32(data, lc_off + gfpos)
            info["file_offset"] = "0x%x" % (lc_off + gfpos)
            info["guard_flags"] = "0x%08x" % gf
            info["guard_flags_decoded"] = decode_bits(gf, GUARD_BITS)
            lcsize = u32(data, lc_off)
            info["loadconfig_size_field"] = lcsize
        else:
            info["note"] = "load config not readable in raw file"
        r["load_config"] = info
    else:
        r["load_config"] = None

    # Debug directory -> EX_DLLCHARACTERISTICS (type 20) CET word.
    dbg = next((d for d in ddirs if d["name"] == "DEBUG"), None)
    cet = []
    if dbg and dbg["rva_or_offset"]:
        dbg_rva = dbg["rva_or_offset"]
        dbg_off = None
        for s in sections:
            va = int(s["vaddr"], 16)
            vs = s["vsize"]
            rp = int(s["rawptr"], 16)
            rs = s["rawsize"]
            if va <= dbg_rva < va + max(vs, rs):
                dbg_off = rp + (dbg_rva - va)
                break
        if dbg_off is not None:
            nent = dbg["size"] // 28
            for i in range(nent):
                e = dbg_off + i * 28
                if e + 28 > len(data):
                    break
                etype = u32(data, e + 12)
                esize = u32(data, e + 16)
                fpos = u32(data, e + 24)
                if etype == 20 and esize == 4 and fpos + 4 <= len(data):
                    word = u32(data, fpos)
                    cet.append({"debug_entry_file_off": "0x%x" % e, "ex_dllchar_file_off": "0x%x" % fpos,
                                "value": "0x%08x" % word, "CET_COMPAT": bool(word & 1)})
    r["cet_ex_dllcharacteristics"] = cet if cet else None
    return r


def main():
    if len(sys.argv) < 2:
        print("usage: peinfo.py <pe-file> [--json]", file=sys.stderr)
        sys.exit(2)
    as_json = "--json" in sys.argv
    path = next(a for a in sys.argv[1:] if not a.startswith("--"))
    r = analyze(path)
    if as_json:
        print(json.dumps(r, indent=2))
        return
    if "error" in r:
        print("%s: ERROR: %s" % (path, r["error"]))
        sys.exit(1)
    print("== %s (%d bytes) ==" % (r["path"], r["size"]))
    print("format %s machine=%s entry=%s imagebase=%s" % (r["pe_format"], r["machine"], r["entry_rva"], r["image_base"]))
    print("filealign=0x%x sectalign=0x%x sizeofimage=0x%x opthdrsize=0x%x nsect=%d" % (
        r["file_alignment"], r["section_alignment"], r["size_of_image"], r["opt_header_size"], r["sections_count"]))
    print("FileCharacteristics 0x%04x: %s" % (r["file_characteristics"], ", ".join(r["file_flags"])))
    print("DllCharacteristics 0x%04x: %s" % (r["dll_characteristics"], ", ".join(r["dll_flags"]) or "(none)"))
    print("Data directories:")
    for d in r["data_directories"]:
        print("  [%2d] %-15s rva/off=%-10s size=%d" % (d["index"], d["name"], d["rva_or_offset"], d["size"]))
    print("Sections:")
    for s in r["sections"]:
        print("  %-8s va=%-10s vsize=0x%-7x rawptr=%-10s rawsize=%-7d flags=%s %s" % (
            s["name"], s["vaddr"], s["vsize"], s["rawptr"], s["rawsize"], s["flags"], "|".join(s["flags_decoded"])))
    print("last_raw_end=%s trailing_after_raw=%d" % (r["last_section_raw_end"], r["trailing_bytes_after_raw"]))
    if r["authenticode"]:
        a = r["authenticode"]
        print("Authenticode: dir@%s size=%d" % (a["dir_offset"], a["dir_size"]))
        for c in a["certs"]:
            print("  WIN_CERT @%s len=%d rev=%s type=%s (%s)" % (c["offset"], c["length"], c["revision"], c["type"], c["type_name"]))
    else:
        print("Authenticode: <none>")
    if r["load_config"]:
        lc = r["load_config"]
        print("LoadConfig: rva=%s dirsize=%s" % (lc["rva"], lc["size_dir"]))
        if "guard_flags" in lc:
            print("  GuardFlags @lc+%d (file %s) = %s: %s" % (
                lc["guard_flags_offset_in_lc"], lc["file_offset"], lc["guard_flags"],
                ", ".join(lc["guard_flags_decoded"]) or "(none)"))
        else:
            print("  %s" % lc.get("note"))
    else:
        print("LoadConfig: <none>")
    if r["cet_ex_dllcharacteristics"]:
        for c in r["cet_ex_dllcharacteristics"]:
            print("CET ExDllCharacteristics @%s word@%s value=%s CET_COMPAT=%s" % (
                c["debug_entry_file_off"], c["ex_dllchar_file_off"], c["value"], c["CET_COMPAT"]))
    else:
        print("CET ExDllCharacteristics: <none>")


if __name__ == "__main__":
    main()
