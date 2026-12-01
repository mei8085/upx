#!/usr/bin/env python3
"""compare_imports.py -- compare the semantic import sets of two PEs
(typically original vs `upx -d` output). Uses pe_lab.PEReader.

A semantic import is (dll_lower, kind, value) where kind is 'name' with the
function name, or 'ord' with the ordinal number. Order and OFT/ILT layout are
ignored. Also reports the packed-file minimal table separately when needed.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pe_lab import PEReader, DIR_IMPORT  # noqa: E402


def import_set(path):
    r = PEReader(path)
    imp_rva, imp_size = r.dd[DIR_IMPORT]
    entries = []
    descriptors = []
    if imp_rva == 0:
        return entries, descriptors, r
    off = r.rva2off(imp_rva)
    idx = 0
    while True:
        base = off + idx * 20
        oft = r.u32_at(base + 0) if hasattr(r, "u32_at") else int.from_bytes(r.b[base:base+4], "little")
        name_rva = int.from_bytes(r.b[base + 12:base + 16], "little")
        ft = int.from_bytes(r.b[base + 16:base + 20], "little")
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        dll = (r.cstr_at_rva(name_rva) or "").lower()
        descriptors.append((dll, oft, ft))
        thunk_rva = oft if oft else ft
        j = 0
        while True:
            v = r.read_thunk(thunk_rva + j * r.thunk)
            if v == 0:
                break
            if v & r.ord_mask:
                entries.append((dll, "ord", v & 0xFFFF))
            else:
                nm = r.cstr_at_rva(v + 2)
                entries.append((dll, "name", nm))
            j += 1
        idx += 1
    return entries, descriptors, r


def main():
    a_path, b_path = sys.argv[1], sys.argv[2]
    ea, da, ra = import_set(a_path)
    eb, db, rb = import_set(b_path)
    sa, sb = set(ea), set(eb)
    print("A=%s" % a_path)
    print("  machine=%#x bits=%d import entries=%d descriptors=%d" % (ra.machine, ra.bits, len(ea), len(da)))
    print("B=%s" % b_path)
    print("  machine=%#x bits=%d import entries=%d descriptors=%d" % (rb.machine, rb.bits, len(eb), len(db)))
    missing = sorted(sa - sb)
    extra = sorted(sb - sa)
    print("semantic set equality: %s" % (sa == sb))
    print("missing in B (present in A): %d" % len(missing))
    for e in missing:
        print("   -", e)
    print("extra in B (not in A): %d" % len(extra))
    for e in extra:
        print("   +", e)
    # multiplicity check (duplicate imports)
    from collections import Counter
    ca, cb = Counter(ea), Counter(eb)
    dup_diff = {k: (ca[k], cb.get(k, 0)) for k in ca if ca[k] != cb.get(k, 0)}
    if dup_diff:
        print("multiplicity differences:")
        for k, v in sorted(dup_diff.items()):
            print("   *", k, "A count", v[0], "B count", v[1])
    return 0 if sa == sb and not dup_diff else 2


if __name__ == "__main__":
    sys.exit(main())
