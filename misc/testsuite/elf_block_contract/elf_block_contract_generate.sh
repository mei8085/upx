#! /usr/bin/env bash
## vim:set ts=4 sw=4 et:
set -e; set -o pipefail
argv0=$0; argv0abs=$(readlink -fn "$argv0"); argv0dir=$(dirname "$argv0abs")

#
# Copyright (C) Markus Franz Xaver Johannes Oberhumer
#
# Build the local fixtures for the ELF compressed-block contract tests:
#   1. compile tiny ET_EXEC / ET_DYN executables and one shared library
#      from the C sources shipped in this directory (no downloads);
#   2. pack them with the UPX executable under test;
#   3. derive the single-boundary malformed variants with a Python helper.
#
# requires:
#   $upx_exe      (required, but with convenience fallback "./upx")
# optional:
#   $CC           (default: gcc)
#   $upx_exe_runner (e.g. "qemu-x86_64 -cpu Nehalem")
#
# outputs are written into $outdir (default: ./elf_block_contract_samples):
#   originals/   unpacked ELF inputs
#   packed/      legitimate UPX-packed fixtures
#   malformed/   mutated packed fixtures, grouped per packed source
#

CC=${CC:-gcc}
outdir=${outdir:-"$argv0dir/elf_block_contract_samples"}

# locate upx
[[ -z $upx_exe && -x ./upx ]] && upx_exe=./upx
if [[ -z $upx_exe ]]; then
    echo "UPX-ERROR: please set \$upx_exe" >&2
    exit 1
fi
upx_exe=$(readlink -fn "$upx_exe")
[[ -f $upx_exe ]] || { echo "UPX-ERROR: '$upx_exe' not found" >&2; exit 1; }

emu=()
if [[ -n $upx_exe_runner ]]; then
    IFS=' ' read -r -a emu <<< "$upx_exe_runner"
fi
run_upx=( "${emu[@]}" "$upx_exe" )

# sanity check the binary before producing any fixture
"${run_upx[@]}" --version-short >/dev/null

rm -rf "$outdir"
mkdir -p "$outdir/originals" "$outdir/packed"

src_exe="$argv0dir/elf_block_contract_exe.c"
src_lib="$argv0dir/elf_block_contract_lib.c"

# 1. build original ELF artifacts (all native linux/amd64 in this environment)
"$CC" -O2 -no-pie -o "$outdir/originals/exec_etexec" "$src_exe"
"$CC" -O2 -pie -fPIE -o "$outdir/originals/exec_pie" "$src_exe"
"$CC" -O2 -shared -fPIC -o "$outdir/originals/shlib_etdyn.so" "$src_lib"

# 2. pack each original; failures here abort the whole test setup
for f in exec_etexec exec_pie shlib_etdyn.so; do
    cp "$outdir/originals/$f" "$outdir/packed/$f"
    "${run_upx[@]}" -q "$outdir/packed/$f" >/dev/null
    # every packed fixture must itself pass the integrity check
    "${run_upx[@]}" -t "$outdir/packed/$f" >/dev/null
done

# 3. derive malformed variants for every packed fixture
for f in exec_etexec exec_pie shlib_etdyn.so; do
    python3 -I "$argv0dir/elf_block_contract_mutate.py" \
        "$outdir/packed/$f" "$outdir/malformed/$f" >/dev/null
done

echo "fixtures generated in: $outdir"
ls -l "$outdir/packed"
