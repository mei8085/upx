#!/usr/bin/env bash
#
# make_fixtures.sh - build all local ELF input materials for the
# UPX ELF round-trip integration suite.
#
# Output layout (default: <suite>/work/fixtures):
#   <out>/<name>                 positive round-trip ELF fixtures
#   <out>/fixtures.tsv           manifest: name<TAB>path<TAB>layout_class
#   <out>/reject/<name>.elf|bin  hand-crafted / mutated rejection materials
#   <out>/reject/MANIFEST.reject rejection manifest with expected regexes
#
# Everything is built from the sources in fixtures/src/ using the local
# system toolchain; no network access and no prebuilt blobs are required.
#
# Usage: make_fixtures.sh [out_dir] [upx_exe]
#   upx_exe is accepted for informational use only (layout verification
#   of the custom linker script is performed by the test harness).

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SRC_DIR="$SCRIPT_DIR/src"
SUITE_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
OUT_DIR=${1:-"$SUITE_DIR/work/fixtures"}
PYTHON=${PYTHON:-python3}

mkdir -p "$OUT_DIR" "$OUT_DIR/reject"

CC=${CC:-cc}
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "ERROR: C compiler '$CC' not found" >&2
    exit 2
fi

# Common flags for the behavior program.  -fno-stack-protector keeps the
# fixture free of extra libc runtime references; the program itself is
# still ordinary libc code.
BEHAVIOR_SRC="$SRC_DIR/behavior.c"
CFLAGS_COMMON=(-std=c11 -O2 -Wall -Wextra -fno-stack-protector)

manifest="$OUT_DIR/fixtures.tsv"
: > "$manifest"

add_manifest() { # name path layout_class
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$manifest"
}

build_c() { # name outfile layout_class -- extra args...
    local name=$1 out=$2 layout=$3; shift 3
    echo "  [build] $name ($layout)"
    "$CC" "${CFLAGS_COMMON[@]}" "-DLAYOUT_TAG=\"$name\"" "$@" \
        "$BEHAVIOR_SRC" -o "$out"
    add_manifest "$name" "$out" "$layout"
}

echo "==> building positive ELF layout fixtures in $OUT_DIR"

# 1) Classic fixed-address ET_EXEC, dynamically linked against glibc.
build_c exec-dynamic "$OUT_DIR/exec-dynamic" "et-exec-dynamic" \
    -no-pie

# 2) ET_DYN position-independent executable (toolchain default on distros).
build_c pie-dynamic "$OUT_DIR/pie-dynamic" "et-dyn-pie-dynamic"

# 3) Fully static ET_EXEC (no PT_INTERP, raw syscalls via libc startup).
build_c exec-static "$OUT_DIR/exec-static" "et-exec-static" \
    -static -no-pie

# 4) Static PIE (ET_DYN, no interpreter; modern glibc + gcc).
if "$CC" "${CFLAGS_COMMON[@]}" "-DLAYOUT_TAG=\"pie-static\"" \
       -static-pie "$BEHAVIOR_SRC" -o "$OUT_DIR/pie-static" 2>"$OUT_DIR/pie-static.build.log"; then
    add_manifest pie-static "$OUT_DIR/pie-static" "et-dyn-static-pie"
    echo "  [build] pie-static (et-dyn-static-pie)"
else
    echo "  [warn] static-pie fixture not supported by this toolchain;" >&2
    echo "         see $OUT_DIR/pie-static.build.log" >&2
fi

# 5) Custom linker-script layout: split R-- / R-X / R-- / RW PT_LOAD
#    regions at non-default VMAs with gaps (dynamic ET_EXEC).  The script
#    is SECTIONS-only because this environment's ld does not accept the
#    explicit PHDR `PHDR` marker keyword.
echo "  [build] custom-split (custom-linker-script multi-LOAD)"
"$CC" "${CFLAGS_COMMON[@]}" "-DLAYOUT_TAG=\"custom-split\"" \
    -no-pie \
    -Wl,-T,"$SRC_DIR/custom_layout.ld" \
    "$BEHAVIOR_SRC" -o "$OUT_DIR/custom-split"
add_manifest custom-split "$OUT_DIR/custom-split" "et-exec-custom-script"

# 6) Same source built with clang (different codegen/section layout) when
#    clang is available.
if command -v clang >/dev/null 2>&1; then
    name=clang-exec-dynamic
    out="$OUT_DIR/clang-exec-dynamic"
    echo "  [build] $name (et-exec-clang)"
    clang -std=c11 -O2 -Wall -Wextra -fno-stack-protector \
        "-DLAYOUT_TAG=\"$name\"" -fuse-ld=bfd -no-pie \
        "$BEHAVIOR_SRC" -o "$out"
    add_manifest "$name" "$out" "et-exec-clang"
fi

# 7) ELF32 i386 static raw-syscall assembly fixture (no 32-bit libc dev).
echo "  [build] i386-asm (elf32-i386-static-asm)"
as --32 "$SRC_DIR/i386_behavior.s" -o "$OUT_DIR/i386_behavior.o"
ld -m elf_i386 "$OUT_DIR/i386_behavior.o" -o "$OUT_DIR/i386-asm"
add_manifest i386-asm "$OUT_DIR/i386-asm" "elf32-i386-static-asm"

# 8) Relocatable object (ET_REL) and a shared object (ET_DYN .so): these
#    are *layout-constraint* materials; the harness decides the expected
#    UPX verdict and treats them as contract boundary cases.
echo "  [build] et-rel.o (ET_REL object)"
"$CC" -std=c11 -O2 -c "-DLAYOUT_TAG=\"et-rel\"" "$BEHAVIOR_SRC" \
    -o "$OUT_DIR/et-rel.o"
add_manifest et-rel "$OUT_DIR/et-rel.o" "et-rel-object"

echo "  [build] libbehavior.so (ET_DYN shared object)"
"$CC" "${CFLAGS_COMMON[@]}" "-DLAYOUT_TAG=\"shared-lib\"" \
    -shared -fPIC "$BEHAVIOR_SRC" -o "$OUT_DIR/libbehavior.so"
add_manifest shared-lib "$OUT_DIR/libbehavior.so" "et-dyn-shared-lib"

echo "==> generating synthetic rejection materials"
"$PYTHON" -I "$SRC_DIR/gen_reject_fixtures.py" "$OUT_DIR/reject" "$OUT_DIR"

echo "==> fixture build complete"
echo "    positive manifest: $manifest"
echo "    rejection manifest: $OUT_DIR/reject/MANIFEST.reject"

# Quick self-check: every runnable C/asm fixture must execute and print
# its TAG.  This catches a broken build before the UPX tests run.
while IFS=$'\t' read -r name path layout; do
    case "$layout" in
        et-rel-object|et-dyn-shared-lib) continue ;;
    esac
    if ! "$path" >"$OUT_DIR/selftest-$name.out" 2>"$OUT_DIR/selftest-$name.err"; then
        echo "ERROR: fixture $name ($path) does not run" >&2
        cat "$OUT_DIR/selftest-$name.err" >&2 || true
        exit 1
    fi
    if ! grep -q "^TAG=$name$" "$OUT_DIR/selftest-$name.out"; then
        echo "ERROR: fixture $name TAG mismatch:" >&2
        head -5 "$OUT_DIR/selftest-$name.out" >&2 || true
        exit 1
    fi
    echo "  [selftest] $name runs and reports TAG=$name"
done < "$manifest"
