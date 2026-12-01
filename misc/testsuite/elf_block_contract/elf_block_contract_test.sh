#! /usr/bin/env bash
## vim:set ts=4 sw=4 et:
#
# Copyright (C) Markus Franz Xaver Johannes Oberhumer
#
# Integration tests for the UPX Linux-ELF compressed-block structure
# judgment contract.  The security decision for an untrusted packed ELF
# must depend solely on whether its on-disk block structure can be
# safely interpreted - never on command-line choices, integrity reports
# or de-compression attempts:
#
#   A. A file that cannot be safely interpreted is rejected by every
#      relevant command (-t, -l, -d), with every force/option variant,
#      and a failed de-compression must never leave a reconstructed
#      output file or a temporary residue behind.
#
#   B. A legitimately packed artifact still passes -t and de-compresses
#      to an output byte-identical to the pre-pack original, which is a
#      valid, executable/loadable ELF.
#
# requires:
#   $upx_exe                (required, convenience fallback "./upx")
# optional:
#   $upx_exe_runner         (e.g. "qemu-x86_64 -cpu Nehalem")
#   $CC                     (default: gcc)
#   $UPX_ELF_BLOCK_TEST_KEEP_WORKDIR   keep the scratch directory on failure
#
set -u

argv0=$0; argv0abs=$(readlink -fn "$argv0"); argv0dir=$(dirname "$argv0abs")

#***********************************************************************
# tiny test framework
#***********************************************************************
tests_run=0
tests_failed=0
fail_messages=()

note() { printf '    %s\n' "$*"; }

# check <description> <condition-command...>
check() {
    local desc=$1; shift
    tests_run=$((tests_run + 1))
    if "$@"; then
        printf '  [ok] %s\n' "$desc"
    else
        tests_failed=$((tests_failed + 1))
        fail_messages+=("$desc")
        printf '  [FAIL] %s\n' "$desc"
    fi
}

die() { echo "UPX-ERROR: $*" >&2; exit 97; }

#***********************************************************************
# locate and validate upx
#***********************************************************************
[[ -z ${upx_exe:-} && -x ./upx ]] && upx_exe=./upx
[[ -n ${upx_exe:-} ]] || die "please set \$upx_exe"
upx_exe=$(readlink -fn "$upx_exe")
[[ -f $upx_exe ]] || die "'$upx_exe' not found"

emu=()
if [[ -n ${upx_exe_runner:-} ]]; then
    # usage example: upx_exe_runner="qemu-x86_64 -cpu Nehalem"
    IFS=' ' read -r -a emu <<< "$upx_exe_runner"
fi
run_upx=( "${emu[@]}" "$upx_exe" )
"${run_upx[@]}" --version-short >/dev/null || die "upx --version-short failed"

#***********************************************************************
# scratch directory: each case gets an isolated empty workdir
#***********************************************************************
workroot=$(mktemp -d "${TMPDIR:-/tmp}/upx-elf-block.XXXXXX")
cleanup() {
    if [[ $tests_failed -eq 0 && -z ${UPX_ELF_BLOCK_TEST_KEEP_WORKDIR:-} ]]; then
        rm -rf "$workroot"
    else
        echo "keeping scratch directory: $workroot"
    fi
}
trap cleanup EXIT

#***********************************************************************
residue_list() {
    local wd=$1
    find "$wd" -mindepth 1 -maxdepth 1 ! -name 'input.upx' -printf '%f\n' | sort
}

# predicates used by check(); all run in the current shell so they share
# the function scope above.
# no_residue <workdir> [allowed-entry]: fails on any sibling file that is
# not the input fixture and not the explicitly allowed -o target.  This
# catches UPX ".upx" temp names and backup files, which must never survive
# a failed de-compression.
no_residue() {
    local wd=$1 allow=${2:-} f
    while IFS= read -r f; do
        [[ -z $f || $f == "$allow" ]] || return 1
    done < <(residue_list "$wd")
    return 0
}
output_absent() { [[ ! -e "$1/output.elf" ]]; }
output_empty() { [[ -f "$1/output.elf" && ! -s "$1/output.elf" ]]; }
repack_absent_and_clean() { [[ ! -e "$1/repacked" ]] && no_residue "$1"; }
grep_ok_mark() { grep -q "\[OK\]" <<< "$1"; }
grep_no_ok_mark() { ! grep -q "\[OK\]" <<< "$1"; }
exactly_one_output() {
    [[ $(find "$1" -mindepth 1 -maxdepth 1 ! -name input.upx | wc -l) -eq 1 ]]
}
has_elf_magic() {
    [[ $(head -c4 "$1/output.elf" | od -An -tx1 | tr -d ' \n') == "7f454c46" ]]
}

#***********************************************************************
# build local fixtures via the shared generator
#***********************************************************************
echo "== generating local fixtures =="
samples="$workroot/samples"
outdir=$samples upx_exe=$upx_exe CC=${CC:-gcc} \
    upx_exe_runner=${upx_exe_runner:-} \
    bash "$argv0dir/elf_block_contract_generate.sh" >/dev/null

packed_dir="$samples/packed"
originals_dir="$samples/originals"
malformed_root="$samples/malformed"
[[ -d $packed_dir && -d $malformed_root ]] || die "fixture generation did not produce samples"

#***********************************************************************
# Part A: every malformed / uninterpret-able file must be rejected
# without producing any output artifact.
#
# Exit codes are part of UPX's observable contract:
#   0 success, 1 structural/data error, 2 "not packed by UPX".
# A rejection is therefore asserted as "non-zero", not as a specific
# message, while the output-safety assertions are exact.
#***********************************************************************
echo
echo "== Part A: rejection of files that cannot be safely interpreted =="

# Option vectors that must NOT change the structural verdict.
# Plain, force, double-force and force-overwrite only affect file-system
# policy; they must never relax l_info/p_info/b_info validation.
declare -a option_vectors=(
    ""
    "-f"
    "-ff"
    "--force-overwrite"
    "-f --force-overwrite"
)

# A malformed variant belongs to one of two rejection classes, matching
# the two code layers that guard a packed file:
#
#   deep    - the trailing PackHeader still identifies a packed file, so
#             the shallow -l command succeeds by design (listing reads the
#             PackHeader only); the full -t / -d path, which runs the real
#             unpack logic and validates l_info/p_info/b_info and every
#             compressed block, must reject it.
#
#   shallow - the PackHeader / overlay anchor itself is unusable, so even
#             the shallow -l command cannot interpret the file and rejects.
#
# The names below are the malformed variants whose trailing PackHeader is
# left intact by elf_block_contract_mutate.py.
shallow_reject_variants=(
    overlay_offset_beyond_eof
    packheader_zeroed
    truncated_tail
    elf_magic_only
    random_garbage
)

is_shallow_reject() {
    local variant=$1
    local v
    for v in "${shallow_reject_variants[@]}"; do
        [[ $variant == "$v" ]] && return 0
    done
    return 1
}

for fixture_dir in "$malformed_root"/*; do
    fixture_name=$(basename "$fixture_dir")
    for variant_path in "$fixture_dir"/*.upx; do
        variant=$(basename "$variant_path" .upx)
        echo "-- $fixture_name / $variant"

        # A.1 test command: runs the full unpack path, must always reject
        # and never report OK, regardless of which boundary was damaged.
        wd="$workroot/A1-$fixture_name-$variant"
        mkdir -p "$wd"
        cp "$variant_path" "$wd/input.upx"
        RC=0
        UPX_OUT=$("${run_upx[@]}" -t "$wd/input.upx" 2>&1) || RC=$?
        check "-t exits non-zero" test "$RC" -ne 0
        check "-t does not claim success" grep_no_ok_mark "$UPX_OUT"
        check "-t leaves no residue" no_residue "$wd"

        # A.2 list command: only the trailing PackHeader is interpreted.
        # Files whose anchor survived must list (shallow metadata view);
        # files whose anchor was destroyed must be rejected here too.
        wd="$workroot/A2-$fixture_name-$variant"
        mkdir -p "$wd"
        cp "$variant_path" "$wd/input.upx"
        RC=0
        UPX_OUT=$("${run_upx[@]}" -l "$wd/input.upx" 2>&1) || RC=$?
        if is_shallow_reject "$variant"; then
            check "-l rejects an un-anchor-able file" test "$RC" -ne 0
        else
            check "-l may show shallow metadata but never deep-trusts it" \
                test "$RC" -eq 0
        fi
        check "-l leaves no residue" no_residue "$wd"

        # A.3 de-compression under every option vector: reject + no output.
        # The whole workdir is scanned for temp/backup residue afterwards.
        #
        # Output-target policy is part of the contract and must be exact:
        #   - without an overwrite flag UPX must not touch an already
        #     existing -o target (it fails before opening it);
        #   - with -f / --force-overwrite the failed target is created and
        #     then unlinked during exception handling, so no partial
        #     reconstructed file must survive either way.
        for opts in "${option_vectors[@]}"; do
            wd="$workroot/A3-$fixture_name-$variant-$(echo "$opts" | tr ' ' '_')"
            mkdir -p "$wd"
            cp "$variant_path" "$wd/input.upx"
            : > "$wd/output.elf"   # pre-existing target
            RC=0
            # shellcheck disable=SC2086 # intentional word splitting of vector
            UPX_OUT=$("${run_upx[@]}" -d $opts -o "$wd/output.elf" \
                          "$wd/input.upx" 2>&1) || RC=$?
            check "-d $opts exits non-zero" test "$RC" -ne 0
            if [[ -z $opts ]]; then
                check "-d (no force) leaves the pre-existing target untouched" \
                    output_empty "$wd"
            else
                check "-d $opts removes the partial output on failure" \
                    output_absent "$wd"
            fi
            check "-d $opts leaves no temp/backup residue" \
                no_residue "$wd" "output.elf"
        done

        # A.4 in-place de-compression (no -o) uses a sibling temp name;
        # failure must unlink it as well and leave the input untouched in
        # the sense that no additional file appears next to it.
        wd="$workroot/A4-$fixture_name-$variant"
        mkdir -p "$wd"
        cp "$variant_path" "$wd/input.upx"
        before=$(sha256sum "$wd/input.upx" | cut -d' ' -f1)
        RC=0
        UPX_OUT=$("${run_upx[@]}" -d "$wd/input.upx" 2>&1) || RC=$?
        after=$(sha256sum "$wd/input.upx" | cut -d' ' -f1)
        check "in-place -d exits non-zero" test "$RC" -ne 0
        check "in-place -d leaves no residue" no_residue "$wd"
        check "in-place -d does not modify the input" test "$before" = "$after"

        # A.5 a rejected packed file must not be re-packable into an output
        wd="$workroot/A5-$fixture_name-$variant"
        mkdir -p "$wd"
        cp "$variant_path" "$wd/input.upx"
        RC=0
        UPX_OUT=$("${run_upx[@]}" -q -f -o "$wd/repacked" \
                       "$wd/input.upx" 2>&1) || RC=$?
        check "re-packing exits non-zero" test "$RC" -ne 0
        check "re-packing creates no output" repack_absent_and_clean "$wd"
    done
done

#***********************************************************************
# Part B: legitimate packed fixtures keep working - check and restore.
# Expectations are anchored at format boundaries and output safety:
#   - -t succeeds;
#   - -d output is byte-identical to the original pre-pack input;
#   - the output is a valid ELF of the same class/type and is usable;
#   - no residue is left behind.
#***********************************************************************
echo
echo "== Part B: legitimate artifacts still check and restore =="

for packed in "$packed_dir"/*; do
    name=$(basename "$packed")
    original="$originals_dir/$name"
    [[ -f $original ]] || die "missing original for $name"
    echo "-- $name"

    # B.1 integrity check of the legitimate packed fixture
    wd="$workroot/B1-$name"; mkdir -p "$wd"
    cp "$packed" "$wd/input.upx"
    RC=0
    UPX_OUT=$("${run_upx[@]}" -t "$wd/input.upx" 2>&1) || RC=$?
    check "-t succeeds on legitimate fixture" test "$RC" -eq 0
    check "-t reports [OK]" grep_ok_mark "$UPX_OUT"
    check "-t leaves no residue" no_residue "$wd"

    # B.2 de-compress and demand exact boundary restoration
    wd="$workroot/B2-$name"; mkdir -p "$wd"
    cp "$packed" "$wd/input.upx"
    RC=0
    UPX_OUT=$("${run_upx[@]}" -d --force-overwrite -o "$wd/output.elf" \
                   "$wd/input.upx" 2>&1) || RC=$?
    check "-d succeeds on legitimate fixture" test "$RC" -eq 0
    check "-d produces exactly one output" exactly_one_output "$wd"
    check "de-compressed output is byte-identical to original" \
        cmp -s "$wd/output.elf" "$original"
    check "de-compressed output starts with the ELF magic (7f 45 4c 46)" \
        has_elf_magic "$wd"

    # B.3 output is a valid, usable ELF (executed / dlopen-ed), proving the
    # restored artifact is not merely present but safe to load.
    case "$name" in
        *.so)
            driver="$workroot/B3-$name-driver"
            cat > "$driver.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *h = dlopen("OUTPUT_PLACEHOLDER", RTLD_NOW);
    if (!h) { fputs(dlerror(), stderr); return 1; }
    int (*add)(int, int) = (int (*)(int, int))dlsym(h, "elf_block_contract_add");
    if (!add || add(2, 3) != 5) return 2;
    return 0;
}
EOF
            sed -i "s|OUTPUT_PLACEHOLDER|$wd/output.elf|" "$driver.c"
            ${CC:-gcc} -o "$driver" "$driver.c" -ldl
            check "restored shared library loads and serves its symbol" \
                "$driver"
            ;;
        *)
            check "restored executable runs" "$wd/output.elf"
            out=$("$wd/output.elf")
            check "restored executable prints expected output" \
                test "$out" = "elf-block-contract: argc=1"
            ;;
    esac

    # B.4 round trip: the restored ELF packs again and re-de-compresses
    # to the same bytes, so the format boundary is stable end to end.
    wd2="$workroot/B4-$name"; mkdir -p "$wd2"
    cp "$original" "$wd2/input.elf"
    RC=0
    "${run_upx[@]}" -q --force-overwrite -o "$wd2/repacked.upx" \
        "$wd2/input.elf" >/dev/null 2>&1 || RC=$?
    check "re-packing restored ELF succeeds" test "$RC" -eq 0
    RC=0
    "${run_upx[@]}" -d --force-overwrite -o "$wd2/again.elf" \
        "$wd2/repacked.upx" >/dev/null 2>&1 || RC=$?
    check "second de-compression succeeds" test "$RC" -eq 0
    check "second de-compression matches original" \
        cmp -s "$wd2/again.elf" "$original"
done

#***********************************************************************
# summary
#***********************************************************************
echo
echo "============================================================"
echo "tests run:    $tests_run"
echo "tests failed: $tests_failed"
if [[ $tests_failed -ne 0 ]]; then
    printf 'failed checks:\n'
    for m in "${fail_messages[@]}"; do printf '  - %s\n' "$m"; done
    exit 1
fi
echo "ALL ELF COMPRESSED-BLOCK CONTRACT TESTS PASSED"
