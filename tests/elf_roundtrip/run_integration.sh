#!/usr/bin/env bash
#
# run_integration.sh - UPX ELF loading-layout round-trip integration suite
#
# This suite protects the *round-trip contract* of UPX packing for ELF
# executables across different loading layouts:
#
#   Contract A (accepted layouts):
#     For every accepted fixture, the chain
#         original -> upx pack -> upx -t (integrity) -> run packed
#                              -> upx -d (unpack)     -> run unpacked
#     must satisfy ALL of:
#       1. `upx pack` exits 0 and produces a recognized UPX/ELF file;
#       2. `upx -t` reports [OK] (integrity check passes);
#       3. the packed program's observable behavior (exit status, stdout,
#          stderr, deterministic file side effect, across two invocation
#          scenarios) is byte-for-byte identical to the original;
#       4. `upx -d` reproduces the original file byte-for-byte
#          (reversibility), and the unpacked program's behavior matches;
#       5. the integrity verdict and the unpack result agree (both succeed
#          on intact archives; on a tampered archive both must reject).
#
#   Contract B (loading-constraint rejection):
#     Materials whose ELF loading layout cannot be preserved are rejected
#     by UPX with a non-zero exit and a diagnostic that names the violated
#     constraint; no output artifact is left behind and the input material
#     is untouched.  A file is NEVER counted as supported merely because a
#     compression stage ran: every accepted fixture must pass the full
#     runtime + integrity + reversibility chain above.
#
# The fixture materials are built locally from sources under
# fixtures/src/ (C, GNU as, a linker script and a Python ELF generator);
# no network access or prebuilt blobs are required.
#
# Usage:
#   bash run_integration.sh [--upx PATH] [--work-dir DIR]
#                           [--fixtures-dir DIR] [--filter SUBSTR]
#                           [--rebuild-fixtures]
#
# Environment:
#   UPX              default UPX executable (else repo build/release/upx,
#                    else `upx` on PATH)
#   RT_METHODS       space-separated compression methods to exercise for
#                    every runnable fixture (default: "default nrv2e";
#                    add "lzma" for an extra LZMA pass)
#
# Exit status: 0 = all checks passed; 1 = one or more checks failed;
#              2 = environment/usage error (missing toolchain/UPX).

set -u

SUITE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SUITE_DIR/../.." && pwd)
LIB_DIR="$SUITE_DIR/lib"

UPX_BIN="${UPX:-}"
WORK_DIR="$SUITE_DIR/work/run"
FIX_DIR="$SUITE_DIR/work/fixtures"
FILTER=""
REBUILD_FIXTURES=0

usage() {
    sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --upx)            UPX_BIN=$2; shift 2 ;;
        --work-dir)       WORK_DIR=$2; shift 2 ;;
        --fixtures-dir)   FIX_DIR=$2; shift 2 ;;
        --filter)         FILTER=$2; shift 2 ;;
        --rebuild-fixtures) REBUILD_FIXTURES=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# ----------------------------------------------------------------------
# resolve UPX
# ----------------------------------------------------------------------
if [ -z "$UPX_BIN" ]; then
    if [ -x "$REPO_ROOT/build/release/upx" ]; then
        UPX_BIN="$REPO_ROOT/build/release/upx"
    elif command -v upx >/dev/null 2>&1; then
        UPX_BIN="$(command -v upx)"
    else
        echo "ERROR: no UPX executable found; pass --upx PATH or set \$UPX" >&2
        exit 2
    fi
fi
if [[ "$UPX_BIN" != /* ]]; then
    UPX_BIN="$(command -v "$UPX_BIN" 2>/dev/null || true)"
fi
[ -n "$UPX_BIN" ] && [ -x "$UPX_BIN" ] || { echo "ERROR: UPX not executable: $UPX_BIN" >&2; exit 2; }
UPX_BIN=$(readlink -f "$UPX_BIN")

# Keep UPX logs free of the unstable-version banner and doctest noise.
export UPX_DEBUG_DISABLE_GITREV_WARNING=1
export UPX_DEBUG_DOCTEST_DISABLE=1
UPX_COMMON=(--no-color --no-progress)

# ----------------------------------------------------------------------
# workspace
# ----------------------------------------------------------------------
CASES="$WORK_DIR/cases"
CAP="$CASES/_captures"
LOGS="$WORK_DIR/logs"
INPUT_DIR="$WORK_DIR/input"
STDIN_FILE="$INPUT_DIR/stdin.txt"
rm -rf "$WORK_DIR"
mkdir -p "$CASES" "$CAP" "$LOGS" "$INPUT_DIR"
printf 'roundtrip-stdin-line-001\n' > "$STDIN_FILE"

PASS_N=0
FAIL_N=0
declare -a FAIL_NAMES=()

record_pass() {
    PASS_N=$((PASS_N + 1))
    printf '  PASS  %s\n' "$1"
}
record_fail() {
    local desc=$1 detail=${2:-}
    FAIL_N=$((FAIL_N + 1))
    FAIL_NAMES+=("$desc")
    printf '  FAIL  %s\n' "$desc"
    if [ -n "$detail" ]; then
        printf '%s\n' "$detail" | sed -e 's/^/        | /'
    fi
}

section() {
    printf '\n======================================================================\n'
    printf '== %s\n' "$1"
    printf '======================================================================\n'
}
subheader() { printf '\n-- %s --\n' "$1"; }

# check_rc <desc> <expected_rc> <actual_rc> <logfile>
check_rc() {
    local desc=$1 want=$2 got=$3 log=${4:-}
    if [ "$got" -eq "$want" ]; then
        record_pass "$desc"
    else
        local detail="expected exit code $want, got $got"
        if [ -n "$log" ] && [ -f "$log" ]; then
            detail="$detail; relevant log tail:
$(tail -n 15 "$log" | sed -e 's/^/  /')"
        fi
        record_fail "$desc" "$detail"
    fi
}

# check_regex <desc> <ERE pattern> <file>
check_regex() {
    local desc=$1 pat=$2 file=$3
    if grep -Eq -- "$pat" "$file" 2>/dev/null; then
        record_pass "$desc"
    else
        record_fail "$desc" "pattern /$pat/ not found in $file
$(tail -n 12 "$file" 2>/dev/null | sed -e 's/^/  /')"
    fi
}

# check_cmp <desc> <file_a> <file_b>
check_cmp() {
    local desc=$1 a=$2 b=$3
    if cmp -s "$a" "$b"; then
        record_pass "$desc"
    else
        record_fail "$desc" "files differ: $a <-> $b
$(diff -u "$a" "$b" 2>/dev/null | head -n 20 | sed -e 's/^/  /')"
    fi
}

# run_upx <logfile> <args...>  -> writes exit code to stdout (caller captures)
run_upx() {
    local log=$1; shift
    "$UPX_BIN" "${UPX_COMMON[@]}" "$@" >"$log" 2>&1
    return $?
}

# run_behavior <stage_dir> <bin_name> <scenario A|B> <cap_prefix>
#   A: deterministic I/O + sidecar; args: probe alpha EXIT:0; fixed stdin
#   B: exit-status propagation;          args: exitcheck EXIT:7; stdin /dev/null
# Writes <cap_prefix>.rc/.out/.err and, for A, <cap_prefix>.sidecar.
run_behavior() {
    local dir=$1 bin=$2 scen=$3 cap=$4
    if [ "$scen" = A ]; then
        ( cd "$dir" && \
          UPX_RT_ENV='rt-env-value-42' \
          UPX_RT_OUTFILE="$cap.sidecar" \
          ./"$bin" probe alpha EXIT:0 < "$STDIN_FILE" \
          >"$cap.out" 2>"$cap.err" )
    else
        ( cd "$dir" && ./"$bin" exitcheck EXIT:7 </dev/null >"$cap.out" 2>"$cap.err" )
    fi
    printf '%s\n' "$?" > "$cap.rc"
}

# assert_behavior_matches <name> <tag> <capdir> <base_label> <stage_label>
# Compares both scenarios' rc/stdout/stderr and the A sidecar.
assert_behavior_matches() {
    local name=$1 tag=$2 cdir=$3 blabel=$4 slabel=$5
    local problems="" scen ext
    for scen in A B; do
        for ext in rc out err; do
            local b="$cdir/$scen.$blabel.$ext" s="$cdir/$scen.$slabel.$ext"
            if ! cmp -s "$b" "$s"; then
                problems+="    scenario $scen.$ext differs (baseline rc=$(cat "$cdir/$scen.$blabel.rc" 2>/dev/null), stage rc=$(cat "$cdir/$scen.$slabel.rc" 2>/dev/null));
$(diff -u "$b" "$s" 2>/dev/null | head -n 12 | sed -e 's/^/      /')
"
            fi
        done
    done
    if [ -f "$cdir/A.$blabel.sidecar" ]; then
        if ! cmp -s "$cdir/A.$blabel.sidecar" "$cdir/A.$slabel.sidecar"; then
            problems+="    scenario A sidecar file differs
$(diff -u "$cdir/A.$blabel.sidecar" "$cdir/A.$slabel.sidecar" 2>/dev/null | head -n 8 | sed -e 's/^/      /')
"
        fi
    fi
    if [ -z "$problems" ]; then
        record_pass "[$name/$tag] observable behavior identical to original (exit codes, stdout, stderr, sidecar; scenarios A+B)"
    else
        record_fail "[$name/$tag] observable behavior diverges from original" "$problems"
    fi
}

# ----------------------------------------------------------------------
# environment summary + fixture preparation
# ----------------------------------------------------------------------
section "UPX ELF round-trip integration suite"
echo "UPX binary : $UPX_BIN"
"$UPX_BIN" --version-short 2>/dev/null | sed 's/^/UPX version : /' || true
echo "Repository : $REPO_ROOT"
echo "Suite dir  : $SUITE_DIR"
echo "Fixtures   : $FIX_DIR"
echo "Work dir   : $WORK_DIR"
echo "Compiler   : $(cc --version 2>/dev/null | head -1 || echo 'cc not found')"
echo "Python     : $(python3 --version 2>&1)"
echo "uname      : $(uname -a)"
echo "Methods    : ${RT_METHODS:-default nrv2e}"

if [ "$REBUILD_FIXTURES" = 1 ] || [ ! -f "$FIX_DIR/fixtures.tsv" ] || [ ! -f "$FIX_DIR/reject/MANIFEST.reject" ]; then
    subheader "building local fixture materials"
    if ! bash "$SUITE_DIR/fixtures/make_fixtures.sh" "$FIX_DIR" 2>&1 | tee "$LOGS/make_fixtures.log"; then
        echo "ERROR: fixture construction failed; see $LOGS/make_fixtures.log" >&2
        exit 2
    fi
else
    echo "Using existing fixtures in $FIX_DIR (pass --rebuild-fixtures to rebuild)."
fi
[ -f "$FIX_DIR/fixtures.tsv" ] || { echo "ERROR: $FIX_DIR/fixtures.tsv missing" >&2; exit 2; }

# method list
read -r -a METHODS <<< "${RT_METHODS:-default nrv2e}"

# ----------------------------------------------------------------------
# Group 1: accepted layouts -- full round-trip contract
# ----------------------------------------------------------------------
section "Group 1: accepted ELF layouts -- pack / integrity / behavior / unpack"

while IFS=$'\t' read -r name src layout; do
    [ -z "$name" ] && continue
    case "$layout" in
        et-rel-object|et-dyn-shared-lib) continue ;; # handled in later groups
    esac
    if [ -n "$FILTER" ] && [[ "$name" != *"$FILTER"* ]]; then continue; fi

    subheader "fixture: $name  (layout=$layout)"
    [ -f "$src" ] || { record_fail "[$name] fixture source missing: $src"; continue; }

    case_dir="$CASES/$name"
    mkdir -p "$case_dir/orig"
    cp -f "$src" "$case_dir/orig/$name"
    chmod +x "$case_dir/orig/$name"

    # --- ELF shape checks that document the loading-layout coverage ---
    if command -v readelf >/dev/null 2>&1; then
        rh="$LOGS/$name.readelf-h.log"; rl="$LOGS/$name.readelf-l.log"
        readelf -h -W "$case_dir/orig/$name" >"$rh" 2>&1 || true
        readelf -l -W "$case_dir/orig/$name" >"$rl" 2>&1 || true
        case "$layout" in
            elf32-*)
                check_regex "[$name] ELF32 class" 'Class:[[:space:]]*ELF32' "$rh"
                check_regex "[$name] Intel 80386 machine" 'Machine:[[:space:]]*Intel 80386' "$rh"
                ;;
            *)
                check_regex "[$name] ELF64 class" 'Class:[[:space:]]*ELF64' "$rh"
                check_regex "[$name] Advanced Micro Devices x86-64 machine" 'Machine:[[:space:]]*Advanced Micro Devices X86-64' "$rh"
                ;;
        esac
        nloads=$(grep -c '^[[:space:]]*LOAD' "$rl" || true)
        if [ "$nloads" -ge 2 ]; then
            record_pass "[$name] has $nloads PT_LOAD segments (>= 2)"
        else
            record_fail "[$name] expected >=2 PT_LOAD segments, found $nloads"
        fi
        if [ "$name" = "custom-split" ]; then
            check_regex "[$name] custom layout places RW data region at 0x420000" '0x0000000000420000' "$rl"
            check_rc "[$name] custom layout has exactly 4 PT_LOAD segments" 4 "$nloads" "$rl"
            check_regex "[$name] first PT_LOAD starts at file offset 0" \
                'LOAD[[:space:]]+0x000000[[:space:]]+0x0000000000400000' "$rl"
        fi
    fi

    # --- baseline observable behavior (captured once, shared by methods) ---
    run_behavior "$case_dir/orig" "$name" A "$CAP/A.orig.$name"
    run_behavior "$case_dir/orig" "$name" B "$CAP/B.orig.$name"
    check_rc "[$name] baseline scenario A exits 0" 0 "$(cat "$CAP/A.orig.$name.rc")"
    if [ "$layout" = "elf32-i386-static-asm" ]; then
        check_rc "[$name] i386 asm baseline scenario B exits 0 (fixture ignores args)" 0 "$(cat "$CAP/B.orig.$name.rc")"
    else
        check_rc "[$name] baseline scenario B propagates EXIT:7" 7 "$(cat "$CAP/B.orig.$name.rc")"
    fi
    if grep -Fxq "TAG=$name" "$CAP/A.orig.$name.out"; then
        record_pass "[$name] baseline prints deterministic TAG=$name"
    else
        record_fail "[$name] baseline TAG line missing" "$(head -8 "$CAP/A.orig.$name.out" | sed 's/^/  /')"
    fi
    if grep -Eq '^SUM=[0-9]+$' "$CAP/A.orig.$name.out"; then
        record_pass "[$name] baseline prints deterministic SUM checksum"
    else
        record_fail "[$name] baseline SUM line missing"
    fi
    if [ ! -s "$CAP/A.orig.$name.err" ]; then
        record_pass "[$name] baseline stderr is empty"
    else
        record_fail "[$name] baseline stderr non-empty" "$(cat "$CAP/A.orig.$name.err" | sed 's/^/  /')"
    fi
    if [ -f "$CAP/A.orig.$name.sidecar" ] && grep -q "tag=$name" "$CAP/A.orig.$name.sidecar"; then
        record_pass "[$name] baseline writes deterministic sidecar file"
    elif [ "$layout" = "elf32-i386-static-asm" ]; then
        record_pass "[$name] i386 asm has no sidecar surface (expected)"
    else
        record_fail "[$name] baseline sidecar missing or wrong content"
    fi

    # --- per compression method: full chain ---
    for method in "${METHODS[@]}"; do
        mtag="$method"
        mdir="$case_dir/m-$mtag"
        mkdir -p "$mdir/packed" "$mdir/unpacked"
        packed="$mdir/packed/$name"
        unpacked="$mdir/unpacked/$name"
        mflags=()
        case "$method" in
            default) : ;;
            nrv2b) mflags=(--nrv2b) ;;
            nrv2d) mflags=(--nrv2d) ;;
            nrv2e) mflags=(--nrv2e) ;;
            lzma)  mflags=(--lzma) ;;
            *) record_fail "[$name] unknown RT_METHODS entry: $method"; continue ;;
        esac

        # 1) pack must be accepted -- compression success alone is NOT enough;
        #    every later gate below is what makes the fixture "supported".
        if run_upx "$mdir/pack.log" "${mflags[@]}" "$case_dir/orig/$name" -o "$packed"; then
            record_pass "[$name/$mtag] pack accepted (upx exit 0)"
        else
            check_rc "[$name/$mtag] pack accepted (upx exit 0)" 0 "$?" "$mdir/pack.log"
            continue
        fi
        [ -x "$packed" ] && record_pass "[$name/$mtag] packed artifact exists and is executable" \
            || record_fail "[$name/$mtag] packed artifact missing/not executable"

        # format identification
        if run_upx "$mdir/list.log" -l "$packed"; then
            if grep -Eq 'linux/(amd64|i386)' "$mdir/list.log"; then
                record_pass "[$name/$mtag] upx -l identifies Linux ELF format"
            else
                record_fail "[$name/$mtag] upx -l does not show a linux ELF format" "$(tail -6 "$mdir/list.log" | sed 's/^/  /')"
            fi
        else
            check_rc "[$name/$mtag] upx -l succeeds" 0 "$?" "$mdir/list.log"
        fi

        # 2) integrity check must pass
        if run_upx "$mdir/test.log" -t "$packed"; then
            if grep -q '\[OK\]' "$mdir/test.log"; then
                record_pass "[$name/$mtag] integrity check 'upx -t' reports [OK]"
            else
                record_fail "[$name/$mtag] upx -t exited 0 but no [OK] marker" "$(tail -8 "$mdir/test.log" | sed 's/^/  /')"
            fi
        else
            check_rc "[$name/$mtag] integrity check 'upx -t' passes" 0 "$?" "$mdir/test.log"
        fi

        # 3) packed runtime behavior must equal baseline
        run_behavior "$mdir/packed" "$name" A "$CAP/A.packed.$name.$mtag"
        run_behavior "$mdir/packed" "$name" B "$CAP/B.packed.$name.$mtag"
        assert_behavior_matches "$name" "$mtag+packed" "$CAP" \
            "orig.$name" "packed.$name.$mtag"

        # 4) unpack must restore the original byte-for-byte
        if run_upx "$mdir/unpack.log" -d "$packed" -o "$unpacked" --force-overwrite; then
            record_pass "[$name/$mtag] unpack accepted (upx -d exit 0)"
        else
            check_rc "[$name/$mtag] unpack accepted (upx -d exit 0)" 0 "$?" "$mdir/unpack.log"
            continue
        fi
        check_cmp "[$name/$mtag] unpacked file is byte-identical to the original" \
            "$case_dir/orig/$name" "$unpacked"

        # 5) unpacked runtime behavior must equal baseline
        run_behavior "$mdir/unpacked" "$name" A "$CAP/A.unpacked.$name.$mtag"
        run_behavior "$mdir/unpacked" "$name" B "$CAP/B.unpacked.$name.$mtag"
        assert_behavior_matches "$name" "$mtag+unpacked" "$CAP" \
            "orig.$name" "unpacked.$name.$mtag"

        # 6) consistency: the integrity gate and the unpack path agree on
        #    the intact archive (both succeeded above); additionally the
        #    unpacked binary must itself be packable again (recovery loop).
        re_packed="$mdir/unpacked-repacked/$name"
        mkdir -p "$mdir/unpacked-repacked"
        if run_upx "$mdir/repack.log" "${mflags[@]}" "$unpacked" -o "$re_packed"; then
            record_pass "[$name/$mtag] unpacked output can be re-packed (recovery loop)"
            if run_upx "$mdir/repack-test.log" -t "$re_packed"; then
                grep -q '\[OK\]' "$mdir/repack-test.log" \
                    && record_pass "[$name/$mtag] re-packed output passes integrity" \
                    || record_fail "[$name/$mtag] re-packed output failed [OK]" "$(tail -6 "$mdir/repack-test.log" | sed 's/^/  /')"
            else
                check_rc "[$name/$mtag] re-packed output passes integrity" 0 "$?" "$mdir/repack-test.log"
            fi
        else
            check_rc "[$name/$mtag] unpacked output can be re-packed" 0 "$?" "$mdir/repack.log"
        fi
    done
done < "$FIX_DIR/fixtures.tsv"

# ----------------------------------------------------------------------
# Group 2: ET_DYN shared object boundary (reversibility, no direct exec)
# ----------------------------------------------------------------------
section "Group 2: ET_DYN shared-object boundary (pack-only reversibility)"
if [ -z "$FILTER" ] || [[ "shared-lib" == *"$FILTER"* ]]; then
    sl="$FIX_DIR/libbehavior.so"
    sdir="$CASES/shared-lib"; mkdir -p "$sdir"
    if [ -f "$sl" ]; then
        if run_upx "$sdir/pack.log" "$sl" -o "$sdir/libbehavior.so.packed"; then
            record_pass "[shared-lib] ET_DYN shared object is accepted by UPX"
            if run_upx "$sdir/test.log" -t "$sdir/libbehavior.so.packed"; then
                grep -q '\[OK\]' "$sdir/test.log" \
                    && record_pass "[shared-lib] packed shared object passes integrity" \
                    || record_fail "[shared-lib] integrity [OK] missing" "$(tail -6 "$sdir/test.log" | sed 's/^/  /')"
            else
                check_rc "[shared-lib] integrity passes" 0 "$?" "$sdir/test.log"
            fi
            if run_upx "$sdir/unpack.log" -d "$sdir/libbehavior.so.packed" \
                    -o "$sdir/libbehavior.so.unpacked" --force-overwrite; then
                check_cmp "[shared-lib] unpacked shared object is byte-identical to original" \
                    "$sl" "$sdir/libbehavior.so.unpacked"
            else
                check_rc "[shared-lib] unpack succeeds" 0 "$?" "$sdir/unpack.log"
            fi
        else
            # A shared library that UPX refuses is also acceptable ONLY if
            # the refusal is clear and diagnostic (never a silent success).
            rc=$?
            check_rc "[shared-lib] if refused, UPX exits non-zero" 1 "$rc" "$sdir/pack.log"
            check_regex "[shared-lib] refusal names the format/constraint" \
                'CantPackException|UnknownExecutableFormatException|Exception' "$sdir/pack.log"
        fi
    else
        record_fail "[shared-lib] fixture $sl missing"
    fi
fi

# ----------------------------------------------------------------------
# Group 3: loading-constraint rejection materials
# ----------------------------------------------------------------------
section "Group 3: files that cannot preserve loading constraints must be rejected"

reject_one() {
    local name=$1 mat=$2 regex=$3 reason=$4
    local rdir="$CASES/reject-$name"
    mkdir -p "$rdir"
    local out="$rdir/out.bin"
    local sha_before sha_after
    sha_before=$(sha256sum "$mat" | awk '{print $1}')
    run_upx "$rdir/upx.log" "$mat" -o "$out"
    local rc=$?
    sha_after=$(sha256sum "$mat" | awk '{print $1}')

    if [ "$rc" -ne 0 ]; then
        record_pass "reject[$name] UPX refuses with exit code $rc (reason: $reason)"
    else
        record_fail "reject[$name] UPX accepted a layout that violates: $reason" \
            "$(tail -n 12 "$rdir/upx.log" | sed 's/^/  /')"
    fi
    check_regex "reject[$name] diagnostic names the violated loading constraint" \
        "$regex" "$rdir/upx.log"
    if [ ! -e "$out" ]; then
        record_pass "reject[$name] no output artifact survives the failed pack"
    else
        record_fail "reject[$name] output artifact was left behind despite rejection: $out"
        rm -f "$out"
    fi
    if [ "$sha_before" = "$sha_after" ]; then
        record_pass "reject[$name] input material is byte-untouched"
    else
        record_fail "reject[$name] input material was modified by UPX"
    fi
}

if [ -z "$FILTER" ]; then
    while IFS=$'\t' read -r rname rfile rregex rreason; do
        [ -z "$rname" ] && continue
        [[ "$rname" == \#* ]] && continue
        mat="$FIX_DIR/reject/$rfile"
        if [ ! -f "$mat" ]; then
            record_fail "reject[$rname] material missing: $mat"
            continue
        fi
        reject_one "$rname" "$mat" "$rregex" "$rreason"
    done < "$FIX_DIR/reject/MANIFEST.reject"

    # ET_REL relocatable object: not an executable loading layout at all.
    if [ -f "$FIX_DIR/et-rel.o" ]; then
        reject_one "et-rel-object" "$FIX_DIR/et-rel.o" \
            'UnknownExecutableFormatException|CantPackException' \
            'ET_REL relocatable object has no executable load layout'
    fi
fi

# ----------------------------------------------------------------------
# Group 4: re-pack of an already-packed file is a clear rejection
# ----------------------------------------------------------------------
section "Group 4: already-packed input must be refused on re-pack"
if [ -z "$FILTER" ]; then
    adir="$CASES/already-packed"; mkdir -p "$adir"
    packed="$adir/pie-dynamic.packed"
    if run_upx "$adir/pack.log" "$FIX_DIR/pie-dynamic" -o "$packed"; then
        record_pass "[already-packed] initial pack of pie-dynamic succeeds"
    else
        check_rc "[already-packed] initial pack succeeds" 0 "$?" "$adir/pack.log"
    fi
    if [ -f "$packed" ]; then
        run_upx "$adir/repack.log" -v "$packed" -o "$adir/repacked.bin"
        rrc=$?
        if [ "$rrc" -ne 0 ]; then
            record_pass "[already-packed] re-pack without --force is refused (exit $rrc)"
        else
            record_fail "[already-packed] re-pack of an already-packed file succeeded without --force" \
                "$(tail -n 12 "$adir/repack.log" | sed 's/^/  /')"
        fi
        check_regex "[already-packed] diagnostic is AlreadyPackedException" \
            'AlreadyPackedException|already packed' "$adir/repack.log"
        if [ ! -e "$adir/repacked.bin" ]; then
            record_pass "[already-packed] no re-packed artifact left behind"
        else
            record_fail "[already-packed] re-packed artifact unexpectedly exists"
        fi
        run_upx "$adir/test.log" -t "$packed"
        if grep -q '\[OK\]' "$adir/test.log"; then
            record_pass "[already-packed] the originally packed file still passes integrity"
        else
            record_fail "[already-packed] packed file no longer passes integrity" "$(tail -8 "$adir/test.log" | sed 's/^/  /')"
        fi
    fi
fi

# ----------------------------------------------------------------------
# Group 5: tampered archive -- integrity gate and unpack agree on rejection
# ----------------------------------------------------------------------
section "Group 5: tampered packed archive -- integrity check vs unpack consistency"
if [ -z "$FILTER" ]; then
    tdir="$CASES/tamper"; mkdir -p "$tdir"
    clean="$tdir/pie-dynamic.packed"
    if run_upx "$tdir/pack.log" "$FIX_DIR/pie-dynamic" -o "$clean"; then
        record_pass "[tamper] clean packed fixture prepared"
    else
        check_rc "[tamper] clean pack succeeds" 0 "$?" "$tdir/pack.log"
    fi
    if [ -f "$clean" ]; then
        run_upx "$tdir/clean-test.log" -t "$clean"
        if grep -q '\[OK\]' "$tdir/clean-test.log"; then
            record_pass "[tamper] clean archive passes 'upx -t' [OK]"
        else
            record_fail "[tamper] clean archive failed integrity" "$(tail -8 "$tdir/clean-test.log" | sed 's/^/  /')"
        fi

        tampered="$tdir/pie-dynamic.tampered"
        if python3 -I "$LIB_DIR/tamper_packed.py" "$clean" "$tampered" >"$tdir/tamper.log" 2>&1; then
            record_pass "[tamper] deterministic PackHeader mutation applied"
        else
            record_fail "[tamper] mutation helper failed" "$(cat "$tdir/tamper.log" | sed 's/^/  /')"
        fi

        if [ -f "$tampered" ]; then
            run_upx "$tdir/tamper-test.log" -t "$tampered"
            trc=$?
            if [ "$trc" -ne 0 ]; then
                record_pass "[tamper] 'upx -t' rejects tampered archive (exit $trc)"
            else
                record_fail "[tamper] 'upx -t' accepted a tampered PackHeader"
            fi
            check_regex "[tamper] integrity diagnostic reports corruption" \
                'corrupt|header corrupted|l_info corrupted|Exception|checksum' "$tdir/tamper-test.log"

            run_upx "$tdir/tamper-unpack.log" -d "$tampered" \
                -o "$tdir/tampered.unp" --force-overwrite
            drc=$?
            if [ "$drc" -ne 0 ]; then
                record_pass "[tamper] 'upx -d' rejects the same tampered archive (exit $drc)"
            else
                record_fail "[tamper] 'upx -d' unpacked a tampered archive"
            fi
            check_regex "[tamper] unpack diagnostic reports corruption" \
                'corrupt|header corrupted|l_info corrupted|Exception|checksum' "$tdir/tamper-unpack.log"
        fi
    fi
fi

# ----------------------------------------------------------------------
# summary
# ----------------------------------------------------------------------
section "SUMMARY"
echo "Passed checks: $PASS_N"
echo "Failed checks: $FAIL_N"
if [ "$FAIL_N" -gt 0 ]; then
    echo ""
    echo "Failed check names:"
    for n in "${FAIL_NAMES[@]}"; do echo "  - $n"; done
    echo ""
    echo "Logs and artifacts under: $WORK_DIR"
    exit 1
fi
echo "ALL ELF ROUND-TRIP CONTRACT CHECKS PASSED"
echo "Logs and artifacts under: $WORK_DIR"
exit 0

# vim:set ts=4 sw=4 et:
