#!/bin/sh
# gnu_security_test.sh -- regression tests for UPX GNU security attribute
# handling (PT_GNU_STACK / PT_GNU_RELRO / PT_GNU_PROPERTY with CET/BTI/PAC).
#
# Usage: gnu_security_test.sh [upx-binary] [cc] [readelf]
#
# Exercises:
#   * recognition of GNU security attributes in ELF fixtures,
#   * the pack decision gate (default refuse; explicit opt-in),
#   * honest original-vs-stub reporting in `upx -l` / `--fileinfo`,
#   * manifest-based consistent reporting,
#   * unpack restoration with byte-identical original attributes.
#
# Exit status: 0 = all checks passed, 1 = a check failed / required tool missing.

set -u

UPX="${1:-${UPX:-upx}}"
CC="${2:-${CC:-cc}}"
READELF="${3:-${READELF:-readelf}}"

TESTDIR=$(mktemp -d "${TMPDIR:-/tmp}/upx-gnu-sec.XXXXXX") || {
    echo "FAIL: cannot create temp dir"; exit 1;
}
trap 'rm -rf "$TESTDIR"' EXIT

PASS=0
FAIL=0

say() { printf '  %s\n' "$*"; }
ok()   { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$*"; }

# run_upx LOG... -- run UPX with all output merged into $LOG; sets RC.
run_upx() {
    _log=$1; shift
    "$UPX" "$@" >"$_log" 2>&1
    RC=$?
}

grep_log() { grep -E "$1" "$LOG" >/dev/null 2>&1; }

if ! command -v "$UPX" >/dev/null 2>&1 && [ ! -x "$UPX" ]; then
    echo "SKIP: upx binary not found: $UPX"; exit 0
fi
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "SKIP: C compiler not found: $CC"; exit 0
fi
if ! command -v "$READELF" >/dev/null 2>&1; then
    echo "SKIP: readelf not found: $READELF"; exit 0
fi

ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$ARCH" in
    x86_64|amd64) CET_CFLAGS="-fcf-protection=full"; CET_TOKENS="CET-IBT,CET-SHSTK"; CET_NOTE="IBT, SHSTK"; CPU_BITS="CET" ;;
    i386|i686|i486|i586) CET_CFLAGS="-fcf-protection=full"; CET_TOKENS="CET-IBT,CET-SHSTK"; CET_NOTE="IBT, SHSTK"; CPU_BITS="CET" ;;
    aarch64|arm64) CET_CFLAGS="-mbranch-protection=standard"; CET_TOKENS="ARM64-BTI,ARM64-PAC"; CET_NOTE="BTI, PAC"; CPU_BITS="ARM64" ;;
    *) CET_CFLAGS=""; CET_TOKENS=""; CET_NOTE=""; CPU_BITS="" ;;
esac

cat >"$TESTDIR/sec.c" <<'EOF'
#include <stdio.h>
int main(void) { puts("gnu-security-fixture"); return 0; }
EOF

build() { # name extra-cflags...
    name=$1; shift
    "$CC" -O2 "$@" "$TESTDIR/sec.c" -o "$TESTDIR/$name" 2>"$TESTDIR/$name.cc.err"
    return $?
}

echo "== GNU security attribute tests (arch=$ARCH, upx=$UPX) =="

# ---------------------------------------------------------------------------
# 1. help documents the explicit opt-in option
# ---------------------------------------------------------------------------
LOG="$TESTDIR/help.log"
run_upx "$LOG" --help
if grep_log "allow-security-degradation"; then ok "--help documents --allow-security-degradation";
else bad "--help does not mention --allow-security-degradation"; fi

# ---------------------------------------------------------------------------
# 2. CPU-mitigation fixture: default packing must be refused
# ---------------------------------------------------------------------------
if [ -n "$CET_CFLAGS" ] && build cet $CET_CFLAGS; then
    if "$READELF" -nW "$TESTDIR/cet" 2>/dev/null | grep -q "$CET_NOTE"; then
        ok "fixture declares CPU mitigations ($CET_NOTE)"
    else
        bad "CET/BTI fixture does not carry the expected GNU property note"
    fi

    LOG="$TESTDIR/refuse.log"
    run_upx "$LOG" -q "$TESTDIR/cet" -o "$TESTDIR/cet.packed"
    if [ "$RC" -ne 0 ]; then ok "default pack of mitigation binary exits non-zero (rc=$RC)";
    else bad "default pack of mitigation binary succeeded without explicit choice"; fi
    if grep_log "allow-security-degradation"; then ok "refusal message names the opt-in flag";
    else bad "refusal message does not name --allow-security-degradation"; fi
    if grep_log "GNU security degradation"; then ok "refusal explains the protection degradation";
    else bad "refusal message lacks degradation explanation"; fi
    if [ ! -e "$TESTDIR/cet.packed" ]; then ok "refused pack leaves no output file";
    else bad "refused pack left an output file"; rm -f "$TESTDIR/cet.packed"; fi
    if "$TESTDIR/cet" >/dev/null 2>&1; then ok "original fixture still runs after refused pack";
    else bad "original fixture fails to run"; fi

    # -----------------------------------------------------------------------
    # 3. explicit acceptance: pack succeeds, output is honest and runnable
    # -----------------------------------------------------------------------
    LOG="$TESTDIR/accept.log"
    run_upx "$LOG" -q --allow-security-degradation "$TESTDIR/cet" -o "$TESTDIR/cet.packed"
    if [ "$RC" -eq 0 ] && [ -x "$TESTDIR/cet.packed" ]; then
        ok "pack with --allow-security-degradation succeeds"
    else
        bad "pack with --allow-security-degradation failed (rc=$RC)"; cat "$LOG";
    fi

    if "$READELF" -lW "$TESTDIR/cet.packed" 2>/dev/null | grep -q "GNU_PROPERTY"; then
        bad "packed output still declares PT_GNU_PROPERTY (false protection claim)"
    else
        ok "packed output emits no PT_GNU_PROPERTY (declaration not copied as live)"
    fi
    if "$READELF" -lW "$TESTDIR/cet.packed" 2>/dev/null | grep -q "GNU_STACK.*RW"; then
        ok "NX stack commitment propagated via PT_GNU_STACK"
    else
        bad "packed output missing RW PT_GNU_STACK";
    fi
    if "$READELF" -nW "$TESTDIR/cet.packed" 2>/dev/null | grep -q "UPXSEC"; then
        ok "packed output carries the UPX GNU-security manifest note"
    else
        bad "packed output lacks UPX security manifest note";
    fi
    # The copied GNU property note must not keep broadcasting the CPU
    # mitigations that the stub cannot provide (the manifest keeps the original
    # commitment for listing/unpack).
    if "$READELF" -nW "$TESTDIR/cet.packed" 2>/dev/null | grep -q "$CET_NOTE"; then
        bad "packed output still advertises $CET_NOTE in propagated notes"
    else
        ok "propagated notes no longer claim the unsupported CPU mitigations"
    fi
    out=$("$TESTDIR/cet.packed" 2>/dev/null) && [ "$out" = "gnu-security-fixture" ] && \
        ok "accepted packed binary runs correctly" || bad "accepted packed binary failed to run"

    # -----------------------------------------------------------------------
    # 4. listing reports original vs stub consistently
    # -----------------------------------------------------------------------
    LOG="$TESTDIR/list.log"
    run_upx "$LOG" -l "$TESTDIR/cet.packed"
    if [ "$RC" -eq 0 ]; then ok "upx -l on packed file succeeds"; else bad "upx -l failed"; fi
    if grep_log "GNU-security original"; then ok "list shows original security attributes";
    else bad "list lacks original security line"; fi
    if grep_log "RELRO=full"; then ok "list recovers full RELRO+BIND_NOW commitment";
    else bad "list does not report RELRO=full (manifest recovery)"; fi
    if grep_log "$CET_TOKENS"; then ok "list reports original CPU tokens ($CET_TOKENS)";
    else bad "list missing original CPU tokens ($CET_TOKENS)"; fi
    if grep_log "degraded in packed file: $CET_TOKENS"; then
        ok "list clearly marks the stub degradation"
    else
        bad "list does not clearly mark degradation ($CET_TOKENS)";
    fi
    if grep_log "NOT provided by the decompression stub"; then
        ok "list distinguishes stub-supported protection from the original declaration"
    else
        bad "list does not state what the stub actually supports";
    fi

    # -----------------------------------------------------------------------
    # 5. fileinfo detailed report
    # -----------------------------------------------------------------------
    LOG="$TESTDIR/fileinfo.log"
    run_upx "$LOG" --fileinfo "$TESTDIR/cet.packed"
    if [ "$RC" -eq 0 ] && grep -qF "GNU security attributes (ELF)" "$LOG"; then
        ok "upx --fileinfo prints the detailed security report"
    else bad "upx --fileinfo security report missing"; fi
    if grep_log "protection gap"; then ok "fileinfo explains the protection gap";
    else bad "fileinfo lacks protection gap section"; fi

    # read-only --security-report on the ORIGINAL must not pack anything
    mkdir -p "$TESTDIR/reportdir"; cp "$TESTDIR/cet" "$TESTDIR/reportdir/prog"
    LOG="$TESTDIR/report.log"
    ( cd "$TESTDIR/reportdir" && "$UPX" --security-report prog >"$LOG" 2>&1 )
    if [ $? -eq 0 ] && grep_log "GNU security attributes"; then
        ok "--security-report assesses the original read-only"
    else bad "--security-report failed"; fi
    if [ ! -e "$TESTDIR/reportdir/prog.upx" ] && [ -z "$(find "$TESTDIR/reportdir" -name '*.upx' -o -name '*.upx.*' 2>/dev/null)" ]; then
        ok "--security-report creates no packed output"
    else bad "--security-report created output files"; fi

    # -----------------------------------------------------------------------
    # 6. unpack restores the original attributes byte-for-byte
    # -----------------------------------------------------------------------
    LOG="$TESTDIR/unpack.log"
    run_upx "$LOG" -d "$TESTDIR/cet.packed" -o "$TESTDIR/cet.restored"
    if [ "$RC" -eq 0 ] && [ -x "$TESTDIR/cet.restored" ]; then
        ok "upx -d succeeds"
    else bad "upx -d failed (rc=$RC)"; cat "$LOG"; fi
    if cmp -s "$TESTDIR/cet" "$TESTDIR/cet.restored"; then
        ok "unpacked binary is byte-identical to the original"
    else bad "unpacked binary differs from the original"; fi
    if "$READELF" -lW "$TESTDIR/cet.restored" 2>/dev/null | grep -q "GNU_PROPERTY" &&
       "$READELF" -nW "$TESTDIR/cet.restored" 2>/dev/null | grep -q "$CET_NOTE"; then
        ok "unpack restores the original GNU property ($CET_NOTE)"
    else bad "unpacked binary lost GNU property attributes"; fi
    out=$("$TESTDIR/cet.restored" 2>/dev/null) && [ "$out" = "gnu-security-fixture" ] && \
        ok "restored binary runs correctly" || bad "restored binary failed to run"
else
    echo "SKIP: cannot build CPU-mitigation fixture with $CC ($CET_CFLAGS)"
fi

# ---------------------------------------------------------------------------
# 7. a binary without CPU mitigations packs without the opt-in flag
# ---------------------------------------------------------------------------
if build nocet -fcf-protection=none; then :; fi
if [ -x "$TESTDIR/nocet" ] || build nocet; then
    LOG="$TESTDIR/nocet.log"
    run_upx "$LOG" -q "$TESTDIR/nocet" -o "$TESTDIR/nocet.packed"
    if [ "$RC" -eq 0 ]; then
        ok "non-CPU-mitigation binary packs without --allow-security-degradation"
        LOG="$TESTDIR/nocet.list"
        run_upx "$LOG" -l "$TESTDIR/nocet.packed"
        if grep_log "degraded in packed file: none"; then
            ok "list reports no degradation for the non-mitigated binary"
        else
            say "note: nocet list line:"; grep "GNU-security" "$LOG" | sed 's/^/    /'
            bad "list should report 'degraded ... none'"
        fi
    else
        bad "non-CPU-mitigation binary refused by gate (rc=$RC)"; cat "$LOG"
    fi
fi

# ---------------------------------------------------------------------------
# 8. alias option accepted (IBT-only fixture, x86)
# ---------------------------------------------------------------------------
if [ "$ARCH" = "x86_64" ] || [ "$ARCH" = "amd64" ] || [ "$ARCH" = "i386" ] || [ "$ARCH" = "i686" ]; then
    if build ibt -fcf-protection=branch; then
        LOG="$TESTDIR/alias.log"
        run_upx "$LOG" -q --accept-security-degradation "$TESTDIR/ibt" -o "$TESTDIR/ibt.packed"
        if [ "$RC" -eq 0 ]; then ok "alias --accept-security-degradation works";
        else bad "alias option failed (rc=$RC)"; cat "$LOG"; fi
    fi
fi

echo
echo "GNU security test summary: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
exit 0
