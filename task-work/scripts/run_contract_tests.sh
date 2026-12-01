#!/bin/bash
# Contract verification for ELF trailing-overlay handling in UPX.
# Uses only the locally built upx and fixtures under task-work/fixtures.
TW=/srv/fb2/mei8085/0662-upx-10-80a2d988/task-work
UPX=/srv/fb2/mei8085/0662-upx-10-80a2d988/build/release/upx
FIX=$TW/fixtures
H=$TW/harness
rm -rf "$H"; mkdir -p "$H"
PASS=0; FAIL=0
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); }
# run_upx: capture stdout/stderr to $H/<name>.log, return exit code
run_upx() { local name="$1"; shift; "$UPX" "$@" >"$H/$name.out" 2>"$H/$name.err"; return $?; }
assert_cmp() { # a b label
  if cmp -s "$1" "$2"; then ok "$3"; else bad "$3 (cmp $1 vs $2)"; cmp -l "$1" "$2" | head -3; fi
}

echo "================ T1 copy (default): runtime locator + unpack fidelity + -t =="
mkdir -p "$H/t1"; cp "$FIX/app_fmt" "$H/t1/app"; chmod +x "$H/t1/app"
run_upx t1-pack -i "$H/t1/app"
rc=$?; [ $rc -eq 0 ] && ok "T1 pack exit 0" || bad "T1 pack exit $rc"; grep -q "Copying ELF overlay: 85 bytes" "$H/t1-pack.out" "$H/t1-pack.err" 2>/dev/null || grep -q "Copying ELF overlay: 85 bytes" "$H/t1-pack.err" && ok "T1 copy message" || { echo "--- t1 pack log:"; cat "$H/t1-pack.err" | head; bad "T1 copy message"; }
chmod +x "$H/t1/app"
"$FIX/app_fmt" > "$H/t1/orig.out" 2>"$H/t1/orig.err"; rco=$?
"$H/t1/app" > "$H/t1/packed.out" 2>"$H/t1/packed.err"; rcp=$?
[ $rco -eq 0 ] && [ $rcp -eq 0 ] && ok "T1 reader runs (orig=$rco packed=$rcp)" || bad "T1 reader run orig=$rco packed=$rcp"
assert_cmp "$H/t1/orig.out" "$H/t1/packed.out" "T1 packed program reads resource identically via original locator"
run_upx t1-unp -d "$H/t1/app" -o "$H/t1/app.unp"
[ $? -eq 0 ] && ok "T1 unpack exit 0" || bad "T1 unpack: $(tail -2 $H/t1-unp.err)"
assert_cmp "$FIX/app_fmt" "$H/t1/app.unp" "T1 unpack yields byte-identical original (ELF+resource)"
run_upx t1-test -t "$H/t1/app"
[ $? -eq 0 ] && ok "T1 upx -t passes" || bad "T1 upx -t failed: $(tail -3 $H/t1-test.err)"
run_upx t1-list -l "$H/t1/app"
[ $? -eq 0 ] && ok "T1 upx -l works on copy-packed file" || bad "T1 upx -l failed"

echo "================ T2 explicit --overlay=copy on ET_EXEC =="
mkdir -p "$H/t2"; cp "$FIX/app_fmt_exec" "$H/t2/app"; chmod +x "$H/t2/app"
run_upx t2-pack --overlay=copy "$H/t2/app"
[ $? -eq 0 ] && ok "T2 pack exit 0" || bad "T2 pack: $(tail -3 $H/t2-pack.err)"
chmod +x "$H/t2/app"
"$FIX/app_fmt_exec" > "$H/t2/orig.out" 2>&1
"$H/t2/app" > "$H/t2/packed.out" 2>&1
assert_cmp "$H/t2/orig.out" "$H/t2/packed.out" "T2 ET_EXEC packed reader resource output identical"
run_upx t2-unp -d "$H/t2/app" -o "$H/t2/app.unp"
assert_cmp "$FIX/app_fmt_exec" "$H/t2/app.unp" "T2 ET_EXEC unpack byte-identical"

echo "================ T3 large (256KiB) resource =="
mkdir -p "$H/t3"; cp "$FIX/app_fmt_big" "$H/t3/app"; chmod +x "$H/t3/app"
run_upx t3-pack "$H/t3/app"
[ $? -eq 0 ] && ok "T3 pack exit 0" || bad "T3 pack: $(tail -3 $H/t3-pack.err)"
chmod +x "$H/t3/app"
"$FIX/app_fmt_big" > "$H/t3/orig.out" 2>/dev/null
"$H/t3/app" > "$H/t3/packed.out" 2>/dev/null
assert_cmp "$H/t3/orig.out" "$H/t3/packed.out" "T3 large resource readable after pack"
run_upx t3-unp -d "$H/t3/app" -o "$H/t3/app.unp"
[ $? -eq 0 ] && ok "T3 unpack exit 0" || bad "T3 unpack: $(tail -3 $H/t3-unp.err)"
assert_cmp "$FIX/app_fmt_big" "$H/t3/app.unp" "T3 large resource unpack byte-identical"

echo "================ T4 --overlay=skip refuses =="
mkdir -p "$H/t4"; cp "$FIX/app_elfend" "$H/t4/skip_app"
run_upx t4-skip --overlay=skip "$H/t4/skip_app"
rc=$?
[ $rc -ne 0 ] && ok "T4 skip pack refused (exit $rc)" || bad "T4 skip pack unexpectedly succeeded"
grep -q "overlay -- skipped" "$H/t4-skip.err" && ok "T4 skip message explains policy" || bad "T4 skip message missing: $(cat $H/t4-skip.err)"
assert_cmp "$FIX/app_elfend" "$H/t4/skip_app" "T4 skipped input untouched"
leftovers=$(find "$H/t4" -maxdepth 1 -type f ! -name skip_app | wc -l)
[ "$leftovers" -eq 0 ] && ok "T4 no temp/output leftovers" || bad "T4 leftovers: $(ls $H/t4)"

echo "================ T5 --overlay=strip =="
mkdir -p "$H/t5"; cp "$FIX/app_striptest" "$H/t5/strip_app"; chmod +x "$H/t5/strip_app"
run_upx t5-strip --overlay=strip "$H/t5/strip_app"
[ $? -eq 0 ] && ok "T5 strip pack exit 0" || bad "T5 strip pack: $(tail -3 $H/t5-strip.err)"
if grep -aq "STRIP_ME_PAYLOAD_MARKER" "$H/t5/strip_app"; then bad "T5 resource payload still present in stripped packed file"; else ok "T5 resource payload absent from stripped packed file"; fi
if grep -aq "UOV1" "$H/t5/strip_app"; then bad "T5 descriptor present in strip pack"; else ok "T5 no overlay descriptor in strip pack"; fi
run_upx t5-unp -d "$H/t5/strip_app" -o "$H/t5/strip.unp"
[ $? -eq 0 ] && ok "T5 strip unpack exit 0" || bad "T5 strip unpack: $(tail -3 $H/t5-unp.err)"
assert_cmp "$FIX/resreader_fmt" "$H/t5/strip.unp" "T5 strip unpack yields ELF image without user resource"
run_upx t5-test -t "$H/t5/strip_app"
[ $? -eq 0 ] && ok "T5 upx -t on strip-packed passes" || bad "T5 test failed"

echo "================ T6 no-overlay regression (hello + plain reader) =="
mkdir -p "$H/t6"; cp "$FIX/hello" "$H/t6/hello"; chmod +x "$H/t6/hello"
run_upx t6-pack "$H/t6/hello"
[ $? -eq 0 ] && ok "T6 hello pack exit 0" || bad "T6 hello pack: $(tail -3 $H/t6-pack.err)"
chmod +x "$H/t6/hello"
out=$("$H/t6/hello"); [ "$out" = "HELLO_FROM_PACKED" ] && ok "T6 packed hello runs: $out" || bad "T6 packed hello output: $out"
run_upx t6-unp -d "$H/t6/hello" -o "$H/t6/hello.unp"
assert_cmp "$FIX/hello" "$H/t6/hello.unp" "T6 hello unpack byte-identical"
cp "$FIX/resreader_fmt" "$H/t6/reader"; chmod +x "$H/t6/reader"
run_upx t6-rpack "$H/t6/reader"
[ $? -eq 0 ] && ok "T6 plain ELF (no overlay) packs" || bad "T6 plain reader pack: $(tail -3 $H/t6-rpack.err)"
run_upx t6-runp -d "$H/t6/reader" -o "$H/t6/reader.unp"
assert_cmp "$FIX/resreader_fmt" "$H/t6/reader.unp" "T6 plain ELF unpack byte-identical"

echo "================ T7 backward compat: unpack PRISTINE-upx packed file =="
if [ -f "$TW/run1/app" ]; then
  run_upx t7-unp -d "$TW/run1/app" -o "$H/t7.unp"
  [ $? -eq 0 ] && ok "T7 new upx unpacks pristine-packed ELF (old overlay-in-stream layout)" || bad "T7 unpack of pristine file: $(tail -3 $H/t7-unp.err)"
  assert_cmp "$FIX/app_elfend" "$H/t7.unp" "T7 pristine-packed overlay file restores byte-identical"
else
  bad "T7 prerequisite $TW/run1/app missing"
fi

echo "================ T8 already-packed file is refused (UPX metadata != user resource) =="
mkdir -p "$H/t8"; cp "$H/t1/app" "$H/t8/app"
run_upx t8-repack "$H/t8/app"
[ $? -ne 0 ] && ok "T8 re-pack of copy-packed file refused" || bad "T8 re-pack unexpectedly succeeded"
grep -qiE "already ?packed|AlreadyPacked" "$H/t8-repack.err" && ok "T8 refusal reason is AlreadyPacked (trailer recognized)" || bad "T8 message: $(tail -3 $H/t8-repack.err)"

echo "================ T9 policy symmetry on unpack =="
run_upx t9-stripd -d "$H/t1/app" --overlay=strip -o "$H/t9.strip.unp"
[ $? -eq 0 ] && ok "T9 unpack --overlay=strip exits 0" || bad "T9 strip-unpack failed: $(tail -3 $H/t9-stripd.err)"
[ -f "$H/t9.strip.unp" ] && assert_cmp "$FIX/resreader_fmt" "$H/t9.strip.unp" "T9 unpack --overlay=strip yields ELF image only"
run_upx t9-skipd -d "$H/t1/app" --overlay=skip -o "$H/t9.skip.unp"
[ $? -ne 0 ] && ok "T9 unpack --overlay=skip refuses copy-packed file" || bad "T9 skip-unpack unexpectedly succeeded"
grep -q "ELF overlay -- skipped" "$H/t9-skipd.err" && ok "T9 skip-unpack message names ELF overlay" || bad "T9 skip-unpack message: $(tail -3 $H/t9-skipd.err)"
[ ! -e "$H/t9.skip.unp" ] && ok "T9 failed skip-unpack leaves no output" || bad "T9 skip-unpack left output file"

echo
echo "================ SUMMARY: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
