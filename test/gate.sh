#!/bin/sh
# The kit gate. `make check` runs it from the kit directory after the build.
set -eu
fail=0
count=0
# kit LIST FILE prints --kit when FILE is a line of LIST. A row whose text uses a
# kit name or a Nat or word literal is a kit row (orbit-lang S3); the others run
# in guest mode.
kit() {
  if [ -f "$1" ] && rg -q -x -F "$2" "$1"; then echo --kit; fi
}
for prog in examples/*.lang; do
  out=$(build/langc $(kit examples/kit.txt "${prog#examples/}") check "$prog" 2>&1) || true
  count=$((count + 1))
  if [ "$out" != "ok" ]; then
    echo "FAIL $prog: $out"
    fail=$((fail + 1))
  fi
done
echo "examples: $count checked, $fail failed"

tmp=${TMPDIR:-/tmp}/langc-gate.$$
mkdir -p "$tmp"
awk 'BEGIN { printf "def deep : Nat := " } { } END {
  for (i = 0; i < 1100; i++) printf "("; printf "1"; for (i = 0; i < 1100; i++) printf ")"; print "" }' </dev/null >"$tmp/deep.lang"

# refusals DIR LABEL: each line of DIR/expect.txt is `FILE CODE`. `langc check`
# must exit 1 and print `langc: CODE: ...` on stderr.
refusals() {
  checked=0
  while read -r file code; do
    path="$1/$file"
    [ "$file" = "deep.lang" ] && path="$tmp/deep.lang"
    status=0
    build/langc $(kit "$1/kit.txt" "$file") check "$path" 2>"$tmp/err" >/dev/null || status=$?
    first=$(head -n 1 "$tmp/err")
    checked=$((checked + 1))
    case "$status:$first" in
      "1:langc: $code: "*) ;;
      *) echo "FAIL $file: want exit 1 and $code, got exit $status: $first"; fail=$((fail + 1)) ;;
    esac
  done <"$1/expect.txt"
  echo "$2 refusals: $checked checked"
}
refusals test/parse parse
refusals test/check check

# A REFUSE_KIT row refuses a kit item in guest mode only: `langc --kit check`
# must print ok.
kit_only=0
while read -r file code; do
  [ "$code" = "REFUSE_KIT" ] || continue
  status=0
  out=$(build/langc --kit check "test/check/$file" 2>&1) || status=$?
  kit_only=$((kit_only + 1))
  if [ "$status:$out" != "0:ok" ]; then
    echo "FAIL $file: want ok under --kit, got exit $status: $out"
    fail=$((fail + 1))
  fi
done <test/check/expect.txt
echo "kit-only refusals: $kit_only checked"

# Positive guest check row (S12, Q-S12-3 (a): opaque carrier domain equalities pass in guest mode).
status=0
out=$(build/langc check test/check/foreign-eq-ok.lang 2>&1) || status=$?
if [ "$status:$out" != "0:ok" ]; then
  echo "FAIL foreign-eq-ok.lang: want ok in guest mode, got exit $status: $out"
  fail=$((fail + 1))
fi

# Positive kit check rows (S11b U2: Flag dependent elim and R1..R10 base rules).
kit_ok=0
for okfile in flag-elim-ok.lang base-rule-law-ok.lang; do
  status=0
  out=$(build/langc --kit check "test/check/$okfile" 2>&1) || status=$?
  kit_ok=$((kit_ok + 1))
  if [ "$status:$out" != "0:ok" ]; then
    echo "FAIL $okfile: want ok under --kit, got exit $status: $out"
    fail=$((fail + 1))
  fi
done
echo "kit-ok checks: $kit_ok checked"

# A refl refusal shows both normal forms.
build/langc $(kit test/check/kit.txt bad-refl.lang) check test/check/bad-refl.lang 2>"$tmp/err" >/dev/null || true
if ! rg -q -F 'the path at i1 is some 1201, but the type needs some 1200' "$tmp/err"; then
  echo "FAIL bad-refl.lang: the message does not show both normal forms"
  fail=$((fail + 1))
fi

# A REFUSE_CLOCK refusal names the Tick / Params.ticksPerSecondOf rule (Q-S12-1 (a)).
build/langc $(kit test/check/kit.txt time-block.lang) check test/check/time-block.lang 2>"$tmp/err" >/dev/null || true
if rg -q -F 'count Tick events instead and convert seconds using Params.ticksPerSecondOf' "$tmp/err"; then
  echo "clock hint: 1 checked"
else
  echo "FAIL time-block.lang: the message does not name the Tick/ticksPerSecondOf form"
  fail=$((fail + 1))
fi

# Each line of test/eval/expect.txt is `FILE NAME [ARGS] => OUTPUT`. `langc eval`
# must exit 0 and print OUTPUT.
evals=0
while IFS= read -r line; do
  want=${line#* => }
  set -- ${line%% => *}
  file=$1
  name=$2
  shift 2
  status=0
  # A FILE under test/ is a kit file: the row runs it with --kit (S3).
  path="examples/$file.lang"
  kitarg=$(kit examples/kit.txt "$file.lang")
  case "$file" in
    test/*) path="$file.lang" kitarg=--kit ;;
  esac
  got=$(build/langc $kitarg eval "$path" "$name" "$@" 2>"$tmp/err") || status=$?
  first=$(head -n 1 "$tmp/err")
  evals=$((evals + 1))
  case "$status|$got|$first" in
    "0|$want|"*) ;;
    *) echo "FAIL eval $file $name: want $want, got exit $status: $got $first"; fail=$((fail + 1)) ;;
  esac
done <test/eval/expect.txt
echo "evals: $evals checked"

# test/law: retain.lang holds the P1 laws (S7 u4f), guard.lang the A1 and E1
# laws (S7 u9b), admit.lang the S8 laws, record.lang the S9 laws, net.lang the S10 laws. `langc --kit check` must print ok.
laws=0
for law in retain guard admit record net; do
  status=0
  out=$(build/langc --kit check test/law/$law.lang 2>&1) || status=$?
  if [ "$status:$out" = "0:ok" ]; then
    laws=$((laws + 1))
  else
    echo "FAIL $law.lang: want ok under --kit, got exit $status: $out"
    fail=$((fail + 1))
  fi
done
echo "law files: $laws checked"

# S11b U3 and U4: the LIA proof emitter (`langc lia`, D1..D4). The helper
# lemmas, the statements and the 24 NAMEProof defs are in the -- S11 block of
# domain/domain.lang, which each langc run checks. For each premise in
# test/lia/premises.txt: reproduce the golden, compare the committed NAMEProof
# block with the golden, and kit-check a use of NAMEProof at its type.
lia_extract_def() {
  awk -v pat="^def $2 " '
    !on && $0 ~ pat { on = 1; print; next }
    on && ($0 == "" || $0 ~ /^(def |law def |family |axiom |-- )/) { exit }
    on { print }
  ' "$1"
}
lias=0
while IFS= read -r line; do
  case "$line" in
    ""|"#"*) continue ;;
  esac
  set -- $line
  lfile=$1
  lname=$2
  shift 2
  status=0
  build/langc lia "$lfile" "$lname" >"$tmp/lia-$lname.txt" 2>"$tmp/err" || status=$?
  if [ "$status" -ne 0 ]; then
    echo "FAIL lia $lfile $lname: want exit 0, got exit $status: $(head -n 1 "$tmp/err")"
    fail=$((fail + 1))
    continue
  fi
  if ! cmp -s "$tmp/lia-$lname.txt" "test/lia/$lname.lean.txt"; then
    echo "FAIL lia $lname: golden mismatch"
    fail=$((fail + 1))
    continue
  fi
  lia_extract_def "$lfile" "${lname}Proof" >"$tmp/lia-$lname.blk"
  if ! cmp -s "$tmp/lia-$lname.blk" "test/lia/$lname.lean.txt"; then
    echo "FAIL lia $lname: the committed ${lname}Proof block of $lfile differs from the golden"
    fail=$((fail + 1))
    continue
  fi
  lchk="$tmp/lia-$lname.lang"
  case "$lname" in
    AmpBound*) printf 'def liaUse%s : NatMulSatMerge -> %s := %sProof\n' "$lname" "$lname" "$lname" >"$lchk" ;;
    *) printf 'def liaUse%s : %s := %sProof\n' "$lname" "$lname" "$lname" >"$lchk" ;;
  esac
  status=0
  out=$(build/langc --kit check "$lchk" 2>&1) || status=$?
  if [ "$status:$out" = "0:ok" ]; then
    lias=$((lias + 1))
  else
    echo "FAIL lia $lname kit check: want ok, got exit $status: $out"
    fail=$((fail + 1))
  fi
done <test/lia/premises.txt
echo "lia: $lias reproduced"

# eval_refused STATUS CODE NAME [ARGS]: `langc --kit eval examples/entries.lang
# NAME ARGS` must exit STATUS and print `langc: CODE: NAME: ...` on stderr.
eval_refused() {
  want_status=$1
  code=$2
  shift 2
  status=0
  build/langc --kit eval examples/entries.lang "$@" 2>"$tmp/err" >/dev/null || status=$?
  case "$status:$(head -n 1 "$tmp/err")" in
    "$want_status:langc: $code: $1: "*) ;;
    *) echo "FAIL eval $*: want exit $want_status and $code, got exit $status"; fail=$((fail + 1)) ;;
  esac
}
eval_refused 2 EVAL_ARGS addPrice 1
eval_refused 2 EVAL_ARGS addPrice x 1
eval_refused 2 EVAL_ARGS addPrice 18446744073709551616 1
eval_refused 2 EVAL_ARGS pick 2 4 9
eval_refused 1 EVAL_ENTRY nope

# The target (S3). The Wasm writer is in the build: `langc build
# examples/functions.lang` must exit 0 and write a module that wasm-validate
# accepts.
builds=0
status=0
build/langc $(kit examples/kit.txt functions.lang) build examples/functions.lang -o "$tmp/functions.wasm" 2>"$tmp/err" || status=$?
builds=$((builds + 1))
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/functions.wasm" 2>>"$tmp/err"; then
  echo "FAIL build functions: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
echo "builds: $builds checked"

# The IR: each example lowers, with one func line for each line of
# `langc abi`. functions.lang must retain at least one entry.
irs=0
for f in examples/*.lang; do
  status=0
  build/langc $(kit examples/kit.txt "${f#examples/}") ir "$f" >"$tmp/ir.txt" 2>"$tmp/ir.err" || status=$?
  irs=$((irs + 1))
  funcs=$(rg -c '^func ' "$tmp/ir.txt" || echo 0)
  entries=$(build/langc $(kit examples/kit.txt "${f#examples/}") abi "$f" | rg -c '.' || echo 0)
  [ "$status" -eq 0 ] && [ "$funcs" -eq "$entries" ] || { echo "FAIL ir $f: exit $status, $funcs funcs for $entries entries: $(head -n 1 "$tmp/ir.err")"; fail=$((fail + 1)); }
  if [ "$f" = examples/functions.lang ] && [ "$funcs" -eq 0 ]; then
    echo "FAIL ir functions: no entries"
    fail=$((fail + 1))
  fi
done
echo "ir: $irs lowered"

# The IR refusals (S3): `langc --kit check` must accept each file, and
# `langc --kit ir` must exit 1 and print `langc: ` and the given text first.
# closure.lang gives a function value at run time (REFUSE_RUNTIME_CLOSURE).
# kmap.lang uses a KMap operation at run time (a refuse() arm of lower.c).
# tree.lang folds a tree that exists only at run time (REFUSE_RUNTIME_TREE).
# spine.lang walks lists that exist only at run time, so its heap use has no
# static bound (S3).
irrefusals=0
ir_refused() {
  status=0
  build/langc --kit check "test/ir/$1" > /dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $1: check exit $status"; fail=$((fail + 1)); }
  status=0
  first=$(build/langc --kit ir "test/ir/$1" 2>&1 > /dev/null) || status=$?
  case "$status:$first" in
    "1:langc: $2"*) ;;
    *) echo "FAIL $1: want exit 1 and $2, got exit $status: $first"; fail=$((fail + 1)) ;;
  esac
  irrefusals=$((irrefusals + 1))
}
ir_refused closure.lang "REFUSE_RUNTIME_CLOSURE: bad: "
ir_refused kmap.lang "REFUSE_LOWER: got: the Wasm host does not lower an elim, KMap"
ir_refused tree.lang "REFUSE_RUNTIME_TREE: tips: "
ir_refused spine.lang "REFUSE_LOWER: trapHead: heap use has no static bound"
ir_refused lazy.lang "REFUSE_LOWER: lazy: heap use has no static bound"
ir_refused hop.lang "REFUSE_LOWER: hopDepth: a recursive fold over a block of families"
ir_refused flag-elim.lang "REFUSE_LOWER: flagElimBad: the Wasm host does not lower an elim, KMap"
ir_refused memhost.lang "REFUSE_LOWER: memory: a host-form module exports memory"
echo "ir refusals: $irrefusals checked"

# The IR lowerings (S3): `langc
# --kit check` must accept each file and `langc --kit ir` must exit 0. The
# IR text of natops.lang and of block.lang (S3) must be
# test/ir/natops.ir and test/ir/block.ir (golden files: a change of the
# lowering changes the text).
irlowered=0
ir_lowered() {
  status=0
  build/langc --kit check "test/ir/$1" > /dev/null 2>&1 || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $1: check exit $status"; fail=$((fail + 1)); }
  status=0
  build/langc --kit ir "test/ir/$1" >"$tmp/$1.ir" 2>"$tmp/ir.err" || status=$?
  [ "$status" -eq 0 ] || { echo "FAIL $1: want ir exit 0, got exit $status: $(head -n 1 "$tmp/ir.err")"; fail=$((fail + 1)); }
  irlowered=$((irlowered + 1))
}
ir_lowered natops.lang
cmp -s "$tmp/natops.lang.ir" test/ir/natops.ir || { echo "FAIL natops.lang: the IR text is not test/ir/natops.ir"; fail=$((fail + 1)); }
ir_lowered block.lang
cmp -s "$tmp/block.lang.ir" test/ir/block.ir || { echo "FAIL block.lang: the IR text is not test/ir/block.ir"; fail=$((fail + 1)); }
ir_lowered wide.lang
ir_lowered elim.lang
ir_lowered hostlist.lang
ir_lowered prunewalk.lang
ir_lowered foldbound.lang
echo "ir lowerings: $irlowered lowered"

# The writer (S3): `langc --kit build
# test/ir/natops.lang` must exit 0 and write a module that wasm-validate
# accepts. In `wasm-objdump -x`, memory 0 must have 1 page (minimum =
# maximum = the pages of the largest heap bound, at least 1). The module of
# examples/functions.lang (the builds rows) has 0 heap words: its memory 0
# must also have 1 page. The Wasm runs and the differential lines run node:
# they are in the Wasm block below.

status=0
build/langc --kit build test/ir/natops.lang -o "$tmp/natops.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/natops.wasm" 2>>"$tmp/err"; then
  echo "FAIL build natops: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
# The module of test/ir/block.lang (S3): the same build
# check. The notrap row below uses it.
status=0
build/langc --kit build test/ir/block.lang -o "$tmp/block.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/block.wasm" 2>>"$tmp/err"; then
  echo "FAIL build block: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
# The module of examples/state-no-history.lang: build lowers a
# state family as a plain family. The same build check; the notrap row
# below uses it. Its differential row is in the Wasm block below.
status=0
build/langc $(kit examples/kit.txt state-no-history.lang) build examples/state-no-history.lang -o "$tmp/state-no-history.wasm" 2>"$tmp/err" || status=$?
if [ "$status" -ne 0 ] || ! wasm-validate "$tmp/state-no-history.wasm" 2>>"$tmp/err"; then
  echo "FAIL build state-no-history: want exit 0 and a valid module, got exit $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
for mod in natops functions; do
  wasm-objdump -x "$tmp/$mod.wasm" 2>/dev/null | rg -q -x -F ' - memory[0] pages: initial=1 max=1' ||
    { echo "FAIL $mod.wasm: memory 0 is not initial=1 max=1"; fail=$((fail + 1)); }
done
# build/notraptool (test/notraptool.c, S3) must accept the
# modules of natops.lang, block.lang, functions.lang and
# state-no-history.lang: exit 0 and no output. It fails a module with unreachable, memory.grow, an opcode that
# is not in src/wasmop.h, an i64.div_u or i64.rem_u with no divisor guard,
# or a memory with no maximum or a maximum that is not the minimum.
notrapmods=0
for mod in natops block functions state-no-history; do
  notrapmods=$((notrapmods + 1))
  status=0
  got=$(build/notraptool "$tmp/$mod.wasm" 2>&1) || status=$?
  [ "$status" -eq 0 ] && [ -z "$got" ] ||
    { echo "FAIL notrap $mod.wasm: want exit 0 and no output, got exit $status: $got"; fail=$((fail + 1)); }
  status=0
  got_rd=$(build/rampartd check "$tmp/$mod.wasm" 2>&1) || status=$?
  case "$status:$got_rd" in
    "0:ok "*) ;;
    *) echo "FAIL rampartd check $mod.wasm: want exit 0 and ok, got exit $status: $got_rd"; fail=$((fail + 1)) ;;
  esac
done
echo "notrap modules: $notrapmods checked"
# The bad rows (S3): each line of test/notrap/bad/expect.txt is
# `NAME MESSAGE`. wat2wasm makes $tmp/NAME.wasm from test/notrap/bad/NAME.wat.
# build/notraptool must exit 1 and print the one line
# `notraptool: $tmp/NAME.wasm: MESSAGE`. S14: build/rampartd check must also
# exit 1 on each bad module.
notrapbad=0
while read -r name msg; do
  notrapbad=$((notrapbad + 1))
  status=0
  got=$(wat2wasm "test/notrap/bad/$name.wat" -o "$tmp/$name.wasm" 2>&1 && build/notraptool "$tmp/$name.wasm" 2>&1) || status=$?
  [ "$status" -eq 1 ] && [ "$got" = "notraptool: $tmp/$name.wasm: $msg" ] ||
    { echo "FAIL notrap bad $name: want exit 1 and $msg, got exit $status: $got"; fail=$((fail + 1)); }
  status=0
  got_rd=$(build/rampartd check "$tmp/$name.wasm" 2>&1) || status=$?
  [ "$status" -eq 1 ] ||
    { echo "FAIL rampartd check bad $name: want exit 1, got exit $status: $got_rd"; fail=$((fail + 1)); }
done <test/notrap/bad/expect.txt
echo "notrap bad rows: $notrapbad checked"
# The kit evals of test/ir/spine.lang at 4. Each line is `NAME VALUE`.
spineevals=0
while read -r name want; do
  got=$(build/langc --kit eval test/ir/spine.lang "$name" 4 2>&1) || got="exit $?: $got"
  spineevals=$((spineevals + 1))
  [ "$got" = "$want" ] || { echo "FAIL spine $name 4: want $want, got $got"; fail=$((fail + 1)); }
done <<'EOF'
foldOnes 8
mapUp 20
bindUp 50
filterUp 3
trapHead 1
trapSum 3
filterTrap 7
bindTrap 1
sizeSum 20
sizeTrap 4
EOF
echo "spine evals: $spineevals checked"

# The Wasm target: each module builds and is valid. Then the differential:
# on the grid of test/grid.awk, node and `langc eval` give the same result
# for each entry. R0 (docs/PLAN.md section 2, Q-S0-22 (a)): no target
# traps, so a `trap` line on either side is a FAIL. The stderr of eval is
# not merged into stdout. A file in test/ir/ takes --kit.
wasms=0
cases=0
mismatches=0
difkit() {
  case "$1" in
    test/ir/*) echo --kit ;;
    *) kit examples/kit.txt "$(basename "$1")" ;;
  esac
}
for f in examples/*.lang test/ir/natops.lang test/ir/block.lang test/ir/proof-trap.lang test/ir/wide.lang; do
  w="$tmp/$(basename "$f" .lang).wasm"
  wasms=$((wasms + 1))
  if ! build/langc $(difkit "$f") build "$f" -o "$w" 2>"$tmp/w.err" || ! wasm-validate "$w" 2>>"$tmp/w.err" ||
    ! build/notraptool "$w" 2>>"$tmp/w.err" ||
    ! build/rampartd check "$w" >/dev/null 2>>"$tmp/w.err" ||
    ! wasm-objdump -x "$w" >/dev/null 2>>"$tmp/w.err"; then
    echo "FAIL wasm $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  build/langc $(difkit "$f") ir "$f" | awk -f test/grid.awk >"$tmp/cases.txt"
  : >"$tmp/want.txt"
  while read -r call; do
    status=0
    want=$(build/langc $(difkit "$f") eval "$f" $call 2>/dev/null) || status=$?
    [ "$status" -eq 0 ] || want="eval-exit-$status"
    echo "$want" >>"$tmp/want.txt"
  done <"$tmp/cases.txt"
  if ! node test/run-wasm.mjs "$w" - <"$tmp/cases.txt" >"$tmp/got.txt" 2>"$tmp/w.err"; then
    echo "FAIL node $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  if ! node test/run-wasm.mjs --wasmtime "$w" - <"$tmp/cases.txt" >"$tmp/got.wt.txt" 2>"$tmp/w.err"; then
    echo "FAIL wasmtime $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  if ! build/rampartd call "$w" - <"$tmp/cases.txt" >"$tmp/got.rd.txt" 2>"$tmp/w.err"; then
    echo "FAIL rampartd $f: $(head -n 1 "$tmp/w.err")"
    fail=$((fail + 1))
    continue
  fi
  cases=$((cases + $(rg -c '.' "$tmp/cases.txt" || echo 0)))
  paste -d '|' "$tmp/cases.txt" "$tmp/want.txt" "$tmp/got.txt" | awk -F '|' '$2 != $3' >"$tmp/bad.txt"
  bad=$(rg -c '.' "$tmp/bad.txt" || echo 0)
  mismatches=$((mismatches + bad))
  [ "$bad" -eq 0 ] || { echo "FAIL differential $f: $bad mismatches, first $(head -n 1 "$tmp/bad.txt")"; fail=$((fail + 1)); }
  if ! cmp -s "$tmp/got.txt" "$tmp/got.wt.txt"; then
    echo "FAIL differential wasmtime $f: node != wasmtime"
    mismatches=$((mismatches + 1))
    fail=$((fail + 1))
  fi
  if ! cmp -s "$tmp/got.txt" "$tmp/got.rd.txt"; then
    echo "FAIL differential rampartd $f: node != rampartd"
    mismatches=$((mismatches + 1))
    fail=$((fail + 1))
  fi
  traps=$(cat "$tmp/want.txt" "$tmp/got.txt" "$tmp/got.wt.txt" "$tmp/got.rd.txt" | rg -c -x -F trap || echo 0)
  [ "$traps" -eq 0 ] || { echo "FAIL trap $f: $traps trap lines (R0)"; fail=$((fail + 1)); }
done
echo "wasm: $wasms modules valid"
echo "differential: $cases cases, $mismatches mismatches"
# A Flag argument larger than 1 (langc eval refuses it with EVAL_ARGS). The
# ported no-trap writer: the entry sets a Flag argument of 2
# or more to 1 (flag_norm in src/wasm.c), so the module gives 4 and does
# not trap.
got=$(node test/run-wasm.mjs "$tmp/entries.wasm" pick 2 4 9 2>&1) || true
[ "$got" = "4" ] || { echo "FAIL wasm pick 2 4 9: want 4, got $got"; fail=$((fail + 1)); }
got_wt=$(node test/run-wasm.mjs --wasmtime "$tmp/entries.wasm" pick 2 4 9 2>&1) || true
[ "$got_wt" = "4" ] || { echo "FAIL wasmtime pick 2 4 9: want 4, got $got_wt"; fail=$((fail + 1)); }
got_rd=$(build/rampartd call "$tmp/entries.wasm" pick 2 4 9 2>&1) || true
[ "$got_rd" = "4" ] || { echo "FAIL rampartd pick 2 4 9: want 4, got $got_rd"; fail=$((fail + 1)); }

# S13 (Q-S13-1 to Q-S13-6 (a)): host-form IR unit modules and T1 single-module
# build (domain/t1.lang), static notrap/zero-import verification, determinism,
# and triple differential oracle (langc eval == node == wasmtime, law C1).
t1_ir_mods=0
for mod in elim hostlist prunewalk foldbound; do
  status=0
  build/langc --kit build "test/ir/$mod.lang" -o "$tmp/$mod.wasm" 2>"$tmp/err" || status=$?
  build/langc --kit build "test/ir/$mod.lang" -o "$tmp/$mod.rt.wasm" --runtime 2>>"$tmp/err" || status=$?
  if [ "$status" -eq 0 ] && cmp -s "$tmp/$mod.wasm" "$tmp/$mod.rt.wasm" &&
     wasm-validate "$tmp/$mod.wasm" 2>>"$tmp/err" && build/notraptool "$tmp/$mod.wasm" 2>>"$tmp/err" &&
     build/rampartd check "$tmp/$mod.wasm" >/dev/null 2>>"$tmp/err"; then
    t1_ir_mods=$((t1_ir_mods + 1))
  else
    echo "FAIL s13 ir wasm $mod: exit $status: $(head -n 1 "$tmp/err")"
    fail=$((fail + 1))
  fi
done
status=0
t1_chk=$(build/langc --kit check domain/t1.lang 2>&1) || status=$?
[ "$status:$t1_chk" = "0:ok" ] || { echo "FAIL t1 check: exit $status: $t1_chk"; fail=$((fail + 1)); }
status=0
build/langc --kit build domain/t1.lang -o "$tmp/t1.wasm" 2>"$tmp/err" || status=$?
build/langc --kit build domain/t1.lang -o "$tmp/t1.rt.wasm" --runtime 2>>"$tmp/err" || status=$?
build/langc --kit build domain/t1.lang -o "$tmp/t1.b2.wasm" 2>>"$tmp/err" || status=$?
t1_abi=$(build/langc --kit abi domain/t1.lang 2>>"$tmp/err" | wc -l | tr -d ' ')
t1_valid=0
if [ "$status" -eq 0 ] && cmp -s "$tmp/t1.wasm" "$tmp/t1.rt.wasm" && cmp -s "$tmp/t1.wasm" "$tmp/t1.b2.wasm" &&
   [ "$t1_abi" -eq 47 ] && wasm-validate "$tmp/t1.wasm" 2>>"$tmp/err" &&
   build/notraptool "$tmp/t1.wasm" 2>>"$tmp/err" &&
   build/rampartd check "$tmp/t1.wasm" >/dev/null 2>>"$tmp/err" &&
   wasm-objdump -x "$tmp/t1.wasm" 2>/dev/null | rg -q -F ' - memory[0] -> "memory"'; then
  t1_valid=1
else
  echo "FAIL t1 build/validate/notrap: exit $status abi=$t1_abi: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
t1_eval_chk=$(build/langc --kit check test/ir/t1-eval.lang 2>&1) || true
[ "$t1_eval_chk" = "ok" ] || { echo "FAIL t1-eval check: $t1_eval_chk"; fail=$((fail + 1)); }
: >"$tmp/t1.eval.raw"
for batch in t1EvalS7a t1EvalS7b t1EvalS8 t1EvalS9S10; do
  build/langc --kit eval test/ir/t1-eval.lang "$batch" >>"$tmp/t1.eval.raw" 2>>"$tmp/err" || {
    echo "FAIL t1 eval $batch: $(head -n 1 "$tmp/err")"
    fail=$((fail + 1))
  }
done
awk '{
  n = split($0, chunks, "nil")
  for (i = 1; i <= n; i++) {
    s = chunks[i]
    gsub(/[^0-9]+/, " ", s)
    gsub(/^ +| +$/, "", s)
    if (s != "") print s
  }
}' "$tmp/t1.eval.raw" >"$tmp/t1.eval"
node test/run-wasm.mjs "$tmp/t1.wasm" - <test/ir/t1-rows.txt >"$tmp/t1.node" 2>"$tmp/err" || {
  echo "FAIL t1 node: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
node test/run-wasm.mjs --wasmtime "$tmp/t1.wasm" - <test/ir/t1-rows.txt >"$tmp/t1.wt" 2>"$tmp/err" || {
  echo "FAIL t1 wasmtime: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
build/rampartd call "$tmp/t1.wasm" - <test/ir/t1-rows.txt >"$tmp/t1.rd" 2>"$tmp/err" || {
  echo "FAIL t1 rampartd: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
t1_rows=$(wc -l <test/ir/t1-rows.txt | tr -d ' ')
t1_mismatch=0
if ! cmp -s "$tmp/t1.eval" "$tmp/t1.node"; then
  echo "FAIL t1 differential eval vs node"
  t1_mismatch=$((t1_mismatch + 1))
  fail=$((fail + 1))
fi
if ! cmp -s "$tmp/t1.node" "$tmp/t1.wt"; then
  echo "FAIL t1 differential node vs wasmtime"
  t1_mismatch=$((t1_mismatch + 1))
  fail=$((fail + 1))
fi
if ! cmp -s "$tmp/t1.node" "$tmp/t1.rd"; then
  echo "FAIL t1 differential node vs rampartd"
  t1_mismatch=$((t1_mismatch + 1))
  fail=$((fail + 1))
fi
t1_traps=$(cat "$tmp/t1.node" "$tmp/t1.wt" "$tmp/t1.rd" | rg -c -x -F trap || echo 0)
[ "$t1_traps" -eq 0 ] || { echo "FAIL t1 trap: $t1_traps traps (R0)"; fail=$((fail + 1)); }
rg -v '^--' test/ir/t1-overflow.txt >"$tmp/t1.ov.in"
node test/run-wasm.mjs "$tmp/t1.wasm" - <"$tmp/t1.ov.in" >"$tmp/t1.ov.node" 2>"$tmp/err" || {
  echo "FAIL t1 overflow node: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
node test/run-wasm.mjs --wasmtime "$tmp/t1.wasm" - <"$tmp/t1.ov.in" >"$tmp/t1.ov.wt" 2>"$tmp/err" || {
  echo "FAIL t1 overflow wasmtime: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
build/rampartd call "$tmp/t1.wasm" - <"$tmp/t1.ov.in" >"$tmp/t1.ov.rd" 2>"$tmp/err" || {
  echo "FAIL t1 overflow rampartd: $(head -n 1 "$tmp/err")"; fail=$((fail + 1))
}
t1_ov=$(wc -l <"$tmp/t1.ov.in" | tr -d ' ')
t1_ov_ok=$(rg -c -x -F 1 "$tmp/t1.ov.node" || echo 0)
if [ "$t1_ov_ok" -ne "$t1_ov" ] || ! cmp -s "$tmp/t1.ov.node" "$tmp/t1.ov.wt" || ! cmp -s "$tmp/t1.ov.node" "$tmp/t1.ov.rd"; then
  echo "FAIL t1 overflow: want $t1_ov x status 1 on node, wasmtime and rampartd, got $t1_ov_ok"
  fail=$((fail + 1))
fi
echo "t1 wasm: $t1_valid module ($t1_abi entries, $t1_ir_mods ir mods), differential: $t1_rows rows (eval=node=wasmtime=rampartd, $t1_mismatch mismatches), overflow: $t1_ov checked"

# S14 (Q-S14-1 to Q-S14-5 (a)) and S15 (Q-S15-10 (a)): replay all corpus traces
# in test/traces/ against test/traces/expect.txt (exact exit code, summary line,
# stdin parity, verbose tail parity, zero traps).
rd_traces=0
while IFS='|' read -r name want_rc want_line; do
  tf="test/traces/$name.trace"
  rd_traces=$((rd_traces + 1))
  status=0
  build/rampartd replay "$tmp/t1.wasm" "$tf" >"$tmp/tr.out" 2>"$tmp/tr.err" || status=$?
  got=$(cat "$tmp/tr.out")
  if [ ! -f "$tf" ] || [ "$status" -ne "$want_rc" ] || [ "$got" != "$want_line" ] || [ -s "$tmp/tr.err" ]; then
    echo "FAIL rampartd trace $name: want rc=$want_rc '$want_line', got rc=$status '$got' $(head -n 1 "$tmp/tr.err")"
    fail=$((fail + 1))
    continue
  fi
  vstatus=0
  build/rampartd replay --verbose "$tmp/t1.wasm" "$tf" >"$tmp/tr.v" 2>"$tmp/tr.verr" || vstatus=$?
  vtail=$(tail -n 1 "$tmp/tr.v")
  if [ "$vstatus" -ne "$want_rc" ] || [ "$vtail" != "$want_line" ] || [ -s "$tmp/tr.verr" ] || rg -q "trap" "$tmp/tr.v"; then
    echo "FAIL rampartd trace verbose $name: exit $vstatus tail '$vtail'"
    fail=$((fail + 1))
  fi
  sstatus=0
  build/rampartd replay "$tmp/t1.wasm" - <"$tf" >"$tmp/tr.stdin" 2>"$tmp/tr.serr" || sstatus=$?
  if [ "$sstatus" -ne "$want_rc" ] || [ -s "$tmp/tr.serr" ] || ! cmp -s "$tmp/tr.out" "$tmp/tr.stdin"; then
    echo "FAIL rampartd trace stdin $name: exit $sstatus"
    fail=$((fail + 1))
  fi
done <test/traces/expect.txt
rd_files=0
for tf in test/traces/*.trace; do
  rd_files=$((rd_files + 1))
  stem=$(basename "$tf" .trace)
  rg -q "^$stem\|" test/traces/expect.txt || { echo "FAIL rampartd trace $stem: missing row in test/traces/expect.txt"; fail=$((fail + 1)); }
done
[ "$rd_files" -eq "$rd_traces" ] || { echo "FAIL rampartd traces: $rd_files files vs $rd_traces rows in expect.txt"; fail=$((fail + 1)); }
echo "rampartd traces: $rd_traces checked"

# S15 (Q-S15-1 to Q-S15-10 (a)): T2 JSON report goldens (RFC 8785 JCS),
# stdin parity, C2 check --json properties parity, demo D2/O1/A1/E2 check,
# and rc 2 error rows.
t2_chk_rc=0
build/langc --kit check --json domain/t1.lang >"$tmp/t1-check.json" 2>"$tmp/t2.err" || t2_chk_rc=$?
if [ "$t2_chk_rc" -ne 0 ] || [ -s "$tmp/t2.err" ] || [ ! -s "$tmp/t1-check.json" ]; then
  echo "FAIL rampartd t2 t1 check --json: exit $t2_chk_rc $(head -n 1 "$tmp/t2.err")"
  fail=$((fail + 1))
fi
t2_golden=0
t2_rows=0
while IFS='|' read -r name mode want_rc golden; do
  tf="test/traces/$name.trace"
  gf="test/t2/$golden"
  t2_rows=$((t2_rows + 1))
  status=0
  case "$mode" in
    json)
      build/rampartd replay --json "$tmp/t1.wasm" "$tf" >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
      ;;
    json-verbose)
      build/rampartd replay --json --verbose "$tmp/t1.wasm" "$tf" >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
      ;;
    json-properties)
      build/rampartd replay --json --properties "$tmp/t1-check.json" "$tmp/t1.wasm" "$tf" >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
      ;;
    *)
      echo "FAIL rampartd t2 $name: unknown mode $mode"
      fail=$((fail + 1))
      continue
      ;;
  esac
  if [ ! -f "$tf" ] || [ ! -f "$gf" ] || [ "$status" -ne "$want_rc" ] || [ -s "$tmp/t2.err" ] || ! cmp -s "$gf" "$tmp/t2.out"; then
    echo "FAIL rampartd t2 $name ($mode): want rc=$want_rc $gf, got rc=$status $(head -n 1 "$tmp/t2.err")"
    fail=$((fail + 1))
    continue
  fi
  if [ "$mode" = "json" ]; then
    sstatus=0
    build/rampartd replay --json "$tmp/t1.wasm" - <"$tf" >"$tmp/t2.stdin" 2>"$tmp/t2.serr" || sstatus=$?
    if [ "$sstatus" -ne "$want_rc" ] || [ -s "$tmp/t2.serr" ] || ! cmp -s "$tmp/t2.out" "$tmp/t2.stdin"; then
      echo "FAIL rampartd t2 stdin $name: exit $sstatus"
      fail=$((fail + 1))
      continue
    fi
  fi
  if [ "$mode" = "json-properties" ]; then
    awk '{
      p = index($0, "\"properties\":{")
      if (p == 0) exit 1
      s = substr($0, p + 13)
      if (substr(s, length(s) - 19) != ",\"schema_version\":1}") exit 1
      print substr(s, 1, length(s) - 20)
    }' "$tmp/t1-check.json" >"$tmp/t2.p1" || { echo "FAIL rampartd t2 C2 extract langc"; fail=$((fail + 1)); continue; }
    awk '{
      p = index($0, "\"properties\":{")
      q = index($0, ",\"resource_bound\":{")
      if (p == 0 || q <= p + 13) exit 1
      print substr($0, p + 13, q - (p + 13))
    }' "$tmp/t2.out" >"$tmp/t2.p2" || { echo "FAIL rampartd t2 C2 extract rampartd"; fail=$((fail + 1)); continue; }
    if [ ! -s "$tmp/t2.p1" ] || ! cmp -s "$tmp/t2.p1" "$tmp/t2.p2"; then
      echo "FAIL rampartd t2 C2 parity: properties member differs from langc check --json"
      fail=$((fail + 1))
      continue
    fi
  fi
  t2_golden=$((t2_golden + 1))
done <test/t2/expect.txt
t2_files=0
for gf in test/t2/*.json; do
  t2_files=$((t2_files + 1))
  base=$(basename "$gf")
  rg -q "\|$base$" test/t2/expect.txt || { echo "FAIL rampartd t2 $base: missing row in test/t2/expect.txt"; fail=$((fail + 1)); }
done
[ "$t2_files" -eq "$t2_rows" ] || { echo "FAIL rampartd t2: $t2_files files vs $t2_rows rows in test/t2/expect.txt"; fail=$((fail + 1)); }
for pat in '"committee_permits_granted":1' '"public_permits_denied":1' '"reserves":{"cap":64,"cur":1,"peak":1}' '"overflows":0' '"score_min_seen":"-100"' '"asserts_passed":62' '"ban_evasion_blocks":1' '"banned_total":"2"'; do
  rg -qF -- "$pat" test/t2/demo.json || { echo "FAIL rampartd t2 demo section 3.6 missing $pat"; fail=$((fail + 1)); }
done
t2_err=0
printf 'unknown_directive 1\n' >"$tmp/t2-bad.trace"
status=0
build/rampartd replay --json "$tmp/t1.wasm" "$tmp/t2-bad.trace" >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
if [ "$status" -eq 2 ] && [ ! -s "$tmp/t2.out" ] && [ -s "$tmp/t2.err" ]; then
  t2_err=$((t2_err + 1))
else
  echo "FAIL rampartd t2 error bad directive: want rc 2 empty stdout, got rc $status"
  fail=$((fail + 1))
fi
status=0
build/rampartd replay --properties "$tmp/t1-check.json" "$tmp/t1.wasm" test/traces/demo.trace >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
if [ "$status" -eq 2 ] && [ ! -s "$tmp/t2.out" ] && [ -s "$tmp/t2.err" ]; then
  t2_err=$((t2_err + 1))
else
  echo "FAIL rampartd t2 error properties without json: want rc 2 empty stdout, got rc $status"
  fail=$((fail + 1))
fi
printf '{"schema_version":2,"properties":{}}\n' >"$tmp/t2-badprops.json"
status=0
build/rampartd replay --json --properties "$tmp/t2-badprops.json" "$tmp/t1.wasm" test/traces/demo.trace >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
if [ "$status" -eq 2 ] && [ ! -s "$tmp/t2.out" ] && [ -s "$tmp/t2.err" ]; then
  t2_err=$((t2_err + 1))
else
  echo "FAIL rampartd t2 error bad properties: want rc 2 empty stdout, got rc $status"
  fail=$((fail + 1))
fi
status=0
build/rampartd replay --json --properties "$tmp/t2-missing.json" "$tmp/t1.wasm" test/traces/demo.trace >"$tmp/t2.out" 2>"$tmp/t2.err" || status=$?
if [ "$status" -eq 2 ] && [ ! -s "$tmp/t2.out" ] && [ -s "$tmp/t2.err" ]; then
  t2_err=$((t2_err + 1))
else
  echo "FAIL rampartd t2 error missing properties: want rc 2 empty stdout, got rc $status"
  fail=$((fail + 1))
fi
echo "rampartd t2: $t2_golden golden, $t2_err error"

status=0
build/langc 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc --kit 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL usage --kit: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc check "$tmp/missing.lang" 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL missing file: want exit 2, got $status"; fail=$((fail + 1)); }

# S11b U3: lia exit-1 rows (outside the fragment + D5 diagnostic) and exit-2 usage rows.
lia_outside() {
  status=0
  build/langc lia "$1" "$2" >/dev/null 2>"$tmp/err" || status=$?
  case "$status:$(head -n 1 "$tmp/err")" in
    "1:langc: lia: $2: no proof in the fragment for goal "*) ;;
    *) echo "FAIL lia outside $1 $2: want exit 1 + D5, got exit $status: $(head -n 1 "$tmp/err")"; fail=$((fail + 1)) ;;
  esac
}
lia_outside test/law/admit.lang WideLeEqRight
lia_outside test/law/admit.lang HoldLeakMono
lia_outside domain/domain.lang FrameBodyCapMono
lia_outside domain/domain.lang NatMulSatSplit
lia_outside test/law/guard.lang FoldNatLe
lia_outside test/lia/false.lang LiaFalseLe

status=0
build/langc lia >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] || { echo "FAIL lia usage: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc lia "$tmp/missing.lang" Foo >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] || { echo "FAIL lia missing file: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc lia test/lia/false.lang NoSuchDef >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] || { echo "FAIL lia unknown name: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc lia test/lia/false.lang NatLeSelf >/dev/null 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] || { echo "FAIL lia name only in prelude: want exit 2, got $status"; fail=$((fail + 1)); }

# S12 U2: refusal code catalog completeness (`src/front/codes.c` covers every
# REFUSE_ code emitted under src/) and plain `check --pins FILE` rows (Q-S12-4).
rg -o --no-filename 'REFUSE_[A-Z0-9_]+' src -g '!codes.c' | sort -u >"$tmp/codes.src"
awk -F '"' '$1 == "    " && $2 ~ /^REFUSE_/ {print $2}' src/front/codes.c | sort -u >"$tmp/codes.rows"
cmp -s "$tmp/codes.src" "$tmp/codes.rows" || { echo "FAIL codes: REFUSE_ codes in src do not match src/front/codes.c"; fail=$((fail + 1)); }
echo "refusal codes: $(($(wc -l <"$tmp/codes.rows"))) matched"

pin_check=0
status=0
out=$(build/langc check --pins pins/spans.tsv test/json/pins-ok.lang 2>&1) || status=$?
if [ "$status:$out" = "0:ok" ]; then pin_check=$((pin_check + 1)); else echo "FAIL check --pins ok: exit $status: $out"; fail=$((fail + 1)); fi
status=0
out=$(build/langc check --pins test/json/pins-changed.tsv test/json/pins-local.lang 2>&1) || status=$?
if [ "$status:$out" = "0:ok" ]; then pin_check=$((pin_check + 1)); else echo "FAIL check --pins local: exit $status: $out"; fail=$((fail + 1)); fi
for pair in "test/json/pins-changed.tsv:test/json/REFUSE_PIN.lang" "test/json/pins-absent.tsv:test/json/REFUSE_PIN.absent.lang"; do
  pfile=${pair%%:*}
  tfile=${pair#*:}
  status=0
  build/langc check --pins "$pfile" "$tfile" >"$tmp/out" 2>"$tmp/err" || status=$?
  first=$(head -n 1 "$tmp/err")
  case "$status:$first" in
    "1:langc: REFUSE_PIN: "*) pin_check=$((pin_check + 1)) ;;
    *) echo "FAIL check --pins $pfile $tfile: want exit 1 REFUSE_PIN, got $status: $first"; fail=$((fail + 1)) ;;
  esac
done
status=0
cat test/json/pins-changed.tsv pins/spans.tsv >"$tmp/pins-duplicate.tsv"
build/langc check --pins "$tmp/pins-duplicate.tsv" test/json/REFUSE_PIN.lang >"$tmp/out" 2>"$tmp/err" || status=$?
if [ "$status" -eq 2 ] && rg -q -F 'duplicate pin row AllPeers::process_penalty' "$tmp/err"; then
  pin_check=$((pin_check + 1))
else
  echo "FAIL check --pins duplicate: want exit 2 USAGE, got $status: $(head -n 1 "$tmp/err")"
  fail=$((fail + 1))
fi
echo "check --pins: $pin_check checked"

# S12 U3: `langc check --json` (Q-S0-17 (a), Q-S12-4, Q-S12-6, Q-S12-7).
check_json_row() {
  row=$1
  shift
  case $row in
    pins-ok) set -- --pins pins/spans.tsv "$@" ;;
    pins-local | REFUSE_PIN | REFUSE_PIN.kad) set -- --pins test/json/pins-changed.tsv "$@" ;;
    REFUSE_PIN.absent) set -- --pins test/json/pins-absent.tsv "$@" ;;
  esac
  set -- check --json "$@"
  case $row in
    kit | REFUSE_PARTIAL | REFUSE_BOUND.path | REFUSE_LAW.path | REFUSE_SIG | REFUSE_STATE | REFUSE_PIN.kad)
      set -- --kit "$@" ;;
  esac
  build/langc "$@"
}
jrows=0
for f in test/json/*.lang; do
  stem=$(basename "$f" .lang)
  case $stem in
    ok | kit | pins-ok | pins-local) want=0 ;;
    *) want=1 ;;
  esac
  status=0
  check_json_row "$stem" "$f" >"$tmp/json.out" 2>"$tmp/json.err" || status=$?
  if [ "$status" -eq "$want" ] && [ ! -s "$tmp/json.err" ] && cmp -s "${f%.lang}.json" "$tmp/json.out"; then
    jrows=$((jrows + 1))
  else
    echo "FAIL json $f: want exit $want and ${f%.lang}.json, got exit $status: $(head -c 120 "$tmp/json.out") $(head -n 1 "$tmp/json.err")"
    fail=$((fail + 1))
  fi
done
sec7=0
for code in REFUSE_PARTIAL REFUSE_DATA REFUSE_BASE REFUSE_FOREIGN REFUSE_PIN REFUSE_CLOCK REFUSE_FLOAT REFUSE_BOUND REFUSE_LAW REFUSE_FORGE; do
  if [ -f "test/json/$code.lang" ] && [ -f "test/json/$code.json" ]; then
    sec7=$((sec7 + 1))
  else
    echo "FAIL json: missing row for section 7 code $code"
    fail=$((fail + 1))
  fi
done
jfixes=0
for x in test/json/*.fix; do
  stem=$(basename "$x" .fix)
  code=${stem%%.*}
  if ! build/fronttool fix "test/json/$stem.lang" "$x" >"$tmp/fixed.lang" 2>"$tmp/json.err"; then
    echo "FAIL json fix $x: fronttool fix failed: $(head -n 1 "$tmp/json.err")"
    fail=$((fail + 1))
    continue
  fi
  status=0
  check_json_row "$stem" "$tmp/fixed.lang" >"$tmp/fixed.json" 2>"$tmp/json.err" || status=$?
  if [ ! -s "$tmp/json.err" ] && [ "$status" -le 1 ] && ! rg -qF "\"code\":\"$code\"" "$tmp/fixed.json"; then
    jfixes=$((jfixes + 1))
  else
    echo "FAIL json fix $x: did not clear $code (exit $status): $(head -c 120 "$tmp/fixed.json")"
    fail=$((fail + 1))
  fi
done
status=0
build/langc check test/json/ok.lang --json >"$tmp/out" 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] && [ ! -s "$tmp/out" ] || { echo "FAIL json usage trailing --json: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc check --json "$tmp/missing.lang" >"$tmp/out" 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] && [ ! -s "$tmp/out" ] || { echo "FAIL json missing file: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc check --json --pins "$tmp/missing.tsv" test/json/ok.lang >"$tmp/out" 2>"$tmp/err" || status=$?
[ "$status" -eq 2 ] && [ ! -s "$tmp/out" ] || { echo "FAIL json missing pins: want exit 2, got $status"; fail=$((fail + 1)); }
echo "json rows: $jrows checked (section 7: $sec7 of 10, fixes: $jfixes)"

# S12 U4: `langc fmt` (Q-S12-8 (a)). Verify idempotence, `--check`, and scoped
# AST round-trip across all accepted repo .lang files without rewriting them in
# place (preserves the 24 lia_extract_def goldens in domain/domain.lang).
same_dump() {
  build/fronttool dump "$1" >"$tmp/d1.txt" 2>&1 && build/fronttool dump "$2" >"$tmp/d2.txt" 2>&1 &&
    cmp -s "$tmp/d1.txt" "$tmp/d2.txt"
}
differ_dump() {
  build/fronttool dump "$1" >"$tmp/d1.txt" 2>&1 && build/fronttool dump "$2" >"$tmp/d2.txt" 2>&1 &&
    ! cmp -s "$tmp/d1.txt" "$tmp/d2.txt"
}
fmt_idemp=0
fmt_trips=0
fmt_refused=0
for f in domain/*.lang examples/*.lang test/*/*.lang; do
  status=0
  build/langc fmt "$f" >"$tmp/fmt1.lang" 2>"$tmp/fmt.err" || status=$?
  listed=0
  rg -qxF -- "$f" test/fmt/refused.txt && listed=1
  if [ "$status" -ne 0 ]; then
    fmt_refused=$((fmt_refused + 1))
    [ "$listed" -eq 1 ] || { echo "FAIL fmt $f: refused exit $status: $(head -n 1 "$tmp/fmt.err")"; fail=$((fail + 1)); }
    continue
  fi
  [ "$listed" -eq 0 ] || { echo "FAIL fmt $f: accepted, but test/fmt/refused.txt lists it"; fail=$((fail + 1)); }
  status=0
  build/langc fmt "$tmp/fmt1.lang" >"$tmp/fmt2.lang" 2>"$tmp/fmt.err" || status=$?
  chk_status=0
  build/langc fmt "$tmp/fmt1.lang" --check >"$tmp/chk.out" 2>"$tmp/chk.err" || chk_status=$?
  if [ "$status" -eq 0 ] && cmp -s "$tmp/fmt1.lang" "$tmp/fmt2.lang" && [ "$chk_status" -eq 0 ] && [ ! -s "$tmp/chk.out" ] && [ ! -s "$tmp/chk.err" ]; then
    fmt_idemp=$((fmt_idemp + 1))
  else
    echo "FAIL fmt idempotence $f: status $status, --check $chk_status"
    fail=$((fail + 1))
  fi
  if same_dump "$f" "$tmp/fmt1.lang"; then
    fmt_trips=$((fmt_trips + 1))
  else
    echo "FAIL fmt round trip $f: AST dump changed after fmt"
    fail=$((fail + 1))
  fi
done
want_ref=$(($(wc -l <test/fmt/refused.txt)))
[ "$fmt_refused" -eq "$want_ref" ] || { echo "FAIL fmt: $fmt_refused refused, test/fmt/refused.txt lists $want_ref"; fail=$((fail + 1)); }
fmt_checked=0
for f in examples/*.lang test/law/retain.lang; do
  build/langc fmt "$f" >"$tmp/fmtchk.lang" 2>"$tmp/fmt.err"
  karg=""
  case $f in
    examples/*) karg=$(kit examples/kit.txt "${f#examples/}") ;;
    test/law/*) karg=--kit ;;
  esac
  out=$(build/langc $karg check "$tmp/fmtchk.lang" 2>&1) || true
  if [ "$out" = "ok" ]; then
    fmt_checked=$((fmt_checked + 1))
  else
    echo "FAIL fmt check round trip $f: $out"
    fail=$((fail + 1))
  fi
done
fmt_rows=0
fmt_checks=0
for f in test/fmt/*.lang; do
  case $f in test/fmt/piname.lang) continue ;; esac
  c=${f%.lang}.canon
  status=0
  build/langc fmt "$f" >"$tmp/fmt.out" 2>"$tmp/fmt.err" || status=$?
  if [ "$status" -eq 0 ] && cmp -s "$c" "$tmp/fmt.out"; then
    fmt_rows=$((fmt_rows + 1))
  else
    echo "FAIL fmt row $f: output differs from $c, exit $status"
    fail=$((fail + 1))
  fi
  status=0
  build/langc fmt "$c" --check >"$tmp/fmt.out" 2>"$tmp/fmt.err" || status=$?
  if [ "$status" -eq 0 ] && [ ! -s "$tmp/fmt.out" ] && [ ! -s "$tmp/fmt.err" ]; then
    fmt_checks=$((fmt_checks + 1))
  else
    echo "FAIL fmt --check $c: want exit 0 empty, got $status"
    fail=$((fail + 1))
  fi
done
printf 'test/fmt/check.lang:3: not canonical\n' >"$tmp/want.err"
status=0
build/langc fmt test/fmt/check.lang --check >"$tmp/fmt.out" 2>"$tmp/fmt.err" || status=$?
if [ "$status" -eq 1 ] && [ ! -s "$tmp/fmt.out" ] && cmp -s "$tmp/want.err" "$tmp/fmt.err"; then
  fmt_checks=$((fmt_checks + 1))
else
  echo "FAIL fmt --check test/fmt/check.lang: want exit 1 line 3, got $status: $(head -n 1 "$tmp/fmt.err")"
  fail=$((fail + 1))
fi
if differ_dump test/fmt/lambda.canon test/fmt/piname.lang; then
  fmt_rows=$((fmt_rows + 1))
else
  echo "FAIL fmt witness: piname.lang dump matched lambda.canon"
  fail=$((fail + 1))
fi
if rg -qF '(x y : x)' test/fmt/capture.canon; then
  fmt_rows=$((fmt_rows + 1))
else
  echo "FAIL fmt witness: capture.canon did not keep (x y : x)"
  fail=$((fail + 1))
fi
status=0
build/langc fmt 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL fmt usage: want exit 2, got $status"; fail=$((fail + 1)); }
status=0
build/langc fmt test/fmt/check.lang --bad 2>/dev/null || status=$?
[ "$status" -eq 2 ] || { echo "FAIL fmt bad flag: want exit 2, got $status"; fail=$((fail + 1)); }
echo "fmt idempotent: $fmt_idemp passed, round trip: $fmt_trips passed, check round trip: $fmt_checked passed, refused: $fmt_refused checked"
echo "fmt rows: $fmt_rows passed, fmt --check: $fmt_checks passed"

# S16 U3a: the MCP server rows and the catalog rows (Q-S16-1 to Q-S16-6 (a),
# docs/MCP.md). build/mcptool runs each test/mcp/NAME.in on `langc mcp`
# (`langc --kit mcp` for a kit- row) with RAMPART_TN removed, and compares
# the stdout with NAME.out. The skill rows follow below.
mkdir -p "$tmp/mcp"
status=0
out=$(build/mcptool test/mcp/*.in 2>&1) || status=$?
echo "$out"
[ "$status:$out" = "0:mcp rows: 12 passed" ] || { echo "FAIL mcp rows: exit $status"; fail=$((fail + 1)); }
status=0
out=$(build/mcptool --unit 2>&1) || status=$?
echo "$out"
[ "$status:$out" = "0:mcp unit: 3 passed" ] || { echo "FAIL mcp unit: exit $status"; fail=$((fail + 1)); }

# Three bad inputs: a changed .out, a missing .out and no rows. Each must
# give exit 1 and its FAIL: line.
mcp_neg=0
cp test/mcp/lifecycle.in "$tmp/mcp/changed.in"
tr S T <test/mcp/lifecycle.out >"$tmp/mcp/changed.out"
cp test/mcp/lifecycle.in "$tmp/mcp/missing.in"
status=0
out=$(build/mcptool "$tmp/mcp/changed.in" 2>&1) || status=$?
case "$status:$out" in
  "1:FAIL: mcp "*"the stdout is not the .out file"*) mcp_neg=$((mcp_neg + 1)) ;;
  *) echo "FAIL mcp changed .out: exit $status: $out" ;;
esac
status=0
out=$(build/mcptool "$tmp/mcp/missing.in" 2>&1) || status=$?
case "$status:$out" in
  "1:FAIL: mcp "*"cannot read the .out file"*) mcp_neg=$((mcp_neg + 1)) ;;
  *) echo "FAIL mcp missing .out: exit $status: $out" ;;
esac
status=0
out=$(build/mcptool 2>&1) || status=$?
case "$status:$out" in
  "1:FAIL: mcp: no rows"*) mcp_neg=$((mcp_neg + 1)) ;;
  *) echo "FAIL mcp no rows: exit $status: $out" ;;
esac
[ "$mcp_neg" -eq 3 ] || fail=$((fail + 1))
echo "mcp negatives: $mcp_neg of 3"

mcp_tools=0
for t in check fmt explain list-base show-law show-span drift; do
  if rg -q -F "\"method\":\"tools/call\",\"params\":{\"name\":\"$t\"" test/mcp/*.in; then mcp_tools=$((mcp_tools + 1)); else echo "FAIL mcp tools: no row calls $t"; fail=$((fail + 1)); fi
done
echo "mcp tools: $mcp_tools of 7"

# A line of 1048577 bytes (1 byte above MCP_LINE_MAX_BYTES) gives -32700
# with id null, and the server answers the ping on the next line.
mcp_long=0
status=0
{ head -c 1048577 /dev/zero | tr '\0' x; printf '\n%s\n' '{"jsonrpc":"2.0","id":99,"method":"ping"}'; } | build/langc mcp >"$tmp/mcp/long.out" 2>"$tmp/mcp/long.err" || status=$?
printf '%s\n%s\n' '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}' '{"jsonrpc":"2.0","id":99,"result":{}}' >"$tmp/mcp/long.want"
if [ "$status" -eq 0 ] && cmp -s "$tmp/mcp/long.out" "$tmp/mcp/long.want" && [ ! -s "$tmp/mcp/long.err" ]; then mcp_long=1; else echo "FAIL mcp long line: exit $status"; fail=$((fail + 1)); fi
echo "mcp long line: $mcp_long of 1"

# `langc explain` gives one line for each REFUSE_ code of src (the list of
# the S12 U2 catalog check above), and exit 1 for an unknown code.
explain_ok=0
while read -r code; do
  status=0
  out=$(build/langc explain "$code" 2>/dev/null) || status=$?
  lines=$(($(printf '%s\n' "$out" | wc -l)))
  case "$status:$lines:$out" in
    "0:1:$code: "*) explain_ok=$((explain_ok + 1)) ;;
    *) echo "FAIL explain $code: exit $status, $lines lines"; fail=$((fail + 1)) ;;
  esac
done <"$tmp/codes.src"
status=0
build/langc explain NO_SUCH_CODE >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || { echo "FAIL explain unknown: want exit 1, got $status"; fail=$((fail + 1)); }
[ "$explain_ok" -eq 22 ] || { echo "FAIL explain codes: $explain_ok of 22"; fail=$((fail + 1)); }
echo "explain codes: $explain_ok of 22"

# Each row of pins/spans.tsv is row N of `langc base` with the same name
# and place, and `langc span` gives that row by name and by number with
# the SHA-256 of the pin file. An unknown span gives exit 1.
base_ok=0
tab=$(printf '\t')
build/langc base >"$tmp/mcp/base.out" 2>/dev/null || { echo "FAIL base: langc base did not exit 0"; fail=$((fail + 1)); }
awk -F '\t' '$1 !~ /^#/ {print $1 "\t" $2 ":" $3 "-" $4 "\t" $5}' pins/spans.tsv >"$tmp/mcp/spans.want"
row=0
while IFS=$tab read -r name loc sha; do
  row=$((row + 1))
  by_name=$(build/langc span "$name" 2>/dev/null | awk -F '\t' '{print $1 "\t" $3 "\t" $5}')
  by_index=$(build/langc span "$row" 2>/dev/null | awk -F '\t' '{print $1 "\t" $3 "\t" $5}')
  base_row=$(awk -F '\t' -v r="$row" '$1 == r {print $2 "\t" $4}' "$tmp/mcp/base.out")
  want="$name$tab$loc$tab$sha"
  if [ "$by_name" = "$want" ] && [ "$by_index" = "$want" ] && [ "$base_row" = "$name$tab$loc" ]; then base_ok=$((base_ok + 1)); else echo "FAIL base span $row: $name"; fail=$((fail + 1)); fi
done <"$tmp/mcp/spans.want"
status=0
build/langc span no-such-span >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || { echo "FAIL span unknown: want exit 1, got $status"; fail=$((fail + 1)); }
[ "$base_ok" -eq 54 ] && [ "$(($(wc -l <"$tmp/mcp/base.out")))" -eq 54 ] || { echo "FAIL base spans: $base_ok of 54"; fail=$((fail + 1)); }
echo "base spans: $base_ok of 54"

# `langc law` gives one line for each of the 17 laws, in 4 buckets
# (DISCHARGED, ASSUMED, AT TARGET, EXTERNAL). An unknown id gives exit 1.
law_ok=0
: >"$tmp/mcp/buckets"
for id in O1 D1 D2 D3 P1 A1 A2 E1 E2 E3 S1 H1 C1 C2 X1 X2 X3; do
  status=0
  out=$(build/langc law "$id" 2>/dev/null) || status=$?
  lines=$(($(printf '%s\n' "$out" | wc -l)))
  case "$status:$lines:$out" in
    "0:1:$id ["*"] "*) law_ok=$((law_ok + 1)); printf '%s\n' "$out" | awk -F '[][]' '{print $2}' >>"$tmp/mcp/buckets" ;;
    *) echo "FAIL law $id: exit $status, $lines lines"; fail=$((fail + 1)) ;;
  esac
done
status=0
build/langc law ZZ >/dev/null 2>&1 || status=$?
[ "$status" -eq 1 ] || { echo "FAIL law unknown: want exit 1, got $status"; fail=$((fail + 1)); }
buckets=$(($(sort -u "$tmp/mcp/buckets" | wc -l)))
[ "$law_ok" -eq 17 ] && [ "$buckets" -eq 4 ] || { echo "FAIL laws: $law_ok of 17 in $buckets buckets"; fail=$((fail + 1)); }
echo "laws: $law_ok of 17"

# S16 U3b: the skill kit rows (Q-S16-6 (a), skills/rampart-lang/SKILL.md).
# Each examples/skill/*.lang passes check (with --kit for rows in kit.txt)
# and fmt --check; build/skilltool checks the 5 quoted programs and all 22
# command rows; the 3 negative fixtures in test/skill/ each give exit 1.
skill_checked=0
for prog in examples/skill/*.lang; do
  out=$(build/langc $(kit examples/skill/kit.txt "${prog#examples/skill/}") check "$prog" 2>&1) || true
  status=0
  build/langc fmt "$prog" --check >"$tmp/skill.fmt" 2>&1 || status=$?
  if [ "$out" = "ok" ] && [ "$status" -eq 0 ] && [ ! -s "$tmp/skill.fmt" ]; then
    skill_checked=$((skill_checked + 1))
  else
    echo "FAIL skill check $prog: $out; fmt --check exit $status"
    fail=$((fail + 1))
  fi
done
[ "$skill_checked" -eq 5 ] || { echo "FAIL skill checks: $skill_checked of 5"; fail=$((fail + 1)); }
echo "skill checks: $skill_checked of 5"
status=0
build/skilltool || status=$?
[ "$status" -eq 0 ] || { echo "FAIL skill: build/skilltool exit $status"; fail=$((fail + 1)); }
skill_negative() {
  status=0
  build/skilltool "test/skill/$1.md" 1 >"$tmp/skill.out" 2>&1 || status=$?
  if [ "$status" -eq 1 ] && rg -q -x -F -- "$2" "$tmp/skill.out"; then
    skill_neg=$((skill_neg + 1))
  else
    echo "FAIL skill negative $1: exit $status"
    fail=$((fail + 1))
  fi
}
skill_neg=0
skill_negative changed-quote "FAIL: skill: G1: the program block is not examples/skill/g1-policy.lang"
skill_negative no-text "FAIL: skill: G1: the row at line 32 has no command, text block or exit sentence"
skill_negative bad-exit "FAIL: skill: G1: \`build/langc check examples/skill/g1-policy.lang\` exits 0, the sentence gives '1.'"
echo "skill negatives: $skill_neg of 3"

# S17 U3: the HTTP server and the x402 flow (Q-S17-1 to Q-S17-6 (a),
# docs/SERVE.md). build/servetool runs its unit checks in the test process,
# then build/langc serve with the loopback facilitator build/x402stub: the
# startup, route, HTTP, x402 and count log rows. Each of the 3 negative
# controls must give exit 1 with its FAIL line.
status=0
build/servetool --unit >"$tmp/serve-unit.out" 2>&1 || status=$?
cat "$tmp/serve-unit.out"
if [ "$status" -ne 0 ] || ! rg -q -x -F -- "serve unit: 6 passed" "$tmp/serve-unit.out"; then
  echo "FAIL serve unit: exit $status"
  fail=$((fail + 1))
fi
status=0
build/servetool --integration --count-log "$tmp/serve-count.tsv" >"$tmp/serve-int.out" 2>&1 || status=$?
cat "$tmp/serve-int.out"
[ "$status" -eq 0 ] || { echo "FAIL serve integration: exit $status"; fail=$((fail + 1)); }
for row in "serve startup: 5 of 5" "serve routes: 7 of 7" "serve http: 6 passed" "serve x402: 14 passed" \
  "serve count log: 1 of 1"; do
  rg -q -x -F -- "$row" "$tmp/serve-int.out" || { echo "FAIL serve row: no line '$row'"; fail=$((fail + 1)); }
done
serve_neg=0
for kind in bad-402 bad-replay bad-path; do
  status=0
  build/servetool --negative "$kind" >"$tmp/serve-neg.out" 2>&1 || status=$?
  if [ "$status" -eq 1 ] && rg -q -F -- "FAIL: serve negative $kind: " "$tmp/serve-neg.out"; then
    serve_neg=$((serve_neg + 1))
  else
    echo "FAIL serve negative $kind: exit $status"
    fail=$((fail + 1))
  fi
done
echo "serve negatives: $serve_neg of 3"

# S19 U3: the public test-network row (Q-S19-1 to Q-S19-6 (a),
# docs/SERVE.md). The gate stays offline: build/servetool --testnet-selftest
# runs the testnet checks with the loopback facilitator build/x402stub. The
# live row is `make check-testnet`. With no input the live mode must give
# exit 1 and write no count log.
status=0
build/servetool --testnet-selftest --count-log "$tmp/testnet-count.tsv" >"$tmp/testnet-self.out" 2>&1 || status=$?
cat "$tmp/testnet-self.out"
[ "$status" -eq 0 ] || { echo "FAIL serve testnet selftest: exit $status"; fail=$((fail + 1)); }
for row in "serve testnet selftest: 4 of 4" "serve testnet stub stats: 1 of 1" "serve testnet count log: 1 of 1" \
  "serve testnet stop rule: 1 of 1" "serve testnet guards: 35 of 35" "serve testnet redaction: 1 of 1"; do
  rg -q -x -F -- "$row" "$tmp/testnet-self.out" || { echo "FAIL serve testnet row: no line '$row'"; fail=$((fail + 1)); }
done
if rg -q -F -- "0x" "$tmp/testnet-self.out"; then
  echo "FAIL serve testnet redaction: 0x in the output"
  fail=$((fail + 1))
fi
status=0
(unset RAMPART_PAY_TO RAMPART_FACILITATOR_URL RAMPART_X402_PAYMENT
  build/servetool --testnet --count-log "$tmp/testnet-live.tsv") >"$tmp/testnet-absent.out" 2>&1 || status=$?
if [ "$status" -eq 1 ] && rg -q -x -F -- "FAIL: serve testnet: RAMPART_PAY_TO is necessary" "$tmp/testnet-absent.out" \
  && rg -q -x -F -- "serve testnet: 0 of 4" "$tmp/testnet-absent.out" && [ ! -e "$tmp/testnet-live.tsv" ]; then
  echo "serve testnet absent input: 1 of 1"
else
  echo "FAIL serve testnet absent input: exit $status"
  fail=$((fail + 1))
fi
testnet_neg=0
for kind in testnet-mainnet testnet-overcap testnet-replay testnet-leak; do
  status=0
  build/servetool --negative "$kind" >"$tmp/serve-neg.out" 2>&1 || status=$?
  if [ "$status" -eq 1 ] && rg -q -F -- "FAIL: serve negative $kind: " "$tmp/serve-neg.out"; then
    testnet_neg=$((testnet_neg + 1))
  else
    echo "FAIL serve negative $kind: exit $status"
    fail=$((fail + 1))
  fi
done
echo "serve testnet negatives: $testnet_neg of 4"

# S18 U3: the metadata files and the offline verifier (Q-S18-1 to Q-S18-6 (a),
# server.json, openapi.yaml, llms.txt, funding.json, .github/FUNDING.yml).
# build/metatool runs its 6 unit checks, then verifies all 5 files and prints
# 4 result rows. Each of the 5 negative controls must give exit 1 with its
# FAIL line on stderr and empty stdout.
status=0
build/metatool --unit >"$tmp/meta-unit.out" 2>"$tmp/meta-unit.err" || status=$?
cat "$tmp/meta-unit.out" "$tmp/meta-unit.err"
printf '%s\n' "meta unit: 6 passed" >"$tmp/meta-unit.want"
if [ "$status" -ne 0 ] || [ -s "$tmp/meta-unit.err" ] || ! cmp -s "$tmp/meta-unit.out" "$tmp/meta-unit.want"; then
  echo "FAIL meta unit: exit $status"
  fail=$((fail + 1))
fi
status=0
build/metatool --check >"$tmp/meta-check.out" 2>"$tmp/meta-check.err" || status=$?
cat "$tmp/meta-check.out" "$tmp/meta-check.err"
printf '%s\n' "meta server: 1 of 1" "meta openapi: 9 of 9" "meta llms: 1 of 1" \
  "meta funding: 1 of 1" >"$tmp/meta-check.want"
if [ "$status" -ne 0 ] || [ -s "$tmp/meta-check.err" ] || ! cmp -s "$tmp/meta-check.out" "$tmp/meta-check.want"; then
  echo "FAIL meta check: exit $status"
  fail=$((fail + 1))
fi
meta_neg=0
for kind in bad-server bad-openapi-price bad-llms-link bad-funding-channel bad-oi5-address; do
  status=0
  build/metatool --negative "$kind" >"$tmp/meta-neg.out" 2>"$tmp/meta-neg.err" || status=$?
  if [ "$status" -eq 1 ] && [ ! -s "$tmp/meta-neg.out" ] && rg -q -F -- "FAIL: meta negative $kind: " "$tmp/meta-neg.err"; then
    meta_neg=$((meta_neg + 1))
  else
    echo "FAIL meta negative $kind: exit $status"
    fail=$((fail + 1))
  fi
done
echo "meta negatives: $meta_neg of 5"

# The R2 minimality table (S21, Q-S21-5 (a) to Q-S21-7 (a), Q-S21-9 (a) to
# Q-S21-11 (a)): build/mintool checks each of the 54 rows of
# docs/R2-MINIMALITY.md against rules (i) to (iv). Row 31 is waived (OI-39).
status=0
build/mintool --check docs/R2-MINIMALITY.md >"$tmp/min-check.out" 2>"$tmp/min-check.err" || status=$?
cat "$tmp/min-check.out" "$tmp/min-check.err"
printf '%s\n' "r2 minimality: 53 of 54 (1 waived: OI-39)" >"$tmp/min-check.want"
if [ "$status" -ne 0 ] || [ -s "$tmp/min-check.err" ] || ! cmp -s "$tmp/min-check.out" "$tmp/min-check.want"; then
  echo "FAIL r2 minimality: exit $status"
  fail=$((fail + 1))
fi

# The span pins (S5, Q-S0-16 (a), Q-S5-2 (a)). RAMPART_TN unset or empty:
# `pins: SKIPPED (no RAMPART_TN)`. Set: each row of pins/spans.tsv is
# hashed at the pin; a CHANGED row or a checkout with no pin object fails.
status=0
pins_out=$(build/langc pins gate 2>&1) || status=$?
echo "$pins_out"
[ "$status" -eq 0 ] || fail=$((fail + 1))
rm -rf "$tmp"

if rg -n '\x{2013}|\x{2014}' . >/dev/null; then
  echo "FAIL: an em-dash or en-dash is in the kit"
  fail=$((fail + 1))
fi
echo "gate: $fail failures"
[ "$fail" -eq 0 ]
