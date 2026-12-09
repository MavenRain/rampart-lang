#!/bin/sh
# Regression checks for the staged compiler review.
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lang-review.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

cat >"$tmp/capture.lang" <<'EOF'
def keep : Nat -> Nat -> Nat := fun x y => x
def value : Unit -> Nat -> Nat -> Nat := fun u y => keep y
EOF
normal=$(build/langc --kit eval "$tmp/capture.lang" value)
printf 'def value : Unit -> Nat -> Nat -> Nat := %s\ndef answer : Nat := value unit 4 9\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 4

# Reducing a closure can expose a constructor with the binder's old name.
cat >"$tmp/constructor.lang" <<'EOF'
def constant : Unit -> Flag := fun u => flagYes
def value : Unit -> Flag := fun flagYes => constant flagYes
EOF
normal=$(build/langc --kit eval "$tmp/constructor.lang" value)
printf 'def value : Unit -> Flag := %s\ndef answer : Nat := flagIf (value unit) 1 2\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 1

# A generated eta binder must also print as a source identifier.
printf 'def value : Unit -> Nat -> Nat -> Option Nat := fun u => natAdd\n' >"$tmp/eta.lang"
normal=$(build/langc --kit eval "$tmp/eta.lang" value)
printf 'def value : Unit -> Nat -> Nat -> Option Nat := %s\ndef answer : Option Nat := value unit 4 9\n' "$normal" >"$tmp/roundtrip.lang"
test "$(build/langc --kit eval "$tmp/roundtrip.lang" answer)" = 13

# More than 64 live binders used to read past the printer's name table.
awk 'BEGIN {
  printf "def value : "; for (i = 0; i < 70; i++) printf "Unit -> ";
  printf "Unit := fun "; for (i = 0; i < 70; i++) printf "u%d ", i;
  print "=> u69"
}' >"$tmp/binders.lang"
awk 'BEGIN {
  for (i = 0; i < 70; i++) printf "fun u%d => ", i;
  print "u69"
}' >"$tmp/want"
build/langc --kit eval "$tmp/binders.lang" value >"$tmp/got"
cmp "$tmp/want" "$tmp/got"

# bind preserves a Sum error and can change the success type.
cat >"$tmp/sum.lang" <<'EOF'
def input : Sum Nat Nat := inl 7
def output : Sum Nat Flag := bind input (fun x => inr flagYes)
def right : Sum Nat Nat := inr 7
def mapped : Sum Nat Flag := bind right (fun x => inr flagYes)
EOF
test "$(build/langc --kit eval "$tmp/sum.lang" output)" = 'inl 7'
test "$(build/langc --kit eval "$tmp/sum.lang" mapped)" = 'inr flagYes'
# A truncated normal form must not be reported as successful evaluation.
printf 'def value : List Nat := fold (fun xs => cons 0 xs) nil 10000\n' >"$tmp/large.lang"
status=0
build/langc --kit eval "$tmp/large.lang" value >"$tmp/got" 2>"$tmp/err" || status=$?
test "$status" = 1
test ! -s "$tmp/got"
case "$(cat "$tmp/err")" in
  'langc: EVAL_PRINT:'*) ;;
  *) exit 1 ;;
esac
# The sample domain is gone (S2, R21): its names are free for a program.
printf 'def red : Nat := 1\ndef Color : Nat := 2\ndef lineTotal : Option Nat := natAdd red Color\n' >"$tmp/free.lang"
test "$(build/langc --kit eval "$tmp/free.lang" lineTotal)" = 3

# S11b U2: Flag dependent elim neutral roundtrip.
cat >"$tmp/flag-elim.lang" <<'EOF'
def value : Unit -> Flag -> Nat := fun (u : Unit) (f : Flag) => elim (fun (g : Flag) => Nat) 11 22 f
EOF
normal=$(build/langc --kit eval "$tmp/flag-elim.lang" value)
printf 'def value : Unit -> Flag -> Nat := %s\ndef y : Nat := value unit flagYes\ndef n : Nat := value unit flagNo\n' "$normal" >"$tmp/flag-roundtrip.lang"
test "$(build/langc --kit eval "$tmp/flag-roundtrip.lang" y)" = 11
test "$(build/langc --kit eval "$tmp/flag-roundtrip.lang" n)" = 22

# S11b U2 review row: R1..R10 base rules against src/front/eval.c semantics cites
# (nat_add, nat_sub, nat_divmod, nonzero_of, nat_test, reduce_flag_if).
rg -q -F 'return x + y < x ? constant(m, OP_NONE)' src/front/eval.c
rg -q -F 'return val_nat(m, x < y ? 0 : x - y);' src/front/eval.c
rg -q -F 'return val_nat(m, op == OP_NAT_DIV ? x / y : x % y);' src/front/eval.c
rg -q -F 'return flag(m, op == OP_NAT_EQ ? x == y : x <= y);' src/front/eval.c
rg -q -F 'if (val_is(a[0], OP_FLAG_YES))' src/front/eval.c
test "$(build/langc --kit check test/check/flag-elim-ok.lang)" = ok
test "$(build/langc --kit check test/check/base-rule-law-ok.lang)" = ok

# Emitted proofs keep kernel and prelude references free under local binders.
cp test/lia/scope.lang "$tmp/lia-scope.lang"
for name in LiaScopedRule LiaScopedHelper LiaScopedAlias; do
  build/langc lia test/lia/scope.lang "$name" >>"$tmp/lia-scope.lang"
done
test "$(build/langc --kit check "$tmp/lia-scope.lang")" = ok

# S20: exercise the check-baseline output recipes without Python, Rust, or the
# network. A producer that exits non-zero or prints wrong bytes must fail.
token_root="$tmp/tokens"
mkdir -p "$token_root/build/tokens" "$token_root/bin" \
  "$token_root/test/baseline/rust/target/debug"
MAKEFLAGS='' make -n check-baseline TOKEN_PROGRAMS=g1-policy \
  'TOKEN_EVALS=g1-policy:validatorApplies g1-policy:bootstrapApplies' >"$tmp/token-make"
awk '/^for row in / || /^for g in /' "$tmp/token-make" >"$tmp/token-recipes"
test "$(wc -l <"$tmp/token-recipes")" -eq 2
cat >"$token_root/bin/producer" <<'EOF'
#!/bin/sh
case "$0" in
  */langc)
    case "$*" in
      *validatorApplies) printf 'inr unit\n'; exit "${TOKEN_LANGC_EXIT:-0}" ;;
      *bootstrapApplies) printf 'inl unit\n'; exit 0 ;;
      *) exit 2 ;;
    esac
    ;;
  */python3)
    if [ "${TOKEN_PYTHON_BAD:-0}" = 1 ]; then
      printf 'inr unit\ninr unit\n'
    else
      printf 'inr unit\ninl unit\n'
    fi
    exit "${TOKEN_PYTHON_EXIT:-0}"
    ;;
  */g1)
    if [ "${TOKEN_RUST_BAD:-0}" = 1 ]; then
      printf 'inr unit\ninr unit\n'
    else
      printf 'inr unit\ninl unit\n'
    fi
    exit "${TOKEN_RUST_EXIT:-0}"
    ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$token_root/bin/producer"
cp "$token_root/bin/producer" "$token_root/build/langc"
cp "$token_root/bin/producer" "$token_root/bin/python3"
cp "$token_root/bin/producer" "$token_root/test/baseline/rust/target/debug/g1"
run_token_recipes() {
  rm -f "$token_root/build/tokens/"*
  while IFS= read -r recipe; do
    (cd "$token_root" && PATH="$token_root/bin:$PATH" sh -c "$recipe") || return 1
  done <"$tmp/token-recipes"
}
TOKEN_LANGC_EXIT=0 TOKEN_PYTHON_EXIT=0 TOKEN_RUST_EXIT=0
TOKEN_PYTHON_BAD=0 TOKEN_RUST_BAD=0
export TOKEN_LANGC_EXIT TOKEN_PYTHON_EXIT TOKEN_RUST_EXIT TOKEN_PYTHON_BAD TOKEN_RUST_BAD
run_token_recipes
for producer in langc python rust; do
  TOKEN_LANGC_EXIT=0 TOKEN_PYTHON_EXIT=0 TOKEN_RUST_EXIT=0
  TOKEN_PYTHON_BAD=0 TOKEN_RUST_BAD=0
  case "$producer" in
    langc) TOKEN_LANGC_EXIT=7 ;;
    python) TOKEN_PYTHON_EXIT=7 ;;
    rust) TOKEN_RUST_EXIT=7 ;;
  esac
  if run_token_recipes >"$tmp/token-got" 2>"$tmp/token-err"; then
    echo "FAIL tokens: accepted failed $producer producer"
    exit 1
  fi
done
for producer in python rust; do
  TOKEN_LANGC_EXIT=0 TOKEN_PYTHON_EXIT=0 TOKEN_RUST_EXIT=0
  TOKEN_PYTHON_BAD=0 TOKEN_RUST_BAD=0
  case "$producer" in
    python) TOKEN_PYTHON_BAD=1 ;;
    rust) TOKEN_RUST_BAD=1 ;;
  esac
  if run_token_recipes >"$tmp/token-got" 2>"$tmp/token-err"; then
    echo "FAIL tokens: accepted wrong output from $producer producer"
    exit 1
  fi
done

# S20: a corrupted hash in docs/TOKEN-BASELINE.md must fail tokcount --check.
awk '
  /^\| examples\/skill\/g1-policy\.lang \|/ {
    n = length($0)
    d = substr($0, n - 2, 1)
    f = (d == "0" ? "1" : "0")
    $0 = substr($0, 1, n - 3) f substr($0, n - 1)
  }
  { print }
' docs/TOKEN-BASELINE.md >"$tmp/bad-report.md"
! cmp -s docs/TOKEN-BASELINE.md "$tmp/bad-report.md"
status=0
build/tokcount --check "$tmp/bad-report.md" >"$tmp/got" || status=$?
test "$status" = 1
test "$(tail -n 1 "$tmp/got")" = 'token report hashes: 14 of 15'

# S21 U4: doc consistency (README.md, AGENTS.md, docs/DEMO.md,
# docs/MILESTONES.md), offline demo target, and mintool negative controls.
pin=$(awk 'NR==1 {print substr($3, 1, 9)}' pins/spans.tsv)
test "$pin" = '6167184c0'
n_base=$(build/langc base | wc -l | tr -d ' ')
test "$n_base" = 54
n_net=$(awk -F'\t' '$2 ~ /^crates\/network-libp2p\//' pins/spans.tsv | wc -l | tr -d ' ')
n_pri=$(awk -F'\t' '$2 ~ /^crates\/consensus\/primary\//' pins/spans.tsv | wc -l | tr -d ' ')
n_wrk=$(awk -F'\t' '$2 ~ /^crates\/consensus\/worker\//' pins/spans.tsv | wc -l | tr -d ' ')
test "$n_net" = 39
test "$n_pri" = 9
test "$n_wrk" = 6
n_laws=$(rg -c '^  \{"[A-Z][0-9]", "(DISCHARGED|ASSUMED|AT TARGET|EXTERNAL)",' src/front/plantab.c)
n_dis=$(rg -c '^  \{"[A-Z][0-9]", "DISCHARGED",' src/front/plantab.c)
n_ass=$(rg -c '^  \{"[A-Z][0-9]", "ASSUMED",' src/front/plantab.c)
n_tgt=$(rg -c '^  \{"[A-Z][0-9]", "AT TARGET",' src/front/plantab.c)
n_ext=$(rg -c '^  \{"[A-Z][0-9]", "EXTERNAL",' src/front/plantab.c)
test "$n_laws" = 17
test "$n_dis" = 10
test "$n_ass" = 2
test "$n_tgt" = 2
test "$n_ext" = 3
n_codes=$(rg -o '"REFUSE_[A-Z0-9_]+"' src/front/codes.c | sort -u | wc -l | tr -d ' ')
test "$n_codes" = 22
n_abi=$(build/langc --kit abi domain/t1.lang | wc -l | tr -d ' ')
test "$n_abi" = 47
n_ex=$(ls examples/skill/g*.lang | wc -l | tr -d ' ')
test "$n_ex" = 5
n_formers=$(rg -c '^\| F[0-9]' formers/tcc-wasm.md)
n_formers_done=$(awk -F'|' '/^\| F[0-9]/ && $4 ~ /^ DONE/ {n++} END {print n + 0}' formers/tcc-wasm.md)
n_formers_part=$(awk -F'|' '/^\| F[0-9]/ && $4 ~ /^ PARTIAL/ {n++} END {print n + 0}' formers/tcc-wasm.md)
test "$n_formers" = 15
test "$n_formers_done" = 14
test "$n_formers_part" = 1
n_mcp=$(awk '/^typedef enum \{/ {p = 1; next} /^\} McpTool;/ {p = 0} p' src/mcp.h | rg -c 'MCP_TOOL_')
test "$n_mcp" = 7
rg -q -F -- '#define MCP_PROTOCOL_VERSION "2025-11-25"' src/mcp.h
mcp_ver=$(awk -F'"' '/^#define MCP_PROTOCOL_VERSION / {print $2}' src/mcp.h)
test "$mcp_ver" = '2025-11-25'
n_routes=$(rg -c '^\| `(GET|POST) /' docs/SERVE.md)
test "$n_routes" = 9
prices=$(rg -o '"\$0\.[0-9]+"' src/x402.c | sort -u | tr '\n' ' ')
test "$prices" = '"$0.01" "$0.05" "$0.20" '
price_min=$(rg -o '"\$0\.[0-9]+"' src/x402.c | sort -u | head -n 1 | tr -d '"')
price_max=$(rg -o '"\$0\.[0-9]+"' src/x402.c | sort -u | tail -n 1 | tr -d '"')
test "$price_min" = '$0.01'
test "$price_max" = '$0.20'
fund_ver=$(awk -F'"' 'NR==3 {print $4}' funding.json)
oas_ver=$(awk -F'"' 'NR==2 {print $4}' openapi.yaml)
srv_ver=$(awk -F'"' 'NR==6 {print $4}' server.json)
test "$fund_ver" = 'v1.1.1'
test "$oas_ver" = '3.1.0'
test "$srv_ver" = '0.1.0'
n_bins=$(awk '/^build:/ {print NF - 1}' Makefile)
test "$n_bins" = 14

awk '/^<!-- tokcount end -->/ {p = 0} p; /^<!-- tokcount begin -->/ {p = 1}' docs/TOKEN-BASELINE.md >"$tmp/tok-block.txt"
lang_bytes=$(awk '$1 == "|" && $2 ~ /\.lang$/ {s += $4} END {print s + 0}' "$tmp/tok-block.txt")
lang_est=$(awk '$1 == "|" && $2 ~ /\.lang$/ {s += $6} END {print s + 0}' "$tmp/tok-block.txt")
py_bytes=$(awk '$1 == "|" && $2 ~ /\.py$/ {s += $4} END {print s + 0}' "$tmp/tok-block.txt")
py_est=$(awk '$1 == "|" && $2 ~ /\.py$/ {s += $6} END {print s + 0}' "$tmp/tok-block.txt")
rs_bytes=$(awk '$1 == "|" && $2 ~ /\.rs$/ {s += $4} END {print s + 0}' "$tmp/tok-block.txt")
rs_est=$(awk '$1 == "|" && $2 ~ /\.rs$/ {s += $6} END {print s + 0}' "$tmp/tok-block.txt")
py_ratio=$(awk '/^ratio of the estimates \(the 5 Python files / {print $NF}' "$tmp/tok-block.txt")
rs_ratio=$(awk '/^ratio of the estimates \(the 5 Rust files / {print $NF}' "$tmp/tok-block.txt")
test "$lang_bytes" = 3659
test "$lang_est" = 916
test "$py_bytes" = 19289
test "$py_est" = 4825
test "$rs_bytes" = 25624
test "$rs_est" = 6408
test "$py_ratio" = '5.27'
test "$rs_ratio" = '7.00'

demo_expect=$(awk -F'|' 'NR==1 {print $3}' test/traces/expect.txt)
demo_steps=$(printf '%s\n' "$demo_expect" | awk '{for (i=1; i<=NF; i++) if ($i ~ /^steps=/) {sub(/^steps=/, "", $i); print $i}}')
demo_calls=$(printf '%s\n' "$demo_expect" | awk '{for (i=1; i<=NF; i++) if ($i ~ /^calls=/) {sub(/^calls=/, "", $i); print $i}}')
demo_asserts=$(printf '%s\n' "$demo_expect" | awk '{for (i=1; i<=NF; i++) if ($i ~ /^asserts=/) {sub(/^asserts=/, "", $i); print $i}}')
demo_overflows=$(printf '%s\n' "$demo_expect" | awk '{for (i=1; i<=NF; i++) if ($i ~ /^overflows=/) {sub(/^overflows=/, "", $i); print $i}}')
test "$demo_steps" = 42
test "$demo_calls" = 43
test "$demo_asserts" = 62
test "$demo_overflows" = 0

rg -q -F -- "take $lang_est estimated" README.md
rg -q -F -- "($lang_bytes bytes)" README.md
rg -q -F -- "take $py_est" README.md
rg -q -F -- "($py_bytes bytes, ${py_ratio}x)" README.md
rg -q -F -- "and $rs_est estimated" README.md
rg -q -F -- "($rs_bytes bytes, ${rs_ratio}x)" README.md
rg -q -F -- '`ceil(bytes / 4)`' README.md
rg -q -F -- 'not a tokenizer count' README.md
rg -q -F -- '10 of 10 outputs' README.md
rg -q -F -- "The replay gives $demo_steps" README.md
rg -q -F -- "steps, $demo_calls calls, $demo_asserts asserts and $demo_overflows overflows" README.md
rg -q -F -- "$n_formers type formers: $n_formers_done DONE, $n_formers_part PARTIAL" README.md
rg -q -F -- "$n_laws laws ($n_dis DISCHARGED," README.md
rg -q -F -- "$n_ass ASSUMED, $n_tgt AT TARGET, $n_ext EXTERNAL" README.md
rg -q -F -- "serves $n_mcp authoring tools" README.md
rg -q -F -- "gives $n_routes HTTP routes" README.md
rg -q -F -- "$price_min to $price_max USDC on Base" README.md
rg -q -F -- "$n_base pinned spans ($n_net in" README.md
rg -q -F -- "network-libp2p, $n_pri in" README.md
rg -q -F -- "primary and $n_wrk in worker)" README.md
rg -q -F -- "The $n_ex worked examples" README.md
rg -q -F -- "one of $n_codes "'`REFUSE_*` codes' README.md
rg -q -F -- "$n_abi exported functions" README.md
rg -q -F -- '(MCP `'"$mcp_ver"'`)' README.md
rg -q -F -- "$n_bins binaries" README.md
rg -q -F -- "$fund_ver" README.md
rg -q -F -- "$oas_ver" README.md
rg -q -F -- "$srv_ver" README.md
rg -q -F -- "$pin" README.md
n_files=$(awk '/^## Files$/ {p = 1; next} /^## / {p = 0} p && /^\| `/ {n++} END {print n + 0}' README.md)
test "$n_files" = 24

rg -q -F -- "$pin" AGENTS.md
rg -q -F -- "$n_base base spans and $n_laws laws" AGENTS.md
rg -q -F -- "$n_bins binaries" AGENTS.md
rg -q -F -- "$n_codes codes, $n_base spans, $n_laws laws" AGENTS.md
rg -q -F -- '`'"$mcp_ver"'`'", $n_mcp tools" AGENTS.md
rg -q -F -- "$n_routes routes, $price_min to" AGENTS.md
rg -q -F -- "$price_max USDC on Base" AGENTS.md
rg -q -F -- "$fund_ver" AGENTS.md
rg -q -F -- "$oas_ver" AGENTS.md
if rg -q -F '(DRAFT)' README.md AGENTS.md; then
  echo 'FAIL docs: found (DRAFT) in README.md or AGENTS.md'
  exit 1
fi
if rg -q -F '(planned)' README.md AGENTS.md; then
  echo 'FAIL docs: found (planned) in README.md or AGENTS.md'
  exit 1
fi

rg -q -x -F -- 'Disclosure (OI-37): in the T2 JSON report (`test/t2/demo.json`), laws A1 (no net score gain) and E2 (returning peer limited to new-peer budget) do not have dedicated `score_gain` or `new_peer_budget` measure fields; they are evidenced by the existing measures (`score_min_seen` `"-100"`, `ban_evasion_blocks` `1`, `banned_total` `"2"`) together with the 62 passed trace assertions in `test/traces/demo.trace` (`docs/PLAN.md` section 15, `OI-37`).' docs/DEMO.md
rg -q -x -F -- 'Disclosure (OI-36): `"findings":[]` is always empty in `test/t2/demo.json` because no T1 entry in `domain/t1.lang` models a Rust panic-site `Outcome` branch (`docs/PLAN.md` section 15, `OI-36`).' docs/DEMO.md
test "$(awk 'NR==3' docs/MILESTONES.md)" = 'These milestones are candidates only; the USER runs any campaign.'

MAKEFLAGS='' make -n demo >"$tmp/demo-plan.txt"
rg -q -x -F -- 'build/langc --kit build domain/t1.lang -o build/demo/t1.wasm' "$tmp/demo-plan.txt"
rg -q -x -F -- 'build/rampartd replay build/demo/t1.wasm test/traces/demo.trace' "$tmp/demo-plan.txt"
rg -q -x -F -- 'build/rampartd replay --json build/demo/t1.wasm test/traces/demo.trace' "$tmp/demo-plan.txt"
mkdir -p build/demo
build/langc --kit build domain/t1.lang -o build/demo/t1.wasm
build/rampartd replay build/demo/t1.wasm test/traces/demo.trace >"$tmp/demo-text.out"
printf '%s\n' "$demo_expect" >"$tmp/demo-text.want"
if ! cmp -s "$tmp/demo-text.out" "$tmp/demo-text.want"; then
  echo 'FAIL demo: replay text mismatch'
  exit 1
fi
build/rampartd replay --json build/demo/t1.wasm test/traces/demo.trace >"$tmp/demo-json.out"
awk 'NR==1' test/t2/demo.json >"$tmp/demo-json.want"
if ! cmp -s "$tmp/demo-json.out" "$tmp/demo-json.want"; then
  echo 'FAIL demo: replay json mismatch'
  exit 1
fi

for kind in bad-path bad-witness-missing bad-witness-unreached bad-own-step; do
  rc=0
  build/mintool --negative "$kind" >"$tmp/min-neg.out" 2>"$tmp/min-neg.err" || rc=$?
  if [ "$rc" -ne 1 ] || [ -s "$tmp/min-neg.out" ] || ! rg -q '^FAIL:' "$tmp/min-neg.err"; then
    echo "FAIL mintool negative $kind: exit $rc"
    exit 1
  fi
done
echo 'review regressions: passed'
