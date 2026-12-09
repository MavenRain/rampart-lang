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
echo 'review regressions: passed'
