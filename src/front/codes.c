/* Refusal code catalog and fix hints (S12). See codes.h. */
#include <string.h>

#include "front/codes.h"

static const CodeRow CODE_ROWS[] = {
  /* Ten PLAN.md section 7 refusal codes (Q-S0-24 (a), Q-S6-3 (a)). */
  {
    "REFUSE_PARTIAL",
    "Refusals",
    "a function that is not total: a partial name, an Option result used directly as a value, or literal 0 as NonZero Nat",
    "Use the total kit operation (natSub, natAddSat, natDiv/natMod with nonZero, fold into Option) and unwrap Option with option or bind.",
    1
  },
  {
    "REFUSE_DATA",
    "Refusals",
    "a program declares a family, a cofamily or a law def; only domain/domain.lang declares formers (rule R1, Q-S6-3)",
    "Remove the family, cofamily, or law declaration from the program and use the carriers and formers declared in domain/domain.lang.",
    1
  },
  {
    "REFUSE_BASE",
    "Refusals",
    "a base name outside the pin table (rule R2)",
    "Replace the unpinned name with an admitted base type or operation from domain/domain.lang (54 pinned rows in pins/spans.tsv), or pass --kit for kit-mode primitives.",
    1
  },
  {
    "REFUSE_FOREIGN",
    "Refusals",
    "an op on an opaque carrier other than its equality (PeerId, IpAddr, Multiaddr, BlsPublicKey, Digest)",
    "Treat opaque carriers (PeerId, IpAddr, Multiaddr, BlsPublicKey, Digest) as abstract: use only their domain equality (peerIdEq, ipAddrEq, multiaddrEq, blsKeyEq, digestSame) and admitted domain operations.",
    1
  },
  {
    "REFUSE_PIN",
    "Refusals",
    "a base name whose pin row in pins/spans.tsv is CHANGED or absent",
    "Run langc pins verify --tn DIR to inspect drifted spans and langc pins bump NEWSHA --tn DIR to update pins/spans.tsv before re-checking.",
    1
  },
  {
    "REFUSE_CLOCK",
    "Refusals",
    "a wall clock word; progress is measured in Tick events (PLAN section 5)",
    "Do not use a wall clock: measure progress as a Nat tick count (Tick events) and convert seconds using Params.ticksPerSecondOf.",
    1
  },
  {
    "REFUSE_FLOAT",
    "Refusals",
    "a floating-point type or literal",
    "Replace floating-point values with fixed-point integers over Nat, Signed, or Wide using an explicit scale such as ScoreParams.scoreScaleOf.",
    1
  },
  {
    "REFUSE_BOUND",
    "Refusals",
    "an arithmetic bound obligation that is not discharged",
    "Discharge the arithmetic bound obligation using langc lia FILE NAME, the kernel base rules (natLeRefl..natEqPath), or an explicit Path Flag (natLe/wideLe/sgnLe ...) flagYes proof term.",
    1
  },
  {
    "REFUSE_LAW",
    "Refusals",
    "a stated DISCHARGED law that the checker cannot prove, or a non-law definition using a law-only name",
    "Provide a complete proof term for the Path law (using refl, trans, sym, cong, elim, or langc lia), and keep law-only names inside law-typed (Path or Trunc1) definitions.",
    1
  },
  {
    "REFUSE_FORGE",
    "Refusals",
    "an adversary event that forges a signature or breaks a hash (contradicts assumed laws S1 and H1)",
    "Laws S1 (signature unforgeability) and H1 (hash collision resistance) are ASSUMED: model adversary events using opaque BlsPublicKey and Digest carriers without forgery or hash collision.",
    1
  },
  /* Kernel and lowering refusal codes outside the ten section 7 rows. */
  {
    "REFUSE_AXIOM",
    "Source language",
    "an axiom declaration (rule R2)",
    "Replace the axiom with a constructive def carrying an explicit proof term.",
    0
  },
  {
    "REFUSE_REC",
    "Source language",
    "def rec, or a definition that refers to itself or to a later definition (rule R3)",
    "Remove general recursion or forward references: define dependencies earlier and iterate with fold, unfold, or elim.",
    0
  },
  {
    "REFUSE_NAME",
    "Source language",
    "a core name, a domain name, a reserved name or a repeated name as a new definition (rule R4)",
    "Rename the declaration to a fresh identifier that does not collide with core, domain, reserved, or earlier names.",
    0
  },
  {
    "REFUSE_CELL",
    "Source language",
    "a type constructor that is not one cell signature or one cocell signature, a cons-list name in place of a cell monad, or a sealed family that is not a cell monad",
    "Use FreeMon from domain/domain.lang instead of cons-list names (List, nil, cons, unfold), and keep family definitions as single cell or cocell signatures.",
    0
  },
  {
    "REFUSE_STATE",
    "Source language",
    "a second state, a state type with a name other than State, a state with parameters, an index telescope or not one constructor, a state field that is not first-order, or a history field that is not Nat",
    "Declare at most one parameterless state named State with one constructor, first-order state fields, and Nat history fields.",
    0
  },
  {
    "REFUSE_HISTORY_WRITE",
    "Source language",
    "a history field write that is not (h t), natAdd (h t) e or the variable of bind (natAdd (h t) e), a history constructor without all arguments, or an unchecked State helper",
    "Keep every history field monotonic: pass (h t), natAdd (h t) e, or the variable bound from natAdd (h t) e with all constructor arguments present.",
    0
  },
  {
    "REFUSE_MAP",
    "Source language",
    "a Map key type that is not Nat, or a Map value type that is not Nat or Flag",
    "Use Nat as the Map key type and Nat or Flag as the Map value type.",
    0
  },
  {
    "REFUSE_SIG",
    "Source language",
    "a name of the design signature with the wrong slot type or a reserved/defined/primitive name that the kernel provides",
    "Give the signature slot its required type, or remove the redeclaration of a kernel-provided signature name.",
    0
  },
  {
    "REFUSE_KIT",
    "Source language",
    "a kit item outside the base span in guest mode; langc --kit admits it",
    "Use an admitted domain base type or operation from domain/domain.lang, or run with langc --kit when checking trusted kit or law files.",
    0
  },
  {
    "REFUSE_LOWER",
    "Compilation",
    "an entry that the Wasm host cannot lower (unbounded heap use, recursive block fold, or law-only base rule)",
    "Keep entry definitions within the lowerable first-order subset without law-only base rules or unbounded heap allocations.",
    0
  },
  {
    "REFUSE_RUNTIME_CLOSURE",
    "Compilation",
    "a function value must exist at run time",
    "Beta-reduce or specialize higher-order arguments so no closure value crosses a runtime entry boundary.",
    0
  },
  {
    "REFUSE_RUNTIME_TREE",
    "Compilation",
    "a fold walks a tree that exists only at run time",
    "Keep folds over statically known structures or eliminate non-recursive fields directly.",
    0
  }
};

size_t code_count(void) {
  return sizeof CODE_ROWS / sizeof CODE_ROWS[0];
}

const CodeRow *code_at(size_t index) {
  return index < code_count() ? &CODE_ROWS[index] : NULL;
}

const CodeRow *code_find(const char *code) {
  size_t i;
  if (code == NULL) return NULL;
  for (i = 0; i < code_count(); i++) {
    if (strcmp(CODE_ROWS[i].code, code) == 0) return &CODE_ROWS[i];
  }
  return NULL;
}

const char *code_refusal_class(const char *code, int in_bound_goal, int in_law_def) {
  const CodeRow *row;
  if (code == NULL) return NULL;
  row = code_find(code);
  if (row != NULL && row->is_section7) return row->code;
  if (strcmp(code, "REFUSE_REC") == 0 || strcmp(code, "REFUSE_AXIOM") == 0) return "REFUSE_PARTIAL";
  if (strcmp(code, "REFUSE_CELL") == 0 || strcmp(code, "REFUSE_STATE") == 0) return "REFUSE_DATA";
  if (strcmp(code, "REFUSE_KIT") == 0) return "REFUSE_BASE";
  if (strcmp(code, "PATH_END") == 0 || strcmp(code, "TYPE_MISMATCH") == 0) {
    if (in_bound_goal) return "REFUSE_BOUND";
    if (in_law_def) return "REFUSE_LAW";
  }
  return NULL;
}

const char *code_hint(const char *code, const char *refusal_code) {
  const CodeRow *row = code_find(code);
  if (row != NULL) return row->hint;
  row = code_find(refusal_code);
  if (row != NULL) return row->hint;
  if (code == NULL) return "Inspect the diagnostic message and fix the failing declaration.";
  if (strncmp(code, "LEX_", 4) == 0) return "Fix the lexical token at the reported span (valid ASCII tokens and 64-bit Nat literals only).";
  if (strncmp(code, "PARSE_", 6) == 0) return "Fix the syntax at the reported token to match the rampart-lang grammar.";
  if (strcmp(code, "NAME_UNKNOWN") == 0) return "Define the identifier earlier in the file or use an admitted name from domain/domain.lang.";
  if (strcmp(code, "PATH_END") == 0) return "Align the proof term endpoints with the expected Path endpoints (check both normal forms in the message).";
  if (strcmp(code, "PATH_UIP") == 0) return "Use cubical path operations (refl, sym, trans, cong, hcomp, transp) instead of assuming UIP/K.";
  if (strncmp(code, "TYPE_", 5) == 0) return "Check the declaration type annotation and argument types so the term matches the expected type.";
  return "Inspect the diagnostic message at the reported span and adjust the declaration to satisfy the checker.";
}
