/* Domain declaration regressions use the same parser and checker as langc. */
#include <stdio.h>
#include <string.h>

#include "front/check.h"
#include "front/codes.h"
#include "front/fmt.h"
#include "front/front.h"
#include "front/lexer.h"
#include "front/parser.h"

/* checked parses TEXT with ORIGIN and checks it in MODE. A domain row is
   trusted text in kit mode; a guest row (orbit-lang S3) is program text in
   guest mode. */
static int checked_in(const char *domain_text, const char *text, Origin origin, CheckMode mode, const char *want) {
  Arena arena;
  Diag diag;
  TokenList tokens = {0};
  DeclList decls = {0};
  Machine machine;
  arena_init(&arena, (size_t)1 << 24);
  diag_init(&diag);
  int ok = domain_text == NULL
    || (lex_source(&arena, "test-prelude", domain_text, strlen(domain_text), &tokens, &diag)
        && parse_source(&arena, "test-prelude", ORIGIN_DOMAIN, &tokens, &decls, &diag));
  ok = ok && lex_source(&arena, "test-domain", text, strlen(text), &tokens, &diag)
    && parse_source(&arena, "test-domain", origin, &tokens, &decls, &diag)
    && check_program(&arena, &decls, &machine, &diag, mode);
  int passed = want == NULL ? ok : !ok && diag.code != NULL && strcmp(diag.code, want) == 0;
  if (passed && want == NULL && machine.has_state) {
    const CtorInfo *ci = &machine.ctors[machine.families[machine.state_family].first_ctor];
    for (uint32_t i = 0; i < ci->field_count; i++)
      passed &= eval_core(&machine, NULL, ci->fields[i].type) != NULL;
  }
  if (!passed) {
    fprintf(stderr, "FAIL %s: wanted %s, got %s: %s\n", mode == CHECK_KIT ? "domain" : "guest",
            want == NULL ? "ok" : want, ok ? "ok" : diag.code == NULL ? "no diagnostic" : diag.code, text);
  }
  arena_release(&arena);
  return passed;
}

static int checked(const char *text, Origin origin, CheckMode mode, const char *want) {
  return checked_in(NULL, text, origin, mode, want);
}

/* Fixture laws use refl to check both arithmetic results and erased proofs. */
static int checked_fixture(const char *path) {
  char source[8192];
  FILE *in = fopen(path, "rb");
  size_t len;
  int ok;
  if (in == NULL) {
    fprintf(stderr, "FAIL fixture: cannot read %s\n", path);
    return 0;
  }
  len = fread(source, 1, sizeof source - 1u, in);
  ok = !ferror(in) && fgetc(in) == EOF;
  ok = fclose(in) == 0 && ok;
  source[len] = '\0';
  if (!ok) {
    fprintf(stderr, "FAIL fixture: cannot read all of %s\n", path);
    return 0;
  }
  return checked(source, ORIGIN_PROGRAM, CHECK_KIT, NULL);
}

static int law_guest(const char *text, const char *want) {
  return checked_in(
    "family Size := sz0 | szS (szPred : Size)\n"
    "family Trunc1 (A : Type 0) := trunc1 (trunc1Of : A)\n"
    "  | squash1 (squash1X : Trunc1 A) (squash1Y : Trunc1 A) (i : I) [ ~i -> squash1X, i -> squash1Y ]\n"
    "sealed family Sl (A : Type 0) := slEta (slOf : A)\n"
    "law def slOut : (A : Type 0) -> Sl A -> A := fun A c => fold (fun a => a) c\n",
    text, ORIGIN_PROGRAM, CHECK_GUEST, want);
}

static int domain(const char *text, const char *want) {
  return checked(text, ORIGIN_DOMAIN, CHECK_KIT, want);
}

static int guest(const char *text, const char *want) {
  return checked(text, ORIGIN_PROGRAM, CHECK_GUEST, want);
}

static int kit_law_only(const char *text, int want_law) {
  Arena arena;
  Diag diag;
  TokenList tokens = {0};
  DeclList decls = {0};
  Machine machine;
  arena_init(&arena, (size_t)1 << 24);
  diag_init(&diag);
  int ok = lex_source(&arena, "test-law-only", text, strlen(text), &tokens, &diag)
    && parse_source(&arena, "test-law-only", ORIGIN_PROGRAM, &tokens, &decls, &diag)
    && check_program(&arena, &decls, &machine, &diag, CHECK_KIT);
  int got = ok && machine.def_count > 0u ? machine.defs[machine.def_count - 1u].law_only : -1;
  int passed = ok && got == want_law;
  if (!passed)
    fprintf(stderr, "FAIL law_only: wanted %d, got %d (%s): %s\n", want_law, got,
            ok ? "ok" : diag.code == NULL ? "no diagnostic" : diag.code, text);
  arena_release(&arena);
  return passed;
}

static int normal_roundtrip_in(const char *domain_text, const char *type, const char *body) {
  char source[4096];
  char normal[2048];
  Arena arena;
  Diag diag;
  TokenList tokens = {0};
  DeclList decls = {0};
  Machine machine;
  snprintf(source, sizeof source, "%s\ndef value : %s := %s", domain_text, type, body);
  arena_init(&arena, (size_t)1 << 24);
  diag_init(&diag);
  int ok = lex_source(&arena, "test-roundtrip", source, strlen(source), &tokens, &diag)
    && parse_source(&arena, "test-roundtrip", ORIGIN_DOMAIN, &tokens, &decls, &diag)
    && check_program(&arena, &decls, &machine, &diag, CHECK_KIT);
  if (ok)
    ok = value_print(&machine, NULL, 0, def_value(&machine, 0), normal, sizeof normal);
  if (!ok) {
    fputs("FAIL normal roundtrip: ", stderr);
    diag_print(&diag, stderr);
  }
  arena_release(&arena);
  if (!ok)
    return 0;
  snprintf(source, sizeof source, "%s\ndef value : %s := %s", domain_text, type, normal);
  return domain(source, NULL);
}

static int normal_roundtrip(const char *type, const char *body) {
  return normal_roundtrip_in("", type, body);
}

static int len_roundtrip(const char *type, const char *body) {
  return normal_roundtrip_in(
    "family FreeMon (A : Type 0) := fmEta (fmEtaOf : A) | fmUnit\n"
    "  | fmSquash (fmFrom : FreeMon A) (fmTo : FreeMon A)"
    " (fmPathL : Path (FreeMon A) fmFrom fmTo) (fmPathR : Path (FreeMon A) fmFrom fmTo) (i : I) (j : I)\n"
    "    [ ~i -> fmPathL @ j, i -> fmPathR @ j, ~j -> fmFrom, j -> fmTo ]\n",
    type, body);
}

static int internal_print_refused(const char *type, const char *body) {
  char source[512];
  Arena arena;
  Diag diag;
  TokenList tokens = {0};
  DeclList decls = {0};
  Machine machine;
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  int ok;
  snprintf(source, sizeof source,
    "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)\n"
    "def value : %s := %s\n", type, body);
  if (out == NULL || err == NULL) {
    if (out != NULL) fclose(out);
    if (err != NULL) fclose(err);
    return 0;
  }
  arena_init(&arena, (size_t)1 << 24);
  diag_init(&diag);
  ok = lex_source(&arena, "test-internal-print", source, strlen(source), &tokens, &diag)
    && parse_source(&arena, "test-internal-print", ORIGIN_DOMAIN, &tokens, &decls, &diag)
    && check_program(&arena, &decls, &machine, &diag, CHECK_KIT);
  ok = ok && eval_command(&machine, "value", NULL, 0, out, err) == 1
    && diag.code != NULL && strcmp(diag.code, "EVAL_PRINT") == 0
    && ftell(out) == 0;
  if (!ok) fputs("FAIL generated cofamily names must not print as source\n", stderr);
  fclose(out);
  fclose(err);
  arena_release(&arena);
  return ok;
}

/* Scoped AST dump (`fronttool dump FILE`) and single-span edit (`fronttool
   fix FILE FIXFILE`), ported from permit-lang 279f3c2 test/fronttool.c. */
static const char *const TERM_KINDS[] = {
  "var", "nat", "app", "lam", "pi", "sigma", "univ",
  "papp", "ineg", "imeet", "ijoin", "system", "branch"
};

static const char *const DECL_KINDS[] = {"def", "axiom", "family", "cofamily"};

typedef struct Scope Scope;
struct Scope {
  const char *name;
  const Scope *up;
};

static void dump_var(const char *name, const Scope *scope) {
  size_t k = 0;
  for (; scope != NULL && strcmp(scope->name, name) != 0; scope = scope->up) k++;
  if (scope == NULL) printf(" global");
  else printf(" #%zu", k);
}

static void dump_term(const char *role, const Term *t, int depth, const Scope *scope) {
  if (t == NULL) return;
  int binds = t->kind == TERM_LAM || t->kind == TERM_PI || t->kind == TERM_SIGMA;
  printf("%*s%s %s", depth * 2, "", role, TERM_KINDS[t->kind]);
  if (t->name != NULL) printf(" %s", t->name);
  if (t->kind == TERM_VAR && t->name != NULL) dump_var(t->name, scope);
  if (t->kind == TERM_NAT || t->kind == TERM_UNIV) printf(" %llu", (unsigned long long)t->nat);
  putchar('\n');
  Scope inner = {t->name, scope};
  dump_term("left", t->left, depth + 1, scope);
  dump_term("right", t->right, depth + 1, binds && t->name != NULL ? &inner : scope);
}

static const Scope *dump_fields(const char *role, const Field *fields, size_t count, int depth, const Scope *scope,
                                Scope *nodes) {
  size_t i;
  for (i = 0; i < count; i++) {
    const char *name = fields[i].name == NULL ? "_" : fields[i].name;
    printf("%*s%s %s%s\n", depth * 2, "", role, name, fields[i].history ? " history" : "");
    dump_term("type", fields[i].type, depth + 1, scope);
    nodes[i].name = name;
    nodes[i].up = scope;
    scope = &nodes[i];
  }
  return scope;
}

static int dump(const char *file) {
  static char text[SOURCE_MAX_BYTES + 1u];
  FILE *in = fopen(file, "rb");
  if (in == NULL) {
    fprintf(stderr, "fronttool: cannot read %s\n", file);
    return 2;
  }
  size_t len = fread(text, 1, sizeof text, in);
  fclose(in);
  if (len > SOURCE_MAX_BYTES) {
    fprintf(stderr, "fronttool: %s is too large\n", file);
    return 2;
  }
  Arena arena;
  Diag diag;
  TokenList tokens = {0};
  DeclList decls = {0};
  arena_init(&arena, (size_t)1 << 27);
  diag_init(&diag);
  int ok = lex_source(&arena, file, text, len, &tokens, &diag)
    && parse_source(&arena, file, ORIGIN_PROGRAM, &tokens, &decls, &diag);
  if (!ok) diag_print(&diag, stderr);
  size_t i, j;
  for (i = 0; ok && i < decls.count; i++) {
    const Decl *d = &decls.items[i];
    size_t total = d->param_count;
    for (j = 0; j < d->ctor_count; j++) total += d->ctors[j].field_count;
    Scope *nodes = total == 0 ? NULL : arena_alloc(&arena, total * sizeof *nodes);
    if (total != 0 && nodes == NULL) {
      fputs("fronttool: no memory for the scope\n", stderr);
      arena_release(&arena);
      return 2;
    }
    printf("%s %s%s%s%s%s block %zu %zu\n", DECL_KINDS[d->kind], d->name, d->is_rec ? " rec" : "",
           d->is_state ? " state" : "", d->is_sealed ? " sealed" : "",
           d->is_law ? " law" : "", d->block_first, d->block_count);
    const Scope *top = dump_fields("param", d->params, d->param_count, 1, NULL, nodes);
    size_t used = d->param_count;
    dump_term("index", d->index, 1, top);
    dump_term("type", d->type, 1, top);
    dump_term("body", d->body, 1, top);
    for (j = 0; j < d->ctor_count; j++) {
      const Ctor *c = &d->ctors[j];
      printf("  ctor %s\n", c->name);
      const Scope *in_ctor = dump_fields("field", c->fields, c->field_count, 2, top, nodes + used);
      used += c->field_count;
      dump_term("result", c->result, 2, in_ctor);
      dump_term("boundary", c->boundary, 2, in_ctor);
    }
  }
  arena_release(&arena);
  return ok ? 0 : 1;
}

static int fix_load(const char *file, char *text, size_t size, size_t *len) {
  FILE *in = fopen(file, "rb");
  if (in == NULL) {
    fprintf(stderr, "fronttool: cannot read %s\n", file);
    return 0;
  }
  *len = fread(text, 1, size, in);
  fclose(in);
  if (*len == size) {
    fprintf(stderr, "fronttool: %s is too large\n", file);
    return 0;
  }
  return 1;
}

static int fix_offset(const char *text, size_t len, long line, long col, size_t *at) {
  long l = 1, c = 1;
  size_t i;
  for (i = 0; i < len && (l != line || c != col); i++) {
    if (l == line && text[i] == '\n') return 0;
    int newline = text[i] == '\n';
    l += newline;
    c = newline ? 1 : c + 1;
  }
  *at = i;
  return l == line && c == col;
}

static int fix(const char *file, const char *fixfile) {
  static char text[1 << 20];
  static char edit[1 << 20];
  size_t len, edit_len, from, to;
  long line, col, end_line, end_col;
  int head = 0;
  if (!fix_load(file, text, sizeof text, &len) || !fix_load(fixfile, edit, sizeof edit, &edit_len)) return 2;
  edit[edit_len] = '\0';
  if (sscanf(edit, "%ld %ld %ld %ld%n", &line, &col, &end_line, &end_col, &head) != 4
      || edit[head] != '\n' || memchr(edit, '\n', (size_t)head) != NULL) {
    fprintf(stderr, "fronttool: %s: line 1 is not LINE COL END_LINE END_COL\n", fixfile);
    return 2;
  }
  if (!fix_offset(text, len, line, col, &from) || !fix_offset(text, len, end_line, end_col, &to) || to < from) {
    fprintf(stderr, "fronttool: %s: the span is outside %s or ends before it starts\n", fixfile, file);
    return 2;
  }
  size_t at = (size_t)head + 1u;
  size_t count = edit_len - at;
  if (count > 0 && edit[edit_len - 1] == '\n') count--;
  fwrite(text, 1, from, stdout);
  fwrite(edit + at, 1, count, stdout);
  fwrite(text + to, 1, len - to, stdout);
  return 0;
}

static int fmt_limit(const char *kind, size_t count, const char *want) {
  static char source[SOURCE_MAX_BYTES + 1u];
  size_t at = 0;
  if (strcmp(kind, "size") == 0) {
    const char *tail = "\ndef n:Nat:=0\n";
    at = SOURCE_MAX_BYTES - strlen(tail);
    memset(source, 'a', at);
    source[0] = '-';
    source[1] = '-';
    memcpy(source + at, tail, strlen(tail) + 1u);
  } else {
    int sigma = strcmp(kind, "sigma") == 0;
    int lambda = strcmp(kind, "lambda") == 0;
    at += (size_t)snprintf(source + at, sizeof source - at, "def deep : Type 0 := %s", lambda ? "fun (" : sigma ? "" : "(");
    for (size_t i = 0; i < count; i++)
      at += (size_t)snprintf(source + at, sizeof source - at, sigma ? "Sigma (x%zu : Nat) " : "x%zu ", i);
    snprintf(source + at, sizeof source - at, "%s", sigma ? "Nat\n" : lambda ? ": Nat) => x0\n" : ": Nat) -> Nat\n");
  }
  Arena arena;
  Diag diag;
  TokenList toks = {0};
  DeclList decls = {0};
  FmtText out;
  arena_init(&arena, (size_t)1 << 29);
  diag_init(&diag);
  fmt_text_init(&out, &arena);
  int ok = lex_source(&arena, "fmt-limit", source, strlen(source), &toks, &diag)
    && parse_source(&arena, "fmt-limit", ORIGIN_PROGRAM, &toks, &decls, &diag)
    && fmt_program(&out, decls.items, decls.count, &toks);
  if (ok) {
    int valid = fmt_validate(&out, "fmt-limit", &diag);
    ok = want == NULL ? valid && !diag.set : !valid && diag.set && strcmp(diag.code, want) == 0;
  }
  if (!ok) fprintf(stderr, "FAIL fmt %s limit: want %s, got %s\n", kind,
                   want == NULL ? "accepted" : want, diag.code == NULL ? "accepted" : diag.code);
  arena_release(&arena);
  return ok;
}

static int diag_fix_reset(void) {
  Diag diag;
  Span span;
  int ok;
  memset(&span, 0, sizeof span);
  diag_init(&diag);
  diag_fix(&diag, span, "x");
  diag_fail(&diag, "TYPE_MISMATCH", NULL, "first");
  ok = diag.fix_set == 1;
  diag.set = 0;
  diag_fail(&diag, "HIT_INDEX", NULL, "second");
  ok = ok && diag.fix_set == 0 && strcmp(diag.code, "HIT_INDEX") == 0;
  if (!ok) fprintf(stderr, "FAIL diag fix reset: fix_set %d, code %s\n", diag.fix_set, diag.code);
  return ok;
}

static int signature_fixes(void) {
  const char *prelude = "def isSet : Type 0 -> Type 0 := fun A => Unit\n"
    "def Constitution : Type 0 := Unit\n";
  const char *slots[] = {"act", "outcomeSet", "menu"};
  int passed = 1;
  for (size_t i = 0; i < sizeof slots / sizeof slots[0]; i++) {
    Arena arena;
    Diag diag;
    TokenList tokens = {0};
    DeclList decls = {0};
    Machine machine;
    char source[1024], fixed[2048];
    size_t from = 0, to = 0;
    snprintf(source, sizeof source, "def Member : Type 0 := Unit\n"
      "def Choice : Type 0 := Unit\ndef Group : Type 0 := Unit\n"
      "def Outcome : Type 0 := Unit\ndef %s : Nat := 0\n", slots[i]);
    arena_init(&arena, (size_t)1 << 24);
    diag_init(&diag);
    int ok = lex_source(&arena, "prelude", prelude, strlen(prelude), &tokens, &diag)
      && parse_source(&arena, "prelude", ORIGIN_DOMAIN, &tokens, &decls, &diag)
      && lex_source(&arena, "program", source, strlen(source), &tokens, &diag)
      && parse_source(&arena, "program", ORIGIN_PROGRAM, &tokens, &decls, &diag);
    ok = ok && !check_program(&arena, &decls, &machine, &diag, CHECK_KIT)
      && diag.code != NULL && strcmp(diag.code, "REFUSE_SIG") == 0 && diag.fix_set
      && fix_offset(source, strlen(source), diag.fix_span.line, diag.fix_span.col, &from)
      && fix_offset(source, strlen(source), diag.fix_span.end_line, diag.fix_span.end_col, &to)
      && to >= from;
    if (ok) {
      snprintf(fixed, sizeof fixed, "%.*s%s%s", (int)from, source, diag.fix, source + to);
      ok = checked_in(prelude, fixed, ORIGIN_PROGRAM, CHECK_KIT, "TYPE_MISMATCH");
    }
    if (!ok) fprintf(stderr, "FAIL signature fix: %s\n", slots[i]);
    passed &= ok;
    arena_release(&arena);
  }
  return passed;
}

static int codes_check(void) {
  static const char *const SEC7[10] = {
    "REFUSE_PARTIAL", "REFUSE_DATA", "REFUSE_BASE", "REFUSE_FOREIGN", "REFUSE_PIN",
    "REFUSE_CLOCK", "REFUSE_FLOAT", "REFUSE_BOUND", "REFUSE_LAW", "REFUSE_FORGE"
  };
  int ok = 1;
  size_t i;
  size_t sec7 = 0;
  for (i = 0; i < code_count(); i++) {
    const CodeRow *row = code_at(i);
    ok &= row != NULL && row->code != NULL && row->hint != NULL && row->hint[0] != '\0';
    sec7 += row != NULL && row->is_section7 ? 1u : 0u;
  }
  ok &= sec7 == 10u;
  for (i = 0; i < 10u; i++) {
    const CodeRow *row = code_find(SEC7[i]);
    ok &= row != NULL && row->is_section7 == 1 && row->hint != NULL && row->hint[0] != '\0';
  }
  ok &= strcmp(code_refusal_class("REFUSE_KIT", 0, 0), "REFUSE_BASE") == 0;
  ok &= strcmp(code_refusal_class("PATH_END", 1, 1), "REFUSE_BOUND") == 0;
  ok &= strcmp(code_refusal_class("PATH_END", 0, 1), "REFUSE_LAW") == 0;
  ok &= code_refusal_class("LEX_CHAR", 0, 0) == NULL;
  ok &= code_hint("LEX_CHAR", NULL) != NULL;
  if (!ok) fputs("FAIL codes catalog checks\n", stderr);
  return ok;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "dump") == 0) return dump(argv[2]);
  if (argc == 4 && strcmp(argv[1], "fix") == 0) return fix(argv[2], argv[3]);
  if (argc != 1) {
    fputs("usage: fronttool [dump FILE | fix FILE FIXFILE]\n", stderr);
    return 2;
  }
  int ok = 1;
  ok &= fmt_limit("sigma", 400u, NULL);
  ok &= fmt_limit("sigma", 510u, "PARSE_DEPTH");
  ok &= fmt_limit("pi", 1001u, "PARSE_DEPTH");
  ok &= fmt_limit("lambda", 1001u, "PARSE_DEPTH");
  ok &= fmt_limit("size", 0u, "FMT_SIZE");
  ok &= diag_fix_reset();
  ok &= signature_fixes();
  ok &= codes_check();
  ok &= checked_fixture("test/ir/lazy.lang");
  ok &= checked_fixture("test/ir/proof-trap.lang");
  /* Diagnostics can print binders while constructor slots are still unnamed. */
  ok &= domain("state State := makeState (value : fun (x : Nat) => x)", "TYPE_MISMATCH");
  /* Wall-clock words are forbidden in local scopes as well as declarations (Q-S12-1 (a)). */
  ok &= domain("def bad : (now : Nat) -> Nat := fun x => x", "REFUSE_CLOCK");
  ok &= domain("def bad : Nat -> Nat := fun clock => clock", "REFUSE_CLOCK");
  ok &= domain("def bad : Nat -> Nat := fun time => 0", "REFUSE_CLOCK");
  ok &= domain("def bad : Path Nat 0 0 := fun (block : I) => 0", "REFUSE_CLOCK");
  ok &= domain("family Test (timestamp : Type 0) := makeTest (payload : timestamp)", "REFUSE_CLOCK");
  ok &= domain("def bad : Path Nat 0 0 := fun epoch => 0", "REFUSE_CLOCK");
  ok &= domain("def bad : Type 0 := Instant", "REFUSE_CLOCK");
  ok &= domain("def bad : Type 0 := f64", "REFUSE_FLOAT");
  ok &= domain("def bad : Nat := 1.5", "REFUSE_FLOAT");
  ok &= domain("def bad : Unit -> Unit := fun x => forgeSig x", "REFUSE_FORGE");
  ok &= domain("def bad : Type 0 := consensus", "REFUSE_BASE");
  ok &= domain("def bad : Path Unit unit unit := unprovedBound", "REFUSE_BOUND");
  ok &= domain("def bad : Path Unit unit unit := sorry", "REFUSE_LAW");
  /* Counting an open higher cell must preserve its path boundaries. */
  ok &= len_roundtrip(
    "(r : FreeMon Unit) -> (p : Path (FreeMon Unit) (fmUnit Unit) r) -> Path Nat 0 (len Unit r)",
    "fun r p => fun (j : I) => len Unit (hcomp (FreeMon Unit) j (fun (i : I) => [ j -> p @ i ]) (fmUnit Unit))");
  ok &= len_roundtrip(
    "(r : FreeMon Unit) -> (p : Path (FreeMon Unit) (fmUnit Unit) r) -> Path Nat 0 (len Unit r)",
    "fun r p => fun j => len Unit (fmSquash Unit (fmUnit Unit) r p p j j)");
  ok &= len_roundtrip(
    "(p : Path (FreeMon Unit) (fmUnit Unit) (fmUnit Unit)) -> "
    "PathP (fun (j : I) => Path Nat (len Unit (p @ j)) (len Unit (p @ j))) refl refl",
    "fun p => fun j => fun i => len Unit (fmSquash Unit (fmUnit Unit) (fmUnit Unit) p p i j)");
  ok &= len_roundtrip(
    "Path Nat (len Unit (hcomp (FreeMon Unit) i0 (fun (i : I) => [ ]) (fmUnit Unit))) 0", "refl");
  ok &= internal_print_refused("Type 0", "Strm Unit");
  ok &= internal_print_refused("Strm Unit", "strmCorec Unit Unit (fun s => s) (fun s => s) unit");
  ok &= normal_roundtrip("Map Nat Nat -> Nat", "fun m => mapGet m 0");
  ok &= normal_roundtrip("Map Nat Nat -> Map Nat Nat", "fun m => mapSet m 0 1");
  /* Wide normal forms must check as Wide, including inside open functions. */
  ok &= normal_roundtrip("Wide", "wideOf 7");
  ok &= normal_roundtrip("Wide", "wideMul 18446744073709551615 18446744073709551615");
  ok &= normal_roundtrip("Option Wide", "some (wideOf 7)");
  ok &= normal_roundtrip("Nat -> Flag", "fun x => wideEq (wideMul x 4294967296) (wideOf 7)");
  ok &= normal_roundtrip("Nat -> Flag", "fun x => wideLe (pair x 0) (wideMul x x)");
  /* Cubical composition visits both Nat limbs, including below Option. */
  ok &= domain("def compose : Path Wide "
               "(hcomp Wide i0 (fun (i : I) => [ ]) (wideOf 7)) (wideOf 7) := refl", NULL);
  ok &= domain("def compose : Path (Option Wide) "
               "(hcomp (Option Wide) i0 (fun (i : I) => [ ]) (some (wideOf 7))) "
               "(some (wideOf 7)) := refl", NULL);
  ok &= domain("def product : Path Wide (wideMul 18446744073709551615 18446744073709551615) "
               "(pair 18446744073709551614 1) := refl", NULL);
  ok &= domain("def bad : Wide := pair flagYes 0", "TYPE_MISMATCH");
  ok &= domain("def bad : Wide := pair 0 flagYes", "TYPE_MISMATCH");
  ok &= checked_in("def W : Type 0 := Wide\n", "def bad : W := pair 0 7", ORIGIN_PROGRAM, CHECK_GUEST, "REFUSE_KIT");
  /* Recursive occurrences under function domains remain forbidden in paths. */
  ok &= domain("family Bad := base | mkBad (x : Bad) "
               "(p : Path (Bad -> Bad) (fun (y : Bad) => x) (fun (y : Bad) => x))",
               "DOMAIN_FAMILY");
  /* The empty domain (sealed-lang S2, R21) lexes, parses and checks. */
  ok &= domain("", NULL);
  /* Elimination consumes its scrutinee before applying a functional result. */
  ok &= guest("def applyUnit : Unit -> Unit -> Unit := fun (u : Unit) (v : Unit) => "
              "elim (fun (w : Unit) => Unit -> Unit) (fun x => x) u v", NULL);
  ok &= guest("def applySum : Sum Unit Unit -> Unit -> Unit := fun (s : Sum Unit Unit) (v : Unit) => "
              "elim (fun (t : Sum Unit Unit) => Unit -> Unit) (fun a x => x) (fun b x => x) s v", NULL);
  ok &= guest("def choose : Sum Unit Unit -> Unit := "
              "elim (fun (s : Sum Unit Unit) => Unit) (fun u => u) (fun u => u)", NULL);
  ok &= normal_roundtrip("Unit -> Unit", "fun (u : Unit) => elim (fun (v : Unit) => Unit) unit u");
  ok &= normal_roundtrip("Sum Unit Unit -> Unit", "fun (s : Sum Unit Unit) => "
                         "elim (fun (t : Sum Unit Unit) => Unit) (fun u => u) (fun u => u) s");
  ok &= normal_roundtrip("(A : Type 0) -> (s : Sum A Unit) -> Path (Sum A Unit) s s", "fun (A : Type 0) (s : Sum A Unit) => "
                         "elim (fun (t : Sum A Unit) => Path (Sum A Unit) t t) (fun a => refl) (fun u => refl) s");
  ok &= guest("def s : Sum Unit Unit := inl unit\n"
              "def left : (v : Unit) -> Path Unit (elim (fun (t : Sum Unit Unit) => Unit -> Unit) "
              "(fun a x => x) (fun b x => unit) s v) v := fun v => refl\n"
              "def t : Sum Unit Unit := inr unit\n"
              "def right : (v : Unit) -> Path Unit (elim (fun (t : Sum Unit Unit) => Unit -> Unit) "
              "(fun a x => x) (fun b x => unit) t v) unit := fun v => refl\n"
              "def one : (v : Unit) -> Path Unit (elim (fun (u : Unit) => Unit -> Unit) "
              "(fun x => x) unit v) v := fun v => refl", NULL);
  ok &= guest("def bad : Unit -> Unit := fun (u : Unit) => elim (fun v => unit) unit u", "TYPE_MISMATCH");
  ok &= guest("def bad : Unit -> Unit := fun (u : Unit) => "
              "elim (fun (t : Sum Unit Unit) => Unit) (fun a => a) (fun b => b) u", "TYPE_MISMATCH");
  ok &= guest("def bad : Unit -> Unit := fun (u : Unit) => "
              "elim (fun (v : Unit) => Unit) unit (inl u)", "TYPE_INFER");
  /* Family eliminators can await their scrutinee. The arity comes from
     the final motive domain, including for named and indexed motives. */
  ok &= domain("family N := zero | succ (pred : N)\n"
               "def id : N -> N := elim (fun (n : N) => N) zero (fun n ih => succ ih)", NULL);
  ok &= domain("family N := zero | succ (pred : N)\n"
               "def P : N -> Type 0 := fun n => N\n"
               "def id : N -> N := elim P zero (fun n ih => succ ih)", NULL);
  ok &= normal_roundtrip_in("family N := zero | succ (pred : N)", "N -> N",
                            "elim (fun n => N) zero (fun n ih => succ ih)");
  ok &= domain("family N := zero | succ (pred : N)\n"
               "family V : N -> Type 0 := nilV : V zero | consV (vlen : N) (tailV : V vlen) : V (succ vlen)\n"
               "def id : (n : N) -> V n -> N := fun n => "
               "elim (fun (k : N) (v : V k) => N) zero (fun k t ih => succ ih)", NULL);
  ok &= domain("family N := zero | succ (pred : N)\n"
               "family V : N -> Type 0 := nilV : V zero | consV (vlen : N) (tailV : V vlen) : V (succ vlen) | altV (altLen : N) : V altLen\n"
               "def id : (n : N) -> V n -> N := fun n => "
               "elim (fun (k : N) (v : V k) => N) zero (fun k t ih => succ ih) (fun k => k)", NULL);
  /* A saturated eliminator with a functional result still consumes the
     scrutinee before the result arguments. */
  ok &= domain("family N := zero | succ (pred : N)\n"
               "def id : N -> N -> N := fun n => elim (fun (k : N) => N -> N) (fun x => x) (fun k ih x => succ (ih x)) n\n"
               "def reduction : Path N (id (succ zero) zero) (succ zero) := refl", NULL);
  /* Bare indexed motives accept and check annotations on later binders. */
  ok &= domain("family N := zero | succ (pred : N)\n"
               "family V : N -> Type 0 := nilV : V zero | consV (vlen : N) (tailV : V vlen) : V (succ vlen)\n"
               "def id : (n : N) -> V n -> N := fun n v => "
               "elim (fun k => fun (t : V k) => N) zero (fun k t ih => succ ih) v", NULL);
  ok &= domain("family N := zero | succ (pred : N)\n"
               "family V : N -> Type 0 := nilV : V zero | consV (vlen : N) (tailV : V vlen) : V (succ vlen)\n"
               "def bad : (n : N) -> V n -> N := fun n v => "
               "elim (fun k => fun (t : N) => N) zero (fun k t ih => succ ih) v", "TYPE_MISMATCH");
  ok &= domain("family F := makeF [ i1 -> missing ]", "DOMAIN_FAMILY");
  ok &= domain("family F := makeF [ ]", "DOMAIN_FAMILY");
  /* A path constructor's fields are not record projections: projection
     would discard its boundary at a neutral interval. */
  ok &= domain("family Only := arc (arcFrom : Only) (arcTo : Only) (i : I) "
               "[ ~i -> arcFrom, i -> arcTo ]\n"
               "def bad : (x : Only) -> (y : Only) -> Path Only (arcFrom x) (arcFrom y) := "
               "fun x y => fun (i : I) => arcFrom (arc x y i)", "NAME_UNKNOWN");
  ok &= domain("family T := pt (value : Nat) | arc (previous : T) (i : I) "
               "[ ~i -> pt (fold (fun n => n) 1 previous), i -> pt (fold (fun n => n) 1 previous) ]", "HIT_BOUNDARY");
  /* Indexed families and blocks (S6). hiit-wrong-index: an end of a path
     constructor is the family at another index. hiit-no-result: a
     constructor of an indexed family states no result. block-order: a
     header names a later sort of its block. index-prop: Prop is not a type
     in an index telescope (rule R4). block-ok: a field names a later sort. */
  ok &= domain("family Sz := zs | ss (szPrev : Sz)\n"
               "family V : Sz -> Type 0 := vnil : V zs | vcons (vSize : Sz) (vTail : V vSize) : V (ss vSize) "
               "| vbad (badSize : Sz) (badTail : V badSize) (i : I) : V (ss badSize) "
               "[ ~i -> vcons badSize badTail, i -> badTail ]", "HIT_INDEX");
  ok &= domain("family Sz := zs | ss (szPrev : Sz)\n"
               "family V : Sz -> Type 0 := vnil | vcons (vSize : Sz) (vTail : V vSize) : V (ss vSize)", "HIT_INDEX");
  ok &= domain("family P0 : Q0 -> Type 0 := p0 : P0 q0 and Q0 := q0", "BLOCK_ORDER");
  /* hiit-wrong-head: the result of a constructor is not its family. */
  ok &= domain("family Sz := zs | ss (szPrev : Sz)\n"
               "family V : Sz -> Type 0 := vnil : Sz | vcons (vSize : Sz) (vTail : V vSize) : V (ss vSize)", "HIT_INDEX");
  ok &= domain("family W : Prop -> Type 0 := w0", "NAME_UNKNOWN");
  ok &= domain("family Ch := gen | adopt (adoptOf : Ch) (adoptBy : Rt adoptOf) "
               "and Rt : Ch -> Type 0 := rat (ratOf : Ch) : Rt ratOf", NULL);
  /* Index arguments are not constructor parameters in point or path cases. */
  ok &= domain("family Sz := zs | ss (pred : Sz)\n"
               "family V (A : Type 0) : Sz -> Type 0 := vn : V A zs "
               "| vc (item : A) : V A (ss zs) "
               "| seg (i : I) : V A zs [ ~i -> vn A, i -> vn A ]\n"
               "def result : Path Nat (fold 0 (fun a => a) refl (vc Nat 7)) 7 := refl", NULL);
  /* A transport's printed result must still inhabit the destination fibre. */
  ok &= normal_roundtrip_in("family Sz := zs | ss (pred : Sz)\n"
                            "family V (A : Type 0) : Sz -> Type 0 := vn : V A zs | vg (vgOf : A) : V A zs",
                            "V Nat zs", "transp (fun (i : I) => V Nat zs) i0 (vn Nat)");
  ok &= normal_roundtrip_in("family Sz := zs | ss (pred : Sz) "
                            "| edge (i : I) [ ~i -> zs, i -> ss zs ]\n"
                            "family V : Sz -> Type 0 := vn : V zs | vc : V (ss zs)",
                            "V (ss zs)", "transp (fun (i : I) => V (edge i)) i0 vn");
  ok &= normal_roundtrip_in("family Even := ez | es (oddPrev : Odd) "
                            "and Odd := os (evenPrev : Even)",
                            "Even", "transp (fun (i : I) => Even) i0 (es (os ez))");
  ok &= domain("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)\n"
               "def result : Nat := fold 0 (fun n => natAdd n 1) (es (os ez))", "TYPE_MISMATCH");
  /* Block folds print their targets before their constructor cases. */
  ok &= normal_roundtrip_in("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)",
                            "Even -> Nat", "fun x => fold Nat Unit 0 (fun u => 1) (fun n => unit) x");
  ok &= normal_roundtrip_in("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)",
                            "Odd -> Unit", "fun x => fold Nat Unit 0 (fun u => 1) (fun n => unit) x");
  ok &= domain("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)\n"
               "def point : Path Nat (fold Nat Unit 0 (fun u => 1) (fun n => unit) (es (os ez))) 1 := refl\n"
               "def other : Path Unit (fold Nat Unit 0 (fun u => 1) (fun n => unit) (os ez)) unit := refl", NULL);
  /* A recursive field of a sibling sort is typed at the target of that
     sort, and it folds at that sort. */
  ok &= domain("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)\n"
               "def one : Path Nat (fold Nat Unit 0 (fun (u : Unit) => 1) (fun (n : Nat) => unit) (es (os ez))) 1 := refl", NULL);
  ok &= domain("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)\n"
               "def two : Path (Option Nat) (fold (Option Nat) (Option Nat) (some 0) (fun (u : Option Nat) => bind u (fun (a : Nat) => natAdd a 1))"
               " (fun (n : Option Nat) => bind n (fun (a : Nat) => natAdd a 1)) (es (os ez))) (some 2) := refl", NULL);
  /* block-fold-extra: a block fold with an extra argument before the
     value. Without the arity test the extra argument is never read. */
  ok &= domain("family Even := ez | es (oddPrev : Odd) and Odd := os (evenPrev : Even)\n"
               "def bad : Nat := fold (Even -> Nat) Unit (fun (e : Even) => 0) (fun (u : Unit) => fun (e : Even) => 1) "
               "(fun (g : Even -> Nat) => unit) unit ez", "TYPE_MISMATCH");
  /* A path field over a sibling sort folds at that sibling. */
  ok &= domain("family Box := box (boxLeft : Item) (boxRight : Item) (boxPath : Path Item boxLeft boxRight) "
               "and Item := item\n"
               "def result : Path Nat 7 7 := fun (i : I) => "
               "fold Nat Unit (fun x y p => elim (fun (u : Unit) => Nat) 7 (p @ i)) unit (box item item refl)", NULL);
  /* Every sort's cases must use the scrutinee's parameter telescope. */
  ok &= domain("family F (m : Flag) := makeF (fValue : Nat) and G (n : Nat) := makeG\n"
               "def result : Unit := fold Unit Unit (fun x => unit) unit (makeG 7)", "TYPE_MISMATCH");
  ok &= domain("family F (m : Nat) := makeF (fValue : Nat) and G := makeG\n"
               "def result : Unit := fold Unit Unit (fun x => unit) unit makeG", "TYPE_MISMATCH");
  ok &= domain("family L (n : Nat) (e : Path Nat n n) := leftL (lValue : Nat) "
               "and R (n : Nat) (e : Path Nat n n) := rightR (rLeft : L n e)\n"
               "def firstL : Path Nat (fold Nat Unit (fun v => v) (fun v => unit) (leftL 7 refl 8)) 8 := refl\n"
               "def secondR : Path Unit (fold Nat Unit (fun v => v) (fun v => unit) (rightR 7 refl (leftL 7 refl 8))) unit := refl", NULL);
  /* Header folds must not see the zeroed, reserved constructor signatures. */
  ok &= domain("family A := a (n : Nat) and B (x : A) (y : fold Unit x) := b\n"
               "def value : B (a 0) unit := b (a 0) unit", "HIT_BOUNDARY");
  /* A later sort's universe propagates backwards through the block. */
  ok &= domain("family Low := low (high : High) and High := highCtor (big : Type 0)\n"
               "def small : Type 0 := Low", "TYPE_MISMATCH");
  ok &= domain("family Low := low (high : High) and High := highCtor (big : Type 0)\n"
               "def large : Type 1 := Low", NULL);
  ok &= domain("family F : ((G : Type 0) -> G -> G) -> Type 0 := "
               "mk (x : (T : Type 0) -> T -> T) : F x and G := g", NULL);
  ok &= domain("family F (G : Nat) : Path Nat G G -> Type 0 := mk (x : Path Nat G G) : F G x and G := g", NULL);
  ok &= domain("state State : Nat -> Type 0 := st (counter : Nat) : State counter", "REFUSE_STATE");
  ok &= domain("family U := u\n"
               "family T := pt (value : Nat) | arc (i : I) "
               "[ ~i -> pt (fold 0 u), i -> pt (fold 0 u) ]", NULL);
  ok &= domain("family T (n : Nat) := leafT (v : Nat) | nodeT (l : T 0) (r : T n)", "DOMAIN_FAMILY");
  /* A type constructor is a cell signature (S3, rule R1): a cons list, a
     value parameter, a parameter in no constructor, an and block and two
     generators for one parameter (open point QA1) are refused. */
  ok &= domain("family Lst (A : Type 0) := lstNil | lstCons (lstHead : A) (lstTail : Lst A)", "REFUSE_CELL");
  ok &= domain("family Tagged (A : Type 0) (n : Nat) := tagged (taggedOf : A)", "REFUSE_CELL");
  ok &= domain("family Phantom (A : Type 0) := phantom", "REFUSE_CELL");
  ok &= domain("family Even (A : Type 0) := ez | es (oddPrev : Odd A) and Odd (A : Type 0) := os (evenPrev : Even A)", "REFUSE_CELL");
  ok &= domain("family Two (A : Type 0) := genL (genLOf : A) | genR (genROf : A)", "REFUSE_CELL");
  /* Aliases and indices must not hide type arguments from the cell check. */
  ok &= domain("def U : Type 1 := Type 0\n"
               "family AliasList (A : U) := aliasNil | aliasCons (aliasHead : A) (aliasTail : AliasList A)", "REFUSE_CELL");
  ok &= domain("def U : Type 1 := Type 0\n"
               "family AliasCell (A : U) := aliasEta (aliasValue : A)", NULL);
  ok &= domain("family IndexedList : Type 0 -> Type 0 := idxNil (idxA : Type 0) : IndexedList idxA "
               "| idxCons (idxB : Type 0) (idxHead : idxB) (idxTail : IndexedList idxB) : IndexedList idxB", "REFUSE_CELL");
  ok &= domain("def U : Type 1 := Type 0\n"
               "family IndexedAlias : U -> Type 0 := indexedAlias (indexedType : U) : IndexedAlias indexedType", "REFUSE_CELL");
  ok &= domain("family Hkt (F : Type 0 -> Type 0) := hktNil | hktNode (hktValue : F Nat) (hktTail : Hkt F)", "REFUSE_CELL");
  ok &= domain("def Kind : Type 1 := Type 0 -> Type 0\n"
               "family HktAlias (F : Kind) := hktAliasNil", "REFUSE_CELL");
  /* Fixed operation labels are closed base data in a cell signature. */
  ok &= domain("family Labelled (A : Type 0) := labelledEta (labelledValue : A) "
               "| labelledNode (labelledTag : Nat) (labelledTail : Labelled A)", NULL);
  ok &= domain("family ClosedFn (A : Type 0) := closedEta (closedValue : A) "
               "| closedNode (closedLabel : (n : Nat) -> Path Nat n n) (closedTail : ClosedFn A)", NULL);
  ok &= domain("family BadLabel (A : Type 0) := badEta (badValue : A) "
               "| badNode (badLabel : Unit -> A) (badTail : BadLabel A)", "REFUSE_CELL");
  ok &= domain("family Wrapped (A : Type 0) := wrappedEta (wrappedValue : A) "
               "| wrappedNode (wrappedTail : Option (Wrapped A))", "REFUSE_CELL");
  ok &= domain("family F := makeF (field : Nat) (field : Flag)", "REFUSE_NAME");
  ok &= domain("family F := makeF (makeF : Nat)", "REFUSE_NAME");
  ok &= domain("family F := makeF (firstField : Nat) (secondField : Flag)", NULL);
  ok &= domain("family F := a (field : Nat) | b (field : Nat)", "REFUSE_NAME");
  ok &= domain("def s : Sum Nat Nat := inl 7\ndef bad : Sum Flag Nat := bind s (fun x => inr x)", "TYPE_MISMATCH");
  ok &= domain("family Lot (n : Nat) := makeLot (amount : Nat)\n"
               "def s : Sum Nat Nat := inl 0\n"
               "def f : (n : Nat) -> Nat -> Lot n := fun n x => makeLot n x\n"
               "def bad : (n : Nat) -> Lot n := first (pair (either f f s) 0)", "TYPE_MISMATCH");
  ok &= domain("def bad : Type 1 := Nat", "TYPE_MISMATCH");
  ok &= domain("def bad : Type 2 := Type 1", "TYPE_UNIVERSE");
  ok &= domain("family U := makeU (decode : Type 0)\ndef bad : Type 0 := U", "TYPE_MISMATCH");
  ok &= domain("family U := makeU (decode : Type 0)\nfamily W := makeW (wrapped : U)\ndef bad : Type 0 := W", "TYPE_MISMATCH");
  ok &= domain("family Box (A : Type 1) := box (unbox : A)\ndef bad : Type 0 := Box (Type 0)", "TYPE_MISMATCH");
  ok &= domain("family U := makeU (decode : Type 0)\ndef good : Type 1 := U", NULL);
  ok &= domain("def bad : Type 0 := Path (Type 0) Nat Nat", "TYPE_MISMATCH");
  ok &= domain("def good : Type 1 := Path (Type 0) Nat Nat", NULL);
  ok &= domain("def ConstNat : Nat -> Type 0 := fun n => Nat\n"
               "state State := makeState (count : Nat) (other : ConstNat count)\n"
               "def init : State := makeState 3 7\n"
               "def value : Path Nat (other init) 7 := refl", NULL);
  ok &= domain("state State := makeState (count : Nat) (proof : Path Nat count count)", "REFUSE_STATE");
  ok &= domain("family U := makeU (decode : Type 0)\n"
               "def bad : Type 0 := Path U (makeU Nat) (makeU Nat)", "TYPE_MISMATCH");
  ok &= domain("family U := makeU (decode : Type 0)\n"
               "def good : Type 1 := Path U (makeU Nat) (makeU Nat)", NULL);
  ok &= domain("family U := makeU (decode : Type 0)\n"
               "family W := makeW (proof : Path U (makeU Nat) (makeU Nat))\n"
               "def bad : Type 0 := W", "TYPE_MISMATCH");
  ok &= domain("family U := makeU (decode : Type 0)\n"
               "family W := makeW (proof : Path U (makeU Nat) (makeU Nat))\n"
               "def good : Type 1 := W", NULL);
  ok &= domain("def eta : (p : Prod Nat Nat) -> Path (Prod Nat Nat) (pair (first p) (second p)) p := fun p => refl", NULL);
  ok &= domain("def eta : (p : Sigma (n : Nat) (Path Nat n n)) -> Path (Sigma (n : Nat) (Path Nat n n)) (pack (witness p) (payload p)) p := fun p => refl", NULL);
  /* A cofamily is a cocell signature (S4, rule R1): one type parameter, one
     clause, exactly one observation `A`, and cofields `D A` or `E -> D A`
     with E closed. */
  ok &= domain("family Size := sz0 | szS (szPrev : Size)\n"
               "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)", NULL);
  ok &= domain("cofamily Tree (A : Type 0) := treeCorec (treeLabel : A) (treeLeft : Tree A) (treeRight : Tree A)", NULL);
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Br (A : Type 0) := brCorec (brHere : A) (brNext : Lab -> Br A)", NULL);
  ok &= domain("cofamily Ident (A : Type 0) := identCorec (identOut : A)", NULL);
  /* Closed labels are judged after normalization. Erased references to
     the parameter, self and earlier observations need no local context. */
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Br (A : Type 0) := brCorec (brHere : A) "
               "(brNext : ((fun (x : A) => Lab) brHere) -> Br A)\n"
               "def branch : Br Lab := brCorec Lab Lab (fun (s : Lab) => s) (fun (s : Lab) (e : Lab) => e) l0\n"
               "def branchLaw : Path Lab (brHere Lab (brNext Lab branch l1)) l1 := refl", NULL);
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Br (A : Type 0) := brCorec (brHere : A) "
               "(brNext : ((fun (T : Type 0) => Lab) (Br A)) -> Br A)", NULL);
  ok &= domain("cofamily Hi (A : Type 1) := hiCorec (hiOut : A) "
               "(hiType : Type 0 -> Hi A) (hiNat : Nat -> Hi A)", NULL);
  ok &= domain("cofamily Dep (A : Type 0) := depCorec (depOut : A) "
               "(depNext : Path A depOut depOut -> Dep A)", "REFUSE_CELL");
  ok &= domain("def U : Type 1 := Type 0\n"
               "cofamily AliasCo (A : U) := aliasCoCorec (aliasCoOut : A) (aliasCoNext : AliasCo A)", NULL);
  ok &= domain("cofamily Np := npCorec (npOut : Nat)", "REFUSE_CELL");
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Vp (n : Lab) := vpCorec (vpOut : Lab)", "REFUSE_CELL");
  ok &= domain("cofamily Tp (A : Type 0) (B : Type 0) := tpCorec (tpOut : A)", "REFUSE_CELL");
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Ix (A : Type 0) : Lab -> Type 0 := ixCorec (ixOut : A) : Ix A l0", "REFUSE_CELL");
  ok &= domain("cofamily Ab (A : Type 0) := abCorec (abOut : A) and Other := other", "REFUSE_CELL");
  ok &= domain("cofamily No (A : Type 0) := noCorec (noNext : No A)", "REFUSE_CELL");
  ok &= domain("cofamily Two (A : Type 0) := twoCorec (twoA : A) (twoB : A)", "REFUSE_CELL");
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Tg (A : Type 0) := tgCorec (tgOut : A) (tgTag : Lab)", "REFUSE_CELL");
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Dl (A : Type 0) := dlCorec (dlOut : A) (dlNext : Dl Lab)", "REFUSE_CELL");
  ok &= domain("cofamily Dd (A : Type 0) := ddCorec (ddOut : A) (ddNext : Dd (Dd A))", "REFUSE_CELL");
  ok &= domain("cofamily Ad (A : Type 0) := adCorec (adOut : A) (adNext : A -> Ad A)", "REFUSE_CELL");
  ok &= domain("cofamily Pf (A : Type 0) := pfCorec (pfOut : A) (pfT : Pf A) (pfP : Path (Pf A) pfT pfT)", "REFUSE_CELL");
  ok &= domain("cofamily Cf (A : Type 0) := cfCorec (cfOut : A) (cfNext : Cf A -> List (Cf A))", "REFUSE_CELL");
  ok &= domain("cofamily Lu (A : Type 0) := luCorec (luOut : A) (luNext : Type 0 -> Lu A)", "REFUSE_CELL");
  /* `sealed family` and `law def` are domain-only modifiers (the law-only rule).
     A sealed family is a cell monad; a program cannot use either. */
  ok &= domain("sealed family Sl (A : Type 0) := slEta (slOf : A)", NULL);
  ok &= domain("sealed family Sl (A : Type 0) := slEta (slOf : A)\n"
               "law def slOut : (A : Type 0) -> Sl A -> A := fun A c => fold (fun a => a) c", NULL);
  ok &= domain("sealed family Sc := sc0 | sc1", "REFUSE_CELL");
  ok &= guest("sealed family Sl (A : Type 0) := slEta (slOf : A)", "REFUSE_DATA");
  ok &= guest("law def lawId : Type 1 := Type 0", "REFUSE_DATA");
  /* slOut is a law def (the law-only rule): a guest use outside a law type is
     refused, a use in a Trunc1 argument is not law-only, and a program
     def cannot take the name of the law def. */
  ok &= law_guest("def peek : Sl Size -> Size := fun c => slOut Size c", "REFUSE_LAW");
  ok &= law_guest("def settle : (c : Sl Size) -> Trunc1 (Path Size (slOut Size c) sz0) -> Size :=\n"
                  "  fun c p => sz0", NULL);
  ok &= law_guest("def slOut : Size := sz0", "REFUSE_NAME");
  /* The generated names are R4 names: a bisimulation name, a destructor
     name and a corecursor name that an earlier def holds are refused. */
  ok &= domain("def StrmBisim : Type 1 := Type 0\n"
               "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)", "REFUSE_NAME");
  ok &= domain("def strmTail : Type 1 := Type 0\n"
               "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)", "REFUSE_NAME");
  ok &= domain("def strmCorec : Type 1 := Type 0\n"
               "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)", "REFUSE_NAME");
  /* The elaborated destructors and corecursor compute by conversion: the
     head of the corecursor is the observation of the seed, and its tail is
     the corecursor at the next seed. */
  ok &= domain("family Size := sz0 | szS (szPrev : Size)\n"
               "cofamily Strm (A : Type 0) := strmCorec (strmHead : A) (strmTail : Strm A)\n"
               "def nats : Strm Size := strmCorec Size Size (fun (s : Size) => s) (fun (s : Size) => szS s) sz0\n"
               "def headLaw : Path Size (strmHead Size nats) sz0 := refl\n"
               "def tailLaw : Path (Strm Size) (strmTail Size nats) (strmCorec Size Size (fun (s : Size) => s) (fun (s : Size) => szS s) (szS sz0)) := refl", NULL);
  ok &= domain("family Lab := l0 | l1\n"
               "cofamily Br (A : Type 0) := brCorec (brHere : A) (brNext : Lab -> Br A)\n"
               "def brStep : Lab -> Lab -> Lab := fun (s : Lab) (e : Lab) => e\n"
               "def brAll : Br Lab := brCorec Lab Lab (fun (s : Lab) => s) brStep l0\n"
               "def brLaw : Path Lab (brHere Lab (brNext Lab brAll l1)) l1 := refl", NULL);
  ok &= normal_roundtrip("Nat -> (A : Type 0) -> A -> A",
    "fun (i0 : Nat) (A : Type 0) (a : A) => transp (fun (i : I) => A) (~i1) a");
  /* Guest mode (orbit-lang S3): a program with no kit name checks, and a Nat
     literal is a kit item. The second row passes in kit mode only if the mode
     is wrong. */
  ok &= guest("def keep : Sum Unit Unit -> Sum Unit Unit := fun c => c", NULL);
  ok &= guest("def three : Nat := 3", "REFUSE_KIT");
  /* S11b U2 (Q-S11-6 (a), Q-S11b-4 (a)): Flag elim (small, large, roundtrip)
     and VIS_LAW base rules R1..R10 (guest = REFUSE_KIT, kit marks law_only). */
  ok &= normal_roundtrip("Flag -> Nat", "fun (f : Flag) => elim (fun (g : Flag) => Nat) 1 2 f");
  ok &= domain("def flagAbs : (G : Type 0) -> Path Flag flagYes flagNo -> G :=\n"
               "  fun (G : Type 0) (e : Path Flag flagYes flagNo) =>\n"
               "    transp (fun (i : I) => elim (fun (g : Flag) => Type 0) Unit G (e @ i)) i0 unit", NULL);
  ok &= guest("def r1 : (a : Nat) -> Path Flag (natLe a a) flagYes := natLeRefl", "REFUSE_KIT");
  ok &= guest("def r2 : (a : Nat) -> Path Flag (natLe 0 a) flagYes := natLeZero", "REFUSE_KIT");
  ok &= guest("def r3 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Flag (natLe a b) flagYes -> Path Flag (natLe b c) flagYes -> Path Flag (natLe a c) flagYes := natLeTrans", "REFUSE_KIT");
  ok &= guest("def r4 : (a : Nat) -> (b : Nat) -> Path Flag (natLe b a) flagNo -> Path Flag (natLe (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a 1)) b) flagYes := natLeTotal", "REFUSE_KIT");
  ok &= guest("def r5 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Nat (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b c)))) (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a c)))) := natAddLComm", "REFUSE_KIT");
  ok &= guest("def r6 : (a : Nat) -> (b : Nat) -> Path Nat (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a (natSub b a))) (flagIf (natLe a b) b a) := natAddSubMax", "REFUSE_KIT");
  ok &= guest("def r7 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Flag (natLe (natSub a b) c) (natLe a (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b c))) := natSubGalois", "REFUSE_KIT");
  ok &= guest("def r8 : (m : Nat) -> Path Flag (natLe (option 18446744073709551615 (fun (s : Nat) => s) (natAdd (option 0 (fun (two : NonZero Nat) => natDiv m two) (nonZero 2)) (option 0 (fun (two : NonZero Nat) => natDiv m two) (nonZero 2)))) m) flagYes := natDivTwo", "REFUSE_KIT");
  ok &= guest("def r9 : (a : Nat) -> (b : Nat) -> Path Flag (natEq a b) (flagIf (natLe a b) (natLe b a) flagNo) := natEqLe", "REFUSE_KIT");
  ok &= guest("def r10 : (a : Nat) -> (b : Nat) -> Path Flag (natEq a b) flagYes -> Path Nat a b := natEqPath", "REFUSE_KIT");
  ok &= kit_law_only("def plain : (a : Nat) -> Path Flag (natLe a a) (natLe a a) := fun (a : Nat) => refl", 0);
  ok &= kit_law_only("def l1 : (a : Nat) -> Path Flag (natLe a a) flagYes := natLeRefl", 1);
  ok &= kit_law_only("def l2 : (a : Nat) -> Path Flag (natLe 0 a) flagYes := natLeZero", 1);
  ok &= kit_law_only("def l3 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Flag (natLe a b) flagYes -> Path Flag (natLe b c) flagYes -> Path Flag (natLe a c) flagYes := natLeTrans", 1);
  ok &= kit_law_only("def l4 : (a : Nat) -> (b : Nat) -> Path Flag (natLe b a) flagNo -> Path Flag (natLe (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a 1)) b) flagYes := natLeTotal", 1);
  ok &= kit_law_only("def l5 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Nat (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b c)))) (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a c)))) := natAddLComm", 1);
  ok &= kit_law_only("def l6 : (a : Nat) -> (b : Nat) -> Path Nat (option 18446744073709551615 (fun (s : Nat) => s) (natAdd a (natSub b a))) (flagIf (natLe a b) b a) := natAddSubMax", 1);
  ok &= kit_law_only("def l7 : (a : Nat) -> (b : Nat) -> (c : Nat) -> Path Flag (natLe (natSub a b) c) (natLe a (option 18446744073709551615 (fun (s : Nat) => s) (natAdd b c))) := natSubGalois", 1);
  ok &= kit_law_only("def l8 : (m : Nat) -> Path Flag (natLe (option 18446744073709551615 (fun (s : Nat) => s) (natAdd (option 0 (fun (two : NonZero Nat) => natDiv m two) (nonZero 2)) (option 0 (fun (two : NonZero Nat) => natDiv m two) (nonZero 2)))) m) flagYes := natDivTwo", 1);
  ok &= kit_law_only("def l9 : (a : Nat) -> (b : Nat) -> Path Flag (natEq a b) (flagIf (natLe a b) (natLe b a) flagNo) := natEqLe", 1);
  ok &= kit_law_only("def l10 : (a : Nat) -> (b : Nat) -> Path Flag (natEq a b) flagYes -> Path Nat a b := natEqPath", 1);
  if (ok) puts("domain regressions: passed");
  return ok ? 0 : 1;
}
