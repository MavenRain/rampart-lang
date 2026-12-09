/* The R2 minimality verifier (S21; Q-S0-3 (a), Q-S21-5 (a) to Q-S21-7 (a),
   Q-S21-9 (a) to Q-S21-11 (a)). It checks docs/R2-MINIMALITY.md, the table
   of the 54 base-span rows, against 4 rules:
     (i)   the span path starts with one of the 3 permitted prefixes;
     (ii)  the row cites path:start-end and agrees with src/pinmap.c,
           src/front/plantab.c and pins/spans.tsv;
     (iii) the declared corpus witness FILE:DEF reaches a model symbol of
           the row through the def bodies of domain/domain.lang;
     (iv)  each operation row names a non-law model def that has a direct
           own-step token (branch, arithmetic, literal or constant row).
   Only row 31 (OI-39) can carry a waiver. The symbol to row map is that of
   src/pinmap.c, queried through pinmap_collect_program, plus the narrow
   supplement of Q-S21-10 (a) and Q-S21-11 (a) (OI-40). The tool reads its
   files below the current directory, which must be the repository root. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "front/ast.h"
#include "front/base.h"
#include "front/lexer.h"
#include "front/parser.h"
#include "front/plantab.h"
#include "pinmap.h"

#define ROWS PINMAP_ROW_COUNT
#define ARENA_LIMIT ((size_t)1 << 30)
#define CELL_MAX 256u
#define COLS 7u
#define WAIVED_IDX 30u
#define WAIVED_CELL "WAIVED (OI-39)"
#define CORPUS_MAX 64u
#define CHUNK 65536u
#define DOMAIN_FILE "domain/domain.lang"
#define SPANS_FILE "pins/spans.tsv"
#define TABLE_FILE "docs/R2-MINIMALITY.md"

typedef enum {
  MIN_OK,
  MIN_TABLE,
  MIN_RULE_I,
  MIN_RULE_II,
  MIN_RULE_III_MISSING,
  MIN_RULE_III_UNREACHED,
  MIN_RULE_IV,
  MIN_WAIVER
} MinCode;

typedef struct {
  char name[CELL_MAX];
  char kind[CELL_MAX];
  char path[CELL_MAX];
  char span[CELL_MAX];
  char witness[CELL_MAX];
  char own[CELL_MAX];
} Row;

typedef struct {
  char name[CELL_MAX];
  char span[CELL_MAX];
} PinLine;

typedef struct {
  const char *name;
  int row;   /* the 0-based pin row of the symbol, or -1 */
  Decl *def; /* the domain def with this name, or NULL */
  int seen;  /* the mark of the reach search */
} Sym;

typedef struct {
  const char *file;
  DeclList decls;
} Corpus;

typedef struct {
  Arena arena;
  DeclList domain;
  Sym *syms;
  size_t sym_count;
  size_t *queue;
  Corpus corpus[CORPUS_MAX];
  size_t corpus_count;
  char cause[512];
} Ctx;

typedef struct {
  Ctx ctx;
  Row rows[ROWS];
  PinLine pins[ROWS];
} Run;

static Run RUN;

/* Records the cause of a failure and returns CODE. */
static MinCode fail(Ctx *c, MinCode code, const char *fmt, ...) {
  va_list args;
  va_start(args, fmt);
  vsnprintf(c->cause, sizeof c->cause, fmt, args);
  va_end(args);
  return code;
}

static int starts_with(const char *text, const char *prefix) {
  return strncmp(text, prefix, strlen(prefix)) == 0;
}

static int name_in(const char *const *set, size_t count, const char *name) {
  for (size_t i = 0; i < count; i++)
    if (strcmp(set[i], name) == 0) return 1;
  return 0;
}

/* Rule (i): the 3 permitted path prefixes and the Path cell of each. */
static const struct {
  const char *prefix;
  const char *cell;
} PATHS[] = {
  {"crates/network-libp2p/src/", "ok (libp2p)"},
  {"crates/consensus/primary/src/network/", "ok (primary)"},
  {"crates/consensus/worker/src/network/", "ok (worker)"},
};

/* The Path cell of PATH, or NULL when PATH is outside the 3 prefixes. */
static const char *path_class(const char *path) {
  if (strstr(path, "..") != NULL) return NULL;
  for (size_t i = 0; i < sizeof PATHS / sizeof PATHS[0]; i++)
    if (starts_with(path, PATHS[i].prefix)) return PATHS[i].cell;
  return NULL;
}

/* Rule (ii): parses `path:start-end` with 1 <= start <= end. */
static int span_parse(const char *span, char path[CELL_MAX], unsigned long *start, unsigned long *end) {
  const char *colon = strrchr(span, ':');
  char *stop = NULL;
  size_t plen = colon == NULL ? 0u : (size_t)(colon - span);
  if (plen == 0u || plen >= CELL_MAX || colon[1] < '0' || colon[1] > '9') return 0;
  *start = strtoul(colon + 1, &stop, 10);
  if (stop[0] != '-' || stop[1] < '0' || stop[1] > '9') return 0;
  *end = strtoul(stop + 1, &stop, 10);
  if (stop[0] != '\0' || *start < 1ul || *start > *end) return 0;
  memcpy(path, span, plen);
  path[plen] = '\0';
  return 1;
}

/* Rule (iii): the corpus is test/law/X.lang, test/eval/X.lang,
   examples/skill/X.lang and domain/t1.lang (Q-S21-5 (a)). */
static const char *const CORPUS_DIRS[] = {"test/law/", "test/eval/", "examples/skill/"};

static int corpus_path_ok(const char *file) {
  size_t len = strlen(file);
  if (len <= 5u || strcmp(file + len - 5u, ".lang") != 0 || file[0] == '/' || strstr(file, "..") != NULL)
    return 0;
  if (strcmp(file, "domain/t1.lang") == 0) return 1;
  for (size_t i = 0; i < sizeof CORPUS_DIRS / sizeof CORPUS_DIRS[0]; i++) {
    size_t skip = starts_with(file, CORPUS_DIRS[i]) ? strlen(CORPUS_DIRS[i]) : 0u;
    if (skip > 0u) return strchr(file + skip, '/') == NULL && strlen(file + skip) > 5u;
  }
  return 0;
}

/* The waiver guard (Q-S21-9 (a)): 1 = the row is waived, 0 = no waiver,
   -1 = a waiver that is not permitted. */
static int waiver_state(size_t idx, const char *witness, const char *own) {
  if (strstr(witness, "WAIVED") == NULL && strstr(own, "WAIVED") == NULL) return 0;
  if (idx == WAIVED_IDX && strcmp(witness, WAIVED_CELL) == 0 && strcmp(own, WAIVED_CELL) == 0) return 1;
  return -1;
}

/* Copies one trimmed cell. A cell in one pair of backticks loses the pair. */
static int cell_copy(char out[CELL_MAX], const char *from, size_t len) {
  for (; len > 0u && from[0] == ' '; len--) from++;
  for (; len > 0u && from[len - 1u] == ' '; len--) {}
  if (len >= 2u && from[0] == '`' && from[len - 1u] == '`' && memchr(from + 1, '`', len - 2u) == NULL) {
    from++;
    len -= 2u;
  }
  if (len >= CELL_MAX) return 0;
  memcpy(out, from, len);
  out[len] = '\0';
  return 1;
}

/* Splits `| c1 | ... | c7 |` into 7 cells. Returns 0 for another shape. */
static int row_split(const char *line, size_t len, char cells[COLS][CELL_MAX]) {
  size_t n = 0;
  if (len < 2u || line[0] != '|' || line[len - 1u] != '|') return 0;
  for (size_t at = 1; at < len; n++) {
    const char *bar = memchr(line + at, '|', len - at);
    size_t clen = (size_t)(bar - (line + at));
    if (n == COLS || !cell_copy(cells[n], line + at, clen)) return 0;
    at += clen + 1u;
  }
  return n == COLS;
}

/* Reads the data rows of the table in TEXT: the lines `| N | ...`, which
   must have 7 cells each and the numbers 1 to WANT in order. */
static int table_parse(const char *text, Row *rows, size_t want, char *cause, size_t cause_len) {
  size_t count = 0;
  const char *next = text;
  for (const char *line = text; line[0] != '\0'; line = next) {
    const char *nl = strchr(line, '\n');
    size_t len = nl == NULL ? strlen(line) : (size_t)(nl - line);
    char cells[COLS][CELL_MAX];
    char num[32];
    next = nl == NULL ? line + len : nl + 1;
    if (len < 3u || line[0] != '|' || line[1] != ' ' || line[2] < '0' || line[2] > '9') continue;
    for (; len > 0u && (line[len - 1u] == ' ' || line[len - 1u] == '\r'); len--) {}
    snprintf(num, sizeof num, "%lu", (unsigned long)(count + 1u));
    if (count == want) {
      snprintf(cause, cause_len, "more than %lu data rows", (unsigned long)want);
      return 0;
    }
    if (!row_split(line, len, cells)) {
      snprintf(cause, cause_len, "data row %s does not have 7 cells", num);
      return 0;
    }
    if (strcmp(cells[0], num) != 0) {
      snprintf(cause, cause_len, "data row %s has the number %s", num, cells[0]);
      return 0;
    }
    memcpy(rows[count].name, cells[1], CELL_MAX);
    memcpy(rows[count].kind, cells[2], CELL_MAX);
    memcpy(rows[count].path, cells[3], CELL_MAX);
    memcpy(rows[count].span, cells[4], CELL_MAX);
    memcpy(rows[count].witness, cells[5], CELL_MAX);
    memcpy(rows[count].own, cells[6], CELL_MAX);
    count++;
  }
  if (count != want) {
    snprintf(cause, cause_len, "%lu data rows, want %lu", (unsigned long)count, (unsigned long)want);
    return 0;
  }
  return 1;
}

/* Reads the 54 rows of pins/spans.tsv: name, path, start, end, hash. */
static int spans_parse(const char *text, PinLine *pins, char *cause, size_t cause_len) {
  size_t count = 0;
  const char *next = text;
  for (const char *line = text; line[0] != '\0'; line = next) {
    const char *nl = strchr(line, '\n');
    size_t len = nl == NULL ? strlen(line) : (size_t)(nl - line);
    char buf[1024];
    char *field[4];
    char *at = buf;
    size_t n = 0;
    next = nl == NULL ? line + len : nl + 1;
    if (len == 0u || line[0] == '#') continue;
    if (len >= sizeof buf || count == ROWS) {
      snprintf(cause, cause_len, "%s has a long line or more than %u rows", SPANS_FILE, ROWS);
      return 0;
    }
    memcpy(buf, line, len);
    buf[len] = '\0';
    while (n < 4u && at != NULL) {
      char *tab = strchr(at, '\t');
      field[n++] = at;
      if (tab != NULL) tab[0] = '\0';
      at = tab == NULL ? NULL : tab + 1;
    }
    if (n < 4u || strlen(field[0]) >= CELL_MAX
        || snprintf(pins[count].span, CELL_MAX, "%s:%s-%s", field[1], field[2], field[3]) >= (int)CELL_MAX) {
      snprintf(cause, cause_len, "%s row %lu is not name, path, start, end", SPANS_FILE, (unsigned long)(count + 1u));
      return 0;
    }
    memcpy(pins[count].name, field[0], strlen(field[0]) + 1u);
    count++;
  }
  if (count != ROWS) {
    snprintf(cause, cause_len, "%s has %lu rows, want %u", SPANS_FILE, (unsigned long)count, ROWS);
    return 0;
  }
  return 1;
}

/* The whole file as a NUL-terminated block, or NULL. */
static char *read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  char *buf = NULL;
  size_t used = 0;
  size_t got = CHUNK;
  if (f == NULL) return NULL;
  while (got == CHUNK) {
    char *grown = realloc(buf, used + CHUNK + 1u);
    if (grown == NULL) {
      free(buf);
      fclose(f);
      return NULL;
    }
    buf = grown;
    got = fread(buf + used, 1, CHUNK, f);
    used += got;
  }
  if (ferror(f)) {
    free(buf);
    fclose(f);
    return NULL;
  }
  fclose(f);
  buf[used] = '\0';
  *len = used;
  return buf;
}

static void ctx_init(Ctx *c) {
  memset(c, 0, sizeof *c);
  arena_init(&c->arena, ARENA_LIMIT);
}

static void ctx_free(Ctx *c) {
  arena_release(&c->arena);
  free(c->syms);
  free(c->queue);
  c->syms = NULL;
  c->queue = NULL;
}

/* Lexes and parses TEXT with the real front end and appends to OUT. */
static int parse_text(Ctx *c, const char *source, const char *text, size_t len, Origin origin, DeclList *out) {
  TokenList toks;
  Diag diag;
  memset(&toks, 0, sizeof toks);
  diag_init(&diag);
  if (lex_source(&c->arena, source, text, len, &toks, &diag)
      && parse_source(&c->arena, source, origin, &toks, out, &diag))
    return 1;
  snprintf(c->cause, sizeof c->cause, "%s does not parse: %.300s", source, diag.msg);
  return 0;
}

static const Decl *find_def(const DeclList *list, const char *name) {
  for (size_t i = 0; i < list->count; i++)
    if (list->items[i].kind == DECL_DEF && strcmp(list->items[i].name, name) == 0) return &list->items[i];
  return NULL;
}

static int sym_cmp(const void *a, const void *b) {
  return strcmp(((const Sym *)a)->name, ((const Sym *)b)->name);
}

static Sym *sym_find(const Ctx *c, const char *name) {
  Sym key = {name, -1, NULL, 0};
  if (c->sym_count == 0u) return NULL;
  return bsearch(&key, c->syms, c->sym_count, sizeof(Sym), sym_cmp);
}

static void sym_put(Ctx *c, size_t *n, const char *name, Decl *def) {
  Sym s = {name, -1, def, 0};
  c->syms[(*n)++] = s;
}

/* Builds the sorted table of the domain symbols: the name of each decl,
   each constructor, and each constructor field in domain/domain.lang.
   For un-supplemented names, pinmap_collect_program still enforces
   src/pinmap.c's is_domain_symbol rule (single-ctor boundary-free fields
   only), so multi-ctor fields such as retainKeysOf and retainCapOf get a
   row only when explicitly listed in SUPPLEMENT (Q-S21-11 (a)). */
static int ctx_syms(Ctx *c) {
  size_t cap = 1;
  size_t n = 0;
  size_t out = 0;
  for (size_t i = 0; i < c->domain.count; i++) {
    const Decl *d = &c->domain.items[i];
    cap += 1u + d->ctor_count;
    for (size_t j = 0; j < d->ctor_count; j++) cap += d->ctors[j].field_count;
  }
  c->syms = malloc(cap * sizeof(Sym));
  c->queue = malloc(cap * sizeof(size_t));
  if (c->syms == NULL || c->queue == NULL) return 0;
  for (size_t i = 0; i < c->domain.count; i++) {
    Decl *d = &c->domain.items[i];
    sym_put(c, &n, d->name, d->kind == DECL_DEF ? d : NULL);
    for (size_t j = 0; j < d->ctor_count; j++) {
      const Ctor *ctor = &d->ctors[j];
      sym_put(c, &n, ctor->name, NULL);
      for (size_t k = 0; k < ctor->field_count; k++) sym_put(c, &n, ctor->fields[k].name, NULL);
    }
  }
  qsort(c->syms, n, sizeof(Sym), sym_cmp);
  for (size_t i = 0; i < n; i++) {
    int same = out > 0u && strcmp(c->syms[out - 1u].name, c->syms[i].name) == 0;
    if (same && c->syms[out - 1u].def == NULL) c->syms[out - 1u].def = c->syms[i].def;
    if (!same) c->syms[out++] = c->syms[i];
  }
  c->sym_count = out;
  return 1;
}

/* The checked supplement of Q-S21-10 (a) and Q-S21-11 (a) (OI-40): the model
   symbols that the frozen SYM_MAP of src/pinmap.c does not map to rows 38,
   43 and 54, and the PeerPolicy field (row 5) that it maps to row 43. */
static const struct {
  const char *name;
  int row;
} SUPPLEMENT[] = {
  {"RecordStamp", 37}, {"recordStampOf", 37}, {"rsSignedOf", 37}, {"rsEffectiveOf", 37},
  {"stampCeiling", 37}, {"stampAdmit", 37}, {"stampClamped", 37}, {"stampLegacy", 37},
  {"stampNormalize", 37}, {"stampSupersedesNorm", 37}, {"stampSupersedes", 37},
  {"RecordRetention", 42}, {"retainAll", 42}, {"retainOwners", 42}, {"retainKeysOf", 42},
  {"retainCapOf", 42}, {"recordKeysHas", 42},
  {"isBodyFault", 53}, {"rejectedRecordFailure", 53},
  {"retentionProtectedOf", 4},
};

/* Gives each domain symbol its pin row. The row comes from src/pinmap.c: a
   probe program decl that names the symbol goes to pinmap_collect_program.
   Then the supplement overrides its symbols, each of which must exist. */
static int ctx_assign_rows(Ctx *c) {
  size_t n = c->domain.count;
  Decl *items = malloc((n + 1u) * sizeof(Decl));
  Term probe;
  DeclList list;
  if (items == NULL) return (int)fail(c, MIN_OK, "out of memory");
  if (n > 0u) memcpy(items, c->domain.items, n * sizeof(Decl));
  memset(&probe, 0, sizeof probe);
  memset(&items[n], 0, sizeof(Decl));
  probe.kind = TERM_VAR;
  items[n].kind = DECL_DEF;
  items[n].origin = ORIGIN_PROGRAM;
  items[n].name = "mintoolProbe";
  items[n].body = &probe;
  list.items = items;
  list.count = n + 1u;
  list.cap = n + 1u;
  for (size_t i = 0; i < c->sym_count; i++) {
    unsigned char cited[ROWS];
    probe.name = c->syms[i].name;
    pinmap_collect_program(&list, cited);
    for (size_t r = ROWS; r > 0u; r--)
      if (cited[r - 1u]) c->syms[i].row = (int)(r - 1u);
  }
  free(items);
  for (size_t i = 0; i < sizeof SUPPLEMENT / sizeof SUPPLEMENT[0]; i++) {
    Sym *s = sym_find(c, SUPPLEMENT[i].name);
    if (s == NULL) return (int)fail(c, MIN_OK, "supplement symbol %s is not in %s", SUPPLEMENT[i].name, DOMAIN_FILE);
    s->row = SUPPLEMENT[i].row;
  }
  return 1;
}

/* The local binders in scope: one name, or the params of a decl. */
typedef struct Scope {
  const char *name;
  const Field *fields;
  size_t field_count;
  const struct Scope *outer;
} Scope;

static int scope_has(const Scope *scope, const char *name) {
  for (; scope != NULL; scope = scope->outer) {
    if (scope->name != NULL && strcmp(scope->name, name) == 0) return 1;
    for (size_t i = 0; i < scope->field_count; i++)
      if (strcmp(scope->fields[i].name, name) == 0) return 1;
  }
  return 0;
}

typedef void (*Visit)(void *env, const Term *t);

/* Calls VISIT for each Nat literal and each name that no binder of a fun,
   a Pi or a Sigma shadows (the scope rule of src/pinmap.c). */
static void walk(const Term *t, const Scope *scope, Visit visit, void *env) {
  if (t == NULL) return;
  if (t->kind == TERM_NAT || (t->kind == TERM_VAR && !scope_has(scope, t->name))) visit(env, t);
  if (t->kind == TERM_NAT || t->kind == TERM_VAR) return;
  walk(t->left, scope, visit, env);
  if (t->kind == TERM_LAM || t->kind == TERM_PI || t->kind == TERM_SIGMA) {
    Scope binder = {t->name, NULL, 0, scope};
    walk(t->right, &binder, visit, env);
    return;
  }
  walk(t->right, scope, visit, env);
}

static void walk_body(const Decl *d, Visit visit, void *env) {
  Scope params = {NULL, d->params, d->param_count, NULL};
  walk(d->body, &params, visit, env);
}

typedef struct {
  Ctx *c;
  int target;
  int hit;
  size_t tail;
} Reach;

static void reach_visit(void *env, const Term *t) {
  Reach *r = env;
  Sym *s = t->kind == TERM_VAR ? sym_find(r->c, t->name) : NULL;
  if (s == NULL || s->seen) return;
  s->seen = 1;
  if (s->row == r->target) r->hit = 1;
  r->c->queue[r->tail++] = (size_t)(s - r->c->syms);
}

/* Rule (iii): 1 when the body of WITNESS names a domain symbol of row
   TARGET, directly or through the bodies of the domain defs it names. */
static int reaches(Ctx *c, const Decl *witness, int target) {
  Reach r = {c, target, 0, 0};
  for (size_t i = 0; i < c->sym_count; i++) c->syms[i].seen = 0;
  walk_body(witness, reach_visit, &r);
  for (size_t head = 0; head < r.tail && !r.hit; head++) {
    const Sym *s = &c->syms[c->queue[head]];
    if (s->def != NULL) walk_body(s->def, reach_visit, &r);
  }
  return r.hit;
}

/* Rule (iv), Q-S21-6 (a): the names of the BRANCH, ARITH and LIT classes.
   A Nat literal is LIT too, and a symbol of a const row is CONST_ROW. */
static const char *const OWN_NAMES[] = {
  "flagIf", "elim", "either", "option", "fold", "unfold", "filter",
  "natAdd", "natSub", "natEq", "natLe", "natDiv", "natMod", "wideMul", "wideOf", "wideAdd",
  "wideEq", "wideLe", "wideNarrow", "finAdd", "finNeg", "nonZero", "nonZeroValue", "len",
  "mapEmpty", "mapGet", "mapSet",
  "flagYes", "flagNo", "unit", "none", "nil", "i0", "i1",
};

typedef struct {
  const Ctx *c;
  unsigned count;
} Own;

static int is_const_row(const Ctx *c, const char *name) {
  const Sym *s = sym_find(c, name);
  const BaseRow *b = s == NULL || s->row < 0 ? NULL : base_at((size_t)s->row);
  return b != NULL && strcmp(b->kind, "const") == 0;
}

static void own_visit(void *env, const Term *t) {
  Own *o = env;
  if (t->kind == TERM_NAT || name_in(OWN_NAMES, sizeof OWN_NAMES / sizeof OWN_NAMES[0], t->name)
      || is_const_row(o->c, t->name))
    o->count++;
}

/* The number of direct own-step tokens in the body of D. */
static unsigned own_steps(const Ctx *c, const Decl *d) {
  Own o = {c, 0u};
  walk_body(d, own_visit, &o);
  return o.count;
}

/* The def named first in an Own step cell: `DEF`: tokens. */
static int own_first_def(const char *own, char name[CELL_MAX]) {
  const char *end = own[0] == '`' ? strchr(own + 1, '`') : NULL;
  if (end == NULL || end == own + 1 || end[1] != ':') return 0;
  memcpy(name, own + 1, (size_t)(end - own - 1));
  name[end - own - 1] = '\0';
  return 1;
}

/* The parsed decls of corpus file FILE (parsed one time), or NULL. */
static const DeclList *corpus_get(Ctx *c, const char *file) {
  Corpus *slot = &c->corpus[c->corpus_count];
  char *text = NULL;
  size_t len = 0;
  for (size_t i = 0; i < c->corpus_count; i++)
    if (strcmp(c->corpus[i].file, file) == 0) return &c->corpus[i].decls;
  if (c->corpus_count == CORPUS_MAX) {
    fail(c, MIN_OK, "more than %u corpus files", CORPUS_MAX);
    return NULL;
  }
  text = read_file(file, &len);
  if (text == NULL) {
    fail(c, MIN_OK, "cannot read %s", file);
    return NULL;
  }
  memset(slot, 0, sizeof *slot);
  slot->file = arena_strndup(&c->arena, file, strlen(file));
  /* The tokens can point into TEXT, so TEXT lives as long as the tool. */
  if (slot->file == NULL || !parse_text(c, file, text, len, ORIGIN_PROGRAM, &slot->decls)) return NULL;
  c->corpus_count++;
  return &slot->decls;
}

static MinCode check_witness(Ctx *c, size_t idx, const char *witness) {
  const char *colon = strrchr(witness, ':');
  char file[CELL_MAX];
  char why[400];
  const DeclList *decls = NULL;
  const Decl *def = NULL;
  if (colon == NULL || colon == witness || colon[1] == '\0')
    return fail(c, MIN_RULE_III_MISSING, "rule (iii): witness %s is not FILE:DEF", witness);
  memcpy(file, witness, (size_t)(colon - witness));
  file[colon - witness] = '\0';
  if (!corpus_path_ok(file))
    return fail(c, MIN_RULE_III_MISSING, "rule (iii): witness file %s is outside the corpus", file);
  decls = corpus_get(c, file);
  if (decls == NULL) {
    snprintf(why, sizeof why, "%s", c->cause);
    return fail(c, MIN_RULE_III_MISSING, "rule (iii): %s", why);
  }
  def = find_def(decls, colon + 1);
  if (def == NULL) return fail(c, MIN_RULE_III_MISSING, "rule (iii): %s has no def %s", file, colon + 1);
  if (!reaches(c, def, (int)idx))
    return fail(c, MIN_RULE_III_UNREACHED, "rule (iii): witness %s does not reach a model symbol of the row", witness);
  return MIN_OK;
}

static MinCode check_own(Ctx *c, size_t idx, const char *kind, const char *own) {
  int is_struct = strcmp(kind, "struct") == 0;
  const char *want = is_struct ? "n/a (struct)" : "n/a (const)";
  char name[CELL_MAX];
  const Sym *s = NULL;
  if (is_struct || strcmp(kind, "const") == 0)
    return strcmp(own, want) == 0 ? MIN_OK : fail(c, MIN_RULE_IV, "rule (iv): Own step cell is %s, want %s", own, want);
  if (strcmp(kind, "method") != 0 && strcmp(kind, "fn") != 0) return fail(c, MIN_TABLE, "unknown kind %s", kind);
  if (!own_first_def(own, name)) return fail(c, MIN_RULE_IV, "rule (iv): Own step cell does not start with a def name and ':'");
  s = sym_find(c, name);
  if (s == NULL || s->def == NULL || s->def->is_law || s->row != (int)idx)
    return fail(c, MIN_RULE_IV, "rule (iv): %s is not a non-law model def of the row", name);
  if (own_steps(c, s->def) == 0u)
    return fail(c, MIN_RULE_IV, "rule (iv): def %s has no direct own-step token", name);
  return MIN_OK;
}

/* Checks table row IDX against rules (i) to (iv) and the waiver guard. */
static MinCode check_row(Ctx *c, size_t idx, const Row *row, const PinLine *pin, int *waived) {
  const PinMeta *pm = pinmap_row(idx);
  const BaseRow *br = base_at(idx);
  char path[CELL_MAX];
  unsigned long start = 0;
  unsigned long end = 0;
  const char *cls = NULL;
  MinCode code = MIN_OK;
  int w = 0;
  *waived = 0;
  if (pm == NULL || br == NULL) return fail(c, MIN_TABLE, "no pin row");
  if (!span_parse(row->span, path, &start, &end))
    return fail(c, MIN_RULE_II, "rule (ii): span %s is not path:start-end with 1 <= start <= end", row->span);
  cls = path_class(path);
  if (cls == NULL) return fail(c, MIN_RULE_I, "rule (i): path %s is outside the 3 permitted prefixes", path);
  if (strcmp(cls, row->path) != 0) return fail(c, MIN_RULE_I, "rule (i): Path cell is %s, want %s", row->path, cls);
  if (strcmp(row->name, pm->name) != 0 || strcmp(row->name, br->name) != 0 || strcmp(row->name, pin->name) != 0)
    return fail(c, MIN_TABLE, "the name does not agree with src/pinmap.c, src/front/plantab.c and %s", SPANS_FILE);
  if (strcmp(row->kind, br->kind) != 0) return fail(c, MIN_TABLE, "kind is %s, want %s", row->kind, br->kind);
  if (strcmp(row->span, pm->span) != 0 || strcmp(row->span, br->span) != 0 || strcmp(row->span, pin->span) != 0)
    return fail(c, MIN_RULE_II, "rule (ii): span %s does not agree with src/pinmap.c, src/front/plantab.c and %s",
                row->span, SPANS_FILE);
  w = waiver_state(idx, row->witness, row->own);
  if (w < 0) return fail(c, MIN_WAIVER, "waiver guard: only row 31 can carry %s, in both cells", WAIVED_CELL);
  if (w > 0) {
    *waived = 1;
    return MIN_OK;
  }
  code = check_witness(c, idx, row->witness);
  return code != MIN_OK ? code : check_own(c, idx, br->kind, row->own);
}

/* Loads the domain, the table and the span pins. Returns 0, or the exit
   code after a message on stderr. */
static int run_load(Run *run, const char *table_path) {
  Ctx *c = &run->ctx;
  size_t len = 0;
  char cause[256];
  char *text = NULL;
  ctx_init(c);
  text = read_file(DOMAIN_FILE, &len);
  if (text == NULL) return fprintf(stderr, "mintool: cannot read %s\n", DOMAIN_FILE), 2;
  if (!parse_text(c, DOMAIN_FILE, text, len, ORIGIN_DOMAIN, &c->domain)) return fprintf(stderr, "mintool: %s\n", c->cause), 2;
  if (!ctx_syms(c)) return fprintf(stderr, "mintool: out of memory\n"), 2;
  if (!ctx_assign_rows(c)) return fprintf(stderr, "FAIL r2 minimality: %s\n", c->cause), 1;
  text = read_file(table_path, &len);
  if (text == NULL) return fprintf(stderr, "mintool: cannot read %s\n", table_path), 2;
  if (!table_parse(text, run->rows, ROWS, cause, sizeof cause))
    return fprintf(stderr, "FAIL r2 minimality: table %s: %s\n", table_path, cause), 1;
  free(text);
  text = read_file(SPANS_FILE, &len);
  if (text == NULL) return fprintf(stderr, "mintool: cannot read %s\n", SPANS_FILE), 2;
  if (!spans_parse(text, run->pins, cause, sizeof cause)) return fprintf(stderr, "FAIL r2 minimality: %s\n", cause), 1;
  free(text);
  return 0;
}

static int run_check(const char *table_path) {
  Run *run = &RUN;
  unsigned waived = 0;
  int rc = run_load(run, table_path);
  for (size_t i = 0; rc == 0 && i < ROWS; i++) {
    int w = 0;
    if (check_row(&run->ctx, i, &run->rows[i], &run->pins[i], &w) != MIN_OK) {
      fprintf(stderr, "FAIL r2 minimality: row %lu (%s): %s\n", (unsigned long)(i + 1u), run->rows[i].name,
              run->ctx.cause);
      rc = 1;
    }
    waived += (unsigned)w;
  }
  ctx_free(&run->ctx);
  if (rc != 0) return rc;
  if (waived == 0u) printf("r2 minimality: %u of %u\n", ROWS, ROWS);
  if (waived != 0u) printf("r2 minimality: %u of %u (%u waived: OI-39)\n", ROWS - waived, ROWS, waived);
  return 0;
}

/* The body `fun x => pair (scoreUpdateAt x) x`: a composition of another
   operation, a variable and a carrier constructor, with no own step. */
static const Term NEG_X = {TERM_VAR, 0, 0, "x", 0, NULL, NULL};
static const Term NEG_OP = {TERM_VAR, 0, 0, "scoreUpdateAt", 0, NULL, NULL};
static const Term NEG_CALL = {TERM_APP, 0, 0, NULL, 0, &NEG_OP, &NEG_X};
static const Term NEG_PAIR = {TERM_VAR, 0, 0, "pair", 0, NULL, NULL};
static const Term NEG_HALF = {TERM_APP, 0, 0, NULL, 0, &NEG_PAIR, &NEG_CALL};
static const Term NEG_BODY = {TERM_APP, 0, 0, NULL, 0, &NEG_HALF, &NEG_X};
static const Term NEG_LAM = {TERM_LAM, 0, 0, "x", 0, NULL, &NEG_BODY};

/* The 4 negative self-tests: the mutated row, the failure that kills the
   mutant, and the new Span or Witness cell. With no new cell, the body of
   the Own step def of the row becomes NEG_LAM. */
static const struct {
  const char *kind;
  size_t idx;
  MinCode want;
  const char *span;
  const char *witness;
} NEGATIVES[] = {
  {"bad-path", 0u, MIN_RULE_I, "crates/config/src/network.rs:18-33", NULL},
  {"bad-witness-missing", 1u, MIN_RULE_III_MISSING, NULL, "test/law/guard.lang:noSuchDef"},
  {"bad-witness-unreached", 1u, MIN_RULE_III_UNREACHED, NULL, "test/eval/net.lang:netEvalReadChunk"},
  {"bad-own-step", 1u, MIN_RULE_IV, NULL, NULL},
};

static int run_negative(const char *kind) {
  Run *run = &RUN;
  size_t k = 0;
  size_t count = sizeof NEGATIVES / sizeof NEGATIVES[0];
  char name[CELL_MAX];
  Row *row = NULL;
  Sym *s = NULL;
  int w = 0;
  int rc = 0;
  for (; k < count && strcmp(NEGATIVES[k].kind, kind) != 0; k++) {}
  if (k == count) return fprintf(stderr, "mintool: unknown negative kind %s\n", kind), 2;
  rc = run_load(run, TABLE_FILE);
  if (rc != 0) return 2;
  row = &run->rows[NEGATIVES[k].idx];
  if (NEGATIVES[k].span != NULL) snprintf(row->span, CELL_MAX, "%s", NEGATIVES[k].span);
  if (NEGATIVES[k].witness != NULL) snprintf(row->witness, CELL_MAX, "%s", NEGATIVES[k].witness);
  if (NEGATIVES[k].span == NULL && NEGATIVES[k].witness == NULL) {
    s = own_first_def(row->own, name) ? sym_find(&run->ctx, name) : NULL;
    if (s == NULL || s->def == NULL) return fprintf(stderr, "mintool: row 2 has no Own step def to mutate\n"), 2;
    s->def->body = &NEG_LAM;
  }
  if (check_row(&run->ctx, NEGATIVES[k].idx, row, &run->pins[NEGATIVES[k].idx], &w) == NEGATIVES[k].want) {
    fprintf(stderr, "FAIL: r2 negative %s: row %lu (%s): %s\n", kind, (unsigned long)(NEGATIVES[k].idx + 1u),
            row->name, run->ctx.cause);
    rc = 1;
  }
  ctx_free(&run->ctx);
  if (rc == 0) printf("r2 negative %s: the mutant is not killed\n", kind);
  return rc;
}

/* The unit tests. Each returns NULL, or the reason of the failure. */
#define UNIT_CHECK(cond, why) \
  do { \
    if (!(cond)) return why; \
  } while (0)

static const char *unit_path_prefix(void) {
  const char *lib = path_class("crates/network-libp2p/src/peers/score.rs");
  const char *pri = path_class("crates/consensus/primary/src/network/mod.rs");
  const char *wrk = path_class("crates/consensus/worker/src/network/handler.rs");
  UNIT_CHECK(lib != NULL && strcmp(lib, "ok (libp2p)") == 0, "the libp2p prefix is rejected");
  UNIT_CHECK(pri != NULL && strcmp(pri, "ok (primary)") == 0, "the primary prefix is rejected");
  UNIT_CHECK(wrk != NULL && strcmp(wrk, "ok (worker)") == 0, "the worker prefix is rejected");
  UNIT_CHECK(path_class("crates/config/src/network.rs") == NULL, "crates/config is accepted");
  UNIT_CHECK(path_class("crates/network-libp2p/srcx/a.rs") == NULL, "srcx is accepted");
  UNIT_CHECK(path_class("crates/network-libp2p/src/../../config/a.rs") == NULL, "a .. path is accepted");
  UNIT_CHECK(path_class("../crates/network-libp2p/src/a.rs") == NULL, "a ../ prefix is accepted");
  UNIT_CHECK(path_class("") == NULL, "the empty path is accepted");
  return NULL;
}

static const char *unit_span_parse(void) {
  char path[CELL_MAX];
  unsigned long a = 0;
  unsigned long b = 0;
  UNIT_CHECK(span_parse("p:1-1", path, &a, &b) && a == 1ul && b == 1ul, "p:1-1 is rejected");
  UNIT_CHECK(span_parse("p:18-33", path, &a, &b) && a == 18ul && b == 33ul && strcmp(path, "p") == 0,
             "p:18-33 is rejected");
  UNIT_CHECK(!span_parse("p:33-18", path, &a, &b), "start > end is accepted");
  UNIT_CHECK(!span_parse("p:0-5", path, &a, &b), "start 0 is accepted");
  UNIT_CHECK(!span_parse("p18-33", path, &a, &b), "a span with no ':' is accepted");
  UNIT_CHECK(!span_parse("p:a-5", path, &a, &b), "a start that is not a digit is accepted");
  UNIT_CHECK(!span_parse("p:1-5x", path, &a, &b), "text after the end is accepted");
  UNIT_CHECK(!span_parse(":1-5", path, &a, &b), "an empty path is accepted");
  return NULL;
}

static const char *unit_corpus_path(void) {
  UNIT_CHECK(corpus_path_ok("test/law/x.lang"), "test/law is rejected");
  UNIT_CHECK(corpus_path_ok("test/eval/x.lang"), "test/eval is rejected");
  UNIT_CHECK(corpus_path_ok("examples/skill/x.lang"), "examples/skill is rejected");
  UNIT_CHECK(corpus_path_ok("domain/t1.lang"), "domain/t1.lang is rejected");
  UNIT_CHECK(!corpus_path_ok("examples/formers.lang"), "examples/formers.lang is accepted");
  UNIT_CHECK(!corpus_path_ok("domain/domain.lang"), "domain/domain.lang is accepted");
  UNIT_CHECK(!corpus_path_ok("../test/law/x.lang"), "a ../ path is accepted");
  UNIT_CHECK(!corpus_path_ok("/test/law/x.lang"), "an absolute path is accepted");
  UNIT_CHECK(!corpus_path_ok("test/law/sub/x.lang"), "a nested path is accepted");
  UNIT_CHECK(!corpus_path_ok("test/law/x.txt"), "a file that is not .lang is accepted");
  return NULL;
}

static const char UNIT_DOMAIN[] =
  "def a : Nat := 0\n"
  "def b : Nat := a\n"
  "def c : Nat := d\n"
  "def d : Nat := c\n"
  "def k : Nat := 5\n"
  "def opA : Nat -> Nat := fun (v : Nat) => v\n";

#define UNIT_PROGRAM_DEFS 10u
static const char UNIT_PROGRAM[] =
  "def w1 : Nat := a\n"
  "def w2 : Nat := b\n"
  "def w3 : Nat := c\n"
  "def w4 : Nat -> Nat := fun (a : Nat) => a\n"
  "def o1 : Nat := flagIf a b c\n"
  "def o2 : Nat := natAdd a b\n"
  "def o3 : Nat := 7\n"
  "def o4 : Nat := k\n"
  "def o5 : Nat -> Nat := fun (v : Nat) => pair (opA v) (first v)\n"
  "def o6 : Nat -> Nat := fun (flagIf : Nat) => flagIf\n";

/* Parses the unit domain (a on row 4, an operation; k on row 10, a const
   row) and the unit program. */
static int unit_ctx(Ctx *c, DeclList *program) {
  Sym *a = NULL;
  Sym *k = NULL;
  ctx_init(c);
  memset(program, 0, sizeof *program);
  if (!parse_text(c, "unit-domain", UNIT_DOMAIN, sizeof UNIT_DOMAIN - 1u, ORIGIN_DOMAIN, &c->domain)
      || !ctx_syms(c)
      || !parse_text(c, "unit-program", UNIT_PROGRAM, sizeof UNIT_PROGRAM - 1u, ORIGIN_PROGRAM, program))
    return 0;
  a = sym_find(c, "a");
  k = sym_find(c, "k");
  if (a == NULL || k == NULL || program->count != UNIT_PROGRAM_DEFS) return 0;
  a->row = 3;
  k->row = 9;
  return 1;
}

static int reach_named(Ctx *c, const DeclList *program, const char *def, int row) {
  const Decl *d = find_def(program, def);
  return d != NULL && reaches(c, d, row);
}

static unsigned own_named(const Ctx *c, const DeclList *program, const char *def) {
  const Decl *d = find_def(program, def);
  return d == NULL ? 0u : own_steps(c, d);
}

static const char *reach_cases(Ctx *c, const DeclList *program) {
  UNIT_CHECK(reach_named(c, program, "w1", 3), "a direct symbol does not reach its row");
  UNIT_CHECK(reach_named(c, program, "w2", 3), "2 hops through a domain def body do not reach the row");
  UNIT_CHECK(!reach_named(c, program, "w3", 3), "a cycle reaches a row that it does not name");
  UNIT_CHECK(!reach_named(c, program, "w4", 3), "a shadowed name reaches the row of the domain symbol");
  UNIT_CHECK(!reach_named(c, program, "w1", 9), "a symbol reaches the row of a different symbol");
  return NULL;
}

static const char *unit_reach_bfs(void) {
  Ctx c;
  DeclList program;
  const char *why = unit_ctx(&c, &program) ? reach_cases(&c, &program) : "the unit sources do not parse";
  ctx_free(&c);
  return why;
}

static const char *own_cases(const Ctx *c, const DeclList *program) {
  UNIT_CHECK(own_named(c, program, "o1") == 1u, "BRANCH (flagIf) is not 1 own step");
  UNIT_CHECK(own_named(c, program, "o2") == 1u, "ARITH (natAdd) is not 1 own step");
  UNIT_CHECK(own_named(c, program, "o3") == 1u, "LIT (a Nat literal) is not 1 own step");
  UNIT_CHECK(own_named(c, program, "o4") == 1u, "CONST_ROW (a const row symbol) is not 1 own step");
  UNIT_CHECK(find_def(program, "o5") != NULL && own_named(c, program, "o5") == 0u,
             "a pure composition has an own step");
  UNIT_CHECK(find_def(program, "o6") != NULL && own_named(c, program, "o6") == 0u,
             "a shadowed builtin name is an own step");
  return NULL;
}

static const char *unit_own_step(void) {
  Ctx c;
  DeclList program;
  const char *why = unit_ctx(&c, &program) ? own_cases(&c, &program) : "the unit sources do not parse";
  ctx_free(&c);
  return why;
}

#define T_HEAD "| # | Name | Kind | Path | Span | Witness | Own step |\n|---:|---|---|---|---|---|---|\n"
#define T_ROW1 "| 1 | `A` | struct | ok (libp2p) | `p:1-2` | `test/law/x.lang:d` | n/a (struct) |\n"
#define T_ROW2 "| 2 | `B (b)` | fn | ok (worker) | `q:3-4` | `" WAIVED_CELL "` | `f`: `elim`, `0` |\n"
#define T_ROW3 "| 3 | `C` | const | ok (primary) | `r:5-5` | `test/eval/y.lang:e` | n/a (const) |\n"
#define T_SHORT "| 1 | `A` | struct | ok (libp2p) | `p:1-2` | n/a (struct) |\n"

static const char *unit_table_parse(void) {
  static Row rows[2];
  char cause[128];
  UNIT_CHECK(table_parse(T_HEAD T_ROW1 T_ROW2, rows, 2u, cause, sizeof cause), "a valid table is rejected");
  UNIT_CHECK(strcmp(rows[0].name, "A") == 0 && strcmp(rows[0].kind, "struct") == 0
               && strcmp(rows[0].path, "ok (libp2p)") == 0 && strcmp(rows[0].span, "p:1-2") == 0
               && strcmp(rows[0].witness, "test/law/x.lang:d") == 0 && strcmp(rows[0].own, "n/a (struct)") == 0,
             "the cells of row 1 are not as written");
  UNIT_CHECK(strcmp(rows[1].name, "B (b)") == 0 && strcmp(rows[1].witness, WAIVED_CELL) == 0
               && strcmp(rows[1].own, "`f`: `elim`, `0`") == 0,
             "the cells of row 2 are not as written");
  UNIT_CHECK(!table_parse(T_HEAD T_SHORT, rows, 1u, cause, sizeof cause), "a row with 6 cells is accepted");
  UNIT_CHECK(!table_parse(T_HEAD T_ROW1 T_ROW3, rows, 2u, cause, sizeof cause), "the numbers 1, 3 are accepted");
  UNIT_CHECK(!table_parse(T_HEAD T_ROW1 T_ROW1, rows, 2u, cause, sizeof cause), "a duplicate row is accepted");
  UNIT_CHECK(!table_parse(T_HEAD T_ROW1, rows, 2u, cause, sizeof cause), "a table with a missing row is accepted");
  UNIT_CHECK(!table_parse(T_HEAD T_ROW1 T_ROW2, rows, 1u, cause, sizeof cause), "a table with an extra row is accepted");
  return NULL;
}

static const char *unit_waiver_guard(void) {
  UNIT_CHECK(waiver_state(WAIVED_IDX, WAIVED_CELL, WAIVED_CELL) == 1, "the row 31 waiver is rejected");
  UNIT_CHECK(waiver_state(0u, WAIVED_CELL, WAIVED_CELL) == -1, "a waiver on row 1 is accepted");
  UNIT_CHECK(waiver_state(53u, "test/law/x.lang:d", WAIVED_CELL) == -1, "a waiver on row 54 is accepted");
  UNIT_CHECK(waiver_state(WAIVED_IDX, WAIVED_CELL, "`f`: `elim`") == -1, "a waiver in 1 cell of row 31 is accepted");
  UNIT_CHECK(waiver_state(WAIVED_IDX, "WAIVED (OI-1)", "WAIVED (OI-1)") == -1, "a different waiver is accepted");
  UNIT_CHECK(waiver_state(5u, "test/law/x.lang:d", "`f`: `elim`") == 0, "a row with no waiver is waived");
  return NULL;
}

static const struct {
  const char *name;
  const char *(*run)(void);
} UNITS[] = {
  {"unit_path_prefix", unit_path_prefix},
  {"unit_span_parse", unit_span_parse},
  {"unit_corpus_path", unit_corpus_path},
  {"unit_reach_bfs", unit_reach_bfs},
  {"unit_own_step", unit_own_step},
  {"unit_table_parse", unit_table_parse},
  {"unit_waiver_guard", unit_waiver_guard},
};

static int run_unit(void) {
  size_t count = sizeof UNITS / sizeof UNITS[0];
  for (size_t i = 0; i < count; i++) {
    const char *why = UNITS[i].run();
    if (why != NULL) return fprintf(stderr, "FAIL mintool unit %s: %s\n", UNITS[i].name, why), 1;
  }
  printf("r2 minimality unit: %lu passed\n", (unsigned long)count);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "--unit") == 0) return run_unit();
  if ((argc == 2 || argc == 3) && strcmp(argv[1], "--check") == 0) return run_check(argc == 3 ? argv[2] : TABLE_FILE);
  if (argc == 3 && strcmp(argv[1], "--negative") == 0) return run_negative(argv[2]);
  fprintf(stderr, "mintool: usage: mintool --unit | --check [TABLE] | --negative KIND\n");
  return 2;
}
