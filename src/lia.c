/* The LIA proof emitter (S11b U3). See lia.h and W/s11b/u3-part4-design.md.
   U3 part 4: LTerm conversion, normalizer (beta, delta except opaque atoms,
   iota for flagIf and family elim/proj, literal folding), D4 emitter, D3
   residue premise instantiation, tactics 1 (intro), 2 (family split),
   3 (contradiction), 4 (refl), 5 (hypothesis), 6 (order engine with cycle
   stack, H11/H12, Galois, AC hypothesis rewrite, R3 search), 7 (Path Nat,
   natEq, and 1-ctor Nat family), 8 (Flag split with R9 expansion), 9 (fail). */
#include "lia.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "front/front.h"

#define LIA_ARENA_BYTES ((size_t)64 << 20)
#define LIA_MAX_CTX 128
#define LIA_MAX_DEPTH 8
#define LIA_MAX_LE_STACK 32
#define LIA_MAX_R3 2
#define LIA_MAX_SPLITS 3
#define LIA_MAX_FAM_SPLITS 3
#define LIA_MAX_NORM_STEPS 20000
#define LIA_MAX_SPINE 64
#define LIA_MAX_CANDS 128
#define LIA_MAX_NAT_FACTS 64

typedef struct {
  const char *premise;
  const char *residue_type;
  const char *residue_var;
} ResidueEntry;

static const ResidueEntry lia_residues[] = {
  { "AmpBoundStep", "NatMulSatMerge", "natMulSatMerge" },
  { "AmpBoundJoin", "NatMulSatMerge", "natMulSatMerge" }
};

static const ResidueEntry *lia_lookup_residue(const char *name) {
  size_t i;
  for (i = 0; i < sizeof(lia_residues) / sizeof(lia_residues[0]); i++) {
    if (strcmp(lia_residues[i].premise, name) == 0) return &lia_residues[i];
  }
  return NULL;
}

typedef enum {
  LT_VAR,
  LT_NAT,
  LT_APP,
  LT_LAM,
  LT_PI
} LTermKind;

typedef struct LTerm LTerm;
struct LTerm {
  LTermKind kind;
  const char *name;
  uint64_t nat;
  const LTerm *left;
  const LTerm *right;
};

typedef struct Bound Bound;
struct Bound {
  const char *name;
  const Bound *next;
};

typedef struct AlphaEnv AlphaEnv;
struct AlphaEnv {
  const char *a;
  const char *b;
  const AlphaEnv *next;
};

typedef struct {
  const char *name;
  const LTerm *term;
  const LTerm *type;
  const LTerm *norm_type;
} Binding;

typedef struct {
  Binding items[LIA_MAX_CTX];
  size_t count;
} Ctx;

typedef struct {
  const LTerm *x;
  const LTerm *y;
} LePair;

typedef struct {
  Arena *arena;
  const DeclList *decls;
  const LTerm **def_cache;
  signed char *def_state;
  unsigned int hyp_next;
  unsigned int case_next;
  unsigned int mot_next;
  unsigned int field_next;
  unsigned int alpha_next;
  LePair le_stack[LIA_MAX_LE_STACK];
  size_t le_depth;
  int r3_used;
  int split_depth;
  int fam_split_depth;
  int in_contra;
  const LTerm *fail_goal;
  int oom;
} Prover;

/* Reads PATH into ARENA. Returns 1, or 0 after a message on stderr. */
static int lia_read(Arena *arena, const char *path, char **out, size_t *len) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) {
    fprintf(stderr, "langc: lia: cannot open %s\n", path);
    return 0;
  }
  char *buf = arena_alloc(arena, SOURCE_MAX_BYTES + 1);
  size_t count = buf == NULL ? 0 : fread(buf, 1, SOURCE_MAX_BYTES + 1, file);
  int read_error = ferror(file);
  fclose(file);
  if (buf == NULL || read_error || count > SOURCE_MAX_BYTES) {
    fprintf(stderr, "langc: lia: cannot read %s\n", path);
    return 0;
  }
  *out = buf;
  *len = count;
  return 1;
}

/* Select declarations from the requested file, with the prelude in scope. */
static const Decl *lia_find(const DeclList *list, const char *name) {
  const Decl *hit = NULL;
  size_t i;
  for (i = 0; i < list->count; i++) {
    const Decl *d = &list->items[i];
    if (d->origin == ORIGIN_PROGRAM && d->kind == DECL_DEF && strcmp(d->name, name) == 0)
      hit = d;
  }
  return hit;
}

/* An AST argument needs parentheses unless it is a name or a literal. */
static int lia_atomic(const Term *t) {
  return t->kind == TERM_VAR || t->kind == TERM_NAT;
}

/* Prints AST term T on one line in source syntax (fallback D5 printer). */
static int lia_print(FILE *out, const Term *t) {
  switch (t->kind) {
    case TERM_VAR:
      fputs(t->name, out);
      return 1;
    case TERM_NAT:
      fprintf(out, "%llu", (unsigned long long)t->nat);
      return 1;
    case TERM_APP: {
      int left_paren = t->left->kind == TERM_LAM || t->left->kind == TERM_PI;
      int ok;
      fputs(left_paren ? "(" : "", out);
      ok = lia_print(out, t->left);
      fputs(left_paren ? ") " : " ", out);
      fputs(lia_atomic(t->right) ? "" : "(", out);
      ok = ok && lia_print(out, t->right);
      fputs(lia_atomic(t->right) ? "" : ")", out);
      return ok;
    }
    case TERM_LAM:
      fprintf(out, "fun (%s : ", t->name);
      return (t->left == NULL ? (fputs("_", out), 1) : lia_print(out, t->left))
          && (fputs(") => ", out), lia_print(out, t->right));
    case TERM_PI: {
      int ok;
      fputs(t->name == NULL ? "" : "(", out);
      fputs(t->name == NULL ? "" : t->name, out);
      fputs(t->name == NULL ? "" : " : ", out);
      fputs(t->name == NULL && !lia_atomic(t->left) ? "(" : "", out);
      ok = lia_print(out, t->left);
      fputs(t->name == NULL && !lia_atomic(t->left) ? ")" : "", out);
      fputs(t->name == NULL ? " -> " : ") -> ", out);
      return ok && lia_print(out, t->right);
    }
    case TERM_UNIV:
      fprintf(out, "Type %llu", (unsigned long long)t->nat);
      return 1;
    case TERM_PAPP:
      fputs("(", out);
      return lia_print(out, t->left) && (fputs(" @ ", out), lia_print(out, t->right)) && (fputs(")", out), 1);
    case TERM_SIGMA:
    case TERM_INEG:
    case TERM_IMEET:
    case TERM_IJOIN:
    case TERM_SYSTEM:
    case TERM_BRANCH:
      fputs("?", out);
      return 0;
  }
  return 0;
}

/* --- LTerm constructors --- */

static const LTerm *lt_alloc(Prover *p, LTermKind kind) {
  LTerm *node = arena_alloc(p->arena, sizeof(LTerm));
  if (node == NULL) {
    p->oom = 1;
    return NULL;
  }
  node->kind = kind;
  return node;
}

static const LTerm *lt_var(Prover *p, const char *name) {
  LTerm *node = (LTerm *)lt_alloc(p, LT_VAR);
  if (node == NULL) return NULL;
  node->name = name;
  return node;
}

static const LTerm *lt_nat(Prover *p, uint64_t nat) {
  LTerm *node = (LTerm *)lt_alloc(p, LT_NAT);
  if (node == NULL) return NULL;
  node->nat = nat;
  return node;
}

static const LTerm *lt_app(Prover *p, const LTerm *fn, const LTerm *arg) {
  LTerm *node;
  if (fn == NULL || arg == NULL) return NULL;
  node = (LTerm *)lt_alloc(p, LT_APP);
  if (node == NULL) return NULL;
  node->left = fn;
  node->right = arg;
  return node;
}

static const LTerm *lt_lam(Prover *p, const char *name, const LTerm *dom, const LTerm *body) {
  LTerm *node;
  if (body == NULL) return NULL;
  node = (LTerm *)lt_alloc(p, LT_LAM);
  if (node == NULL) return NULL;
  node->name = name;
  node->left = dom;
  node->right = body;
  return node;
}

static const LTerm *lt_pi(Prover *p, const char *name, const LTerm *dom, const LTerm *cod) {
  LTerm *node;
  if (dom == NULL || cod == NULL) return NULL;
  node = (LTerm *)lt_alloc(p, LT_PI);
  if (node == NULL) return NULL;
  node->name = name;
  node->left = dom;
  node->right = cod;
  return node;
}

static const LTerm *lt_app1(Prover *p, const char *head, const LTerm *a0) {
  return lt_app(p, lt_var(p, head), a0);
}

static const LTerm *lt_app2(Prover *p, const char *head, const LTerm *a0, const LTerm *a1) {
  return lt_app(p, lt_app1(p, head, a0), a1);
}

static const LTerm *lt_app3(Prover *p, const char *head, const LTerm *a0, const LTerm *a1, const LTerm *a2) {
  return lt_app(p, lt_app2(p, head, a0, a1), a2);
}

static const LTerm *lt_app4(Prover *p, const char *head, const LTerm *a0, const LTerm *a1, const LTerm *a2, const LTerm *a3) {
  return lt_app(p, lt_app3(p, head, a0, a1, a2), a3);
}

static const LTerm *lt_app5(Prover *p, const char *head, const LTerm *a0, const LTerm *a1, const LTerm *a2, const LTerm *a3, const LTerm *a4) {
  return lt_app(p, lt_app4(p, head, a0, a1, a2, a3), a4);
}

static const LTerm *lt_app6(Prover *p, const char *head, const LTerm *a0, const LTerm *a1, const LTerm *a2, const LTerm *a3, const LTerm *a4, const LTerm *a5) {
  return lt_app(p, lt_app5(p, head, a0, a1, a2, a3, a4), a5);
}

/* --- AST to LTerm conversion --- */

static const LTerm *ast_to_lterm(Prover *p, const Term *t) {
  if (t == NULL) return NULL;
  switch (t->kind) {
    case TERM_VAR:
      return lt_var(p, t->name);
    case TERM_NAT:
      return lt_nat(p, t->nat);
    case TERM_APP: {
      const LTerm *l = ast_to_lterm(p, t->left);
      const LTerm *r = l == NULL ? NULL : ast_to_lterm(p, t->right);
      return r == NULL ? NULL : lt_app(p, l, r);
    }
    case TERM_LAM: {
      const LTerm *dom = t->left == NULL ? NULL : ast_to_lterm(p, t->left);
      const LTerm *body;
      if (t->left != NULL && dom == NULL) return NULL;
      body = ast_to_lterm(p, t->right);
      return body == NULL ? NULL : lt_lam(p, t->name, dom, body);
    }
    case TERM_PI: {
      const LTerm *dom = ast_to_lterm(p, t->left);
      const LTerm *cod = dom == NULL ? NULL : ast_to_lterm(p, t->right);
      return cod == NULL ? NULL : lt_pi(p, t->name, dom, cod);
    }
    case TERM_SIGMA:
    case TERM_UNIV:
    case TERM_PAPP:
    case TERM_INEG:
    case TERM_IMEET:
    case TERM_IJOIN:
    case TERM_SYSTEM:
    case TERM_BRANCH:
      return NULL;
  }
  return NULL;
}

/* --- Variables, alpha-equivalence, capture-avoiding substitution --- */

static int lt_is_atomic(const LTerm *t) {
  return t->kind == LT_VAR || t->kind == LT_NAT;
}

static int lt_is_var(const LTerm *t, const char *name) {
  return t != NULL && t->kind == LT_VAR && strcmp(t->name, name) == 0;
}

static int lt_is_nat(const LTerm *t, uint64_t val) {
  return t != NULL && t->kind == LT_NAT && t->nat == val;
}

static int ctx_has_name(const Ctx *ctx, const char *name) {
  size_t i;
  for (i = 0; i < ctx->count; i++) {
    if (ctx->items[i].name != NULL && strcmp(ctx->items[i].name, name) == 0) return 1;
  }
  return 0;
}

static int bound_has(const Bound *b, const char *name) {
  while (b != NULL) {
    if (strcmp(b->name, name) == 0) return 1;
    b = b->next;
  }
  return 0;
}

static int lt_free_in(const char *var, const LTerm *t) {
  if (t == NULL) return 0;
  switch (t->kind) {
    case LT_VAR:
      return strcmp(t->name, var) == 0;
    case LT_NAT:
      return 0;
    case LT_APP:
      return lt_free_in(var, t->left) || lt_free_in(var, t->right);
    case LT_LAM:
      return (t->left != NULL && lt_free_in(var, t->left))
          || (strcmp(t->name, var) != 0 && lt_free_in(var, t->right));
    case LT_PI:
      return lt_free_in(var, t->left)
          || ((t->name == NULL || strcmp(t->name, var) != 0) && lt_free_in(var, t->right));
  }
  return 0;
}

static int lt_mentions(const char *name, const LTerm *t) {
  if (t == NULL) return 0;
  switch (t->kind) {
    case LT_VAR:
      return strcmp(t->name, name) == 0;
    case LT_NAT:
      return 0;
    case LT_APP:
      return lt_mentions(name, t->left) || lt_mentions(name, t->right);
    case LT_LAM:
      return strcmp(t->name, name) == 0
          || (t->left != NULL && lt_mentions(name, t->left))
          || lt_mentions(name, t->right);
    case LT_PI:
      return (t->name != NULL && strcmp(t->name, name) == 0)
          || lt_mentions(name, t->left)
          || lt_mentions(name, t->right);
  }
  return 0;
}

/* The proof refers to kernel operations and source declarations by name.
   Keep these references free when introducing binders. */
static int lia_global_name(const Prover *p, const char *name) {
  static const char *const primitives[] = {
    "Flag", "Nat", "Path", "cong", "elim", "flagIf", "flagNo", "flagYes",
    "natAdd", "natAddLComm", "natDiv", "natDivTwo", "natEq", "natEqLe",
    "natEqPath", "natLe", "natLeRefl", "natLeTotal", "natLeTrans",
    "natLeZero", "natSub", "natSubGalois", "refl", "sym", "trans"
  };
  size_t i;
  for (i = 0; i < sizeof primitives / sizeof primitives[0]; i++)
    if (strcmp(primitives[i], name) == 0) return 1;
  for (i = 0; i < p->decls->count; i++) {
    const Decl *d = &p->decls->items[i];
    size_t j;
    if (strcmp(d->name, name) == 0) return 1;
    for (j = 0; j < d->ctor_count; j++) {
      const Ctor *ctor = &d->ctors[j];
      size_t k;
      if (strcmp(ctor->name, name) == 0) return 1;
      if (d->ctor_count != 1u || ctor->boundary != NULL || ctor->result != NULL)
        continue;
      for (k = 0; k < ctor->field_count; k++) {
        const char *field = ctor->fields[k].name;
        if (field != NULL && strcmp(field, name) == 0) return 1;
      }
    }
  }
  return 0;
}

static const char *lia_fresh(Prover *p, const char *prefix, unsigned int *counter,
                             const Ctx *ctx, const LTerm *avoid1, const LTerm *avoid2,
                             const char *avoid_name) {
  char buf[32];
  for (;;) {
    unsigned int n = (*counter)++;
    int len = snprintf(buf, sizeof(buf), "%s%u", prefix, n);
    if (len <= 0 || (size_t)len >= sizeof(buf)) {
      p->oom = 1;
      return prefix;
    }
    if (avoid_name != NULL && strcmp(buf, avoid_name) == 0) continue;
    if (ctx != NULL && ctx_has_name(ctx, buf)) continue;
    if (lia_global_name(p, buf)) continue;
    if (avoid1 != NULL && lt_mentions(buf, avoid1)) continue;
    if (avoid2 != NULL && lt_mentions(buf, avoid2)) continue;
    {
      char *copy = arena_strndup(p->arena, buf, (size_t)len);
      if (copy == NULL) {
        p->oom = 1;
        return prefix;
      }
      return copy;
    }
  }
}

static int lt_eq_env(const LTerm *a, const LTerm *b, const AlphaEnv *env) {
  if (a == NULL || b == NULL) return a == b;
  if (a->kind != b->kind) return 0;
  switch (a->kind) {
    case LT_VAR:
      while (env != NULL) {
        int ma = env->a[0] != '\0' && strcmp(a->name, env->a) == 0;
        int mb = env->b[0] != '\0' && strcmp(b->name, env->b) == 0;
        if (ma || mb) return ma && mb;
        env = env->next;
      }
      return strcmp(a->name, b->name) == 0;
    case LT_NAT:
      return a->nat == b->nat;
    case LT_APP:
      return lt_eq_env(a->left, b->left, env) && lt_eq_env(a->right, b->right, env);
    case LT_LAM: {
      AlphaEnv next;
      if ((a->left == NULL) != (b->left == NULL)) return 0;
      if (a->left != NULL && !lt_eq_env(a->left, b->left, env)) return 0;
      next.a = a->name;
      next.b = b->name;
      next.next = env;
      return lt_eq_env(a->right, b->right, &next);
    }
    case LT_PI: {
      AlphaEnv next;
      if (!lt_eq_env(a->left, b->left, env)) return 0;
      if (a->name == NULL && b->name == NULL) return lt_eq_env(a->right, b->right, env);
      next.a = a->name == NULL ? "" : a->name;
      next.b = b->name == NULL ? "" : b->name;
      next.next = env;
      return lt_eq_env(a->right, b->right, &next);
    }
  }
  return 0;
}

static int lt_eq(const LTerm *a, const LTerm *b) {
  return lt_eq_env(a, b, NULL);
}

static const LTerm *lt_subst(Prover *p, const LTerm *t, const char *var, const LTerm *val) {
  if (t == NULL) return NULL;
  switch (t->kind) {
    case LT_VAR:
      return strcmp(t->name, var) == 0 ? val : t;
    case LT_NAT:
      return t;
    case LT_APP: {
      const LTerm *l = lt_subst(p, t->left, var, val);
      const LTerm *r = lt_subst(p, t->right, var, val);
      return (l == t->left && r == t->right) ? t : lt_app(p, l, r);
    }
    case LT_LAM: {
      const LTerm *dom = t->left == NULL ? NULL : lt_subst(p, t->left, var, val);
      const LTerm *body;
      if (strcmp(t->name, var) == 0 || !lt_free_in(var, t->right))
        return dom == t->left ? t : lt_lam(p, t->name, dom, t->right);
      if (lt_free_in(t->name, val)) {
        const char *fresh = lia_fresh(p, "v", &p->alpha_next, NULL, t->right, val, var);
        const LTerm *ren = lt_subst(p, t->right, t->name, lt_var(p, fresh));
        body = lt_subst(p, ren, var, val);
        return lt_lam(p, fresh, dom, body);
      }
      body = lt_subst(p, t->right, var, val);
      return (dom == t->left && body == t->right) ? t : lt_lam(p, t->name, dom, body);
    }
    case LT_PI: {
      const LTerm *dom = lt_subst(p, t->left, var, val);
      const LTerm *cod;
      if (t->name == NULL) {
        cod = lt_subst(p, t->right, var, val);
        return (dom == t->left && cod == t->right) ? t : lt_pi(p, NULL, dom, cod);
      }
      if (strcmp(t->name, var) == 0 || !lt_free_in(var, t->right))
        return dom == t->left ? t : lt_pi(p, t->name, dom, t->right);
      if (lt_free_in(t->name, val)) {
        const char *fresh = lia_fresh(p, "v", &p->alpha_next, NULL, t->right, val, var);
        const LTerm *ren = lt_subst(p, t->right, t->name, lt_var(p, fresh));
        cod = lt_subst(p, ren, var, val);
        return lt_pi(p, fresh, dom, cod);
      }
      cod = lt_subst(p, t->right, var, val);
      return (dom == t->left && cod == t->right) ? t : lt_pi(p, t->name, dom, cod);
    }
  }
  return t;
}

/* --- Normalizer (beta, delta except opaque atoms, iota, literal folding) --- */

static int lia_is_opaque(const char *name) {
  static const char *const atoms[] = {
    "natLe", "natEq", "natAddSat", "natSub", "natHalveDown",
    "natMulSat", "natDiv", "natTop", "flagIf", "natAdd"
  };
  size_t i;
  for (i = 0; i < sizeof(atoms) / sizeof(atoms[0]); i++) {
    if (strcmp(name, atoms[i]) == 0) return 1;
  }
  return 0;
}

static int ast_mentions_var(const Term *t, const char *name) {
  if (t == NULL) return 0;
  switch (t->kind) {
    case TERM_VAR:
      return strcmp(t->name, name) == 0;
    case TERM_NAT:
    case TERM_UNIV:
      return 0;
    case TERM_APP:
    case TERM_LAM:
    case TERM_PI:
    case TERM_SIGMA:
    case TERM_PAPP:
    case TERM_IMEET:
    case TERM_IJOIN:
    case TERM_SYSTEM:
    case TERM_BRANCH:
      return ast_mentions_var(t->left, name) || ast_mentions_var(t->right, name);
    case TERM_INEG:
      return ast_mentions_var(t->left, name);
  }
  return 0;
}

static int family_is_nonrec(const Decl *fam) {
  size_t ci;
  size_t fi;
  if (fam->param_count != 0 || fam->index != NULL) return 0;
  for (ci = 0; ci < fam->ctor_count; ci++) {
    const Ctor *c = &fam->ctors[ci];
    if (c->boundary != NULL || c->result != NULL) return 0;
    for (fi = 0; fi < c->field_count; fi++) {
      if (ast_mentions_var(c->fields[fi].type, fam->name)) return 0;
    }
  }
  return 1;
}

static const Decl *lia_lookup_family(const DeclList *decls, const char *name) {
  const Decl *hit = NULL;
  size_t i;
  for (i = 0; i < decls->count; i++) {
    const Decl *d = &decls->items[i];
    if (d->kind == DECL_FAMILY && strcmp(d->name, name) == 0) hit = d;
  }
  if (hit != NULL && !family_is_nonrec(hit)) return NULL;
  return hit;
}

static int lia_lookup_field_proj(const DeclList *decls, const char *field_name,
                                 const char **ctor_name_out, size_t *field_idx_out,
                                 size_t *field_count_out) {
  size_t i;
  for (i = 0; i < decls->count; i++) {
    const Decl *d = &decls->items[i];
    if (d->kind == DECL_FAMILY && d->ctor_count == 1 && family_is_nonrec(d)) {
      const Ctor *c = &d->ctors[0];
      size_t j;
      for (j = 0; j < c->field_count; j++) {
        if (strcmp(c->fields[j].name, field_name) == 0) {
          *ctor_name_out = c->name;
          *field_idx_out = j;
          *field_count_out = c->field_count;
          return 1;
        }
      }
    }
  }
  return 0;
}

static const Decl *lia_lookup_field_family(const DeclList *decls, const char *field_name) {
  size_t i;
  for (i = 0; i < decls->count; i++) {
    const Decl *d = &decls->items[i];
    if (d->kind == DECL_FAMILY && d->ctor_count == 1 && family_is_nonrec(d)) {
      const Ctor *c = &d->ctors[0];
      size_t j;
      for (j = 0; j < c->field_count; j++) {
        if (strcmp(c->fields[j].name, field_name) == 0) return d;
      }
    }
  }
  return NULL;
}

static const LTerm *lia_lookup_def(Prover *p, const char *name) {
  size_t hit = (size_t)-1;
  size_t i;
  for (i = 0; i < p->decls->count; i++) {
    const Decl *d = &p->decls->items[i];
    if (d->kind == DECL_DEF && strcmp(d->name, name) == 0) hit = i;
  }
  if (hit == (size_t)-1) return NULL;
  if (p->decls->items[hit].is_rec || p->decls->items[hit].body == NULL) return NULL;
  if (p->def_state[hit] == 1) return p->def_cache[hit];
  if (p->def_state[hit] == -1) return NULL;
  {
    const LTerm *body = ast_to_lterm(p, p->decls->items[hit].body);
    if (body == NULL) {
      p->def_state[hit] = -1;
      return NULL;
    }
    p->def_state[hit] = 1;
    p->def_cache[hit] = body;
    return body;
  }
}

static const LTerm *lia_unwind(const LTerm *t, const LTerm **args, size_t *argc, size_t cap) {
  size_t n = 0;
  size_t i;
  const LTerm *cur = t;
  while (cur->kind == LT_APP && n < cap) {
    args[n++] = cur->right;
    cur = cur->left;
  }
  for (i = 0; i < n / 2; i++) {
    const LTerm *tmp = args[i];
    args[i] = args[n - 1 - i];
    args[n - 1 - i] = tmp;
  }
  *argc = n;
  return cur;
}

static const LTerm *lia_apply_many(Prover *p, const LTerm *fn,
                                   const LTerm *const *args, size_t start, size_t end) {
  size_t i;
  const LTerm *cur = fn;
  for (i = start; i < end && cur != NULL; i++) {
    cur = lt_app(p, cur, args[i]);
  }
  return cur;
}

static const LTerm *lia_whnf(Prover *p, const LTerm *t, const Bound *b, int *fuel) {
  while (t != NULL && *fuel > 0) {
    const LTerm *args[LIA_MAX_SPINE];
    size_t n = 0;
    const LTerm *head = lia_unwind(t, args, &n, LIA_MAX_SPINE);

    /* Beta reduction */
    if (head->kind == LT_LAM && n >= 1) {
      (*fuel)--;
      t = lt_subst(p, head->right, head->name, args[0]);
      t = lia_apply_many(p, t, args, 1, n);
      continue;
    }

    if (head->kind != LT_VAR || bound_has(b, head->name)) return t;

    /* Iota: flagIf */
    if (strcmp(head->name, "flagIf") == 0 && n >= 3) {
      const LTerm *cond = lia_whnf(p, args[0], b, fuel);
      if (lt_is_var(cond, "flagYes")) {
        (*fuel)--;
        t = lia_apply_many(p, args[1], args, 3, n);
        continue;
      }
      if (lt_is_var(cond, "flagNo")) {
        (*fuel)--;
        t = lia_apply_many(p, args[2], args, 3, n);
        continue;
      }
      return t;
    }

    /* Iota: elim on Flag or non-recursive family */
    if (strcmp(head->name, "elim") == 0 && n >= 3) {
      const LTerm *mot = lia_whnf(p, args[0], b, fuel);
      if (mot != NULL && mot->kind == LT_LAM && mot->left != NULL) {
        const LTerm *dom = lia_whnf(p, mot->left, b, fuel);
        if (lt_is_var(dom, "Flag") && n >= 4) {
          const LTerm *scrut = lia_whnf(p, args[3], b, fuel);
          if (lt_is_var(scrut, "flagYes")) {
            (*fuel)--;
            t = lia_apply_many(p, args[1], args, 4, n);
            continue;
          }
          if (lt_is_var(scrut, "flagNo")) {
            (*fuel)--;
            t = lia_apply_many(p, args[2], args, 4, n);
            continue;
          }
        } else if (dom != NULL && dom->kind == LT_VAR) {
          const Decl *fam = lia_lookup_family(p->decls, dom->name);
          if (fam != NULL && n >= fam->ctor_count + 2) {
            const LTerm *scrut = lia_whnf(p, args[1 + fam->ctor_count], b, fuel);
            const LTerm *sargs[LIA_MAX_SPINE];
            size_t sn = 0;
            const LTerm *shead = scrut == NULL ? NULL : lia_unwind(scrut, sargs, &sn, LIA_MAX_SPINE);
            if (shead != NULL && shead->kind == LT_VAR) {
              size_t ci;
              int reduced = 0;
              for (ci = 0; ci < fam->ctor_count; ci++) {
                if (strcmp(fam->ctors[ci].name, shead->name) == 0 && sn == fam->ctors[ci].field_count) {
                  (*fuel)--;
                  t = lia_apply_many(p, args[1 + ci], sargs, 0, sn);
                  t = lia_apply_many(p, t, args, 2 + fam->ctor_count, n);
                  reduced = 1;
                  break;
                }
              }
              if (reduced) continue;
            }
          }
        }
      }
      return t;
    }

    /* Literal folding: natLe, natEq, natAddSat, natSub (eval.c uint64 semantics) */
    if (n >= 2 && (strcmp(head->name, "natLe") == 0 || strcmp(head->name, "natEq") == 0
                   || strcmp(head->name, "natAddSat") == 0 || strcmp(head->name, "natSub") == 0)) {
      const LTerm *a0 = lia_whnf(p, args[0], b, fuel);
      const LTerm *a1 = lia_whnf(p, args[1], b, fuel);
      if (a0 != NULL && a1 != NULL && a0->kind == LT_NAT && a1->kind == LT_NAT) {
        const LTerm *res = NULL;
        if (strcmp(head->name, "natLe") == 0) {
          res = lt_var(p, a0->nat <= a1->nat ? "flagYes" : "flagNo");
        } else if (strcmp(head->name, "natEq") == 0) {
          res = lt_var(p, a0->nat == a1->nat ? "flagYes" : "flagNo");
        } else if (strcmp(head->name, "natAddSat") == 0) {
          uint64_t sum = a1->nat > UINT64_MAX - a0->nat ? UINT64_MAX : a0->nat + a1->nat;
          res = lt_nat(p, sum);
        } else {
          uint64_t diff = a0->nat < a1->nat ? 0u : a0->nat - a1->nat;
          res = lt_nat(p, diff);
        }
        (*fuel)--;
        t = lia_apply_many(p, res, args, 2, n);
        continue;
      }
      return t;
    }

    /* Iota: single-ctor family field projection */
    if (n >= 1) {
      const char *ctor_name = NULL;
      size_t fidx = 0;
      size_t fcnt = 0;
      if (lia_lookup_field_proj(p->decls, head->name, &ctor_name, &fidx, &fcnt)) {
        const LTerm *scrut = lia_whnf(p, args[0], b, fuel);
        const LTerm *sargs[LIA_MAX_SPINE];
        size_t sn = 0;
        const LTerm *shead = scrut == NULL ? NULL : lia_unwind(scrut, sargs, &sn, LIA_MAX_SPINE);
        if (shead != NULL && lt_is_var(shead, ctor_name) && sn == fcnt) {
          (*fuel)--;
          t = lia_apply_many(p, sargs[fidx], args, 1, n);
          continue;
        }
        return t;
      }
    }

    /* Delta unfolding (non-rec defs except opaque atoms) */
    if (!lia_is_opaque(head->name)) {
      const LTerm *body = lia_lookup_def(p, head->name);
      if (body != NULL) {
        (*fuel)--;
        t = lia_apply_many(p, body, args, 0, n);
        continue;
      }
    }

    return t;
  }
  return t;
}

static const LTerm *lia_nf(Prover *p, const LTerm *t, const Bound *b, int *fuel) {
  const LTerm *w = lia_whnf(p, t, b, fuel);
  if (w == NULL || *fuel <= 0) return w;
  switch (w->kind) {
    case LT_VAR:
    case LT_NAT:
      return w;
    case LT_APP: {
      const LTerm *l = lia_nf(p, w->left, b, fuel);
      const LTerm *r = lia_nf(p, w->right, b, fuel);
      return (l == w->left && r == w->right) ? w : lt_app(p, l, r);
    }
    case LT_LAM: {
      Bound nb;
      const LTerm *dom = w->left == NULL ? NULL : lia_nf(p, w->left, b, fuel);
      const LTerm *body;
      nb.name = w->name;
      nb.next = b;
      body = lia_nf(p, w->right, &nb, fuel);
      return (dom == w->left && body == w->right) ? w : lt_lam(p, w->name, dom, body);
    }
    case LT_PI: {
      Bound nb;
      const LTerm *dom = lia_nf(p, w->left, b, fuel);
      const LTerm *cod;
      nb.name = w->name;
      nb.next = b;
      cod = lia_nf(p, w->right, w->name == NULL ? b : &nb, fuel);
      return (dom == w->left && cod == w->right) ? w : lt_pi(p, w->name, dom, cod);
    }
  }
  return w;
}

static const LTerm *lia_whnf_ctx(Prover *p, const LTerm *t, const Ctx *ctx) {
  Bound nodes[LIA_MAX_CTX];
  const Bound *b = NULL;
  int fuel = LIA_MAX_NORM_STEPS;
  size_t i;
  for (i = 0; i < ctx->count; i++) {
    if (ctx->items[i].name == NULL) continue;
    nodes[i].name = ctx->items[i].name;
    nodes[i].next = b;
    b = &nodes[i];
  }
  return lia_whnf(p, t, b, &fuel);
}

static const LTerm *lia_nf_ctx(Prover *p, const LTerm *t, const Ctx *ctx) {
  Bound nodes[LIA_MAX_CTX];
  const Bound *b = NULL;
  int fuel = LIA_MAX_NORM_STEPS;
  size_t i;
  for (i = 0; i < ctx->count; i++) {
    if (ctx->items[i].name == NULL) continue;
    nodes[i].name = ctx->items[i].name;
    nodes[i].next = b;
    b = &nodes[i];
  }
  return lia_nf(p, t, b, &fuel);
}

/* --- Pattern matchers --- */

static int lt_match_app1(const LTerm *t, const char *head, const LTerm **a0) {
  if (t != NULL && t->kind == LT_APP && lt_is_var(t->left, head)) {
    *a0 = t->right;
    return 1;
  }
  return 0;
}

static int lt_match_app2(const LTerm *t, const char *head, const LTerm **a0, const LTerm **a1) {
  if (t != NULL && t->kind == LT_APP && lt_match_app1(t->left, head, a0)) {
    *a1 = t->right;
    return 1;
  }
  return 0;
}

static int lt_match_app3(const LTerm *t, const char *head,
                         const LTerm **a0, const LTerm **a1, const LTerm **a2) {
  if (t != NULL && t->kind == LT_APP && lt_match_app2(t->left, head, a0, a1)) {
    *a2 = t->right;
    return 1;
  }
  return 0;
}

static int lt_match_path(const LTerm *t, const LTerm **ty, const LTerm **lhs, const LTerm **rhs) {
  return lt_match_app3(t, "Path", ty, lhs, rhs);
}

static int lt_match_le_flag(const LTerm *t, const LTerm **x, const LTerm **y, const char *flag_name) {
  const LTerm *ty = NULL;
  const LTerm *lhs = NULL;
  const LTerm *rhs = NULL;
  return lt_match_path(t, &ty, &lhs, &rhs)
      && lt_is_var(ty, "Flag")
      && lt_is_var(rhs, flag_name)
      && lt_match_app2(lhs, "natLe", x, y);
}

static int lt_match_eq_flag(const LTerm *t, const LTerm **x, const LTerm **y, const char *flag_name) {
  const LTerm *ty = NULL;
  const LTerm *lhs = NULL;
  const LTerm *rhs = NULL;
  return lt_match_path(t, &ty, &lhs, &rhs)
      && lt_is_var(ty, "Flag")
      && lt_is_var(rhs, flag_name)
      && lt_match_app2(lhs, "natEq", x, y);
}

static const LTerm *lt_make_le_goal(Prover *p, const LTerm *x, const LTerm *y) {
  return lt_app3(p, "Path", lt_var(p, "Flag"), lt_app2(p, "natLe", x, y), lt_var(p, "flagYes"));
}

/* --- D4 printer (inline for types/D5, structured for proofs) --- */

static void lia_emit_inline(FILE *out, const LTerm *t) {
  if (t == NULL) {
    fputc('?', out);
    return;
  }
  switch (t->kind) {
    case LT_VAR:
      fputs(t->name, out);
      return;
    case LT_NAT:
      fprintf(out, "%llu", (unsigned long long)t->nat);
      return;
    case LT_APP: {
      int left_paren = t->left->kind == LT_LAM || t->left->kind == LT_PI;
      if (left_paren) fputc('(', out);
      lia_emit_inline(out, t->left);
      fputs(left_paren ? ") " : " ", out);
      if (!lt_is_atomic(t->right)) fputc('(', out);
      lia_emit_inline(out, t->right);
      if (!lt_is_atomic(t->right)) fputc(')', out);
      return;
    }
    case LT_LAM:
      fprintf(out, "fun (%s : ", t->name);
      if (t->left == NULL) fputc('_', out);
      else lia_emit_inline(out, t->left);
      fputs(") => ", out);
      lia_emit_inline(out, t->right);
      return;
    case LT_PI:
      if (t->name == NULL) {
        if (!lt_is_atomic(t->left)) fputc('(', out);
        lia_emit_inline(out, t->left);
        if (!lt_is_atomic(t->left)) fputc(')', out);
        fputs(" -> ", out);
      } else {
        fprintf(out, "(%s : ", t->name);
        lia_emit_inline(out, t->left);
        fputs(") -> ", out);
      }
      lia_emit_inline(out, t->right);
      return;
  }
}

static void lia_indent(FILE *out, int depth) {
  int i;
  for (i = 0; i < depth; i++) {
    fputs("  ", out);
  }
}

static void lia_emit_proof(FILE *out, const LTerm *t, int depth, int parens) {
  if (t == NULL) {
    fputc('?', out);
    return;
  }
  switch (t->kind) {
    case LT_VAR:
      fputs(t->name, out);
      return;
    case LT_NAT:
      fprintf(out, "%llu", (unsigned long long)t->nat);
      return;
    case LT_PI:
      if (parens) fputc('(', out);
      lia_emit_inline(out, t);
      if (parens) fputc(')', out);
      return;
    case LT_LAM: {
      const LTerm *cur = t;
      if (parens) fputc('(', out);
      fputs("fun", out);
      while (cur->kind == LT_LAM) {
        fprintf(out, " (%s : ", cur->name);
        if (cur->left == NULL) fputc('_', out);
        else lia_emit_inline(out, cur->left);
        fputc(')', out);
        cur = cur->right;
      }
      fputs(" =>\n", out);
      lia_indent(out, depth + 1);
      lia_emit_proof(out, cur, depth + 1, 0);
      if (parens) fputc(')', out);
      return;
    }
    case LT_APP: {
      const LTerm *args[LIA_MAX_SPINE];
      size_t n = 0;
      const LTerm *head = lia_unwind(t, args, &n, LIA_MAX_SPINE);
      int broken = !lt_is_atomic(head);
      size_t i;
      if (parens) fputc('(', out);
      lia_emit_proof(out, head, depth, !lt_is_atomic(head));
      for (i = 0; i < n; i++) {
        if (!broken && lt_is_atomic(args[i])) {
          fputc(' ', out);
          lia_emit_proof(out, args[i], depth, 0);
        } else {
          broken = 1;
          fputc('\n', out);
          lia_indent(out, depth + 1);
          lia_emit_proof(out, args[i], depth + 1, !lt_is_atomic(args[i]));
        }
      }
      if (parens) fputc(')', out);
      return;
    }
  }
}

/* --- Prover (Part 3 tactics: 1 intro, 3 contra, 4 refl, 5 hyp, 6 order, 7 nat/eq, 8 flag split, 9 fail) --- */

static const LTerm *lia_prove_goal(Prover *p, Ctx *ctx, const LTerm *goal, int depth);
static const LTerm *lia_prove_le(Prover *p, Ctx *ctx, const LTerm *x, const LTerm *y, int depth);

static int lt_cmp(const LTerm *a, const LTerm *b) {
  int c;
  if (a == b) return 0;
  if (a == NULL) return -1;
  if (b == NULL) return 1;
  if (a->kind != b->kind) return (int)a->kind - (int)b->kind;
  switch (a->kind) {
    case LT_VAR:
      return strcmp(a->name, b->name);
    case LT_NAT:
      return a->nat < b->nat ? -1 : (a->nat > b->nat ? 1 : 0);
    case LT_APP:
      c = lt_cmp(a->left, b->left);
      return c != 0 ? c : lt_cmp(a->right, b->right);
    case LT_LAM:
      c = lt_cmp(a->left, b->left);
      if (c != 0) return c;
      c = strcmp(a->name, b->name);
      return c != 0 ? c : lt_cmp(a->right, b->right);
    case LT_PI:
      c = lt_cmp(a->left, b->left);
      if (c != 0) return c;
      if (a->name == NULL && b->name != NULL) return -1;
      if (a->name != NULL && b->name == NULL) return 1;
      if (a->name != NULL && b->name != NULL) {
        c = strcmp(a->name, b->name);
        if (c != 0) return c;
      }
      return lt_cmp(a->right, b->right);
  }
  return 0;
}

static int lt_contains_term(const LTerm *t, const LTerm *target) {
  if (t == NULL || target == NULL) return 0;
  if (lt_eq(t, target)) return 1;
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return 0;
    case LT_APP:
      return lt_contains_term(t->left, target) || lt_contains_term(t->right, target);
    case LT_LAM:
      return (t->left != NULL && lt_contains_term(t->left, target))
          || (!lt_free_in(t->name, target) && lt_contains_term(t->right, target));
    case LT_PI:
      return lt_contains_term(t->left, target)
          || ((t->name == NULL || !lt_free_in(t->name, target)) && lt_contains_term(t->right, target));
  }
  return 0;
}

static const LTerm *lt_replace_term(Prover *p, const LTerm *t, const LTerm *target, const LTerm *repl) {
  if (t == NULL) return NULL;
  if (lt_eq(t, target)) return repl;
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return t;
    case LT_APP: {
      const LTerm *l = lt_replace_term(p, t->left, target, repl);
      const LTerm *r = lt_replace_term(p, t->right, target, repl);
      return (l == t->left && r == t->right) ? t : lt_app(p, l, r);
    }
    case LT_LAM: {
      const LTerm *dom = t->left == NULL ? NULL : lt_replace_term(p, t->left, target, repl);
      const LTerm *body;
      if (lt_free_in(t->name, target) || !lt_contains_term(t->right, target)) {
        return dom == t->left ? t : lt_lam(p, t->name, dom, t->right);
      }
      if (lt_free_in(t->name, repl)) {
        const char *fresh = lia_fresh(p, "v", &p->alpha_next, NULL, t->right, repl, NULL);
        const LTerm *ren = lt_subst(p, t->right, t->name, lt_var(p, fresh));
        body = lt_replace_term(p, ren, target, repl);
        return lt_lam(p, fresh, dom, body);
      }
      body = lt_replace_term(p, t->right, target, repl);
      return (dom == t->left && body == t->right) ? t : lt_lam(p, t->name, dom, body);
    }
    case LT_PI: {
      const LTerm *dom = lt_replace_term(p, t->left, target, repl);
      const LTerm *cod;
      if (t->name == NULL) {
        cod = lt_replace_term(p, t->right, target, repl);
        return (dom == t->left && cod == t->right) ? t : lt_pi(p, NULL, dom, cod);
      }
      if (lt_free_in(t->name, target) || !lt_contains_term(t->right, target)) {
        return dom == t->left ? t : lt_pi(p, t->name, dom, t->right);
      }
      if (lt_free_in(t->name, repl)) {
        const char *fresh = lia_fresh(p, "v", &p->alpha_next, NULL, t->right, repl, NULL);
        const LTerm *ren = lt_subst(p, t->right, t->name, lt_var(p, fresh));
        cod = lt_replace_term(p, ren, target, repl);
        return lt_pi(p, fresh, dom, cod);
      }
      cod = lt_replace_term(p, t->right, target, repl);
      return (dom == t->left && cod == t->right) ? t : lt_pi(p, t->name, dom, cod);
    }
  }
  return t;
}

static const char *lia_fresh_z(Prover *p, const Ctx *ctx, const LTerm *avoid1, const LTerm *avoid2) {
  if ((ctx == NULL || !ctx_has_name(ctx, "z"))
      && !lia_global_name(p, "z")
      && (avoid1 == NULL || !lt_mentions("z", avoid1))
      && (avoid2 == NULL || !lt_mentions("z", avoid2))) {
    return "z";
  }
  return lia_fresh(p, "z", &p->alpha_next, ctx, avoid1, avoid2, NULL);
}

static void lia_ctx_add_derived(Ctx *ctx, const LTerm *term, const LTerm *type, const LTerm *norm_type) {
  size_t i;
  if (term == NULL || type == NULL || norm_type == NULL || ctx->count >= LIA_MAX_CTX) return;
  for (i = 0; i < ctx->count; i++) {
    if (lt_eq(ctx->items[i].norm_type, norm_type)) return;
  }
  ctx->items[ctx->count].name = NULL;
  ctx->items[ctx->count].term = term;
  ctx->items[ctx->count].type = type;
  ctx->items[ctx->count].norm_type = norm_type;
  ctx->count++;
}

static void lia_expand_ctx(Prover *p, Ctx *ctx) {
  size_t orig = ctx->count;
  size_t i;
  for (i = 0; i < orig; i++) {
    const LTerm *x = NULL;
    const LTerm *y = NULL;
    const LTerm *c = NULL;
    const LTerm *m = NULL;
    const LTerm *h = ctx->items[i].term;
    const LTerm *nt = ctx->items[i].norm_type;

    /* Hypothesis Galois: natLe (natSub c m) y = flagYes -> natLe c (natAddSat m y) = flagYes */
    if (lt_match_le_flag(nt, &x, &y, "flagYes") && lt_match_app2(x, "natSub", &c, &m)) {
      const LTerm *rhs = lt_app2(p, "natAddSat", m, y);
      const LTerm *d_ty = lt_make_le_goal(p, c, rhs);
      const LTerm *d_norm = lia_nf_ctx(p, d_ty, ctx);
      const LTerm *d_pf = lt_app6(p, "trans", lt_var(p, "Flag"),
                                  lt_app2(p, "natLe", c, rhs),
                                  lt_app2(p, "natLe", x, y),
                                  lt_var(p, "flagYes"),
                                  lt_app1(p, "sym", lt_app3(p, "natSubGalois", c, m, y)),
                                  h);
      lia_ctx_add_derived(ctx, d_pf, d_ty, d_norm);
    }

    /* R4 and R4+H8 from natLe x y = flagNo -> natLe (y + 1) x = flagYes and natLe y x = flagYes */
    if (lt_match_le_flag(nt, &x, &y, "flagNo")) {
      const LTerm *y1 = lt_app2(p, "natAddSat", y, lt_nat(p, 1));
      const LTerm *d1_ty = lt_make_le_goal(p, y1, x);
      const LTerm *d1_norm = lia_nf_ctx(p, d1_ty, ctx);
      const LTerm *d1_pf = lt_app3(p, "natLeTotal", y, x, h);
      lia_ctx_add_derived(ctx, d1_pf, d1_ty, d1_norm);
      if (!lt_is_nat(y, 0)) {
        const LTerm *d2_ty = lt_make_le_goal(p, y, x);
        const LTerm *d2_norm = lia_nf_ctx(p, d2_ty, ctx);
        const LTerm *d2_pf = lt_app5(p, "natLeTrans", y, y1, x,
                                     lt_app2(p, "h8AddLeLeft", y, lt_nat(p, 1)),
                                     d1_pf);
        lia_ctx_add_derived(ctx, d2_pf, d2_ty, d2_norm);
      }
    }

    /* R9 expansion: natEq x y = flagNo -> flagIf (natLe x y) (natLe y x) flagNo = flagNo */
    if (lt_match_eq_flag(nt, &x, &y, "flagNo")) {
      const LTerm *if_t = lt_app3(p, "flagIf", lt_app2(p, "natLe", x, y),
                                  lt_app2(p, "natLe", y, x), lt_var(p, "flagNo"));
      const LTerm *d_ty = lt_app3(p, "Path", lt_var(p, "Flag"), if_t, lt_var(p, "flagNo"));
      const LTerm *d_norm = lia_nf_ctx(p, d_ty, ctx);
      const LTerm *d_pf = lt_app6(p, "trans", lt_var(p, "Flag"),
                                  if_t, lt_app2(p, "natEq", x, y), lt_var(p, "flagNo"),
                                  lt_app1(p, "sym", lt_app2(p, "natEqLe", x, y)),
                                  h);
      lia_ctx_add_derived(ctx, d_pf, d_ty, d_norm);
    }

    /* Nat equality to order: natEq x y = flagYes (or Path Nat x y) -> x <= y and y <= x */
    {
      const LTerm *ty = NULL;
      const LTerm *eq_pf = NULL;
      if (lt_match_eq_flag(nt, &x, &y, "flagYes")) {
        eq_pf = lt_app3(p, "natEqPath", x, y, h);
      } else if (lt_match_path(nt, &ty, &x, &y) && lt_is_var(ty, "Nat")) {
        eq_pf = h;
      }
      if (eq_pf != NULL && !lt_eq(x, y)) {
        if (!lt_is_nat(x, 0)) {
          const char *z = lia_fresh_z(p, ctx, y, NULL);
          const LTerm *rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z), y)), eq_pf);
          const LTerm *d_ty = lt_make_le_goal(p, x, y);
          const LTerm *d_norm = lia_nf_ctx(p, d_ty, ctx);
          const LTerm *d_pf = lt_app6(p, "trans", lt_var(p, "Flag"),
                                      lt_app2(p, "natLe", x, y),
                                      lt_app2(p, "natLe", y, y),
                                      lt_var(p, "flagYes"),
                                      rw, lt_app1(p, "natLeRefl", y));
          lia_ctx_add_derived(ctx, d_pf, d_ty, d_norm);
        }
        if (!lt_is_nat(y, 0)) {
          const char *z = lia_fresh_z(p, ctx, x, NULL);
          const LTerm *rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z), x)),
                                    lt_app1(p, "sym", eq_pf));
          const LTerm *d_ty = lt_make_le_goal(p, y, x);
          const LTerm *d_norm = lia_nf_ctx(p, d_ty, ctx);
          const LTerm *d_pf = lt_app6(p, "trans", lt_var(p, "Flag"),
                                      lt_app2(p, "natLe", y, x),
                                      lt_app2(p, "natLe", x, x),
                                      lt_var(p, "flagYes"),
                                      rw, lt_app1(p, "natLeRefl", x));
          lia_ctx_add_derived(ctx, d_pf, d_ty, d_norm);
        }
      }
    }
  }
}

/* --- AC and zero-identity Path Nat proof builder (H3, H4, H5, H6, H10, R5) --- */

static const LTerm *lt_trans_nat(Prover *p, const LTerm *a, const LTerm *b, const LTerm *c,
                                 const LTerm *p1, const LTerm *p2) {
  if (p1 == NULL) return p2;
  if (p2 == NULL) return p1;
  return lt_app6(p, "trans", lt_var(p, "Nat"), a, b, c, p1, p2);
}

static const LTerm *lt_cong_add_right(Prover *p, const Ctx *ctx, const LTerm *lhs, const LTerm *p_ab) {
  const char *z;
  if (p_ab == NULL) return NULL;
  z = lia_fresh_z(p, ctx, lhs, NULL);
  return lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natAddSat", lhs, lt_var(p, z))), p_ab);
}

static void ac_right_assoc(Prover *p, const Ctx *ctx, const LTerm *t,
                           const LTerm **out_t, const LTerm **out_pf, int *fuel) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  const LTerm *a1 = NULL;
  const LTerm *a2 = NULL;
  if (p->oom || *fuel <= 0 || !lt_match_app2(t, "natAddSat", &a, &b)) {
    *out_t = t;
    *out_pf = NULL;
    return;
  }
  (*fuel)--;
  if (lt_match_app2(a, "natAddSat", &a1, &a2)) {
    const LTerm *t1 = lt_app2(p, "natAddSat", a1, lt_app2(p, "natAddSat", a2, b));
    const LTerm *h6 = lt_app3(p, "h6AddAssoc", a1, a2, b);
    const LTerm *r = NULL;
    const LTerm *pf1 = NULL;
    ac_right_assoc(p, ctx, t1, &r, &pf1, fuel);
    *out_t = r;
    *out_pf = lt_trans_nat(p, t, t1, r, h6, pf1);
    return;
  }
  {
    const LTerm *br = NULL;
    const LTerm *pfb = NULL;
    ac_right_assoc(p, ctx, b, &br, &pfb, fuel);
    *out_t = pfb == NULL ? t : lt_app2(p, "natAddSat", a, br);
    *out_pf = lt_cong_add_right(p, ctx, a, pfb);
  }
}

static void ac_strip_zeros(Prover *p, const Ctx *ctx, const LTerm *t,
                           const LTerm **out_t, const LTerm **out_pf) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  const LTerm *bz = NULL;
  const LTerm *pfb = NULL;
  const LTerm *t1;
  const LTerm *pf1;
  if (p->oom || !lt_match_app2(t, "natAddSat", &a, &b)) {
    *out_t = t;
    *out_pf = NULL;
    return;
  }
  ac_strip_zeros(p, ctx, b, &bz, &pfb);
  t1 = pfb == NULL ? t : lt_app2(p, "natAddSat", a, bz);
  pf1 = lt_cong_add_right(p, ctx, a, pfb);
  if (lt_is_nat(a, 0)) {
    const LTerm *p0 = lt_app1(p, "h5AddZeroL", bz);
    *out_t = bz;
    *out_pf = lt_trans_nat(p, t, t1, bz, pf1, p0);
    return;
  }
  if (lt_is_nat(bz, 0)) {
    const LTerm *p0 = lt_app1(p, "h3AddZeroR", a);
    *out_t = a;
    *out_pf = lt_trans_nat(p, t, t1, a, pf1, p0);
    return;
  }
  *out_t = t1;
  *out_pf = pf1;
}

static void ac_insert(Prover *p, const Ctx *ctx, const LTerm *x, const LTerm *chain,
                      const LTerm **out_t, const LTerm **out_pf) {
  const LTerm *y = NULL;
  const LTerm *rest = NULL;
  const LTerm *orig = lt_app2(p, "natAddSat", x, chain);
  if (!lt_match_app2(chain, "natAddSat", &y, &rest)) {
    if (lt_cmp(x, chain) <= 0) {
      *out_t = orig;
      *out_pf = NULL;
    } else {
      *out_t = lt_app2(p, "natAddSat", chain, x);
      *out_pf = lt_app2(p, "h4AddComm", x, chain);
    }
    return;
  }
  if (lt_cmp(x, y) <= 0) {
    *out_t = orig;
    *out_pf = NULL;
    return;
  }
  {
    const LTerm *swapped = lt_app2(p, "natAddSat", y, lt_app2(p, "natAddSat", x, rest));
    const LTerm *p1 = lt_app3(p, "natAddLComm", x, y, rest);
    const LTerm *ins = NULL;
    const LTerm *pins = NULL;
    const LTerm *p2;
    ac_insert(p, ctx, x, rest, &ins, &pins);
    p2 = lt_cong_add_right(p, ctx, y, pins);
    *out_t = pins == NULL ? swapped : lt_app2(p, "natAddSat", y, ins);
    *out_pf = lt_trans_nat(p, orig, swapped, *out_t, p1, p2);
  }
}

static void ac_sort_chain(Prover *p, const Ctx *ctx, const LTerm *t,
                          const LTerm **out_t, const LTerm **out_pf) {
  const LTerm *x = NULL;
  const LTerm *rest = NULL;
  const LTerm *rest_s = NULL;
  const LTerm *pfr = NULL;
  const LTerm *t1;
  const LTerm *pf1;
  const LTerm *sorted = NULL;
  const LTerm *pf2 = NULL;
  if (p->oom || !lt_match_app2(t, "natAddSat", &x, &rest)) {
    *out_t = t;
    *out_pf = NULL;
    return;
  }
  ac_sort_chain(p, ctx, rest, &rest_s, &pfr);
  t1 = pfr == NULL ? t : lt_app2(p, "natAddSat", x, rest_s);
  pf1 = lt_cong_add_right(p, ctx, x, pfr);
  ac_insert(p, ctx, x, rest_s, &sorted, &pf2);
  *out_t = sorted;
  *out_pf = lt_trans_nat(p, t, t1, sorted, pf1, pf2);
}

static void ac_to_canon(Prover *p, const Ctx *ctx, const LTerm *t,
                        const LTerm **out_t, const LTerm **out_pf) {
  const LTerm *r = NULL;
  const LTerm *pfr = NULL;
  const LTerm *z = NULL;
  const LTerm *pfz = NULL;
  const LTerm *s = NULL;
  const LTerm *pfs = NULL;
  int fuel = 128;
  ac_right_assoc(p, ctx, t, &r, &pfr, &fuel);
  ac_strip_zeros(p, ctx, r, &z, &pfz);
  ac_sort_chain(p, ctx, z, &s, &pfs);
  *out_t = s;
  *out_pf = lt_trans_nat(p, t, z, s, lt_trans_nat(p, t, r, z, pfr, pfz), pfs);
}

/* Returns a proof of Path Nat x y via H3/H4/H5/H6/H10/R5, or NULL when unequal/unsupported. */
static const LTerm *lia_prove_ac_nat(Prover *p, const Ctx *ctx, const LTerm *x, const LTerm *y) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  const LTerm *c = NULL;
  const LTerm *d = NULL;
  if (lt_eq(x, y)) return NULL;

  /* Direct 1-step identities first for compact terms. */
  if (lt_match_app2(x, "natAddSat", &a, &b) && lt_match_app2(y, "natAddSat", &c, &d)
      && lt_eq(a, d) && lt_eq(b, c)) {
    return lt_app2(p, "h4AddComm", a, b);
  }
  if (lt_match_app2(x, "natAddSat", &a, &b) && lt_is_nat(b, 0) && lt_eq(a, y)) {
    return lt_app1(p, "h3AddZeroR", a);
  }
  if (lt_match_app2(y, "natAddSat", &a, &b) && lt_is_nat(b, 0) && lt_eq(a, x)) {
    return lt_app1(p, "sym", lt_app1(p, "h3AddZeroR", a));
  }
  if (lt_match_app2(x, "natAddSat", &a, &b) && lt_is_nat(a, 0) && lt_eq(b, y)) {
    return lt_app1(p, "h5AddZeroL", b);
  }
  if (lt_match_app2(y, "natAddSat", &a, &b) && lt_is_nat(a, 0) && lt_eq(b, x)) {
    return lt_app1(p, "sym", lt_app1(p, "h5AddZeroL", b));
  }
  if (lt_match_app2(x, "natSub", &a, &b) && lt_is_nat(b, 0) && lt_eq(a, y)) {
    return lt_app1(p, "h10SubZeroR", a);
  }
  if (lt_match_app2(y, "natSub", &a, &b) && lt_is_nat(b, 0) && lt_eq(a, x)) {
    return lt_app1(p, "sym", lt_app1(p, "h10SubZeroR", a));
  }

  /* General AC normalization on natAddSat trees. */
  if (!lt_match_app2(x, "natAddSat", &a, &b) && !lt_match_app2(y, "natAddSat", &c, &d)) {
    return NULL;
  }
  {
    const LTerm *cx = NULL;
    const LTerm *px = NULL;
    const LTerm *cy = NULL;
    const LTerm *py = NULL;
    ac_to_canon(p, ctx, x, &cx, &px);
    ac_to_canon(p, ctx, y, &cy, &py);
    if (p->oom || !lt_eq(cx, cy)) return NULL;
    if (px == NULL && py == NULL) return lt_var(p, "refl");
    if (px == NULL) return lt_app1(p, "sym", py);
    if (py == NULL) return px;
    return lt_app6(p, "trans", lt_var(p, "Nat"), x, cx, y, px, lt_app1(p, "sym", py));
  }
}

/* --- R3 candidate helpers --- */

static void lia_add_cand(const LTerm **cands, size_t *ncands, size_t cap,
                         const LTerm *x, const LTerm *y, const LTerm *m) {
  size_t k;
  if (m == NULL || *ncands >= cap || lt_eq(m, x) || lt_eq(m, y)) return;
  for (k = 0; k < *ncands; k++) {
    if (lt_eq(cands[k], m)) return;
  }
  cands[*ncands] = m;
  (*ncands)++;
}

static void lia_replace_summand(Prover *p, const LTerm *term, const LTerm *target, const LTerm *repl,
                                const LTerm **out, size_t *nout, size_t cap) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  if (!lt_match_app2(term, "natAddSat", &a, &b) || *nout >= cap) return;
  if (lt_eq(a, target)) {
    if (*nout < cap) out[(*nout)++] = lt_app2(p, "natAddSat", repl, b);
  } else {
    const LTerm *sub[16];
    size_t nsub = 0;
    size_t k;
    lia_replace_summand(p, a, target, repl, sub, &nsub, 16);
    for (k = 0; k < nsub && *nout < cap; k++) {
      out[(*nout)++] = lt_app2(p, "natAddSat", sub[k], b);
    }
  }
  if (lt_eq(b, target)) {
    if (*nout < cap) out[(*nout)++] = lt_app2(p, "natAddSat", a, repl);
  } else {
    const LTerm *sub[16];
    size_t nsub = 0;
    size_t k;
    lia_replace_summand(p, b, target, repl, sub, &nsub, 16);
    for (k = 0; k < nsub && *nout < cap; k++) {
      out[(*nout)++] = lt_app2(p, "natAddSat", a, sub[k]);
    }
  }
}

static void lia_collect_nat_subterms(const LTerm *t, const LTerm **cands, size_t *ncands, size_t cap,
                                     const LTerm *x, const LTerm *y) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  if (t == NULL || *ncands >= cap) return;
  if (lt_match_app2(t, "natAddSat", &a, &b)
      || lt_match_app2(t, "natSub", &a, &b)
      || lt_match_app2(t, "natMulSat", &a, &b)
      || lt_match_app2(t, "natDiv", &a, &b)) {
    lia_add_cand(cands, ncands, cap, x, y, a);
    lia_add_cand(cands, ncands, cap, x, y, b);
    lia_collect_nat_subterms(a, cands, ncands, cap, x, y);
    lia_collect_nat_subterms(b, cands, ncands, cap, x, y);
  } else if (lt_match_app1(t, "natHalveDown", &a)) {
    lia_add_cand(cands, ncands, cap, x, y, a);
    lia_collect_nat_subterms(a, cands, ncands, cap, x, y);
  }
}

/* --- Tactic 6: order engine --- */

static const LTerm *lia_prove_le_body(Prover *p, Ctx *ctx, const LTerm *x, const LTerm *y, int depth) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  const LTerm *c = NULL;
  const LTerm *d = NULL;
  size_t i;
  size_t j;

  /* R1: x <= x */
  if (lt_eq(x, y)) return lt_app1(p, "natLeRefl", x);

  /* R2: 0 <= y */
  if (lt_is_nat(x, 0)) return lt_app1(p, "natLeZero", y);

  /* Literal natLe */
  if (x->kind == LT_NAT && y->kind == LT_NAT && x->nat <= y->nat) {
    return lt_var(p, "refl");
  }

  /* Direct hypothesis: h : Path Flag (natLe x y) flagYes */
  for (i = 0; i < ctx->count; i++) {
    const LTerm *hx = NULL;
    const LTerm *hy = NULL;
    if (lt_match_le_flag(ctx->items[i].norm_type, &hx, &hy, "flagYes")
        && lt_eq(hx, x) && lt_eq(hy, y)) {
      return ctx->items[i].term;
    }
  }

  /* H8: x <= natAddSat x d */
  if (lt_match_app2(y, "natAddSat", &a, &b) && lt_eq(x, a)) {
    return lt_app2(p, "h8AddLeLeft", x, b);
  }

  /* H9: natSub y b <= y */
  if (lt_match_app2(x, "natSub", &a, &b) && lt_eq(a, y)) {
    return lt_app2(p, "h9SubLeLeft", y, b);
  }

  /* R4: natAddSat a 1 <= y (or literal k >= 1) from hypothesis natLe y a = flagNo */
  if ((lt_match_app2(x, "natAddSat", &a, &b) && lt_is_nat(b, 1))
      || (x->kind == LT_NAT && x->nat >= 1 && (a = lt_nat(p, x->nat - 1), 1))) {
    for (i = 0; i < ctx->count; i++) {
      const LTerm *hx = NULL;
      const LTerm *hy = NULL;
      if (lt_match_le_flag(ctx->items[i].norm_type, &hx, &hy, "flagNo")
          && lt_eq(hx, y) && lt_eq(hy, a)) {
        return lt_app3(p, "natLeTotal", a, y, ctx->items[i].term);
      }
    }
  }

  /* R8 direct: natAddSat (natHalveDown y) (natHalveDown y) <= y */
  if (lt_match_app2(x, "natAddSat", &a, &b)
      && lt_match_app1(a, "natHalveDown", &c)
      && lt_match_app1(b, "natHalveDown", &d)
      && lt_eq(c, y) && lt_eq(d, y)) {
    return lt_app1(p, "natDivTwo", y);
  }

  /* R8 + H8 chain: natHalveDown m <= m */
  if (lt_match_app1(x, "natHalveDown", &a) && lt_eq(a, y)) {
    const LTerm *hh = lt_app2(p, "natAddSat", x, x);
    return lt_app5(p, "natLeTrans", x, hh, y, lt_app2(p, "h8AddLeLeft", x, x), lt_app1(p, "natDivTwo", y));
  }

  /* Direct 2-hypothesis R3 (no recursive search): h1 : x <= m, h2 : m <= y */
  for (i = 0; i < ctx->count; i++) {
    const LTerm *x1 = NULL;
    const LTerm *m1 = NULL;
    if (!lt_match_le_flag(ctx->items[i].norm_type, &x1, &m1, "flagYes") || !lt_eq(x1, x)) continue;
    for (j = 0; j < ctx->count; j++) {
      const LTerm *m2 = NULL;
      const LTerm *y2 = NULL;
      if (lt_match_le_flag(ctx->items[j].norm_type, &m2, &y2, "flagYes")
          && lt_eq(m1, m2) && lt_eq(y2, y)) {
        return lt_app5(p, "natLeTrans", x, m1, y,
                       ctx->items[i].term, ctx->items[j].term);
      }
    }
  }

  /* H12: natAddSat a (natSub y a) <= y from a <= y */
  if (depth < LIA_MAX_DEPTH
      && lt_match_app2(x, "natAddSat", &a, &b)
      && lt_match_app2(b, "natSub", &c, &d)
      && lt_eq(c, y) && lt_eq(d, a)) {
    const LTerm *pa = lia_prove_le(p, ctx, a, y, depth + 1);
    if (pa != NULL) return lt_app3(p, "natAddSubLe", a, y, pa);
  }

  /* H7 right congruence: natAddSat a b <= natAddSat a d from b <= d */
  if (depth < LIA_MAX_DEPTH
      && lt_match_app2(x, "natAddSat", &a, &b)
      && lt_match_app2(y, "natAddSat", &c, &d)
      && lt_eq(a, c)) {
    const LTerm *pd = lia_prove_le(p, ctx, b, d, depth + 1);
    if (pd != NULL) return lt_app4(p, "h7AddMonoR", a, b, d, pd);
  }

  /* H11 left congruence: natAddSat a d <= natAddSat b d from a <= b */
  if (depth < LIA_MAX_DEPTH
      && lt_match_app2(x, "natAddSat", &a, &b)
      && lt_match_app2(y, "natAddSat", &c, &d)
      && lt_eq(b, d)) {
    const LTerm *pa = lia_prove_le(p, ctx, a, c, depth + 1);
    if (pa != NULL) return lt_app4(p, "natAddSatMonoLeft", a, c, b, pa);
  }

  /* AC hypothesis rewrite (includes derived Hypothesis Galois facts in ctx) */
  for (i = 0; i < ctx->count; i++) {
    const LTerm *hx = NULL;
    const LTerm *hy = NULL;
    int eq_x;
    int eq_y;
    const LTerm *px = NULL;
    const LTerm *py = NULL;
    const LTerm *rw = NULL;
    if (!lt_match_le_flag(ctx->items[i].norm_type, &hx, &hy, "flagYes")) continue;
    eq_x = lt_eq(x, hx);
    if (!eq_x) {
      px = lia_prove_ac_nat(p, ctx, x, hx);
      if (px == NULL) continue;
    }
    eq_y = lt_eq(y, hy);
    if (!eq_y) {
      py = lia_prove_ac_nat(p, ctx, y, hy);
      if (py == NULL) continue;
    }
    if (!eq_x && eq_y) {
      const char *z = lia_fresh_z(p, ctx, y, NULL);
      rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z), y)), px);
    } else if (eq_x && !eq_y) {
      const char *z = lia_fresh_z(p, ctx, x, NULL);
      rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", x, lt_var(p, z))), py);
    } else if (!eq_x && !eq_y) {
      const char *z1 = lia_fresh_z(p, ctx, y, NULL);
      const char *z2 = lia_fresh_z(p, ctx, hx, NULL);
      const LTerm *rw1 = lt_app2(p, "cong", lt_lam(p, z1, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z1), y)), px);
      const LTerm *rw2 = lt_app2(p, "cong", lt_lam(p, z2, lt_var(p, "Nat"), lt_app2(p, "natLe", hx, lt_var(p, z2))), py);
      rw = lt_app6(p, "trans", lt_var(p, "Flag"),
                   lt_app2(p, "natLe", x, y),
                   lt_app2(p, "natLe", hx, y),
                   lt_app2(p, "natLe", hx, hy),
                   rw1, rw2);
    }
    if (rw != NULL) {
      return lt_app6(p, "trans", lt_var(p, "Flag"),
                     lt_app2(p, "natLe", x, y),
                     lt_app2(p, "natLe", hx, hy),
                     lt_var(p, "flagYes"),
                     rw, ctx->items[i].term);
    }
  }

  /* AC reflexivity: x =_AC y -> x <= y */
  {
    const LTerm *ac = lia_prove_ac_nat(p, ctx, x, y);
    if (ac != NULL) {
      const char *z = lia_fresh_z(p, ctx, y, NULL);
      const LTerm *rw = lt_app2(p, "cong",
                                lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z), y)),
                                ac);
      return lt_app6(p, "trans", lt_var(p, "Flag"),
                     lt_app2(p, "natLe", x, y),
                     lt_app2(p, "natLe", y, y),
                     lt_var(p, "flagYes"),
                     rw, lt_app1(p, "natLeRefl", y));
    }
  }

  /* Galois forward: natSub a b <= y -> a <= natAddSat b y */
  if (depth < LIA_MAX_DEPTH && lt_match_app2(x, "natSub", &a, &b)) {
    const LTerm *rhs_raw = lt_app2(p, "natAddSat", b, y);
    const LTerm *rhs = lia_nf_ctx(p, rhs_raw, ctx);
    const LTerm *sub = lia_prove_le(p, ctx, a, rhs, depth + 1);
    if (sub != NULL) {
      return lt_app6(p, "trans", lt_var(p, "Flag"),
                     lt_app2(p, "natLe", x, y),
                     lt_app2(p, "natLe", a, rhs),
                     lt_var(p, "flagYes"),
                     lt_app3(p, "natSubGalois", a, b, y),
                     sub);
    }
  }

  /* Galois backward: x <= natAddSat b c -> natSub x b <= c */
  if (depth < LIA_MAX_DEPTH && lt_match_app2(y, "natAddSat", &b, &c)) {
    const LTerm *lhs_raw = lt_app2(p, "natSub", x, b);
    const LTerm *lhs = lia_nf_ctx(p, lhs_raw, ctx);
    const LTerm *sub = lia_prove_le(p, ctx, lhs, c, depth + 1);
    if (sub != NULL) {
      return lt_app6(p, "trans", lt_var(p, "Flag"),
                     lt_app2(p, "natLe", x, y),
                     lt_app2(p, "natLe", lhs, c),
                     lt_var(p, "flagYes"),
                     lt_app1(p, "sym", lt_app3(p, "natSubGalois", x, b, c)),
                     sub);
    }
  }

  /* Zero-identity simplification on x or y (H3/H5/H10) */
  if (depth < LIA_MAX_DEPTH) {
    const LTerm *sx = NULL;
    const LTerm *px = NULL;
    const LTerm *sy = NULL;
    const LTerm *py = NULL;
    if (lt_match_app2(x, "natAddSat", &a, &b) && lt_is_nat(b, 0)) {
      sx = a; px = lt_app1(p, "h3AddZeroR", a);
    } else if (lt_match_app2(x, "natAddSat", &a, &b) && lt_is_nat(a, 0)) {
      sx = b; px = lt_app1(p, "h5AddZeroL", b);
    } else if (lt_match_app2(x, "natSub", &a, &b) && lt_is_nat(b, 0)) {
      sx = a; px = lt_app1(p, "h10SubZeroR", a);
    }
    if (sx != NULL) {
      const LTerm *sub = lia_prove_le(p, ctx, sx, y, depth + 1);
      if (sub != NULL) {
        const char *z = lia_fresh_z(p, ctx, y, NULL);
        const LTerm *rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", lt_var(p, z), y)), px);
        return lt_app6(p, "trans", lt_var(p, "Flag"),
                       lt_app2(p, "natLe", x, y),
                       lt_app2(p, "natLe", sx, y),
                       lt_var(p, "flagYes"), rw, sub);
      }
    }
    if (lt_match_app2(y, "natAddSat", &a, &b) && lt_is_nat(b, 0)) {
      sy = a; py = lt_app1(p, "h3AddZeroR", a);
    } else if (lt_match_app2(y, "natAddSat", &a, &b) && lt_is_nat(a, 0)) {
      sy = b; py = lt_app1(p, "h5AddZeroL", b);
    } else if (lt_match_app2(y, "natSub", &a, &b) && lt_is_nat(b, 0)) {
      sy = a; py = lt_app1(p, "h10SubZeroR", a);
    }
    if (sy != NULL) {
      const LTerm *sub = lia_prove_le(p, ctx, x, sy, depth + 1);
      if (sub != NULL) {
        const char *z = lia_fresh_z(p, ctx, x, NULL);
        const LTerm *rw = lt_app2(p, "cong", lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natLe", x, lt_var(p, z))), py);
        return lt_app6(p, "trans", lt_var(p, "Flag"),
                       lt_app2(p, "natLe", x, y),
                       lt_app2(p, "natLe", x, sy),
                       lt_var(p, "flagYes"), rw, sub);
      }
    }
  }

  /* R3 search with budget LIA_MAX_R3 */
  if (depth < LIA_MAX_DEPTH && p->r3_used < LIA_MAX_R3) {
    const LTerm *cands[LIA_MAX_CANDS];
    size_t ncands = 0;
    size_t k;

    /* (a) Hypothesis endpoints */
    for (i = 0; i < ctx->count; i++) {
      const LTerm *l = NULL;
      const LTerm *r = NULL;
      if (!lt_match_le_flag(ctx->items[i].norm_type, &l, &r, "flagYes")) continue;
      if (lt_eq(l, x)) lia_add_cand(cands, &ncands, LIA_MAX_CANDS, x, y, r);
      if (lt_eq(r, y)) lia_add_cand(cands, &ncands, LIA_MAX_CANDS, x, y, l);
    }

    /* (b) Summand substitution in y (r -> l) and x (l -> r) */
    for (i = 0; i < ctx->count; i++) {
      const LTerm *l = NULL;
      const LTerm *r = NULL;
      const LTerm *subs[16];
      size_t nsubs;
      if (!lt_match_le_flag(ctx->items[i].norm_type, &l, &r, "flagYes")) continue;
      nsubs = 0;
      lia_replace_summand(p, y, r, l, subs, &nsubs, 16);
      for (k = 0; k < nsubs; k++) lia_add_cand(cands, &ncands, LIA_MAX_CANDS, x, y, subs[k]);
      nsubs = 0;
      lia_replace_summand(p, x, l, r, subs, &nsubs, 16);
      for (k = 0; k < nsubs; k++) lia_add_cand(cands, &ncands, LIA_MAX_CANDS, x, y, subs[k]);
    }

    /* (c) Proper Nat subterms of x and y */
    lia_collect_nat_subterms(x, cands, &ncands, LIA_MAX_CANDS, x, y);
    lia_collect_nat_subterms(y, cands, &ncands, LIA_MAX_CANDS, x, y);

    p->r3_used++;
    for (k = 0; k < ncands; k++) {
      const LTerm *m = cands[k];
      const LTerm *p1 = lia_prove_le(p, ctx, x, m, depth + 1);
      if (p1 != NULL) {
        const LTerm *p2 = lia_prove_le(p, ctx, m, y, depth + 1);
        if (p2 != NULL) {
          p->r3_used--;
          return lt_app5(p, "natLeTrans", x, m, y, p1, p2);
        }
      }
    }
    p->r3_used--;
  }

  return NULL;
}

static const LTerm *lia_prove_le(Prover *p, Ctx *ctx, const LTerm *x, const LTerm *y, int depth) {
  size_t i;
  const LTerm *res;
  if (p->oom || x == NULL || y == NULL) return NULL;
  for (i = 0; i < p->le_depth; i++) {
    if (lt_eq(p->le_stack[i].x, x) && lt_eq(p->le_stack[i].y, y)) return NULL;
  }
  if (p->le_depth >= LIA_MAX_LE_STACK) return NULL;
  p->le_stack[p->le_depth].x = x;
  p->le_stack[p->le_depth].y = y;
  p->le_depth++;
  res = lia_prove_le_body(p, ctx, x, y, depth);
  p->le_depth--;
  return res;
}

/* --- Tactic 7: Path Nat and Path Flag (natEq x y) flagYes --- */

typedef struct {
  const LTerm *lhs;
  const LTerm *rhs;
  const LTerm *pf;
} NatFact;

static void lia_add_nat_fact(NatFact *facts, size_t *nf, size_t cap,
                             const LTerm *lhs, const LTerm *rhs, const LTerm *pf) {
  size_t k;
  if (*nf >= cap || lhs == NULL || rhs == NULL || pf == NULL || lt_eq(lhs, rhs)) return;
  for (k = 0; k < *nf; k++) {
    if (lt_eq(facts[k].lhs, lhs) && lt_eq(facts[k].rhs, rhs)) return;
  }
  facts[*nf].lhs = lhs;
  facts[*nf].rhs = rhs;
  facts[*nf].pf = pf;
  (*nf)++;
}

static const LTerm *lia_prove_nat_path(Prover *p, Ctx *ctx, const LTerm *x, const LTerm *y, int depth) {
  NatFact facts[LIA_MAX_NAT_FACTS];
  size_t nf = 0;
  size_t i;
  size_t j;
  size_t k;
  const LTerm *ac;

  if (lt_eq(x, y)) return lt_var(p, "refl");

  /* H3/H5/H10 and AC Nat rewrites */
  ac = lia_prove_ac_nat(p, ctx, x, y);
  if (ac != NULL) return ac;

  /* Collect atomic Path Nat facts from hypotheses and R10 natEqPath */
  for (i = 0; i < ctx->count; i++) {
    const LTerm *ty = NULL;
    const LTerm *a = NULL;
    const LTerm *b = NULL;
    if (lt_match_path(ctx->items[i].norm_type, &ty, &a, &b) && lt_is_var(ty, "Nat")) {
      const LTerm *pf = ctx->items[i].term;
      lia_add_nat_fact(facts, &nf, LIA_MAX_NAT_FACTS, a, b, pf);
      lia_add_nat_fact(facts, &nf, LIA_MAX_NAT_FACTS, b, a, lt_app1(p, "sym", pf));
    } else if (lt_match_eq_flag(ctx->items[i].norm_type, &a, &b, "flagYes")) {
      const LTerm *pf = lt_app3(p, "natEqPath", a, b, ctx->items[i].term);
      lia_add_nat_fact(facts, &nf, LIA_MAX_NAT_FACTS, a, b, pf);
      lia_add_nat_fact(facts, &nf, LIA_MAX_NAT_FACTS, b, a, lt_app1(p, "sym", pf));
    }
  }

  /* Depth 1 */
  for (i = 0; i < nf; i++) {
    if (lt_eq(facts[i].lhs, x) && lt_eq(facts[i].rhs, y)) return facts[i].pf;
  }

  /* Depth 2 trans */
  for (i = 0; i < nf; i++) {
    if (!lt_eq(facts[i].lhs, x)) continue;
    for (j = 0; j < nf; j++) {
      if (lt_eq(facts[i].rhs, facts[j].lhs) && lt_eq(facts[j].rhs, y)) {
        return lt_app6(p, "trans", lt_var(p, "Nat"), x, facts[i].rhs, y, facts[i].pf, facts[j].pf);
      }
    }
  }

  /* Depth 3 trans */
  for (i = 0; i < nf; i++) {
    if (!lt_eq(facts[i].lhs, x)) continue;
    for (j = 0; j < nf; j++) {
      if (!lt_eq(facts[i].rhs, facts[j].lhs) || lt_eq(facts[j].rhs, x)) continue;
      for (k = 0; k < nf; k++) {
        if (lt_eq(facts[j].rhs, facts[k].lhs) && lt_eq(facts[k].rhs, y)) {
          const LTerm *tail = lt_app6(p, "trans", lt_var(p, "Nat"),
                                      facts[i].rhs, facts[j].rhs, y, facts[j].pf, facts[k].pf);
          return lt_app6(p, "trans", lt_var(p, "Nat"), x, facts[i].rhs, y, facts[i].pf, tail);
        }
      }
    }
  }

  /* H1 antisymmetry */
  if (depth < LIA_MAX_DEPTH) {
    const LTerm *p1 = lia_prove_le(p, ctx, x, y, depth + 1);
    if (p1 != NULL) {
      const LTerm *p2 = lia_prove_le(p, ctx, y, x, depth + 1);
      if (p2 != NULL) return lt_app4(p, "h1AntiSym", x, y, p1, p2);
    }
  }

  return NULL;
}

static const LTerm *lia_prove_nat_eq(Prover *p, Ctx *ctx, const LTerm *x, const LTerm *y, int depth) {
  const LTerm *pf;
  if (lt_eq(x, y)) return lt_app1(p, "natEqSelf", x);
  pf = lia_prove_nat_path(p, ctx, x, y, depth);
  if (pf != NULL) {
    const char *z = lia_fresh_z(p, ctx, x, y);
    const LTerm *fn = lt_lam(p, z, lt_var(p, "Nat"), lt_app2(p, "natEq", x, lt_var(p, z)));
    const LTerm *rw = lt_app1(p, "sym", lt_app2(p, "cong", fn, pf));
    return lt_app6(p, "trans", lt_var(p, "Flag"),
                   lt_app2(p, "natEq", x, y),
                   lt_app2(p, "natEq", x, x),
                   lt_var(p, "flagYes"),
                   rw, lt_app1(p, "natEqSelf", x));
  }
  return NULL;
}

/* --- Tactic 8: Flag split helpers --- */

static int lt_is_flag_atom(const LTerm *t) {
  const LTerm *a = NULL;
  const LTerm *b = NULL;
  return lt_match_app2(t, "natLe", &a, &b) || lt_match_app2(t, "natEq", &a, &b);
}

static int lt_has_bound_free(const LTerm *t, const Bound *b) {
  while (b != NULL) {
    if (lt_free_in(b->name, t)) return 1;
    b = b->next;
  }
  return 0;
}

static int ctx_has_flag_val(const Ctx *ctx, const LTerm *atom) {
  size_t i;
  for (i = 0; i < ctx->count; i++) {
    const LTerm *ty = NULL;
    const LTerm *lhs = NULL;
    const LTerm *rhs = NULL;
    if (lt_match_path(ctx->items[i].norm_type, &ty, &lhs, &rhs)
        && lt_is_var(ty, "Flag")
        && lt_eq(lhs, atom)
        && (lt_is_var(rhs, "flagYes") || lt_is_var(rhs, "flagNo"))) {
      return 1;
    }
  }
  return 0;
}

static const LTerm *lia_find_flagif_scrut(const LTerm *t, const Ctx *ctx, const Bound *local) {
  const LTerm *cond = NULL;
  const LTerm *th = NULL;
  const LTerm *el = NULL;
  const LTerm *hit;
  if (t == NULL) return NULL;
  if (lt_match_app3(t, "flagIf", &cond, &th, &el)) {
    hit = lia_find_flagif_scrut(cond, ctx, local);
    if (hit != NULL) return hit;
    if (lt_is_flag_atom(cond) && !lt_has_bound_free(cond, local) && !ctx_has_flag_val(ctx, cond)) {
      return cond;
    }
    hit = lia_find_flagif_scrut(th, ctx, local);
    if (hit != NULL) return hit;
    return lia_find_flagif_scrut(el, ctx, local);
  }
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return NULL;
    case LT_APP:
      hit = lia_find_flagif_scrut(t->left, ctx, local);
      return hit != NULL ? hit : lia_find_flagif_scrut(t->right, ctx, local);
    case LT_LAM: {
      Bound nb;
      hit = t->left == NULL ? NULL : lia_find_flagif_scrut(t->left, ctx, local);
      if (hit != NULL) return hit;
      nb.name = t->name;
      nb.next = local;
      return lia_find_flagif_scrut(t->right, ctx, &nb);
    }
    case LT_PI: {
      Bound nb;
      hit = lia_find_flagif_scrut(t->left, ctx, local);
      if (hit != NULL) return hit;
      if (t->name == NULL) return lia_find_flagif_scrut(t->right, ctx, local);
      nb.name = t->name;
      nb.next = local;
      return lia_find_flagif_scrut(t->right, ctx, &nb);
    }
  }
  return NULL;
}

static void lia_collect_sub_scruts(Prover *p, const LTerm *t, const Ctx *ctx, const Bound *local,
                                   const LTerm **out, size_t *nout, size_t cap) {
  const LTerm *g = NULL;
  const LTerm *x = NULL;
  if (t == NULL || *nout >= cap) return;
  if (lt_match_app2(t, "natSub", &g, &x)
      && !lt_has_bound_free(g, local) && !lt_has_bound_free(x, local)) {
    const LTerm *atom = lt_app2(p, "natLe", x, g);
    if (!ctx_has_flag_val(ctx, atom)) {
      size_t k;
      int seen = 0;
      for (k = 0; k < *nout; k++) {
        if (lt_eq(out[k], atom)) {
          seen = 1;
          break;
        }
      }
      if (!seen && *nout < cap) out[(*nout)++] = atom;
    }
  }
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return;
    case LT_APP:
      lia_collect_sub_scruts(p, t->left, ctx, local, out, nout, cap);
      lia_collect_sub_scruts(p, t->right, ctx, local, out, nout, cap);
      return;
    case LT_LAM: {
      Bound nb;
      if (t->left != NULL) lia_collect_sub_scruts(p, t->left, ctx, local, out, nout, cap);
      nb.name = t->name;
      nb.next = local;
      lia_collect_sub_scruts(p, t->right, ctx, &nb, out, nout, cap);
      return;
    }
    case LT_PI: {
      Bound nb;
      lia_collect_sub_scruts(p, t->left, ctx, local, out, nout, cap);
      if (t->name == NULL) {
        lia_collect_sub_scruts(p, t->right, ctx, local, out, nout, cap);
      } else {
        nb.name = t->name;
        nb.next = local;
        lia_collect_sub_scruts(p, t->right, ctx, &nb, out, nout, cap);
      }
      return;
    }
  }
}

static void lia_rewrite_hyps_flag(Prover *p, Ctx *ctx, size_t orig_count,
                                  const LTerm *atom, const char *flag_val, const LTerm *eq_pf) {
  size_t i;
  for (i = 0; i < orig_count; i++) {
    const LTerm *hty = NULL;
    const LTerm *hlhs = NULL;
    const LTerm *hrhs = NULL;
    const LTerm *cur_lhs;
    const LTerm *cur_rhs;
    const LTerm *cur_pf;
    int changed = 0;
    if (!lt_match_path(ctx->items[i].norm_type, &hty, &hlhs, &hrhs)) continue;
    cur_lhs = hlhs;
    cur_rhs = hrhs;
    cur_pf = ctx->items[i].term;
    if (lt_contains_term(cur_lhs, atom)) {
      const char *z = lia_fresh_z(p, ctx, cur_lhs, atom);
      const LTerm *abs_lhs = lt_replace_term(p, cur_lhs, atom, lt_var(p, z));
      const LTerm *new_lhs = lia_nf_ctx(p, lt_subst(p, abs_lhs, z, lt_var(p, flag_val)), ctx);
      const LTerm *fn = lt_lam(p, z, lt_var(p, "Flag"), abs_lhs);
      const LTerm *cg = lt_app2(p, "cong", fn, eq_pf);
      cur_pf = lt_app6(p, "trans", hty, new_lhs, cur_lhs, cur_rhs, lt_app1(p, "sym", cg), cur_pf);
      cur_lhs = new_lhs;
      changed = 1;
    }
    if (lt_contains_term(cur_rhs, atom)) {
      const char *z = lia_fresh_z(p, ctx, cur_rhs, atom);
      const LTerm *abs_rhs = lt_replace_term(p, cur_rhs, atom, lt_var(p, z));
      const LTerm *new_rhs = lia_nf_ctx(p, lt_subst(p, abs_rhs, z, lt_var(p, flag_val)), ctx);
      const LTerm *fn = lt_lam(p, z, lt_var(p, "Flag"), abs_rhs);
      const LTerm *cg = lt_app2(p, "cong", fn, eq_pf);
      cur_pf = lt_app6(p, "trans", hty, cur_lhs, cur_rhs, new_rhs, cur_pf, cg);
      cur_rhs = new_rhs;
      changed = 1;
    }
    if (changed) {
      const LTerm *new_ty = lt_app3(p, "Path", hty, cur_lhs, cur_rhs);
      const LTerm *new_norm = lia_nf_ctx(p, new_ty, ctx);
      lia_ctx_add_derived(ctx, cur_pf, new_ty, new_norm);
    }
  }
}

static const LTerm *lia_try_flag_split(Prover *p, Ctx *ctx, const LTerm *norm_goal,
                                       const LTerm *atom, int depth, int speculative) {
  unsigned int saved_mot = p->mot_next;
  unsigned int saved_case = p->case_next;
  const LTerm *saved_fail = p->fail_goal;
  size_t mark = ctx->count;
  const char *c_name;
  const LTerm *goal_c;
  const LTerm *mot;
  const char *e_yes;
  const LTerm *ty_yes;
  const LTerm *goal_yes;
  const LTerm *p_yes;
  const char *e_no;
  const LTerm *ty_no;
  const LTerm *goal_no;
  const LTerm *p_no;

  if (ctx->count >= LIA_MAX_CTX) return NULL;
  c_name = lia_fresh(p, "c", &p->mot_next, ctx, norm_goal, atom, NULL);
  goal_c = lt_replace_term(p, norm_goal, atom, lt_var(p, c_name));
  mot = lt_lam(p, c_name, lt_var(p, "Flag"),
               lt_pi(p, NULL, lt_app3(p, "Path", lt_var(p, "Flag"), atom, lt_var(p, c_name)), goal_c));

  /* Yes branch */
  e_yes = lia_fresh(p, "e", &p->case_next, ctx, norm_goal, atom, c_name);
  ty_yes = lt_app3(p, "Path", lt_var(p, "Flag"), atom, lt_var(p, "flagYes"));
  goal_yes = lt_subst(p, goal_c, c_name, lt_var(p, "flagYes"));
  ctx->items[ctx->count].name = e_yes;
  ctx->items[ctx->count].term = lt_var(p, e_yes);
  ctx->items[ctx->count].type = ty_yes;
  ctx->items[ctx->count].norm_type = lia_nf_ctx(p, ty_yes, ctx);
  ctx->count++;
  lia_rewrite_hyps_flag(p, ctx, mark, atom, "flagYes", lt_var(p, e_yes));
  p->split_depth++;
  p_yes = lia_prove_goal(p, ctx, goal_yes, depth + 1);
  p->split_depth--;
  ctx->count = mark;
  if (p_yes == NULL) {
    p->mot_next = saved_mot;
    p->case_next = saved_case;
    if (speculative) p->fail_goal = saved_fail;
    return NULL;
  }

  /* No branch */
  e_no = lia_fresh(p, "e", &p->case_next, ctx, norm_goal, atom, c_name);
  ty_no = lt_app3(p, "Path", lt_var(p, "Flag"), atom, lt_var(p, "flagNo"));
  goal_no = lt_subst(p, goal_c, c_name, lt_var(p, "flagNo"));
  ctx->items[ctx->count].name = e_no;
  ctx->items[ctx->count].term = lt_var(p, e_no);
  ctx->items[ctx->count].type = ty_no;
  ctx->items[ctx->count].norm_type = lia_nf_ctx(p, ty_no, ctx);
  ctx->count++;
  lia_rewrite_hyps_flag(p, ctx, mark, atom, "flagNo", lt_var(p, e_no));
  p->split_depth++;
  p_no = lia_prove_goal(p, ctx, goal_no, depth + 1);
  p->split_depth--;
  ctx->count = mark;
  if (p_no == NULL) {
    p->mot_next = saved_mot;
    p->case_next = saved_case;
    if (speculative) p->fail_goal = saved_fail;
    return NULL;
  }

  return lt_app5(p, "elim", mot,
                 lt_lam(p, e_yes, ty_yes, p_yes),
                 lt_lam(p, e_no, ty_no, p_no),
                 atom, lt_var(p, "refl"));
}

/* --- Tactic 2: family split helpers --- */

static int ctx_has_var_of_family(const Ctx *ctx, const char *name, const char *fam_name) {
  size_t i;
  for (i = 0; i < ctx->count; i++) {
    if (ctx->items[i].name != NULL
        && strcmp(ctx->items[i].name, name) == 0
        && lt_is_var(ctx->items[i].norm_type, fam_name)) {
      return 1;
    }
  }
  return 0;
}

static const char *lia_find_family_scrut(const Prover *p, const LTerm *t, const Ctx *ctx,
                                         const Bound *local, const Decl **fam_out) {
  const char *hit;
  if (t == NULL) return NULL;
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return NULL;
    case LT_APP: {
      const LTerm *args[LIA_MAX_SPINE];
      size_t n = 0;
      const LTerm *head = lia_unwind(t, args, &n, LIA_MAX_SPINE);
      size_t i;

      /* Shape (a): stuck elim on a non-recursive family */
      if (lt_is_var(head, "elim") && n >= 3
          && args[0]->kind == LT_LAM && args[0]->left != NULL && args[0]->left->kind == LT_VAR) {
        const Decl *fam = lia_lookup_family(p->decls, args[0]->left->name);
        if (fam != NULL && n >= fam->ctor_count + 2) {
          const LTerm *scrut = args[1 + fam->ctor_count];
          if (scrut->kind == LT_VAR && !bound_has(local, scrut->name)
              && ctx_has_var_of_family(ctx, scrut->name, fam->name)) {
            *fam_out = fam;
            return scrut->name;
          }
          hit = lia_find_family_scrut(p, scrut, ctx, local, fam_out);
          if (hit != NULL) return hit;
        }
      }

      /* Shape (b): single-ctor family field projection on a ctx variable */
      if (head->kind == LT_VAR && !bound_has(local, head->name) && n >= 1) {
        const Decl *fam = lia_lookup_field_family(p->decls, head->name);
        if (fam != NULL) {
          const LTerm *scrut = args[0];
          if (scrut->kind == LT_VAR && !bound_has(local, scrut->name)
              && ctx_has_var_of_family(ctx, scrut->name, fam->name)) {
            *fam_out = fam;
            return scrut->name;
          }
        }
      }

      if (head->kind != LT_VAR && head->kind != LT_NAT) {
        hit = lia_find_family_scrut(p, head, ctx, local, fam_out);
        if (hit != NULL) return hit;
      }
      for (i = 0; i < n; i++) {
        hit = lia_find_family_scrut(p, args[i], ctx, local, fam_out);
        if (hit != NULL) return hit;
      }
      return NULL;
    }
    case LT_LAM: {
      Bound nb;
      hit = t->left == NULL ? NULL : lia_find_family_scrut(p, t->left, ctx, local, fam_out);
      if (hit != NULL) return hit;
      nb.name = t->name;
      nb.next = local;
      return lia_find_family_scrut(p, t->right, ctx, &nb, fam_out);
    }
    case LT_PI: {
      Bound nb;
      hit = lia_find_family_scrut(p, t->left, ctx, local, fam_out);
      if (hit != NULL) return hit;
      if (t->name == NULL) return lia_find_family_scrut(p, t->right, ctx, local, fam_out);
      nb.name = t->name;
      nb.next = local;
      return lia_find_family_scrut(p, t->right, ctx, &nb, fam_out);
    }
  }
  return NULL;
}

static const LTerm *lia_try_family_split(Prover *p, Ctx *ctx, size_t base_count, const LTerm *w,
                                         const char *v_name, const Decl *fam, int depth) {
  unsigned int saved_mot = p->mot_next;
  unsigned int saved_case = p->case_next;
  unsigned int saved_field = p->field_next;
  size_t hyp_idx[LIA_MAX_CTX];
  size_t nhyp = 0;
  Ctx bctx;
  const LTerm *mot_body;
  const char *c_name;
  const LTerm *mot;
  const LTerm *branches[LIA_MAX_SPINE];
  const LTerm *eargs[LIA_MAX_SPINE];
  size_t i;
  size_t ci;
  size_t k;
  size_t ea = 0;

  if (fam->ctor_count == 0 || fam->ctor_count > LIA_MAX_SPINE) return NULL;
  memset(&bctx, 0, sizeof(bctx));
  for (i = 0; i < base_count; i++) {
    if (ctx->items[i].name != NULL && strcmp(ctx->items[i].name, v_name) == 0) continue;
    if (lt_free_in(v_name, ctx->items[i].type) || lt_free_in(v_name, ctx->items[i].norm_type)) {
      hyp_idx[nhyp++] = i;
    } else {
      bctx.items[bctx.count++] = ctx->items[i];
    }
  }
  if (2 + fam->ctor_count + nhyp > LIA_MAX_SPINE) return NULL;

  mot_body = w;
  k = nhyp;
  while (k > 0) {
    k--;
    mot_body = lt_pi(p, NULL, ctx->items[hyp_idx[k]].type, mot_body);
  }
  c_name = lia_fresh(p, "c", &p->mot_next, ctx, mot_body, NULL, v_name);
  mot = lt_lam(p, c_name, lt_var(p, fam->name),
               lt_subst(p, mot_body, v_name, lt_var(p, c_name)));

  for (ci = 0; ci < fam->ctor_count; ci++) {
    const Ctor *ctor = &fam->ctors[ci];
    const char *f_names[LIA_MAX_SPINE];
    const LTerm *f_types[LIA_MAX_SPINE];
    const char *e_names[LIA_MAX_CTX];
    const LTerm *ctor_app = lt_var(p, ctor->name);
    const LTerm *bgoal;
    size_t fi;

    if (ctor->field_count > LIA_MAX_SPINE) {
      p->mot_next = saved_mot;
      p->case_next = saved_case;
      p->field_next = saved_field;
      return NULL;
    }
    for (fi = 0; fi < ctor->field_count; fi++) {
      f_types[fi] = ast_to_lterm(p, ctor->fields[fi].type);
      if (f_types[fi] == NULL) {
        p->mot_next = saved_mot;
        p->case_next = saved_case;
        p->field_next = saved_field;
        return NULL;
      }
      f_names[fi] = lia_fresh(p, "f", &p->field_next, ctx, mot_body, NULL, v_name);
      ctor_app = lt_app(p, ctor_app, lt_var(p, f_names[fi]));
    }
    for (k = 0; k < nhyp; k++) {
      e_names[k] = lia_fresh(p, "e", &p->case_next, ctx, mot_body, ctor_app, v_name);
    }
    bgoal = lt_subst(p, w, v_name, ctor_app);
    k = nhyp;
    while (k > 0) {
      k--;
      bgoal = lt_pi(p, e_names[k], lt_subst(p, ctx->items[hyp_idx[k]].type, v_name, ctor_app), bgoal);
    }
    fi = ctor->field_count;
    while (fi > 0) {
      fi--;
      bgoal = lt_pi(p, f_names[fi], f_types[fi], bgoal);
    }

    p->fam_split_depth++;
    branches[ci] = lia_prove_goal(p, &bctx, bgoal, depth + 1);
    p->fam_split_depth--;
    if (branches[ci] == NULL) {
      p->mot_next = saved_mot;
      p->case_next = saved_case;
      p->field_next = saved_field;
      return NULL;
    }
  }

  eargs[ea++] = mot;
  for (ci = 0; ci < fam->ctor_count; ci++) eargs[ea++] = branches[ci];
  eargs[ea++] = lt_var(p, v_name);
  for (k = 0; k < nhyp; k++) eargs[ea++] = ctx->items[hyp_idx[k]].term;
  return lia_apply_many(p, lt_var(p, "elim"), eargs, 0, ea);
}

/* --- D3: universal hypothesis instantiation --- */

static const LTerm *lia_build_nat_mul_sat_merge(Prover *p) {
  const LTerm *k = lt_var(p, "k");
  const LTerm *x = lt_var(p, "x");
  const LTerm *y = lt_var(p, "y");
  const LTerm *lhs = lt_app2(p, "natAddSat", lt_app2(p, "natMulSat", k, x), lt_app2(p, "natMulSat", k, y));
  const LTerm *rhs = lt_app2(p, "natMulSat", k, lt_app2(p, "natAddSat", x, y));
  const LTerm *body = lt_make_le_goal(p, lhs, rhs);
  return lt_pi(p, "k", lt_var(p, "Nat"),
         lt_pi(p, "x", lt_var(p, "Nat"),
         lt_pi(p, "y", lt_var(p, "Nat"), body)));
}

static int lt_fo_match(const LTerm *pat, const LTerm *term,
                       const char *const *pvars, const LTerm **vals, size_t npvars) {
  size_t k;
  if (pat == NULL || term == NULL) return 0;
  if (pat->kind == LT_VAR) {
    for (k = 0; k < npvars; k++) {
      if (strcmp(pat->name, pvars[k]) == 0) {
        if (vals[k] == NULL) {
          vals[k] = term;
          return 1;
        }
        return lt_eq(vals[k], term);
      }
    }
    return term->kind == LT_VAR && strcmp(pat->name, term->name) == 0;
  }
  if (pat->kind != term->kind) return 0;
  switch (pat->kind) {
    case LT_VAR:
      return 0;
    case LT_NAT:
      return pat->nat == term->nat;
    case LT_APP:
      return lt_fo_match(pat->left, term->left, pvars, vals, npvars)
          && lt_fo_match(pat->right, term->right, pvars, vals, npvars);
    case LT_LAM:
    case LT_PI:
      return lt_eq(pat, term);
  }
  return 0;
}

static const LTerm *lt_subst_many(Prover *p, const LTerm *t,
                                  const char *const *vars, const LTerm *const *vals, size_t n) {
  size_t k;
  if (t == NULL) return NULL;
  switch (t->kind) {
    case LT_VAR:
      for (k = 0; k < n; k++) {
        if (strcmp(t->name, vars[k]) == 0) return vals[k];
      }
      return t;
    case LT_NAT:
      return t;
    case LT_APP: {
      const LTerm *l = lt_subst_many(p, t->left, vars, vals, n);
      const LTerm *r = lt_subst_many(p, t->right, vars, vals, n);
      return (l == t->left && r == t->right) ? t : lt_app(p, l, r);
    }
    case LT_LAM:
    case LT_PI:
      return t;
  }
  return t;
}

static void lia_try_inst_pat(Prover *p, Ctx *ctx, const LTerm *fn,
                             const char *const *pvars, size_t npvars,
                             const LTerm *pat_l, const LTerm *pat_r,
                             const LTerm *pat, const LTerm *subterm) {
  const LTerm *vals[LIA_MAX_SPINE];
  size_t k;
  const LTerm *inst_l;
  const LTerm *inst_r;
  const LTerm *inst_ty;
  const LTerm *inst_norm;
  const LTerm *inst_pf;

  for (k = 0; k < npvars; k++) vals[k] = NULL;
  if (!lt_fo_match(pat, subterm, pvars, vals, npvars)) return;
  for (k = 0; k < npvars; k++) {
    if (vals[k] == NULL) return;
  }
  inst_l = lt_subst_many(p, pat_l, pvars, vals, npvars);
  inst_r = lt_subst_many(p, pat_r, pvars, vals, npvars);
  inst_ty = lt_make_le_goal(p, inst_l, inst_r);
  inst_norm = lia_nf_ctx(p, inst_ty, ctx);
  inst_pf = lia_apply_many(p, fn, vals, 0, npvars);
  lia_ctx_add_derived(ctx, inst_pf, inst_ty, inst_norm);
}

static void lia_inst_walk(Prover *p, Ctx *ctx, const LTerm *fn,
                          const char *const *pvars, size_t npvars,
                          const LTerm *pat_l, const LTerm *pat_r,
                          const LTerm *t, const Bound *local) {
  if (t == NULL) return;
  if (!lt_has_bound_free(t, local)) {
    lia_try_inst_pat(p, ctx, fn, pvars, npvars, pat_l, pat_r, pat_r, t);
    lia_try_inst_pat(p, ctx, fn, pvars, npvars, pat_l, pat_r, pat_l, t);
  }
  switch (t->kind) {
    case LT_VAR:
    case LT_NAT:
      return;
    case LT_APP:
      lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->left, local);
      lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->right, local);
      return;
    case LT_LAM: {
      Bound nb;
      if (t->left != NULL) lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->left, local);
      nb.name = t->name;
      nb.next = local;
      lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->right, &nb);
      return;
    }
    case LT_PI: {
      Bound nb;
      lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->left, local);
      if (t->name == NULL) {
        lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->right, local);
      } else {
        nb.name = t->name;
        nb.next = local;
        lia_inst_walk(p, ctx, fn, pvars, npvars, pat_l, pat_r, t->right, &nb);
      }
      return;
    }
  }
}

static void lia_instantiate_univ(Prover *p, Ctx *ctx, const LTerm *norm_goal) {
  size_t orig = ctx->count;
  size_t i;
  for (i = 0; i < orig; i++) {
    const char *pvars[LIA_MAX_SPINE];
    size_t npvars = 0;
    const LTerm *body = ctx->items[i].norm_type;
    const LTerm *pat_l = NULL;
    const LTerm *pat_r = NULL;
    while (body != NULL && body->kind == LT_PI
           && body->name != NULL && lt_is_var(body->left, "Nat")
           && npvars < LIA_MAX_SPINE) {
      pvars[npvars++] = body->name;
      body = body->right;
    }
    if (npvars == 0 || !lt_match_le_flag(body, &pat_l, &pat_r, "flagYes")) continue;
    lia_inst_walk(p, ctx, ctx->items[i].term, pvars, npvars, pat_l, pat_r, norm_goal, NULL);
  }
}

/* --- Main goal prover (tactics 1, 2, 3, 4, 5, 6, 7, 8, 9) --- */

static const LTerm *lia_prove_goal_body(Prover *p, Ctx *ctx, const LTerm *w, int depth) {
  size_t base_count = ctx->count;
  const LTerm *norm_goal;
  const LTerm *ty = NULL;
  const LTerm *lhs = NULL;
  const LTerm *rhs = NULL;
  const LTerm *x = NULL;
  const LTerm *y = NULL;
  size_t i;

  lia_expand_ctx(p, ctx);
  norm_goal = lia_nf_ctx(p, w, ctx);
  if (p->oom || norm_goal == NULL) return NULL;
  lia_instantiate_univ(p, ctx, norm_goal);

  /* Tactic 3a: direct contradiction hypothesis */
  for (i = 0; i < ctx->count; i++) {
    const LTerm *hty = NULL;
    const LTerm *hlhs = NULL;
    const LTerm *hrhs = NULL;
    if (lt_match_path(ctx->items[i].norm_type, &hty, &hlhs, &hrhs) && lt_is_var(hty, "Flag")) {
      if (lt_is_var(hlhs, "flagYes") && lt_is_var(hrhs, "flagNo")) {
        return lt_app2(p, "h0Absurd", norm_goal, ctx->items[i].term);
      }
      if (lt_is_var(hlhs, "flagNo") && lt_is_var(hrhs, "flagYes")) {
        return lt_app2(p, "h0Absurd", norm_goal, lt_app1(p, "sym", ctx->items[i].term));
      }
    }
  }

  /* Tactic 4: refl */
  if (lt_match_path(norm_goal, &ty, &lhs, &rhs) && lt_eq(lhs, rhs)) {
    return lt_var(p, "refl");
  }

  /* Tactic 5: hypothesis (exact or symmetric Path) */
  for (i = 0; i < ctx->count; i++) {
    if (lt_eq(ctx->items[i].norm_type, norm_goal)) {
      return ctx->items[i].term;
    }
  }
  if (lt_match_path(norm_goal, &ty, &lhs, &rhs)) {
    for (i = 0; i < ctx->count; i++) {
      const LTerm *hty = NULL;
      const LTerm *hlhs = NULL;
      const LTerm *hrhs = NULL;
      if (lt_match_path(ctx->items[i].norm_type, &hty, &hlhs, &hrhs)
          && lt_eq(ty, hty) && lt_eq(lhs, hrhs) && lt_eq(rhs, hlhs)) {
        return lt_app1(p, "sym", ctx->items[i].term);
      }
    }
  }

  /* Tactic 6: order engine for Path Flag (natLe x y) flagYes */
  if (lt_match_le_flag(norm_goal, &x, &y, "flagYes")) {
    const LTerm *proof = lia_prove_le(p, ctx, x, y, depth);
    if (proof != NULL) return proof;
  }

  /* Tactic 7: Path Nat and Path Flag (natEq x y) flagYes */
  if (lt_match_path(norm_goal, &ty, &lhs, &rhs) && lt_is_var(ty, "Nat")) {
    const LTerm *proof = lia_prove_nat_path(p, ctx, lhs, rhs, depth);
    if (proof != NULL) return proof;
  }
  if (lt_match_eq_flag(norm_goal, &x, &y, "flagYes")) {
    const LTerm *proof = lia_prove_nat_eq(p, ctx, x, y, depth);
    if (proof != NULL) return proof;
  }

  /* Tactic 7b: Path F (ctor a) (ctor b) for a 1-ctor 1-Nat-field non-rec family */
  if (lt_match_path(norm_goal, &ty, &lhs, &rhs) && ty->kind == LT_VAR) {
    const Decl *fam = lia_lookup_family(p->decls, ty->name);
    if (fam != NULL && fam->ctor_count == 1 && fam->ctors[0].field_count == 1) {
      const Ctor *ctor = &fam->ctors[0];
      const LTerm *a = NULL;
      const LTerm *b = NULL;
      if (ctor->fields[0].type != NULL
          && ctor->fields[0].type->kind == TERM_VAR
          && strcmp(ctor->fields[0].type->name, "Nat") == 0
          && lt_match_app1(lhs, ctor->name, &a)
          && lt_match_app1(rhs, ctor->name, &b)) {
        const LTerm *proof = lia_prove_nat_path(p, ctx, a, b, depth);
        if (proof != NULL) {
          const char *z = lia_fresh_z(p, ctx, lt_var(p, ctor->name), NULL);
          return lt_app2(p, "cong",
                         lt_lam(p, z, lt_var(p, "Nat"), lt_app1(p, ctor->name, lt_var(p, z))),
                         proof);
        }
      }
    }
  }

  /* Tactic 3b: derived contradiction (refute a flagNo hyp or derive natLe 1 0 = flagYes) */
  if (!p->in_contra && depth < LIA_MAX_DEPTH) {
    int has_le_yes = 0;
    p->in_contra = 1;
    for (i = 0; i < ctx->count; i++) {
      const LTerm *u = NULL;
      const LTerm *v = NULL;
      if (lt_match_le_flag(ctx->items[i].norm_type, &u, &v, "flagYes")) {
        has_le_yes = 1;
      } else if (lt_match_le_flag(ctx->items[i].norm_type, &u, &v, "flagNo")) {
        const LTerm *pf = lia_prove_le(p, ctx, u, v, depth + 1);
        if (pf != NULL) {
          const LTerm *bot = lt_app6(p, "trans", lt_var(p, "Flag"),
                                     lt_var(p, "flagYes"), lt_app2(p, "natLe", u, v), lt_var(p, "flagNo"),
                                     lt_app1(p, "sym", pf), ctx->items[i].term);
          p->in_contra = 0;
          return lt_app2(p, "h0Absurd", norm_goal, bot);
        }
      } else if (lt_match_eq_flag(ctx->items[i].norm_type, &u, &v, "flagNo")) {
        const LTerm *pf = lia_prove_nat_eq(p, ctx, u, v, depth + 1);
        if (pf != NULL) {
          const LTerm *bot = lt_app6(p, "trans", lt_var(p, "Flag"),
                                     lt_var(p, "flagYes"), lt_app2(p, "natEq", u, v), lt_var(p, "flagNo"),
                                     lt_app1(p, "sym", pf), ctx->items[i].term);
          p->in_contra = 0;
          return lt_app2(p, "h0Absurd", norm_goal, bot);
        }
      }
    }
    if (has_le_yes) {
      const LTerm *pf = lia_prove_le(p, ctx, lt_nat(p, 1), lt_nat(p, 0), depth + 1);
      if (pf != NULL) {
        p->in_contra = 0;
        return lt_app2(p, "h0Absurd", norm_goal, lt_app1(p, "sym", pf));
      }
    }
    p->in_contra = 0;
  }

  /* Tactic 2: family split on stuck elim or field projection scrutinee (goal then hyps) */
  if (depth < LIA_MAX_DEPTH && p->fam_split_depth < LIA_MAX_FAM_SPLITS) {
    const Decl *fam = NULL;
    const char *v_name = lia_find_family_scrut(p, norm_goal, ctx, NULL, &fam);
    if (v_name == NULL) {
      for (i = 0; i < ctx->count; i++) {
        v_name = lia_find_family_scrut(p, ctx->items[i].norm_type, ctx, NULL, &fam);
        if (v_name != NULL) break;
      }
    }
    if (v_name != NULL && fam != NULL) {
      const LTerm *proof = lia_try_family_split(p, ctx, base_count, w, v_name, fam, depth);
      if (proof != NULL) return proof;
    }
  }

  /* Tactic 8: Flag split on stuck flagIf scrutinee (goal then hyps), else R6 natSub scrutinee */
  if (depth < LIA_MAX_DEPTH && p->split_depth < LIA_MAX_SPLITS) {
    const LTerm *scrut = lia_find_flagif_scrut(norm_goal, ctx, NULL);
    if (scrut == NULL) {
      for (i = 0; i < ctx->count; i++) {
        scrut = lia_find_flagif_scrut(ctx->items[i].norm_type, ctx, NULL);
        if (scrut != NULL) break;
      }
    }
    if (scrut != NULL) {
      const LTerm *proof = lia_try_flag_split(p, ctx, norm_goal, scrut, depth, 0);
      if (proof != NULL) return proof;
    } else {
      const LTerm *sub_scruts[16];
      size_t nsub = 0;
      size_t k;
      for (i = 0; i < ctx->count; i++) {
        lia_collect_sub_scruts(p, ctx->items[i].norm_type, ctx, NULL, sub_scruts, &nsub, 16);
      }
      for (k = 0; k < nsub; k++) {
        const LTerm *proof = lia_try_flag_split(p, ctx, norm_goal, sub_scruts[k], depth, 1);
        if (proof != NULL) return proof;
      }
    }
  }

  /* Tactic 9: fail and record leftmost unclosed subgoal for D5 */
  if (p->fail_goal == NULL) p->fail_goal = norm_goal;
  return NULL;
}

static const LTerm *lia_prove_goal(Prover *p, Ctx *ctx, const LTerm *goal, int depth) {
  const LTerm *w;
  size_t exp_mark;
  const LTerm *res;

  if (p->oom || goal == NULL) return NULL;

  /* Tactic 1: intro every Pi binder */
  w = lia_whnf_ctx(p, goal, ctx);
  if (w != NULL && w->kind == LT_PI) {
    size_t mark = ctx->count;
    const LTerm *sub;
    while (w != NULL && w->kind == LT_PI) {
      const char *bname;
      const LTerm *next_goal;
      const LTerm *norm_dom;
      if (ctx->count >= LIA_MAX_CTX) {
        ctx->count = mark;
        if (p->fail_goal == NULL) p->fail_goal = w;
        return NULL;
      }
      if (w->name == NULL) {
        bname = lia_fresh(p, "h", &p->hyp_next, ctx, w->right, NULL, NULL);
        next_goal = w->right;
      } else if (!ctx_has_name(ctx, w->name) && !lia_global_name(p, w->name)) {
        bname = w->name;
        next_goal = w->right;
      } else {
        bname = lia_fresh(p, "x", &p->alpha_next, ctx, w->right, NULL, NULL);
        next_goal = lt_subst(p, w->right, w->name, lt_var(p, bname));
      }
      norm_dom = lia_nf_ctx(p, w->left, ctx);
      ctx->items[ctx->count].name = bname;
      ctx->items[ctx->count].term = lt_var(p, bname);
      ctx->items[ctx->count].type = w->left;
      ctx->items[ctx->count].norm_type = norm_dom;
      ctx->count++;
      w = lia_whnf_ctx(p, next_goal, ctx);
    }
    sub = lia_prove_goal(p, ctx, w, depth);
    res = sub;
    if (res != NULL) {
      size_t k = ctx->count;
      while (k > mark) {
        k--;
        if (ctx->items[k].name != NULL) {
          res = lt_lam(p, ctx->items[k].name, ctx->items[k].type, res);
        }
      }
    }
    ctx->count = mark;
    return res;
  }

  exp_mark = ctx->count;
  res = lia_prove_goal_body(p, ctx, w, depth);
  ctx->count = exp_mark;
  return res;
}

static LiaStatus lia_prove(Arena *arena, const DeclList *decls, const Decl *def, FILE *out, FILE *err) {
  Prover p;
  Ctx ctx;
  const ResidueEntry *res;
  const LTerm *goal;
  const LTerm *proof;

  memset(&p, 0, sizeof(p));
  memset(&ctx, 0, sizeof(ctx));
  p.arena = arena;
  p.decls = decls;
  p.def_cache = arena_alloc(arena, decls->count * sizeof(const LTerm *));
  p.def_state = arena_alloc(arena, decls->count * sizeof(signed char));
  p.hyp_next = 1;
  p.case_next = 1;
  p.mot_next = 1;
  p.field_next = 1;
  p.alpha_next = 1;
  if (decls->count > 0 && (p.def_cache == NULL || p.def_state == NULL)) {
    fprintf(err, "langc: lia: %s: out of memory\n", def->name);
    return LIA_USAGE;
  }

  goal = ast_to_lterm(&p, def->body);
  if (goal == NULL || p.oom) {
    fprintf(err, "langc: lia: %s: no proof in the fragment for goal ", def->name);
    lia_print(err, def->body);
    fputs("\n", err);
    return LIA_OUTSIDE;
  }

  res = lia_lookup_residue(def->name);
  if (res != NULL) {
    ctx.items[0].name = res->residue_var;
    ctx.items[0].term = lt_var(&p, res->residue_var);
    ctx.items[0].type = lt_var(&p, res->residue_type);
    ctx.items[0].norm_type = lia_build_nat_mul_sat_merge(&p);
    ctx.count = 1;
  }

  proof = lia_prove_goal(&p, &ctx, goal, 0);
  if (proof == NULL || p.oom) {
    fprintf(err, "langc: lia: %s: no proof in the fragment for goal ", def->name);
    lia_emit_inline(err, p.fail_goal != NULL ? p.fail_goal : goal);
    fputs("\n", err);
    return LIA_OUTSIDE;
  }

  if (res != NULL) {
    proof = lt_lam(&p, res->residue_var, lt_var(&p, res->residue_type), proof);
    fprintf(out, "def %sProof : %s -> %s :=\n", def->name, res->residue_type, def->name);
  } else {
    fprintf(out, "def %sProof : %s :=\n", def->name, def->name);
  }
  lia_indent(out, 1);
  lia_emit_proof(out, proof, 1, 0);
  fputc('\n', out);
  return LIA_PROVED;
}

int lia_main(int argc, char **argv) {
  Arena arena;
  Diag diag;
  DeclList list;
  char *text = NULL;
  size_t len = 0;
  int status;
  if (argc != 3) {
    fputs("usage: langc lia FILE NAME\n", stderr);
    return LIA_USAGE;
  }
  arena_init(&arena, LIA_ARENA_BYTES);
  diag_init(&diag);
  status = !lia_read(&arena, argv[1], &text, &len) ? LIA_USAGE
         : !front_load(&arena, argv[1], text, len, &list, &diag) ? (diag_print(&diag, stderr), LIA_USAGE)
         : -1;
  if (status < 0) {
    const Decl *def = lia_find(&list, argv[2]);
    int is_prop = def != NULL && def->type != NULL && def->type->kind == TERM_UNIV && def->type->nat == 0
               && def->body != NULL;
    if (!is_prop) fprintf(stderr, "langc: lia: %s: no def %s : Type 0 in %s\n", argv[2], argv[2], argv[1]);
    status = is_prop ? (int)lia_prove(&arena, &list, def, stdout, stderr) : LIA_USAGE;
  }
  arena_release(&arena);
  return status;
}
