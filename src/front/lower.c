/* The lowering from checked values to the first-order IR. SHARED by the tcc
   kits.

   Each entry is evaluated on variables for its parameters. The normal form
   is the residual program, and this file writes it as IR statements. Each
   value becomes an Operand: one word (see src/ir.h). An eliminator on a heap
   value loads the tag and the fields of the block. A fold over a list or a
   linear family walks the spine into a reversed chain, then folds the chain
   from its last node. The chain is a list: a block [1, word, rest]. */
#include "front/lower.h"

#include <string.h>

#include "front/check.h"

#define IR_PRINT_DEPTH_MAX 4000u
#define LOW_WATCH_MAX 32u
#define HELPERS_MAX 64u
#define FOLD_NAT_HOST_MAX 256u
#define HOST_NEST_MAX 8u
#define HOST_OUT_LISTS_MAX 16u

typedef struct {
  uint32_t def_idx;
  int is_flag;
  IrFunc fn;
} HelperEntry;

typedef struct {
  HelperEntry items[HELPERS_MAX];
  uint32_t count;
} HelperTab;

/* A value at run time: its word, a constant or a local. */
typedef struct {
  const IrExpr *w;
} Operand;

/* The local of a result. */
typedef struct {
  uint32_t w;
} Slot;

typedef struct Buf Buf;

/* The operand of a value lowered earlier: one lowering per Value pointer
   (flag 51). A block finds the entries of its own memo and of the blocks it
   is placed in (flag 52), so a local set in a sibling arm is never read. */
typedef struct {
  const Value *key;
  Operand op;
} Memo;

struct Buf {
  const IrStmt **items;
  size_t count;
  size_t cap;
  const Buf *parent; /* the block this one is placed in, or NULL */
  Memo *memo;        /* open addressing on the Value pointer */
  size_t memo_count;
  size_t memo_cap; /* 0 or a power of two */
};

typedef struct {
  Machine *m;
  uint32_t local_count;
  Operand *levels; /* the operand of each de Bruijn level */
  uint32_t level_count;
  uint32_t level_cap;
  int host;                      /* 1 when lowering a host-form entry or helper */
  HelperTab *htab;               /* shared internal helpers table */
  uint32_t watch[LOW_WATCH_MAX]; /* watched IH levels during family_elim probe */
  uint32_t watch_count;
  uint32_t watch_hit;
  uint32_t forbid_level; /* UINT32_MAX or forbidden IH level in family_elim_app */
} Low;

static int oom(Low *l) {
  return diag_fail(l->m->diag, "OOM", l->m->def, "out of memory");
}

static int internal(Low *l, const char *what) {
  return diag_fail(l->m->diag, "INTERNAL", l->m->def, "the lowering found %s", what);
}

/* An operation that the Wasm host does not lower (S3). */
static int refuse(Low *l, const char *what) {
  return diag_fail(l->m->diag, "REFUSE_LOWER", l->m->def, "the Wasm host does not lower %s", what);
}

static IrExpr *expr_alloc(Low *l, IrExprKind kind) {
  IrExpr *e = arena_alloc(l->m->arena, sizeof *e);
  if (e == NULL)
    oom(l);
  else
    e->kind = kind;
  return e;
}

static const IrExpr *ex_const(Low *l, uint64_t value) {
  IrExpr *e = expr_alloc(l, IR_EXPR_CONST);
  if (e != NULL)
    e->value = value;
  return e;
}

static const IrExpr *ex_local(Low *l, uint32_t local) {
  IrExpr *e = expr_alloc(l, IR_EXPR_LOCAL);
  if (e != NULL)
    e->local = local;
  return e;
}

static const IrExpr *ex_bin(Low *l, IrOp op, const IrExpr *a, const IrExpr *b) {
  IrExpr *e = a == NULL || b == NULL ? NULL : expr_alloc(l, IR_EXPR_BINARY);
  if (e == NULL)
    return NULL;
  e->op = op;
  e->left = a;
  e->right = b;
  return e;
}

/* Word WORD of the block at ADDR. */
static const IrExpr *ex_load(Low *l, const IrExpr *base, uint32_t word) {
  IrExpr *e = base == NULL ? NULL : expr_alloc(l, IR_EXPR_LOAD);
  if (e == NULL)
    return NULL;
  e->left = base;
  e->field = word;
  return e;
}

static int is_const(const IrExpr *e, uint64_t value) {
  return e != NULL && e->kind == IR_EXPR_CONST && e->value == value;
}

static Operand operand(const IrExpr *w) {
  Operand o;
  o.w = w;
  return o;
}

static int give(Low *l, Operand *out, uint64_t w) {
  *out = operand(ex_const(l, w));
  return out->w != NULL;
}

static uint32_t local_new(Low *l) {
  return l->local_count++;
}

static Slot slot_new(Low *l) {
  Slot s;
  s.w = local_new(l);
  return s;
}

static Operand slot_get(Low *l, Slot s) {
  return operand(ex_local(l, s.w));
}

/* A new block, placed in PARENT (NULL for the body of an entry). */
static Buf buf_under(const Buf *parent) {
  Buf b;
  memset(&b, 0, sizeof b);
  b.parent = parent;
  return b;
}

/* The slot of KEY in MEMO (CAP entries): its entry, or the free slot
   where it goes. */
static size_t memo_slot(const Memo *memo, size_t cap, const Value *key) {
  size_t i = (((size_t)(uintptr_t)key) >> 4) * 2654435761u & (cap - 1u);
  while (memo[i].key != NULL && memo[i].key != key)
    i = (i + 1u) & (cap - 1u);
  return i;
}

/* 1 and OUT when V was lowered into B or into a block B is placed in. */
static int memo_find(const Buf *b, const Value *v, Operand *out) {
  size_t i;
  for (; b != NULL; b = b->parent) {
    if (b->memo_cap == 0)
      continue;
    i = memo_slot(b->memo, b->memo_cap, v);
    if (b->memo[i].key == v) {
      *out = b->memo[i].op;
      return 1;
    }
  }
  return 0;
}

static int memo_grow(Low *l, Buf *b) {
  size_t cap = b->memo_cap == 0 ? 16u : b->memo_cap * 2u;
  Memo *grown = arena_alloc(l->m->arena, cap * sizeof *grown);
  size_t i;
  if (grown == NULL)
    return oom(l);
  memset(grown, 0, cap * sizeof *grown);
  for (i = 0; i < b->memo_cap; i++)
    if (b->memo[i].key != NULL)
      grown[memo_slot(grown, cap, b->memo[i].key)] = b->memo[i];
  b->memo = grown;
  b->memo_cap = cap;
  return 1;
}

/* Records V as O in the memo of B. The table stays at most half full. */
static int memo_put(Low *l, Buf *b, const Value *v, Operand o) {
  size_t i;
  if (2u * (b->memo_count + 1u) > b->memo_cap && !memo_grow(l, b))
    return 0;
  i = memo_slot(b->memo, b->memo_cap, v);
  if (b->memo[i].key == NULL)
    b->memo_count++;
  b->memo[i].key = v;
  b->memo[i].op = o;
  return 1;
}

/* A value with a lowering worth one memo entry: an operation or a stuck
   operation (flag 54). A number, a type, a variable and a closure are
   constants, a level or a diagnostic. */
static int memo_kind(const Value *v) {
  return v->kind == VAL_OP || v->kind == VAL_STUCK;
}

static int buf_grow(Low *l, Buf *b) {
  size_t cap = b->cap == 0 ? 8u : b->cap * 2u;
  const IrStmt **grown = arena_alloc(l->m->arena, cap * sizeof *grown);
  size_t i;
  if (grown == NULL)
    return oom(l);
  for (i = 0; i < b->count; i++)
    grown[i] = b->items[i];
  b->items = grown;
  b->cap = cap;
  return 1;
}

static int emit(Low *l, Buf *b, const IrStmt *s) {
  if (s == NULL || (b->count == b->cap && !buf_grow(l, b)))
    return 0;
  b->items[b->count++] = s;
  return 1;
}

static int splice(Low *l, Buf *b, const Buf *in) {
  size_t i;
  for (i = 0; i < in->count; i++)
    if (!emit(l, b, in->items[i]))
      return 0;
  return 1;
}

static IrBlock block_of(const Buf *b) {
  IrBlock out;
  out.items = b->items;
  out.count = b->count;
  return out;
}

static IrStmt *stmt_new(Low *l, IrStmtKind kind) {
  IrStmt *s = arena_alloc(l->m->arena, sizeof *s);
  if (s == NULL)
    oom(l);
  else
    s->kind = kind;
  return s;
}

/* A statement that reads the expression E. */
static IrStmt *stmt_expr(Low *l, IrStmtKind kind, const IrExpr *e) {
  IrStmt *s = e == NULL ? NULL : stmt_new(l, kind);
  if (s != NULL)
    s->expr = e;
  return s;
}

static int set(Low *l, Buf *b, uint32_t local, const IrExpr *e) {
  IrStmt *s = stmt_expr(l, IR_STMT_SET, e);
  if (s != NULL)
    s->local = local;
  return emit(l, b, s);
}

/* DST := SRC. */
static int store(Low *l, Buf *b, Slot dst, Operand src) {
  return src.w != NULL && set(l, b, dst.w, src.w);
}

/* E as a constant or a local. */
static const IrExpr *atom(Low *l, Buf *b, const IrExpr *e) {
  uint32_t t;
  if (e == NULL || e->kind == IR_EXPR_CONST || e->kind == IR_EXPR_LOCAL)
    return e;
  t = local_new(l);
  return set(l, b, t, e) ? ex_local(l, t) : NULL;
}

static int st_if(Low *l, Buf *b, const IrExpr *c, const Buf *yes, const Buf *no) {
  IrStmt *s = stmt_expr(l, IR_STMT_IF, c);
  if (s == NULL)
    return 0;
  s->body = block_of(yes);
  s->otherwise = block_of(no);
  return emit(l, b, s);
}

/* IF F {YES} ELSE {NO}. A constant F keeps one block. */
static int if_flag(Low *l, Buf *b, const IrExpr *f, const Buf *yes, const Buf *no) {
  if (f == NULL)
    return 0;
  if (is_const(f, 0) || is_const(f, 1))
    return splice(l, b, is_const(f, 1) ? yes : no);
  return st_if(l, b, f, yes, no);
}

static int st_switch(Low *l, Buf *b, const IrExpr *e, const IrBlock *arms, size_t n) {
  IrStmt *s = stmt_expr(l, IR_STMT_SWITCH, e);
  if (s == NULL)
    return 0;
  s->arms = arms;
  s->arm_count = n;
  return emit(l, b, s);
}

/* REPEAT COUNT {BODY}, with a new counter local. */
static int st_repeat(Low *l, Buf *b, const IrExpr *count, const Buf *body) {
  IrStmt *s = stmt_expr(l, IR_STMT_REPEAT, count);
  if (s == NULL)
    return 0;
  s->counter = local_new(l);
  s->body = block_of(body);
  return emit(l, b, s);
}

/* WHILE COUNT, LOCAL {BODY}, with a new counter local. */
static int st_while(Low *l, Buf *b, const IrExpr *count, uint32_t local, const Buf *body) {
  IrStmt *s = stmt_expr(l, IR_STMT_WHILE, count);
  if (s == NULL)
    return 0;
  s->counter = local_new(l);
  s->local = local;
  s->body = block_of(body);
  return emit(l, b, s);
}

/* S13: flat output header word WORD (byte 8*WORD) := E. */
static int st_store(Low *l, Buf *b, uint32_t word, const IrExpr *e) {
  IrStmt *s = stmt_expr(l, IR_STMT_STORE, e);
  if (s != NULL)
    s->local = word;
  return emit(l, b, s);
}

/* S13: store word WORD at dynamic byte address ADDR + 8*WORD := E. */
static int st_put(Low *l, Buf *b, const IrExpr *addr, uint32_t word, const IrExpr *e) {
  const IrExpr **fields = arena_alloc(l->m->arena, sizeof *fields);
  IrStmt *s = addr == NULL || e == NULL ? NULL : stmt_expr(l, IR_STMT_PUT, e);
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  fields[0] = addr;
  s->local = word;
  s->fields = fields;
  s->field_count = 1u;
  return emit(l, b, s);
}

/* S13: static host bound exceeded (total status 1, never traps). */
static int st_overflow(Low *l, Buf *b) {
  return emit(l, b, stmt_new(l, IR_STMT_OVERFLOW));
}

/* S13: OUT := call helper CALLEE(ARGS[0..ARGC-1]). */
static int st_call(Low *l, Buf *b, uint32_t callee, uint64_t callee_heap, int is_flag, const Operand *args,
                   uint32_t argc, Operand *out) {
  const IrExpr **fields = arena_alloc(l->m->arena, ((size_t)argc + 1u) * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_CALL);
  uint32_t i;
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  for (i = 0; i < argc; i++)
    fields[i] = args[i].w;
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = argc;
  s->callee = callee;
  s->callee_heap = callee_heap;
  s->callee_flag = is_flag ? 1u : 0u;
  s->mark = is_flag ? local_new(l) : 0u;
  *out = operand(ex_local(l, s->local));
  return emit(l, b, s);
}

/* A new block [TAG, the word of each of the N operands]. */
static int block_ops(Low *l, Buf *b, uint64_t tag, const Operand *ops, uint32_t n, Operand *out) {
  const IrExpr **fields = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_ALLOC);
  uint32_t i;
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  fields[0] = ex_const(l, tag);
  for (i = 0; i < n; i++)
    fields[1u + i] = ops[i].w;
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = (size_t)n + 1u;
  *out = operand(ex_local(l, s->local));
  return fields[0] != NULL && emit(l, b, s);
}

/* The operand of field K of the block at ADDR. */
static Operand field_op(Low *l, const IrExpr *base, uint32_t k) {
  return operand(ex_load(l, base, 1u + k));
}

/* Field K of the block at ADDR, copied into a new local. */
static int field_at(Low *l, Buf *b, const IrExpr *base, uint32_t k, Operand *out) {
  Slot s = slot_new(l);
  *out = slot_get(l, s);
  return store(l, b, s, field_op(l, base, k));
}

static int levels_grow(Low *l) {
  uint32_t cap = l->level_cap == 0 ? 64u : l->level_cap * 2u;
  Operand *grown = arena_alloc(l->m->arena, (size_t)cap * sizeof *grown);
  uint32_t i;
  if (grown == NULL)
    return oom(l);
  for (i = 0; i < l->level_count; i++)
    grown[i] = l->levels[i];
  l->levels = grown;
  l->level_cap = cap;
  return 1;
}

/* A new variable that stands for the operand O. Levels never repeat. */
static const Value *fresh(Low *l, Operand o) {
  if (o.w == NULL || (l->level_count == l->level_cap && !levels_grow(l)))
    return NULL;
  l->levels[l->level_count] = o;
  return val_var(l->m, l->level_count++);
}

static const char *op_word(IrOp op) {
  switch (op) {
  case IR_OP_ADD:
    return "add";
  case IR_OP_SUB:
    return "sub";
  case IR_OP_MUL:
    return "mul";
  case IR_OP_EQ:
    return "eq";
  case IR_OP_LE:
    return "le";
  case IR_OP_ADD_CARRY:
    return "add_carry";
  case IR_OP_DIV:
    return "div";
  case IR_OP_MOD:
    return "mod";
  case IR_OP_MUL_HI:
    return "mul_hi";
  }
  return "?";
}

static void expr_print(const IrExpr *e, FILE *out, unsigned depth) {
  if (depth > IR_PRINT_DEPTH_MAX) {
    fputs("...", out);
    return;
  }
  switch (e->kind) {
  case IR_EXPR_CONST:
    fprintf(out, "%llu", (unsigned long long)e->value);
    return;
  case IR_EXPR_LOCAL:
    fprintf(out, "l%u", (unsigned)e->local);
    return;
  case IR_EXPR_BINARY:
    fprintf(out, "%s(", op_word(e->op));
    expr_print(e->left, out, depth + 1u);
    fputs(", ", out);
    expr_print(e->right, out, depth + 1u);
    fputs(")", out);
    return;
  case IR_EXPR_LOAD:
    fputs("load(", out);
    expr_print(e->left, out, depth + 1u);
    fprintf(out, ", %u)", (unsigned)e->field);
    return;
  }
}

static void block_print(const IrBlock *b, FILE *out, unsigned depth);

static void indent(FILE *out, unsigned depth) {
  fprintf(out, "%*s", (int)(2u * depth), "");
}

static void close_print(FILE *out, unsigned depth) {
  indent(out, depth);
  fputs("}\n", out);
}

static void stmt_print(const IrStmt *s, FILE *out, unsigned depth) {
  size_t i;
  indent(out, depth);
  switch (s->kind) {
  case IR_STMT_SET:
    fprintf(out, "l%u := ", (unsigned)s->local);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_ALLOC:
    fprintf(out, "l%u := alloc [", (unsigned)s->local);
    for (i = 0; i < s->field_count; i++) {
      fputs(i == 0 ? "" : ", ", out);
      expr_print(s->fields[i], out, 0);
    }
    fputs("]\n", out);
    return;
  case IR_STMT_IF:
    fputs("if ", out);
    expr_print(s->expr, out, 0);
    fputs(" {\n", out);
    block_print(&s->body, out, depth + 1u);
    indent(out, depth);
    fputs("} else {\n", out);
    block_print(&s->otherwise, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_SWITCH:
    fputs("switch ", out);
    expr_print(s->expr, out, 0);
    fputs(" {\n", out);
    for (i = 0; i < s->arm_count; i++) {
      indent(out, depth);
      fprintf(out, "arm %zu:\n", i);
      block_print(&s->arms[i], out, depth + 1u);
    }
    close_print(out, depth);
    return;
  case IR_STMT_REPEAT:
    fprintf(out, "repeat l%u := ", (unsigned)s->counter);
    expr_print(s->expr, out, 0);
    fputs(" {\n", out);
    block_print(&s->body, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_WHILE:
    fprintf(out, "while l%u := ", (unsigned)s->counter);
    expr_print(s->expr, out, 0);
    fprintf(out, ", l%u {\n", (unsigned)s->local);
    block_print(&s->body, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_RETURN:
    fputs("return ", out);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_STORE:
    fprintf(out, "out[%u] := ", (unsigned)s->local);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_PUT:
    fputs("put(", out);
    expr_print(s->fields[0], out, 0);
    fprintf(out, ", %u) := ", (unsigned)s->local);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_CALL:
    fprintf(out, "l%u := call h%u(", (unsigned)s->local, (unsigned)s->callee);
    for (i = 0; i < s->field_count; i++) {
      fputs(i == 0 ? "" : ", ", out);
      expr_print(s->fields[i], out, 0);
    }
    fputs(")\n", out);
    return;
  case IR_STMT_OVERFLOW:
    fputs("overflow\n", out);
    return;
  }
}

static void block_print(const IrBlock *b, FILE *out, unsigned depth) {
  size_t i;
  if (depth > IR_PRINT_DEPTH_MAX) {
    fputs("...\n", out);
    return;
  }
  for (i = 0; i < b->count; i++)
    stmt_print(b->items[i], out, depth);
}

static const char *scalar_word(IrScalar s) {
  switch (s) {
  case IR_SCALAR_NAT:
    return "nat";
  case IR_SCALAR_FLAG:
    return "flag";
  case IR_SCALAR_LIST:
    return "list";
  }
  return "?";
}

void ir_print(const IrProgram *prog, FILE *out) {
  size_t i;
  size_t k;
  for (i = 0; i < prog->helper_count; i++) {
    const IrFunc *fn = &prog->helpers[i];
    fprintf(out, "helper h%zu %s (", i, fn->name);
    for (k = 0; k < fn->param_count; k++)
      fprintf(out, "%s%s", k == 0 ? "" : ", ", scalar_word(fn->params[k]));
    fprintf(out, ") -> %s, %u locals, %llu heap words\n", scalar_word(fn->result), (unsigned)fn->local_count,
            (unsigned long long)fn->heap_words);
    block_print(&fn->body, out, 1u);
  }
  for (i = 0; i < prog->func_count; i++) {
    const IrFunc *fn = &prog->funcs[i];
    fprintf(out, "func %s (", fn->name);
    for (k = 0; k < fn->param_count; k++)
      fprintf(out, "%s%s", k == 0 ? "" : ", ", scalar_word(fn->params[k]));
    if (!fn->is_host) {
      fprintf(out, ") -> %s, %u locals, %u heap words\n", scalar_word(fn->result), (unsigned)fn->local_count,
              (unsigned)fn->heap_words);
    } else {
      fprintf(out, ") -> %s, %u locals, %llu heap words, host out=%u heap_base=%llu", scalar_word(fn->result),
              (unsigned)fn->local_count, (unsigned long long)fn->heap_words, (unsigned)fn->out_words,
              (unsigned long long)fn->heap_base);
      for (k = 0; k < fn->in_list_count; k++) {
        fprintf(out, " in[%zu]=%s@%llu:%llu*%u", k, fn->in_lists[k].family,
                (unsigned long long)fn->in_lists[k].offset, (unsigned long long)fn->in_lists[k].bound,
                (unsigned)fn->in_lists[k].elem_words);
      }
      for (k = 0; k < fn->out_list_count; k++) {
        fprintf(out, " out[%zu]=%s@%llu:%llu*%u", k, fn->out_lists[k].family,
                (unsigned long long)fn->out_lists[k].offset, (unsigned long long)fn->out_lists[k].bound,
                (unsigned)fn->out_lists[k].elem_words);
      }
      fputs("\n", out);
    }
    block_print(&fn->body, out, 1u);
  }
}

static int lower(Low *l, Buf *b, const Value *v, Operand *out);

static int closure(Low *l) {
  return diag_fail(l->m->diag, "REFUSE_RUNTIME_CLOSURE", l->m->def, "a function value must exist at run time (HOST-LIMIT)");
}

/* 1 when the evaluator gave a value, else 0 after a diagnostic. */
static int got(Low *l, const Value *v) {
  return v != NULL ? 1 : (l->m->diag->set ? 0 : internal(l, "a missing value"));
}

/* RES := the lowering of V. */
static int lower_into(Low *l, Buf *b, const Value *v, Slot res) {
  Operand o;
  return lower(l, b, v, &o) && store(l, b, res, o);
}

/* RES := FN applied to N new variables, one for each operand of ARGS. */
static int apply_into(Low *l, Buf *b, const Value *fn, const Operand *args, uint32_t n, Slot res) {
  const Value *v = fn;
  const Value *x;
  uint32_t i;
  for (i = 0; i < n && v != NULL; i++) {
    x = fresh(l, args[i]);
    v = x == NULL ? NULL : apply_value(l->m, v, x);
  }
  return got(l, v) && lower_into(l, b, v, res);
}

/* A new block [TAG, the lowering of each of the N values of ARGS]. */
static int ctor_block(Low *l, Buf *b, uint64_t tag, const Value *const *args, uint32_t n, Operand *out) {
  Operand *ops = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *ops);
  uint32_t i;
  if (ops == NULL)
    return oom(l);
  for (i = 0; i < n; i++)
    if (!lower(l, b, args[i], &ops[i]))
      return 0;
  return block_ops(l, b, tag, ops, n, out);
}

/* A constructor with fewer arguments than its arity is a function. */
static int ctor_full(Low *l, Buf *b, const Value *v, uint32_t skip, uint32_t n, uint64_t tag, Operand *out) {
  return v->argc < skip + n ? closure(l) : ctor_block(l, b, tag, v->args + skip, n, out);
}

static int lower_ctor(Low *l, Buf *b, const Value *v, Operand *out) {
  const CtorInfo *c = &l->m->ctors[v->inst];
  const FamilyInfo *fam = &l->m->families[c->family];
  return ctor_full(l, b, v, fam->param_count, c->field_count, v->inst - fam->first_ctor, out);
}

/* A canonical value. An eliminator here has too few arguments, so it is a
   function. */
static int lower_canon(Low *l, Buf *b, const Value *v, Operand *out) {
  switch (v->op) {
  case OP_NAT:
  case OP_FLAG:
  case OP_UNIT:
  case OP_PROD:
  case OP_SUM:
  case OP_OPTION:
  case OP_LIST:
  case OP_FAMILY:
  case OP_UNIT_VAL:
  case OP_FLAG_NO:
  case OP_INTERVAL:
  case OP_SYSTEM:
    return give(l, out, 0);
  case OP_TRANSP:
  case OP_HCOMP:
    return internal(l, "a stuck cubical operation");
  case OP_FLAG_YES:
    return give(l, out, 1);
  case OP_PAIR:
  case OP_PACK:
    return ctor_full(l, b, v, 0, 2, 0, out);
  case OP_INL:
    return ctor_full(l, b, v, 0, 1, 0, out);
  case OP_INR:
  case OP_SOME:
    return ctor_full(l, b, v, 0, 1, 1, out);
  case OP_NONE:
  case OP_NIL:
    return ctor_full(l, b, v, 0, 0, 0, out);
  case OP_CONS:
    return ctor_full(l, b, v, 0, 2, 1, out);
  case OP_CTOR:
    return lower_ctor(l, b, v, out);
  case OP_FIRST:
  case OP_SECOND:
  case OP_EITHER:
  case OP_OPTION_ELIM:
  case OP_PURE:
  case OP_MAP:
  case OP_BIND:
  case OP_FOLD_NAT:
  case OP_FOLD_LIST:
  case OP_FOLD_FAMILY:
  case OP_UNFOLD:
  case OP_FILTER:
  case OP_WITNESS:
  case OP_PAYLOAD:
  case OP_NAT_ADD:
  case OP_NAT_SUB:
  case OP_NAT_EQ:
  case OP_NAT_LE:
  case OP_FLAG_IF:
  case OP_PROJ:
  case OP_NAT_DIV:
  case OP_NAT_MOD:
  case OP_NONZERO_OF:
  case OP_NONZERO_VALUE:
  case OP_WIDE_MUL:
  case OP_WIDE_OF:
  case OP_WIDE_ADD:
  case OP_WIDE_EQ:
  case OP_WIDE_LE:
  case OP_WIDE_NARROW:
    return closure(l);
  case OP_NONZERO:
  case OP_WIDE:
    return give(l, out, 0);
  case OP_FM_LEN:
    return refuse(l, "len (the op count of a FreeMon trace at run time)");
  case OP_ELIM:
  case OP_KMAP:
  case OP_KMAP_OF:
  case OP_KMAP_GET:
  case OP_KMAP_SET:
  case OP_FIN:
  case OP_FIN_ADD:
  case OP_FIN_NEG:
  case OP_FIN_CASE:
  case OP_GLUE:
  case OP_GLUE_ELEM:
  case OP_UNGLUE:
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  case OP_NAT_LE_REFL:
  case OP_NAT_LE_ZERO:
  case OP_NAT_LE_TRANS:
  case OP_NAT_LE_TOTAL:
  case OP_NAT_ADD_LCOMM:
  case OP_NAT_ADD_SUB_MAX:
  case OP_NAT_SUB_GALOIS:
  case OP_NAT_DIV_TWO:
  case OP_NAT_EQ_LE:
  case OP_NAT_EQ_PATH:
    return refuse(l, "a law base rule");
  case OP_DEF_APP:
    return internal(l, "a canonical sealed helper");
  }
  return internal(l, "an unknown operation");
}

/* A Nat operation on the two arguments of V. Each op is total. */
static int nat_bin(Low *l, Buf *b, const Value *v, IrOp op, Operand *out) {
  Operand x;
  Operand y;
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  *out = operand(atom(l, b, ex_bin(l, op, x.w, y.w)));
  return out->w != NULL;
}

/* natAdd X Y: an Option block. ADD_CARRY selects the tag: none when the sum
   is larger than 2^64 - 1, else some (X + Y). */
static int nat_add(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand y;
  Operand sum;
  Operand some;
  Operand none;
  Slot res = slot_new(l);
  Buf carry = buf_under(b);
  Buf fits = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  sum = operand(ex_bin(l, IR_OP_ADD, x.w, y.w));
  return sum.w != NULL && block_ops(l, &carry, 0, NULL, 0, &none) && store(l, &carry, res, none) &&
         block_ops(l, &fits, 1, &sum, 1, &some) && store(l, &fits, res, some) &&
         if_flag(l, b, ex_bin(l, IR_OP_ADD_CARRY, x.w, y.w), &carry, &fits);
}

/* nonZero X: none when X is 0, else some X. */
static int nonzero_of(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand some;
  Operand none;
  Slot res = slot_new(l);
  Buf zero = buf_under(b);
  Buf other = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &x) && block_ops(l, &zero, 0, NULL, 0, &none) && store(l, &zero, res, none) &&
         block_ops(l, &other, 1, &x, 1, &some) && store(l, &other, res, some) &&
         if_flag(l, b, ex_bin(l, IR_OP_EQ, x.w, ex_const(l, 0)), &zero, &other);
}

/* Limb K of the Wide block X (S3): a Wide is a pair block, field 0 the
   high limb and field 1 the low limb. An atom, so a second use does not
   load again. */
static const IrExpr *limb(Low *l, Buf *b, const Operand *x, uint32_t k) {
  return atom(l, b, field_op(l, x->w, k).w);
}

/* wideMul X Y: the pair block [MUL_HI, MUL], the full product. */
static int wide_mul(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand y;
  Operand limbs[2];
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  limbs[0] = operand(ex_bin(l, IR_OP_MUL_HI, x.w, y.w));
  limbs[1] = operand(ex_bin(l, IR_OP_MUL, x.w, y.w));
  return limbs[0].w != NULL && limbs[1].w != NULL && block_ops(l, b, 0, limbs, 2, out);
}

/* wideOf X: the pair block [0, X]. */
static int wide_of(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand limbs[2];
  limbs[0] = operand(ex_const(l, 0));
  return limbs[0].w != NULL && lower(l, b, v->args[0], &limbs[1]) && block_ops(l, b, 0, limbs, 2, out);
}

/* wideAdd P Q: an Option block. The low sum carries C1 into the high sum
   HS + C1. A carry out of HP + HQ or out of HS + C1 (never both) gives
   none, else some [HS + C1, LP + LQ]. */
static int wide_add(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand p;
  Operand q;
  Operand w;
  Operand some;
  Operand none;
  Operand limbs[2];
  const IrExpr *hp;
  const IrExpr *lp;
  const IrExpr *hq;
  const IrExpr *lq;
  const IrExpr *c1;
  const IrExpr *hs;
  Slot res = slot_new(l);
  Buf over = buf_under(b);
  Buf fits = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &p) || !lower(l, b, v->args[1], &q))
    return 0;
  hp = limb(l, b, &p, 0);
  lp = limb(l, b, &p, 1);
  hq = limb(l, b, &q, 0);
  lq = limb(l, b, &q, 1);
  c1 = atom(l, b, ex_bin(l, IR_OP_ADD_CARRY, lp, lq));
  hs = atom(l, b, ex_bin(l, IR_OP_ADD, hp, hq));
  limbs[0] = operand(ex_bin(l, IR_OP_ADD, hs, c1));
  limbs[1] = operand(ex_bin(l, IR_OP_ADD, lp, lq));
  return limbs[0].w != NULL && limbs[1].w != NULL && block_ops(l, &over, 0, NULL, 0, &none) &&
         store(l, &over, res, none) && block_ops(l, &fits, 0, limbs, 2, &w) && block_ops(l, &fits, 1, &w, 1, &some) &&
         store(l, &fits, res, some) &&
         if_flag(l, b, ex_bin(l, IR_OP_ADD, ex_bin(l, IR_OP_ADD_CARRY, hp, hq), ex_bin(l, IR_OP_ADD_CARRY, hs, c1)), &over,
                 &fits);
}

/* wideEq P Q = EQ(HP, HQ) EQ(LP, LQ). wideLe P Q = (1 - LE(HQ, HP)) +
   EQ(HP, HQ) LE(LP, LQ): HP < HQ, or HP = HQ and LP <= LQ. */
static int wide_test(Low *l, Buf *b, const Value *v, int le, Operand *out) {
  Operand p;
  Operand q;
  const IrExpr *hp;
  const IrExpr *lp;
  const IrExpr *hq;
  const IrExpr *lq;
  if (!lower(l, b, v->args[0], &p) || !lower(l, b, v->args[1], &q))
    return 0;
  hp = limb(l, b, &p, 0);
  lp = limb(l, b, &p, 1);
  hq = limb(l, b, &q, 0);
  lq = limb(l, b, &q, 1);
  *out = operand(atom(l, b, le ? ex_bin(l, IR_OP_ADD, ex_bin(l, IR_OP_SUB, ex_const(l, 1), ex_bin(l, IR_OP_LE, hq, hp)),
                                        ex_bin(l, IR_OP_MUL, ex_bin(l, IR_OP_EQ, hp, hq), ex_bin(l, IR_OP_LE, lp, lq)))
                               : ex_bin(l, IR_OP_MUL, ex_bin(l, IR_OP_EQ, hp, hq), ex_bin(l, IR_OP_EQ, lp, lq))));
  return out->w != NULL;
}

/* wideNarrow P: some LP when HP is 0, else none. */
static int wide_narrow(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand p;
  Operand lo;
  Operand some;
  Operand none;
  const IrExpr *hp;
  Slot res = slot_new(l);
  Buf zero = buf_under(b);
  Buf other = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &p))
    return 0;
  hp = limb(l, b, &p, 0);
  lo = operand(limb(l, b, &p, 1));
  return hp != NULL && lo.w != NULL && block_ops(l, &zero, 1, &lo, 1, &some) && store(l, &zero, res, some) &&
         block_ops(l, &other, 0, NULL, 0, &none) && store(l, &other, res, none) &&
         if_flag(l, b, ex_bin(l, IR_OP_EQ, hp, ex_const(l, 0)), &zero, &other);
}

/* Field K of the block X. */
static int field_of(Low *l, Buf *b, const Value *xv, uint32_t k, Operand *out) {
  Operand x;
  Slot res = slot_new(l);
  *out = slot_get(l, res);
  return lower(l, b, xv, &x) && store(l, b, res, field_op(l, x.w, k));
}

static int flag_if(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand c;
  Slot res = slot_new(l);
  Buf yes = buf_under(b);
  Buf no = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &c) && lower_into(l, &yes, v->args[1], res) && lower_into(l, &no, v->args[2], res) &&
         if_flag(l, b, c.w, &yes, &no);
}

/* SWITCH on the tag of X, N arms. Arm I applies CASES[I] to the FIELDS[I]
   fields of the block (with 0 fields, the arm lowers CASES[I]). */
static int cases_of(Low *l, Buf *b, const Value *xv, const Value *const *cases, const uint32_t *fields, uint32_t n, Operand *out) {
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *arms);
  Operand *args;
  Operand x;
  Slot res = slot_new(l);
  Buf arm;
  uint32_t i;
  uint32_t k;
  *out = slot_get(l, res);
  if (arms == NULL)
    return oom(l);
  if (!lower(l, b, xv, &x))
    return 0;
  for (i = 0; i < n; i++) {
    arm = buf_under(b);
    args = arena_alloc(l->m->arena, ((size_t)fields[i] + 1u) * sizeof *args);
    if (args == NULL)
      return oom(l);
    for (k = 0; k < fields[i]; k++)
      if (!field_at(l, &arm, x.w, k, &args[k]))
        return 0;
    if (!apply_into(l, &arm, cases[i], args, fields[i], res))
      return 0;
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, x.w, 0), arms, n);
}

static int two_cases(Low *l, Buf *b, const Value *v, uint32_t none_fields, Operand *out) {
  uint32_t fields[2];
  fields[0] = none_fields;
  fields[1] = 1;
  return cases_of(l, b, v->args[2], v->args, fields, 2, out);
}

/* The fuel of a walk over a heap spine. */
#define SPINE_FUEL ((uint64_t)1 << 63)

/* A constructor without a recursive field. */
#define NO_REC UINT32_MAX

/* The recursive field of each list tag: nil has none, cons has the tail. */
static const uint32_t LIST_REC[2] = {NO_REC, 1u};

/* The locals of a walk: the reversed chain, its length, the node where the
   walk stopped, and the WHILE condition. */
typedef struct {
  uint32_t rev;
  uint32_t count;
  uint32_t cur;
  uint32_t cont;
} Walk;

static Walk walk_new(Low *l) {
  Walk w;
  w.rev = local_new(l);
  w.count = local_new(l);
  w.cur = local_new(l);
  w.cont = local_new(l);
  return w;
}

/* REV := a new chain cell [1, the word of OP, REV], and COUNT increases by
   1. */
static int chain_push(Low *l, Buf *b, const Walk *w, Operand op) {
  Operand ops[2];
  Operand c;
  ops[0] = op;
  ops[1] = operand(ex_local(l, w->rev));
  return block_ops(l, b, 1, ops, 2u, &c) && set(l, b, w->rev, c.w) &&
         set(l, b, w->count, ex_bin(l, IR_OP_ADD, ex_local(l, w->count), ex_const(l, 1)));
}

/* A walk step at a node whose recursive field is K: push the node, then go
   to field K. */
static int walk_step(Low *l, Buf *b, const Walk *w, uint32_t k) {
  const IrExpr *cur = ex_local(l, w->cur);
  return chain_push(l, b, w, operand(cur)) && set(l, b, w->cur, field_op(l, cur, k).w);
}

/* The spine walk of X with bounded loop fuel FUEL. A node with tag I has the
   recursive field REC[I] (or NO_REC). A node with a recursive field goes on
   the chain. The walk stops at a node without one (CUR), or when FUEL ends
   (with CONT != 0). The cell of the last node comes first. */
static int walk_fuel(Low *l, Buf *b, Operand x, const uint32_t *rec, uint32_t n, uint64_t fuel, Walk *w) {
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *arms);
  Buf body = buf_under(b);
  Buf arm;
  uint32_t i;
  *w = walk_new(l);
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < n; i++) {
    arm = buf_under(&body);
    if (!(rec[i] == NO_REC ? set(l, &arm, w->cont, ex_const(l, 0)) : walk_step(l, &arm, w, rec[i])))
      return 0;
    arms[i] = block_of(&arm);
  }
  return set(l, b, w->rev, ex_const(l, 0)) && set(l, b, w->count, ex_const(l, 0)) && set(l, b, w->cur, x.w) &&
         set(l, b, w->cont, ex_const(l, 1)) &&
         st_switch(l, &body, ex_load(l, ex_local(l, w->cur), 0), arms, n) &&
         st_while(l, b, ex_const(l, fuel), w->cont, &body);
}

static int walk(Low *l, Buf *b, Operand x, const uint32_t *rec, uint32_t n, Walk *w) {
  return walk_fuel(l, b, x, rec, n, SPINE_FUEL, w);
}

/* The start of a pass over the chain of W: NODE := field 0 of the cell. */
static int chain_node(Low *l, Buf *body, const Walk *w, const IrExpr **node) {
  uint32_t t = local_new(l);
  *node = ex_local(l, t);
  return set(l, body, t, field_op(l, ex_local(l, w->rev), 0).w);
}

/* The start of a pass over a chain of list nodes: H := the head. */
static int chain_head(Low *l, Buf *body, const Walk *w, Operand *h) {
  const IrExpr *node;
  return chain_node(l, body, w, &node) && field_at(l, body, node, 0, h);
}

/* The end of a pass: REV := the next cell, and REPEAT COUNT {BODY}. */
static int chain_end(Low *l, Buf *b, const Walk *w, Buf *body) {
  return set(l, body, w->rev, field_op(l, ex_local(l, w->rev), 1).w) && st_repeat(l, b, ex_local(l, w->count), body);
}

/* OUT := nil. */
static int tail_init(Low *l, Buf *b, Slot out) {
  Operand nil;
  return block_ops(l, b, 0, NULL, 0, &nil) && store(l, b, out, nil);
}

/* OUT := a new cons cell [1, H, OUT]. */
static int prepend(Low *l, Buf *b, Operand h, Slot out) {
  Operand ops[2];
  Operand c;
  ops[0] = h;
  ops[1] = slot_get(l, out);
  return block_ops(l, b, 1, ops, 2u, &c) && store(l, b, out, c);
}

/* A right fold over a list. F takes the head, then the acc. */
static int fold_list(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand args[2];
  Walk w;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  *out = slot_get(l, acc);
  args[1] = slot_get(l, acc);
  return lower(l, b, v->args[2], &x) && walk(l, b, x, LIST_REC, 2u, &w) && lower_into(l, &in, v->args[1], acc) &&
         splice(l, b, &in) && chain_head(l, &body, &w, &args[0]) &&
         apply_into(l, &body, v->args[0], args, 2u, acc) && chain_end(l, b, &w, &body);
}

/* MAP on a list. */
static int list_map(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Walk w;
  Slot res = slot_new(l);
  Slot ys = slot_new(l);
  Buf body = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[0], &h, 1u, ys) &&
         prepend(l, &body, slot_get(l, ys), res) && chain_end(l, b, &w, &body);
}

/* BIND on a list. The pass starts at the last node and puts the items of
   each result of F in front. */
static int list_bind(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Operand y;
  Walk w;
  Walk u;
  Slot res = slot_new(l);
  Slot rs = slot_new(l);
  Buf body = buf_under(b);
  Buf inner = buf_under(&body);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[1], &h, 1u, rs) &&
         walk(l, &body, slot_get(l, rs), LIST_REC, 2u, &u) &&
         chain_head(l, &inner, &u, &y) && prepend(l, &inner, y, res) && chain_end(l, &body, &u, &inner) &&
         chain_end(l, b, &w, &body);
}

/* FILTER on a list. The pass starts at the last node and keeps each item
   whose test is 1. */
static int list_filter(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Walk w;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf body = buf_under(b);
  Buf keep = buf_under(&body);
  Buf drop = buf_under(&body);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[0], &h, 1u, ts) && prepend(l, &keep, h, res) &&
         if_flag(l, &body, ex_local(l, ts.w), &keep, &drop) &&
         chain_end(l, b, &w, &body);
}

/* Push the item of the pair at P, then SEED := the next seed. */
static int unfold_push(Low *l, Buf *b, const Walk *w, const IrExpr *p, Slot seed) {
  Operand a;
  Operand s;
  return field_at(l, b, p, 0, &a) && field_at(l, b, p, 1, &s) && chain_push(l, b, w, a) && store(l, b, seed, s);
}

/* The WHILE body of an unfold: R := G SEED. None stops; some(pair) pushes
   the item. */
static int unfold_step(Low *l, Buf *b, const Walk *w, const Value *g, Slot seed) {
  Operand s = slot_get(l, seed);
  Operand p;
  Slot rs = slot_new(l);
  Operand r = slot_get(l, rs);
  Buf some = buf_under(b);
  Buf none = buf_under(b);
  return apply_into(l, b, g, &s, 1u, rs) && field_at(l, &some, r.w, 0, &p) && unfold_push(l, &some, w, p.w, seed) &&
         set(l, &none, w->cont, ex_const(l, 0)) && if_flag(l, b, ex_load(l, r.w, 0), &some, &none);
}

/* UNFOLD G LIMIT SEED. The WHILE pushes the items on a chain, then a pass
   from the last item builds the list. */
static int unfold(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand lim;
  Operand h;
  Walk w = walk_new(l);
  Slot res = slot_new(l);
  Slot seed = slot_new(l);
  Buf in = buf_under(b);
  Buf step = buf_under(&in);
  Buf body = buf_under(&in);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &lim) && set(l, &in, w.rev, ex_const(l, 0)) && set(l, &in, w.count, ex_const(l, 0)) &&
         set(l, &in, w.cont, ex_const(l, 1)) && lower_into(l, &in, v->args[2], seed) &&
         unfold_step(l, &step, &w, v->args[0], seed) && st_while(l, &in, lim.w, w.cont, &step) && tail_init(l, &in, res) &&
         field_at(l, &body, ex_local(l, w.rev), 0, &h) && prepend(l, &body, h, res) && chain_end(l, &in, &w, &body) &&
         splice(l, b, &in);
}

/* A fold step at the node ADDR of the constructor C: ACC := FN applied to
   the fields, with ACC for the recursive field R. */
static int fam_case(Low *l, Buf *b, const IrExpr *base, const Value *fn, const CtorInfo *c, uint32_t r, Slot acc) {
  Operand *args = arena_alloc(l->m->arena, ((size_t)c->field_count + 1u) * sizeof *args);
  uint32_t k;
  if (args == NULL)
    return oom(l);
  for (k = 0; k < c->field_count; k++)
    if (k != r && !field_at(l, b, base, k, &args[k]))
      return 0;
  if (r < c->field_count)
    args[r] = slot_get(l, acc);
  return apply_into(l, b, fn, args, c->field_count, acc);
}

/* SWITCH on the tag of the node at ADDR into ACC. When REC_ARMS is 1, the
   arms of the constructors with a recursive field apply their case (else
   the arms of the ones without). The other arms are not reached; they are
   empty. */
static int fam_switch(Low *l, Buf *b, const IrExpr *base, const Value *v, const uint32_t *rec, int rec_arms, Slot acc) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  Buf arm;
  uint32_t i;
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    arm = buf_under(b);
    if ((rec[i] != NO_REC) == rec_arms && !fam_case(l, &arm, base, v->args[i], &l->m->ctors[fam->first_ctor + i], rec[i], acc))
      return 0;
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, base, 0), arms, fam->ctor_count);
}

/* A fold over a linear family: the walk, the base node into ACC, then a
   pass from the last recursive node with ACC for its recursive field. */
static int family_spine(Low *l, Buf *b, const Value *v, const uint32_t *rec, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  const IrExpr *node;
  Operand x;
  Walk w;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  *out = slot_get(l, acc);
  return lower(l, b, v->args[v->argc - 1u], &x) && walk(l, b, x, rec, fam->ctor_count, &w) &&
         fam_switch(l, &in, ex_local(l, w.cur), v, rec, 0, acc) && splice(l, b, &in) &&
         chain_node(l, &body, &w, &node) && fam_switch(l, &body, node, v, rec, 1, acc) && chain_end(l, b, &w, &body);
}

/* A fold over a family without a recursive field is a case split. With at
   most one recursive field in each constructor, it is a spine walk. The
   arguments are the cases of each constructor of the block, the target of
   each family of the block, then the value (stuck_fold). A family outside a
   block is a block of one. The cases of this family start at off. A
   recursive fold over a block of families refuses (S3). */
static int family_fold(Low *l, Buf *b, const Value *v, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  uint32_t off = fam->first_ctor - l->m->families[fam->block_first].first_ctor;
  uint32_t *fields = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *fields);
  uint32_t *recs = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *recs);
  const CtorInfo *c;
  uint32_t rec = 0;
  uint32_t here;
  uint32_t i;
  uint32_t k;
  if (fields == NULL || recs == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    here = 0;
    recs[i] = NO_REC;
    for (k = 0; k < c->field_count; k++) {
      here += c->fields[k].recursive ? 1u : 0u;
      recs[i] = c->fields[k].recursive ? k : recs[i];
    }
    if (here > 1u)
      return diag_fail(l->m->diag, "REFUSE_RUNTIME_TREE", l->m->def, "a fold over a tree of %s must exist at run time (HOST-LIMIT)", fam->name);
    rec += here;
    fields[i] = c->field_count;
  }
  if (rec != 0 && fam->block_count > 1u)
    return diag_fail(l->m->diag, "REFUSE_LOWER", l->m->def, "a recursive fold over a block of families");
  return rec != 0 ? family_spine(l, b, v, recs, out) : cases_of(l, b, v->args[v->argc - 1u], v->args + off, fields, fam->ctor_count, out);
}

/* The two arms of an option or a sum: a SWITCH on the tag of X. */
static int two_arms(Low *l, Buf *b, Operand x, const Buf *a0, const Buf *a1) {
  IrBlock *arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
  if (arms == NULL)
    return oom(l);
  arms[0] = block_of(a0);
  arms[1] = block_of(a1);
  return st_switch(l, b, ex_load(l, x.w, 0), arms, 2u);
}

/* Lowers the option or sum XV into X. Arm 0 gets RES := X; arm 1 gets P :=
   the payload. */
static int carrier_begin(Low *l, Buf *b, const Value *xv, Slot res, Operand *x, Buf *a0, Buf *a1, Operand *p) {
  return lower(l, b, xv, x) && store(l, a0, res, *x) && field_at(l, a1, x->w, 0, p);
}

static int carrier_map(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Operand y;
  Operand t;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  *out = slot_get(l, res);
  t = slot_get(l, ts);
  return carrier_begin(l, b, v->args[1], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[0], &p, 1, ts) &&
         block_ops(l, &a1, 1, &t, 1, &y) && store(l, &a1, res, y) && two_arms(l, b, x, &a0, &a1);
}

static int carrier_bind(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Slot res = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  *out = slot_get(l, res);
  return carrier_begin(l, b, v->args[0], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[1], &p, 1, res) &&
         two_arms(l, b, x, &a0, &a1);
}

static int carrier_filter(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Operand y;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  Buf keep = buf_under(&a1);
  Buf drop = buf_under(&a1);
  *out = slot_get(l, res);
  return carrier_begin(l, b, v->args[1], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[0], &p, 1, ts) &&
         store(l, &keep, res, x) && block_ops(l, &drop, 0, NULL, 0, &y) && store(l, &drop, res, y) &&
         if_flag(l, &a1, ex_local(l, ts.w), &keep, &drop) &&
         two_arms(l, b, x, &a0, &a1);
}

/* FILTER on a list, or on a sum. */
static int not_option(Low *l, Buf *b, const Value *v, Operand *out) {
  return v->inst == CARRIER_LIST ? list_filter(l, b, v, out) : internal(l, "a filter over a sum");
}

/* S13 (Q-S13-3 (a)): static capacity bounds for the 23 Rampart cons-list carriers. */
typedef struct {
  const char *name;
  uint64_t bound;
} ListBound;

static const ListBound LIST_BOUNDS[] = {
  {"IpList", 16u},        {"PrefetchPool", 8u},    {"TempBans", 100u},
  {"CmdQueue", 100u},     {"Held", 128u},          {"Reserves", 64u},
  {"BlsKeys", 64u},       {"KeyCounts", 128u},     {"IpCounts", 128u},
  {"PeerIds", 128u},      {"Roles", 128u},         {"Addrs", 8u},
  {"RecordKeys", 64u},    {"Attempts", 64u},       {"GapSteps", 64u},
  {"EventQueue", 128u},   {"KadStore", 1024u},     {"EpochVotes", 1024u},
  {"RejectedBatches", 1024u}, {"PeerTable", 128u}, {"Discovery", 128u},
  {"Exchange", 128u},     {"CertTallies", 64u}
};

/* S13 (Q-S13-1 (a), Q-S13-2 (a)): Rampart domain result families eligible as
   host-form Wasm entries. Keeps examples and old test/ir programs unchanged. */
static const char *const HOST_RESULTS[] = {
  "Score", "Reputation", "PeerPolicy", "AllPeers", "StepOut", "TempInsert",
  "TempBans", "BanState", "PublicShare", "ShareOut", "ReservedPool", "PoolOut",
  "Occupancy", "AdmitOut", "Discovery", "NetOut", "NetReply", "HookResult",
  "ConnectResult", "AdmitResult", "PermitSource", "ShareResult", "HoldUse",
  "ClassUse", "SyncAdmit", "SyncOutcome", "AmpLedger", "KadPut", "KadStore",
  "RecordFreshness", "KadVerdict", "RecordExchange", "CmdQueue", "CmdSendOut",
  "CmdSendVerdict", "EpochVotes", "CertTallies", "CertTallyOut",
  "CertTallyVerdict", "RejectedBatches", "PrefetchPool", "PrefetchOut",
  "PrefetchVerdict", "DecodeLedger", "DecodeVerdict", "EncodeVerdict",
  "GossipAcceptance", "PrimaryGossipVerdict", "WorkerGossipVerdict"
};

/* S13 (Q-S13-6 (a)): shared first-order Rampart domain helpers lowered once
   into IrProgram.helpers and called via IR_STMT_CALL. */
static const char *const HELPER_DEFS[] = {
  "scoreApplyPenalty", "scoreUpdateAt", "sgnDecay", "sgnScale", "sgnSub",
  "sgnClamp", "tableGet", "tablePut", "apBanAdd", "apBanRemove",
  "ipBanned", "ipsAnyBanned", "peerBanned", "isBanned",
  "tempBanInsert", "tempBanExpire", "tempBanRemove", "tempBanHas",
  "processPenalty", "reportPenalty", "disconnectPeer", "rolePrivileged",
  "peerIdMember", "pruneExempt", "pruneInsert", "pruneSort",
  "pruneDisconnected", "pruneBanned", "prunedBanned", "reserveFree", "kcGet",
  "addrsValidUnbanned", "exchangeEligible", "exchangeNext", "discoveryPut",
  "toUnbannedAt", "bannedRemove", "bannedClearIps", "committeeMember",
  "kadHas", "kadGet", "kadSet", "kadPut",
  "epochVoteSeen", "epochVotesLen", "epochVotesMaxSeq", "epochVotesMinSeq",
  "epochVotesEvictMin", "certTalliesMinSeq", "certTalliesEvictMin",
  "rejectedRemove", "rejectedTrim"
};

static uint64_t family_bound(const Machine *m, uint32_t fam_idx) {
  const char *name;
  size_t i;
  if (fam_idx >= m->family_count)
    return 0u;
  name = m->families[fam_idx].name;
  for (i = 0; i < sizeof LIST_BOUNDS / sizeof LIST_BOUNDS[0]; i++) {
    if (strcmp(name, LIST_BOUNDS[i].name) == 0)
      return LIST_BOUNDS[i].bound;
  }
  return 0u;
}

static int is_host_list_family(const Machine *m, uint32_t fam_idx) {
  const FamilyInfo *fam;
  const CtorInfo *c0;
  const CtorInfo *c1;
  uint32_t k;
  if (family_bound(m, fam_idx) == 0u)
    return 0;
  fam = &m->families[fam_idx];
  if (fam->param_count != 0u || fam->index_count != 0u || fam->block_count != 1u || fam->ctor_count != 2u)
    return 0;
  c0 = &m->ctors[fam->first_ctor];
  c1 = &m->ctors[fam->first_ctor + 1u];
  if (c0->field_count != 0u || c0->interval_count != 0u || c1->interval_count != 0u || c1->field_count < 2u)
    return 0;
  for (k = 0; k + 1u < c1->field_count; k++)
    if (c1->fields[k].recursive || c1->fields[k].dependent)
      return 0;
  return c1->fields[c1->field_count - 1u].recursive != 0;
}

static int is_host_result_name(const char *name) {
  size_t i;
  if (name == NULL)
    return 0;
  for (i = 0; i < sizeof HOST_RESULTS / sizeof HOST_RESULTS[0]; i++) {
    if (strcmp(name, HOST_RESULTS[i]) == 0)
      return 1;
  }
  return 0;
}

/* The heap bound (S3/S13): kept and peak ALLOC words on the longest path. */
static uint64_t heap_add(uint64_t a, uint64_t b) {
  return a + b > IR_HEAP_WORDS_MAX ? IR_HEAP_WORDS_MAX + 1u : a + b;
}

static uint64_t heap_times(uint64_t count, uint64_t words) {
  return words != 0 && count > IR_HEAP_WORDS_MAX / words ? IR_HEAP_WORDS_MAX + 1u : count * words;
}

static int heap_seq(const IrBlock *b, uint64_t *kept, uint64_t *peak);

static int heap_stmt(const IrStmt *s, uint64_t *kept, uint64_t *peak) {
  uint64_t kx = 0;
  uint64_t px = 0;
  uint64_t ky = 0;
  uint64_t py = 0;
  uint64_t n = 0;
  size_t k;
  int ok = 1;
  *kept = 0;
  *peak = 0;
  switch (s->kind) {
    case IR_STMT_SET:
    case IR_STMT_STORE:
    case IR_STMT_PUT:
    case IR_STMT_RETURN:
    case IR_STMT_OVERFLOW:
      return 1;
    case IR_STMT_ALLOC:
      *kept = heap_add(0, s->field_count);
      *peak = *kept;
      return 1;
    case IR_STMT_CALL:
      *peak = heap_add(0, s->callee_heap);
      *kept = s->callee_flag != 0u ? 0u : *peak;
      return 1;
    case IR_STMT_IF:
      ok = heap_seq(&s->body, &kx, &px) && heap_seq(&s->otherwise, &ky, &py);
      *kept = kx > ky ? kx : ky;
      *peak = px > py ? px : py;
      return ok;
    case IR_STMT_SWITCH:
      for (k = 0; k < s->arm_count && ok; k++) {
        ok = heap_seq(&s->arms[k], &ky, &py);
        kx = ky > kx ? ky : kx;
        px = py > px ? py : px;
      }
      *kept = kx;
      *peak = px;
      return ok;
    case IR_STMT_REPEAT:
    case IR_STMT_WHILE:
      ok = heap_seq(&s->body, &kx, &px) && (px == 0 || s->expr->kind == IR_EXPR_CONST);
      n = s->expr->kind == IR_EXPR_CONST ? s->expr->value : 0;
      *kept = heap_times(n, kx);
      *peak = n == 0 ? 0 : heap_add(heap_times(n - 1u, kx), px);
      return ok;
  }
  return 0;
}

static int heap_seq(const IrBlock *b, uint64_t *kept, uint64_t *peak) {
  uint64_t k = 0;
  uint64_t p = 0;
  uint64_t at = 0;
  size_t i;
  int ok = 1;
  *kept = 0;
  *peak = 0;
  for (i = 0; i < b->count && ok; i++) {
    ok = heap_stmt(b->items[i], &k, &p);
    at = heap_add(*kept, p);
    *peak = at > *peak ? at : *peak;
    *kept = heap_add(*kept, k);
  }
  return ok;
}

static int heap_block(const IrBlock *b, uint64_t *out) {
  uint64_t kept = 0;
  return heap_seq(b, &kept, out);
}

/* ACC := Z, then ACC := STEP ACC, N times. In host-form (Q-S13-4 (a)), a
   runtime count whose body allocates is guarded by FOLD_NAT_HOST_MAX and
   lowered to a bounded WHILE (status 1 on overflow, no trap). */
static int fold_nat(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand n;
  Operand a;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(&in);
  IrBlock body_blk;
  uint64_t bk = 0;
  uint64_t bp = 0;
  *out = slot_get(l, acc);
  a = slot_get(l, acc);
  if (!lower(l, b, v->args[2], &n) || !lower_into(l, &in, v->args[1], acc) ||
      !apply_into(l, &body, v->args[0], &a, 1, acc))
    return 0;
  body_blk = block_of(&body);
  if (l->host && n.w->kind != IR_EXPR_CONST && heap_seq(&body_blk, &bk, &bp) && bp > 0u) {
    uint32_t left = local_new(l);
    const IrExpr *na = atom(l, &in, n.w);
    Buf over = buf_under(&in);
    Buf okb = buf_under(&in);
    if (na == NULL || !st_overflow(l, &over) ||
        !st_if(l, &in, ex_bin(l, IR_OP_LE, ex_const(l, FOLD_NAT_HOST_MAX + 1u), na), &over, &okb) ||
        !set(l, &in, left, na) ||
        !set(l, &body, left, ex_bin(l, IR_OP_SUB, ex_local(l, left), ex_const(l, 1u))) ||
        !st_while(l, &in, ex_const(l, FOLD_NAT_HOST_MAX), left, &body))
      return 0;
    return splice(l, b, &in);
  }
  return st_repeat(l, &in, n.w, &body) && splice(l, b, &in);
}

/* S13: paramorphic family elim switch. When WANT_REC is 0, lowers non-recursive
   arms (base case); when WANT_REC is 1, lowers recursive arms passing both the
   original recursive tail field AND ACC (ih) immediately after it. */
static int elim_switch(Low *l, Buf *b, const IrExpr *node, const Value *v, const uint32_t *rec, int want_rec,
                       Slot acc) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  const CtorInfo *c;
  Operand *args;
  Buf arm;
  uint32_t i;
  uint32_t k;
  uint32_t n;
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    arm = buf_under(b);
    if ((rec[i] != NO_REC) == (want_rec != 0)) {
      c = &l->m->ctors[fam->first_ctor + i];
      args = arena_alloc(l->m->arena, ((size_t)c->field_count + 2u) * sizeof *args);
      if (args == NULL)
        return oom(l);
      n = 0u;
      for (k = 0; k < c->field_count; k++) {
        if (!field_at(l, &arm, node, k, &args[n++]))
          return 0;
        if (k == rec[i])
          args[n++] = slot_get(l, acc);
      }
      if (!apply_into(l, &arm, v->args[1u + i], args, n, acc))
        return 0;
    }
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, node, 0), arms, fam->ctor_count);
}

/* S13: spine walk + paramorphic upward fold for OP_ELIM. In host-form, registered
   list families use bounded fuel (bound + 1) and IR_STMT_OVERFLOW on exceed. */
static int elim_walk(Low *l, Buf *b, const Value *v, Operand x, const uint32_t *rec, Slot acc) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  uint64_t bound = l->host ? family_bound(l->m, v->field - 1u) : 0u;
  uint64_t fuel = bound != 0u ? bound + 1u : SPINE_FUEL;
  const IrExpr *node;
  Walk w;
  Buf stop = buf_under(b);
  Buf go = buf_under(b);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  uint32_t left;
  if (!walk_fuel(l, b, x, rec, fam->ctor_count, fuel, &w))
    return 0;
  if (bound != 0u && (!st_overflow(l, &stop) || !st_if(l, b, ex_local(l, w.cont), &stop, &go)))
    return 0;
  if (!elim_switch(l, &in, ex_local(l, w.cur), v, rec, 0, acc) || !splice(l, b, &in) ||
      !chain_node(l, &body, &w, &node) || !elim_switch(l, &body, node, v, rec, 1, acc))
    return 0;
  if (bound == 0u)
    return chain_end(l, b, &w, &body);
  left = local_new(l);
  return set(l, b, left, ex_local(l, w.count)) &&
         set(l, &body, w.rev, field_op(l, ex_local(l, w.rev), 1).w) &&
         set(l, &body, left, ex_bin(l, IR_OP_SUB, ex_local(l, left), ex_const(l, 1u))) &&
         st_while(l, b, ex_const(l, fuel), left, &body);
}

/* S13: lowers stuck OP_ELIM on non-mutual, non-indexed, non-path families with
   <= 1 recursive field per ctor and non-Pi motive; probes whether IH is used so
   non-recursive elims emit a direct SWITCH with zero spine walk. */
static int family_elim(Low *l, Buf *b, const Value *v, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  uint32_t *rec = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *rec);
  const CtorInfo *c;
  const Value *var;
  const Value *type;
  Operand *args;
  Operand x;
  Slot res;
  Buf arm;
  uint32_t i;
  uint32_t k;
  uint32_t n;
  uint32_t ih;
  uint32_t slot;
  uint32_t hit = 0u;
  int ok;
  if (arms == NULL || rec == NULL)
    return oom(l);
  if (fam->block_count > 1u || fam->index_count != 0u || v->argc != fam->ctor_count + 2u)
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  for (i = 0; i < fam->ctor_count; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    rec[i] = NO_REC;
    if (c->interval_count != 0u)
      return refuse(l, "an elim, KMap, Fin or Glue operation");
    for (k = 0; k < c->field_count; k++) {
      if (c->fields[k].recursive && rec[i] != NO_REC)
        return diag_fail(l->m->diag, "REFUSE_RUNTIME_TREE", l->m->def,
                         "a recursive fold over a tree at run time (HOST-LIMIT)");
      if (c->fields[k].recursive)
        rec[i] = k;
    }
  }
  var = fresh(l, operand(ex_const(l, 0)));
  type = var == NULL ? NULL : apply_value(l->m, v->args[0], var);
  if (!got(l, type))
    return 0;
  if (type->kind == VAL_PI)
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  res = slot_new(l);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[v->argc - 1u], &x))
    return 0;
  for (i = 0; i < fam->ctor_count && hit == 0u; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    arm = buf_under(b);
    args = arena_alloc(l->m->arena, ((size_t)c->field_count + 2u) * sizeof *args);
    if (args == NULL)
      return oom(l);
    if (rec[i] != NO_REC && l->watch_count == LOW_WATCH_MAX)
      return refuse(l, "an elim, KMap, Fin or Glue operation");
    n = 0u;
    ih = NO_REC;
    for (k = 0; k < c->field_count; k++) {
      if (!field_at(l, &arm, x.w, k, &args[n++]))
        return 0;
      if (k == rec[i]) {
        ih = n;
        args[n++] = operand(ex_const(l, 0));
      }
    }
    slot = l->watch_count;
    if (ih != NO_REC) {
      l->watch[slot] = l->level_count + ih;
      l->watch_hit &= ~((uint32_t)1u << slot);
      l->watch_count++;
    }
    ok = apply_into(l, &arm, v->args[1u + i], args, n, res);
    if (ih != NO_REC) {
      l->watch_count--;
      hit = (l->watch_hit >> slot) & 1u;
    }
    if (!ok)
      return 0;
    arms[i] = block_of(&arm);
  }
  if (hit != 0u)
    return elim_walk(l, b, v, x, rec, res);
  return st_switch(l, b, ex_load(l, x.w, 0), arms, fam->ctor_count);
}

/* S13 adds runtime elim lowering for named families. */
static int lower_elim(Low *l, Buf *b, const Value *v, Operand *out) {
  if (v->field != 0u)
    return family_elim(l, b, v, out);
  return refuse(l, "an elim, KMap, Fin or Glue operation");
}

/* S13 (Q-S13-4 (a)): host-form tail-applied Pi-motive elim (pruneWalk).
   Uncurries ((elim (fun t => A1 -> ... -> Ak -> R) base step xs) a1 ... ak)
   into a bounded head-to-tail WHILE loop updating accumulator locals in place
   with zero closures. Falls back to closure() if not in tail form. */
static int family_elim_app(Low *l, Buf *b, const Value *v, Operand *out) {
  const Value *app_args[16];
  uint32_t app_argc = 0u;
  const Value *hd = v;
  const FamilyInfo *fam;
  uint64_t bound;
  uint32_t *rec;
  const CtorInfo *c;
  const Value *var;
  const Value *type;
  Operand x;
  uint32_t acc_loc[16];
  uint32_t cur;
  uint32_t cont;
  Slot res;
  Buf body;
  Buf stop;
  Buf go;
  IrBlock *arms;
  uint32_t i;
  uint32_t j;
  uint32_t k;
  if (!l->host)
    return closure(l);
  while (hd != NULL && hd->kind == VAL_APP && app_argc < 16u) {
    app_args[app_argc++] = hd->arg;
    hd = hd->dom;
  }
  if (hd == NULL || hd->kind != VAL_STUCK || hd->op != OP_ELIM || hd->field == 0u || app_argc == 0u)
    return closure(l);
  /* Reverse collected args into application order a0, a1, ..., a_{k-1}. */
  for (i = 0u; i < app_argc / 2u; i++) {
    const Value *tmp = app_args[i];
    app_args[i] = app_args[app_argc - 1u - i];
    app_args[app_argc - 1u - i] = tmp;
  }
  fam = &l->m->families[hd->field - 1u];
  bound = family_bound(l->m, hd->field - 1u);
  if (bound == 0u || fam->block_count > 1u || fam->index_count != 0u || hd->argc != fam->ctor_count + 2u)
    return closure(l);
  rec = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *rec);
  arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  if (rec == NULL || arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    rec[i] = NO_REC;
    if (c->interval_count != 0u)
      return closure(l);
    for (k = 0; k < c->field_count; k++) {
      if (c->fields[k].recursive && rec[i] != NO_REC)
        return closure(l);
      if (c->fields[k].recursive)
        rec[i] = k;
    }
  }
  var = fresh(l, operand(ex_const(l, 0)));
  type = var == NULL ? NULL : apply_value(l->m, hd->args[0], var);
  for (j = 0; j < app_argc && type != NULL; j++) {
    if (type->kind != VAL_PI)
      return closure(l);
    type = closure_apply(l->m, type, fresh(l, operand(ex_const(l, 0))));
  }
  if (!got(l, type) || type->kind == VAL_PI)
    return closure(l);
  if (!lower(l, b, hd->args[hd->argc - 1u], &x))
    return 0;
  for (j = 0; j < app_argc; j++) {
    Operand init;
    acc_loc[j] = local_new(l);
    if (!lower(l, b, app_args[j], &init) || !set(l, b, acc_loc[j], init.w))
      return 0;
  }
  cur = local_new(l);
  cont = local_new(l);
  res = slot_new(l);
  *out = slot_get(l, res);
  if (!set(l, b, cur, x.w) || !set(l, b, cont, ex_const(l, 1u)))
    return 0;
  body = buf_under(b);
  for (i = 0; i < fam->ctor_count; i++) {
    Buf arm = buf_under(&body);
    c = &l->m->ctors[fam->first_ctor + i];
    if (rec[i] == NO_REC) {
      Operand *bargs = arena_alloc(l->m->arena, ((size_t)c->field_count + app_argc + 1u) * sizeof *bargs);
      uint32_t n = 0u;
      if (bargs == NULL)
        return oom(l);
      for (k = 0; k < c->field_count; k++)
        if (!field_at(l, &arm, ex_local(l, cur), k, &bargs[n++]))
          return 0;
      for (j = 0; j < app_argc; j++)
        bargs[n++] = operand(ex_local(l, acc_loc[j]));
      if (!apply_into(l, &arm, hd->args[1u + i], bargs, n, res) || !set(l, &arm, cont, ex_const(l, 0u)))
        return 0;
    } else {
      Operand rest_op;
      const Value *step_val = hd->args[1u + i];
      uint32_t ih_level;
      const Value *ih_var;
      const Value *next_args[16];
      uint32_t next_argc = 0u;
      const Value *shd;
      uint32_t tmp_loc[16];
      uint32_t old_forbid;
      rest_op.w = NULL;
      for (k = 0; k < c->field_count && step_val != NULL; k++) {
        Operand fop;
        const Value *fv;
        if (!field_at(l, &arm, ex_local(l, cur), k, &fop))
          return 0;
        if (k == rec[i])
          rest_op = fop;
        fv = fresh(l, fop);
        step_val = fv == NULL ? NULL : apply_value(l->m, step_val, fv);
        if (k == rec[i] && step_val != NULL) {
          ih_level = l->level_count;
          ih_var = fresh(l, operand(ex_const(l, 0)));
          step_val = ih_var == NULL ? NULL : apply_value(l->m, step_val, ih_var);
        }
      }
      for (j = 0; j < app_argc && step_val != NULL; j++) {
        const Value *av = fresh(l, operand(ex_local(l, acc_loc[j])));
        step_val = av == NULL ? NULL : apply_value(l->m, step_val, av);
      }
      if (!got(l, step_val))
        return 0;
      shd = step_val;
      while (shd != NULL && shd->kind == VAL_APP && next_argc < 16u) {
        next_args[next_argc++] = shd->arg;
        shd = shd->dom;
      }
      if (shd == NULL || shd->kind != VAL_VAR || shd->nat != ih_level || next_argc != app_argc)
        return closure(l);
      for (j = 0u; j < next_argc / 2u; j++) {
        const Value *tmp = next_args[j];
        next_args[j] = next_args[next_argc - 1u - j];
        next_args[next_argc - 1u - j] = tmp;
      }
      old_forbid = l->forbid_level;
      l->forbid_level = ih_level;
      for (j = 0; j < app_argc; j++) {
        Operand nv;
        tmp_loc[j] = local_new(l);
        if (!lower(l, &arm, next_args[j], &nv) || !set(l, &arm, tmp_loc[j], nv.w)) {
          l->forbid_level = old_forbid;
          return 0;
        }
      }
      l->forbid_level = old_forbid;
      for (j = 0; j < app_argc; j++)
        if (!set(l, &arm, acc_loc[j], ex_local(l, tmp_loc[j])))
          return 0;
      if (!set(l, &arm, cur, rest_op.w))
        return 0;
    }
    arms[i] = block_of(&arm);
  }
  stop = buf_under(b);
  go = buf_under(b);
  return st_switch(l, &body, ex_load(l, ex_local(l, cur), 0), arms, fam->ctor_count) &&
         st_while(l, b, ex_const(l, bound + 1u), cont, &body) && st_overflow(l, &stop) &&
         st_if(l, b, ex_local(l, cont), &stop, &go);
}

/* S13 (Q-S13-6 (a)): lowers a sealed domain helper application OP_DEF_APP into
   a shared internal helper function + IR_STMT_CALL. */
static int helper_is_first_order(Machine *m, uint32_t def_idx, uint32_t arity, int *out_is_flag) {
  const Value *t = m->defs[def_idx].type;
  uint32_t i;
  for (i = 0; i < arity; i++) {
    if (t == NULL || t->kind != VAL_PI)
      return 0;
    if (t->dom == NULL || t->dom->kind == VAL_UNIV || t->dom->kind == VAL_PI)
      return 0;
    t = closure_apply(m, t, val_var(m, i));
  }
  if (t == NULL)
    return 0;
  *out_is_flag = val_is(t, OP_NAT) || val_is(t, OP_FLAG);
  return 1;
}

static int helper_call(Low *l, Buf *b, const Value *v, Operand *out) {
  uint32_t def_idx = v->inst;
  uint32_t argc = v->argc;
  int is_flag = 0;
  Operand *op_args;
  uint32_t i;
  uint32_t h;
  if (!l->host || l->htab == NULL || !helper_is_first_order(l->m, def_idx, argc, &is_flag)) {
    const Value *unfolded = seal_unfold(l->m, v);
    return got(l, unfolded) && lower(l, b, unfolded, out);
  }
  op_args = arena_alloc(l->m->arena, ((size_t)argc + 1u) * sizeof *op_args);
  if (op_args == NULL)
    return oom(l);
  for (i = 0; i < argc; i++) {
    if (!lower(l, b, v->args[i], &op_args[i]))
      return 0;
  }
  for (h = 0; h < l->htab->count; h++) {
    if (l->htab->items[h].def_idx == def_idx)
      return st_call(l, b, h, l->htab->items[h].fn.heap_words, l->htab->items[h].is_flag, op_args, argc, out);
  }
  if (l->htab->count >= HELPERS_MAX) {
    const Value *unfolded = seal_unfold(l->m, v);
    return got(l, unfolded) && lower(l, b, unfolded, out);
  }
  {
    Low hl;
    Buf hbody = buf_under(NULL);
    IrScalar *hparams = arena_alloc(l->m->arena, ((size_t)argc + 1u) * sizeof *hparams);
    const Value **hvars = arena_alloc(l->m->arena, ((size_t)argc + 1u) * sizeof *hvars);
    const Value *app_val;
    const Value *unfolded;
    Operand hr;
    uint64_t hwords = 0u;
    IrFunc *hfn;
    if (hparams == NULL || hvars == NULL)
      return oom(l);
    memset(&hl, 0, sizeof hl);
    hl.m = l->m;
    hl.local_count = argc;
    hl.host = 1;
    hl.htab = l->htab;
    hl.forbid_level = UINT32_MAX;
    for (i = 0; i < argc; i++) {
      hparams[i] = IR_SCALAR_NAT;
      hvars[i] = fresh(&hl, operand(ex_local(&hl, i)));
      if (hvars[i] == NULL)
        return 0;
    }
    app_val = val_op(l->m, VAL_STUCK, OP_DEF_APP, def_idx, 0, hvars, argc);
    unfolded = app_val == NULL ? NULL : seal_unfold(l->m, app_val);
    if (!got(&hl, unfolded) || !lower(&hl, &hbody, unfolded, &hr) ||
        !emit(&hl, &hbody, stmt_expr(&hl, IR_STMT_RETURN, hr.w)))
      return 0;
    h = l->htab->count++;
    l->htab->items[h].def_idx = def_idx;
    l->htab->items[h].is_flag = is_flag;
    hfn = &l->htab->items[h].fn;
    memset(hfn, 0, sizeof *hfn);
    hfn->name = l->m->defs[def_idx].name;
    hfn->params = hparams;
    hfn->param_count = argc;
    hfn->result = IR_SCALAR_NAT;
    hfn->local_count = hl.local_count;
    hfn->body = block_of(&hbody);
    if (!heap_block(&hfn->body, &hwords) || hwords > IR_HEAP_WORDS_MAX)
      return diag_fail(l->m->diag, "REFUSE_LOWER", l->m->def, "heap use has no static bound");
    hfn->heap_words = hwords;
    return st_call(l, b, h, hwords, is_flag, op_args, argc, out);
  }
}

/* An eliminator on a variable. */
static int lower_stuck(Low *l, Buf *b, const Value *v, Operand *out) {
  switch (v->op) {
  case OP_NAT:
  case OP_FLAG:
  case OP_UNIT:
  case OP_PROD:
  case OP_SUM:
  case OP_OPTION:
  case OP_LIST:
  case OP_FAMILY:
  case OP_UNIT_VAL:
  case OP_FLAG_YES:
  case OP_FLAG_NO:
  case OP_PAIR:
  case OP_INL:
  case OP_INR:
  case OP_NONE:
  case OP_SOME:
  case OP_NIL:
  case OP_CONS:
  case OP_PACK:
  case OP_CTOR:
  case OP_PURE:
  case OP_INTERVAL:
  case OP_SYSTEM:
    return internal(l, "a stuck canonical value");
  case OP_TRANSP:
  case OP_HCOMP:
    return internal(l, "a stuck cubical operation");
  case OP_FIRST:
  case OP_WITNESS:
    return field_of(l, b, v->args[0], 0, out);
  case OP_SECOND:
  case OP_PAYLOAD:
    return field_of(l, b, v->args[0], 1, out);
  case OP_PROJ:
    return field_of(l, b, v->args[0], v->field, out);
  case OP_EITHER:
    return two_cases(l, b, v, 1, out);
  case OP_OPTION_ELIM:
    return two_cases(l, b, v, 0, out);
  case OP_MAP:
    return v->inst == CARRIER_LIST ? list_map(l, b, v, out) : carrier_map(l, b, v, out);
  case OP_BIND:
    return v->inst == CARRIER_LIST ? list_bind(l, b, v, out) : carrier_bind(l, b, v, out);
  case OP_FILTER:
    return v->inst == CARRIER_OPTION ? carrier_filter(l, b, v, out) : not_option(l, b, v, out);
  case OP_FOLD_NAT:
    return fold_nat(l, b, v, out);
  case OP_FOLD_LIST:
    return fold_list(l, b, v, out);
  case OP_UNFOLD:
    return unfold(l, b, v, out);
  case OP_FOLD_FAMILY:
    return family_fold(l, b, v, out);
  case OP_NAT_SUB:
    return nat_bin(l, b, v, IR_OP_SUB, out);
  case OP_NAT_EQ:
    return nat_bin(l, b, v, IR_OP_EQ, out);
  case OP_NAT_LE:
    return nat_bin(l, b, v, IR_OP_LE, out);
  case OP_FLAG_IF:
    return flag_if(l, b, v, out);
  case OP_NAT_ADD:
    return nat_add(l, b, v, out);
  case OP_NAT_DIV:
    return nat_bin(l, b, v, IR_OP_DIV, out);
  case OP_NAT_MOD:
    return nat_bin(l, b, v, IR_OP_MOD, out);
  case OP_NONZERO_OF:
    return nonzero_of(l, b, v, out);
  case OP_NONZERO_VALUE:
    return lower(l, b, v->args[0], out);
  case OP_WIDE_MUL:
    return wide_mul(l, b, v, out);
  case OP_WIDE_OF:
    return wide_of(l, b, v, out);
  case OP_WIDE_ADD:
    return wide_add(l, b, v, out);
  case OP_WIDE_EQ:
    return wide_test(l, b, v, 0, out);
  case OP_WIDE_LE:
    return wide_test(l, b, v, 1, out);
  case OP_WIDE_NARROW:
    return wide_narrow(l, b, v, out);
  case OP_NONZERO:
  case OP_WIDE:
    return internal(l, "a stuck canonical value");
  case OP_FM_LEN:
    return refuse(l, "len (the op count of a FreeMon trace at run time)");
  case OP_ELIM:
    return lower_elim(l, b, v, out);
  case OP_KMAP:
  case OP_KMAP_OF:
  case OP_KMAP_GET:
  case OP_KMAP_SET:
  case OP_FIN:
  case OP_FIN_ADD:
  case OP_FIN_NEG:
  case OP_FIN_CASE:
  case OP_GLUE:
  case OP_GLUE_ELEM:
  case OP_UNGLUE:
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  case OP_NAT_LE_REFL:
  case OP_NAT_LE_ZERO:
  case OP_NAT_LE_TRANS:
  case OP_NAT_LE_TOTAL:
  case OP_NAT_ADD_LCOMM:
  case OP_NAT_ADD_SUB_MAX:
  case OP_NAT_SUB_GALOIS:
  case OP_NAT_DIV_TWO:
  case OP_NAT_EQ_LE:
  case OP_NAT_EQ_PATH:
    return refuse(l, "a law base rule");
  case OP_DEF_APP:
    return helper_call(l, b, v, out);
  }
  return internal(l, "an unknown operation");
}

static int lower_value(Low *l, Buf *b, const Value *v, Operand *out) {
  uint32_t k;
  switch (v->kind) {
  case VAL_NAT:
    return give(l, out, v->nat);
  case VAL_UNIV:
  case VAL_PI:
  case VAL_SIGMA:
  case VAL_PLAM:
  case VAL_PATHP:
  case VAL_IVAL:
    return give(l, out, 0);
  case VAL_PAPP:
    return internal(l, "a stuck cubical operation");
  case VAL_LAM:
    return closure(l);
  case VAL_APP:
    return family_elim_app(l, b, v, out);
  case VAL_VAR:
    if (v->nat == l->forbid_level)
      return closure(l);
    if (v->nat >= l->level_count)
      return internal(l, "a variable without an operand");
    for (k = 0; k < l->watch_count; k++) {
      if (l->watch[k] == v->nat)
        l->watch_hit |= (uint32_t)1u << k;
    }
    *out = l->levels[v->nat];
    return 1;
  case VAL_OP:
    return lower_canon(l, b, v, out);
  case VAL_STUCK:
    return lower_stuck(l, b, v, out);
  }
  return internal(l, "an unknown value");
}

static int lower(Low *l, Buf *b, const Value *v, Operand *out) {
  int ok;
  if (v == NULL)
    return got(l, v);
  if (memo_kind(v) && memo_find(b, v, out))
    return 1;
  if (l->m->depth >= EVAL_DEPTH_LIMIT)
    return diag_fail(l->m->diag, "EVAL_DEPTH", l->m->def, "the lowering nests deeper than %u levels", EVAL_DEPTH_LIMIT);
  l->m->depth++;
  ok = lower_value(l, b, v, out);
  l->m->depth--;
  return ok && (!memo_kind(v) || memo_put(l, b, v, *out));
}

/* --- S13 Host-Form Linear-Memory Wire Layout (Q-S13-2 (a), Q-S13-3 (a)) --- */

static const Value *field_type_val(Machine *m, const FieldInfo *f) {
  if (f->dependent || f->recursive || f->path)
    return NULL;
  return eval_core(m, NULL, f->type);
}

static int host_inline_words(Machine *m, const Value *t, unsigned depth, uint32_t *out_w);

static int host_elem_words(Machine *m, uint32_t fam_idx, unsigned depth, uint32_t *out_w) {
  const FamilyInfo *fam = &m->families[fam_idx];
  const CtorInfo *c1 = &m->ctors[fam->first_ctor + 1u];
  uint32_t total = 0u;
  uint32_t k;
  for (k = 0; k + 1u < c1->field_count; k++) {
    const Value *ft = field_type_val(m, &c1->fields[k]);
    uint32_t fw = 0u;
    if (ft == NULL || !host_inline_words(m, ft, depth + 1u, &fw))
      return 0;
    total += fw;
  }
  *out_w = total;
  return 1;
}

/* Inline word width of type T inside a wire buffer (including nested lists). */
static int host_inline_words(Machine *m, const Value *t, unsigned depth, uint32_t *out_w) {
  if (t == NULL || depth > HOST_NEST_MAX)
    return 0;
  if (val_is(t, OP_NAT) || val_is(t, OP_FLAG)) {
    *out_w = 1u;
    return 1;
  }
  if (val_is(t, OP_UNIT)) {
    *out_w = 0u;
    return 1;
  }
  if (val_is(t, OP_WIDE)) {
    *out_w = 2u;
    return 1;
  }
  if (val_is(t, OP_PROD) && t->argc == 2u) {
    uint32_t a = 0u;
    uint32_t b = 0u;
    if (!host_inline_words(m, t->args[0], depth + 1u, &a) || !host_inline_words(m, t->args[1], depth + 1u, &b))
      return 0;
    *out_w = a + b;
    return 1;
  }
  if (val_is(t, OP_OPTION) && t->argc == 1u) {
    uint32_t a = 0u;
    if (!host_inline_words(m, t->args[0], depth + 1u, &a))
      return 0;
    *out_w = 1u + a;
    return 1;
  }
  if (val_is(t, OP_SUM) && t->argc == 2u) {
    uint32_t a = 0u;
    uint32_t b = 0u;
    if (!host_inline_words(m, t->args[0], depth + 1u, &a) || !host_inline_words(m, t->args[1], depth + 1u, &b))
      return 0;
    *out_w = 1u + (a > b ? a : b);
    return 1;
  }
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &m->families[fam_idx];
    uint32_t c;
    uint32_t max_arm = 0u;
    if (is_host_list_family(m, fam_idx)) {
      uint64_t bound = family_bound(m, fam_idx);
      uint32_t ew = 0u;
      if (!host_elem_words(m, fam_idx, depth + 1u, &ew))
        return 0;
      *out_w = (uint32_t)(1u + bound * ew);
      return 1;
    }
    if (fam->param_count != 0u || fam->index_count != 0u || fam->block_count != 1u || fam->ctor_count == 0u)
      return 0;
    for (c = 0; c < fam->ctor_count; c++) {
      const CtorInfo *ci = &m->ctors[fam->first_ctor + c];
      uint32_t arm = 0u;
      uint32_t k;
      if (ci->interval_count != 0u)
        return 0;
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(m, &ci->fields[k]);
        uint32_t fw = 0u;
        if (ft == NULL || !host_inline_words(m, ft, depth + 1u, &fw))
          return 0;
        arm += fw;
      }
      if (arm > max_arm)
        max_arm = arm;
    }
    *out_w = (fam->ctor_count > 1u ? 1u : 0u) + max_arm;
    return 1;
  }
  return 0;
}

/* 1 when T contains any LIST_BOUNDS family anywhere inside. */
static int type_has_list(Machine *m, const Value *t, unsigned depth) {
  if (t == NULL || depth > HOST_NEST_MAX)
    return 0;
  if (val_is(t, OP_PROD) && t->argc == 2u)
    return type_has_list(m, t->args[0], depth + 1u) || type_has_list(m, t->args[1], depth + 1u);
  if (val_is(t, OP_OPTION) && t->argc == 1u)
    return type_has_list(m, t->args[0], depth + 1u);
  if (val_is(t, OP_SUM) && t->argc == 2u)
    return type_has_list(m, t->args[0], depth + 1u) || type_has_list(m, t->args[1], depth + 1u);
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &m->families[fam_idx];
    uint32_t c;
    if (is_host_list_family(m, fam_idx))
      return 1;
    for (c = 0; c < fam->ctor_count; c++) {
      const CtorInfo *ci = &m->ctors[fam->first_ctor + c];
      uint32_t k;
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(m, &ci->fields[k]);
        if (ft != NULL && type_has_list(m, ft, depth + 1u))
          return 1;
      }
    }
  }
  return 0;
}

/* Plans flat out_words (bytes 0..255) and out_lists (after input lists) for
   result type T. Supports 1-ctor records, Prod, direct lists, flat sums/scalars,
   and multi-ctor sums with <= 1 matching list family per arm (e.g. PeerAction). */
static int host_plan_out(Machine *m, const Value *t, uint32_t *flat_words, IrHostList *out_lists,
                         size_t *out_list_count, uint64_t *cursor, unsigned depth) {
  if (t == NULL || depth > HOST_NEST_MAX)
    return 0;
  if (!type_has_list(m, t, 0u)) {
    uint32_t w = 0u;
    if (!host_inline_words(m, t, 0u, &w) || *flat_words + w > IR_OUT_WORDS_MAX)
      return 0;
    *flat_words += w;
    return 1;
  }
  if (val_is(t, OP_PROD) && t->argc == 2u) {
    return host_plan_out(m, t->args[0], flat_words, out_lists, out_list_count, cursor, depth + 1u) &&
           host_plan_out(m, t->args[1], flat_words, out_lists, out_list_count, cursor, depth + 1u);
  }
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &m->families[fam_idx];
    if (is_host_list_family(m, fam_idx)) {
      uint64_t bound = family_bound(m, fam_idx);
      uint32_t ew = 0u;
      if (*out_list_count >= HOST_OUT_LISTS_MAX || !host_elem_words(m, fam_idx, 0u, &ew))
        return 0;
      out_lists[*out_list_count].family = fam->name;
      out_lists[*out_list_count].offset = *cursor;
      out_lists[*out_list_count].bound = bound;
      out_lists[*out_list_count].elem_words = ew;
      (*out_list_count)++;
      *cursor += 8u * (1u + bound * (uint64_t)ew);
      return 1;
    }
    if (fam->param_count != 0u || fam->index_count != 0u || fam->block_count != 1u || fam->ctor_count == 0u)
      return 0;
    if (fam->ctor_count == 1u) {
      const CtorInfo *ci = &m->ctors[fam->first_ctor];
      uint32_t k;
      if (ci->interval_count != 0u)
        return 0;
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(m, &ci->fields[k]);
        if (ft == NULL || !host_plan_out(m, ft, flat_words, out_lists, out_list_count, cursor, depth + 1u))
          return 0;
      }
      return 1;
    }
    /* Multi-ctor family with at most 1 list field per arm (all same list family). */
    {
      uint32_t list_fam = UINT32_MAX;
      uint32_t max_flat = 0u;
      uint32_t c;
      for (c = 0; c < fam->ctor_count; c++) {
        const CtorInfo *ci = &m->ctors[fam->first_ctor + c];
        uint32_t arm_flat = 0u;
        uint32_t arm_lists = 0u;
        uint32_t k;
        if (ci->interval_count != 0u)
          return 0;
        for (k = 0; k < ci->field_count; k++) {
          const Value *ft = field_type_val(m, &ci->fields[k]);
          if (ft == NULL)
            return 0;
          if (val_is(ft, OP_FAMILY) && is_host_list_family(m, ft->inst)) {
            arm_lists++;
            if (arm_lists > 1u || (list_fam != UINT32_MAX && list_fam != ft->inst))
              return 0;
            list_fam = ft->inst;
          } else if (!type_has_list(m, ft, 0u)) {
            uint32_t fw = 0u;
            if (!host_inline_words(m, ft, 0u, &fw))
              return 0;
            arm_flat += fw;
          } else {
            return 0;
          }
        }
        if (arm_flat > max_flat)
          max_flat = arm_flat;
      }
      if (list_fam == UINT32_MAX || *flat_words + 1u + max_flat > IR_OUT_WORDS_MAX ||
          *out_list_count >= HOST_OUT_LISTS_MAX)
        return 0;
      *flat_words += 1u + max_flat;
      {
        uint64_t bound = family_bound(m, list_fam);
        uint32_t ew = 0u;
        if (!host_elem_words(m, list_fam, 0u, &ew))
          return 0;
        out_lists[*out_list_count].family = m->families[list_fam].name;
        out_lists[*out_list_count].offset = *cursor;
        out_lists[*out_list_count].bound = bound;
        out_lists[*out_list_count].elem_words = ew;
        (*out_list_count)++;
        *cursor += 8u * (1u + bound * (uint64_t)ew);
        return 1;
      }
    }
  }
  return 0;
}

static int host_store_word(Low *l, Buf *b, const IrExpr *base_addr, uint32_t word_off, const IrExpr *val) {
  return base_addr == NULL ? st_store(l, b, word_off, val) : st_put(l, b, base_addr, word_off, val);
}

static int host_write_mem(Low *l, Buf *b, const Value *t, Operand val_op, const IrExpr *base_addr, uint32_t word_off,
                          unsigned depth);

/* Writes a bounded list value VAL_OP of family FAM_IDX into linear memory at
   byte address LIST_ADDR (count at word 0, elements at words 1..). */
static int host_write_list_at(Low *l, Buf *b, uint32_t fam_idx, Operand val_op, const IrExpr *list_addr,
                              unsigned depth) {
  const FamilyInfo *fam = &l->m->families[fam_idx];
  const CtorInfo *c1 = &l->m->ctors[fam->first_ctor + 1u];
  uint64_t bound = family_bound(l->m, fam_idx);
  uint32_t ew = 0u;
  const IrExpr *la = atom(l, b, list_addr);
  uint32_t cur = local_new(l);
  uint32_t ptr = local_new(l);
  uint32_t cnt = local_new(l);
  uint32_t cont = local_new(l);
  Buf body = buf_under(b);
  Buf a0 = buf_under(&body);
  Buf a1 = buf_under(&body);
  IrBlock *arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
  Buf stop = buf_under(b);
  Buf go = buf_under(b);
  uint32_t off = 0u;
  uint32_t k;
  if (la == NULL || arms == NULL || !host_elem_words(l->m, fam_idx, depth, &ew))
    return arms == NULL ? oom(l) : 0;
  if (!set(l, b, cur, val_op.w) || !set(l, b, ptr, ex_bin(l, IR_OP_ADD, la, ex_const(l, 8u))) ||
      !set(l, b, cnt, ex_const(l, 0u)) || !set(l, b, cont, ex_const(l, 1u)))
    return 0;
  if (!set(l, &a0, cont, ex_const(l, 0u)))
    return 0;
  for (k = 0; k + 1u < c1->field_count; k++) {
    const Value *ft = field_type_val(l->m, &c1->fields[k]);
    Operand fop;
    uint32_t fw = 0u;
    if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) ||
        !field_at(l, &a1, ex_local(l, cur), k, &fop) ||
        !host_write_mem(l, &a1, ft, fop, ex_local(l, ptr), off, depth + 1u))
      return 0;
    off += fw;
  }
  if (!set(l, &a1, cur, field_op(l, ex_local(l, cur), c1->field_count - 1u).w) ||
      !set(l, &a1, ptr, ex_bin(l, IR_OP_ADD, ex_local(l, ptr), ex_const(l, 8u * (uint64_t)ew))) ||
      !set(l, &a1, cnt, ex_bin(l, IR_OP_ADD, ex_local(l, cnt), ex_const(l, 1u))))
    return 0;
  arms[0] = block_of(&a0);
  arms[1] = block_of(&a1);
  return st_switch(l, &body, ex_load(l, ex_local(l, cur), 0), arms, 2u) &&
         st_while(l, b, ex_const(l, bound), cont, &body) && st_overflow(l, &stop) &&
         st_if(l, b, ex_load(l, ex_local(l, cur), 0), &stop, &go) && st_put(l, b, la, 0u, ex_local(l, cnt));
}

/* Serializes inline value VAL_OP of type T to BASE_ADDR (or flat header when
   BASE_ADDR == NULL) starting at WORD_OFF. */
static int host_write_mem(Low *l, Buf *b, const Value *t, Operand val_op, const IrExpr *base_addr, uint32_t word_off,
                          unsigned depth) {
  const IrExpr *ba = base_addr == NULL ? NULL : atom(l, b, base_addr);
  const IrExpr *va = atom(l, b, val_op.w);
  uint32_t total = 0u;
  if (va == NULL || (base_addr != NULL && ba == NULL) || depth > HOST_NEST_MAX)
    return 0;
  if (val_is(t, OP_NAT) || val_is(t, OP_FLAG))
    return host_store_word(l, b, ba, word_off, va);
  if (val_is(t, OP_UNIT))
    return 1;
  if (val_is(t, OP_WIDE)) {
    return host_store_word(l, b, ba, word_off, field_op(l, va, 0).w) &&
           host_store_word(l, b, ba, word_off + 1u, field_op(l, va, 1).w);
  }
  if (val_is(t, OP_PROD) && t->argc == 2u) {
    uint32_t aw = 0u;
    Operand f0;
    Operand f1;
    if (!host_inline_words(l->m, t->args[0], depth + 1u, &aw))
      return 0;
    return field_at(l, b, va, 0, &f0) && host_write_mem(l, b, t->args[0], f0, ba, word_off, depth + 1u) &&
           field_at(l, b, va, 1, &f1) && host_write_mem(l, b, t->args[1], f1, ba, word_off + aw, depth + 1u);
  }
  if (val_is(t, OP_OPTION) && t->argc == 1u) {
    uint32_t pw = 0u;
    const IrExpr *tag = atom(l, b, ex_load(l, va, 0));
    Buf a0 = buf_under(b);
    Buf a1 = buf_under(b);
    Operand p;
    uint32_t z;
    if (tag == NULL || !host_inline_words(l->m, t->args[0], depth + 1u, &pw) ||
        !host_store_word(l, b, ba, word_off, tag))
      return 0;
    for (z = 0; z < pw; z++)
      if (!host_store_word(l, &a0, ba, word_off + 1u + z, ex_const(l, 0u)))
        return 0;
    if (!field_at(l, &a1, va, 0, &p) || !host_write_mem(l, &a1, t->args[0], p, ba, word_off + 1u, depth + 1u))
      return 0;
    return two_arms(l, b, operand(va), &a0, &a1);
  }
  if (val_is(t, OP_SUM) && t->argc == 2u) {
    uint32_t aw = 0u;
    uint32_t bw = 0u;
    uint32_t mw;
    const IrExpr *tag = atom(l, b, ex_load(l, va, 0));
    Buf a0 = buf_under(b);
    Buf a1 = buf_under(b);
    Operand p;
    uint32_t z;
    if (tag == NULL || !host_inline_words(l->m, t->args[0], depth + 1u, &aw) ||
        !host_inline_words(l->m, t->args[1], depth + 1u, &bw) || !host_store_word(l, b, ba, word_off, tag))
      return 0;
    mw = aw > bw ? aw : bw;
    if (!field_at(l, &a0, va, 0, &p) || !host_write_mem(l, &a0, t->args[0], p, ba, word_off + 1u, depth + 1u))
      return 0;
    for (z = aw; z < mw; z++)
      if (!host_store_word(l, &a0, ba, word_off + 1u + z, ex_const(l, 0u)))
        return 0;
    if (!field_at(l, &a1, va, 0, &p) || !host_write_mem(l, &a1, t->args[1], p, ba, word_off + 1u, depth + 1u))
      return 0;
    for (z = bw; z < mw; z++)
      if (!host_store_word(l, &a1, ba, word_off + 1u + z, ex_const(l, 0u)))
        return 0;
    return two_arms(l, b, operand(va), &a0, &a1);
  }
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &l->m->families[fam_idx];
    if (is_host_list_family(l->m, fam_idx)) {
      const IrExpr *addr = ba == NULL ? ex_const(l, 8u * (uint64_t)word_off)
                                      : ex_bin(l, IR_OP_ADD, ba, ex_const(l, 8u * (uint64_t)word_off));
      return host_write_list_at(l, b, fam_idx, operand(va), addr, depth + 1u);
    }
    if (!host_inline_words(l->m, t, depth, &total))
      return 0;
    if (fam->ctor_count == 1u) {
      const CtorInfo *ci = &l->m->ctors[fam->first_ctor];
      uint32_t off = word_off;
      uint32_t k;
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(l->m, &ci->fields[k]);
        Operand fop;
        uint32_t fw = 0u;
        if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) || !field_at(l, b, va, k, &fop) ||
            !host_write_mem(l, b, ft, fop, ba, off, depth + 1u))
          return 0;
        off += fw;
      }
      return 1;
    }
    {
      const IrExpr *tag = atom(l, b, ex_load(l, va, 0));
      IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
      uint32_t c;
      if (tag == NULL || arms == NULL || !host_store_word(l, b, ba, word_off, tag))
        return arms == NULL ? oom(l) : 0;
      for (c = 0; c < fam->ctor_count; c++) {
        const CtorInfo *ci = &l->m->ctors[fam->first_ctor + c];
        Buf arm = buf_under(b);
        uint32_t off = word_off + 1u;
        uint32_t k;
        for (k = 0; k < ci->field_count; k++) {
          const Value *ft = field_type_val(l->m, &ci->fields[k]);
          Operand fop;
          uint32_t fw = 0u;
          if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) || !field_at(l, &arm, va, k, &fop) ||
              !host_write_mem(l, &arm, ft, fop, ba, off, depth + 1u))
            return 0;
          off += fw;
        }
        while (off < word_off + total) {
          if (!host_store_word(l, &arm, ba, off++, ex_const(l, 0u)))
            return 0;
        }
        arms[c] = block_of(&arm);
      }
      return st_switch(l, b, tag, arms, fam->ctor_count);
    }
  }
  return 0;
}

/* Top-level host-form result writer: flat parts go to out_words header (0..255),
   bounded lists go to out_lists[j].offset. */
static int host_write_top(Low *l, Buf *b, const Value *t, Operand val_op, uint32_t *flat_cur,
                          const IrHostList *out_lists, size_t *list_cur, unsigned depth) {
  const IrExpr *va = atom(l, b, val_op.w);
  if (va == NULL || depth > HOST_NEST_MAX)
    return 0;
  if (!type_has_list(l->m, t, 0u)) {
    uint32_t w = 0u;
    if (!host_inline_words(l->m, t, 0u, &w) || !host_write_mem(l, b, t, operand(va), NULL, *flat_cur, 0u))
      return 0;
    *flat_cur += w;
    return 1;
  }
  if (val_is(t, OP_PROD) && t->argc == 2u) {
    Operand f0;
    Operand f1;
    return field_at(l, b, va, 0, &f0) &&
           host_write_top(l, b, t->args[0], f0, flat_cur, out_lists, list_cur, depth + 1u) &&
           field_at(l, b, va, 1, &f1) &&
           host_write_top(l, b, t->args[1], f1, flat_cur, out_lists, list_cur, depth + 1u);
  }
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &l->m->families[fam_idx];
    if (is_host_list_family(l->m, fam_idx)) {
      uint64_t off = out_lists[(*list_cur)++].offset;
      return host_write_list_at(l, b, fam_idx, operand(va), ex_const(l, off), 0u);
    }
    if (fam->ctor_count == 1u) {
      const CtorInfo *ci = &l->m->ctors[fam->first_ctor];
      uint32_t k;
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(l->m, &ci->fields[k]);
        Operand fop;
        if (ft == NULL || !field_at(l, b, va, k, &fop) ||
            !host_write_top(l, b, ft, fop, flat_cur, out_lists, list_cur, depth + 1u))
          return 0;
      }
      return 1;
    }
    /* Multi-ctor sum with <= 1 list field per arm (e.g. PeerAction). */
    {
      uint32_t max_flat = 0u;
      uint32_t c;
      uint64_t list_off = out_lists[(*list_cur)++].offset;
      const IrExpr *tag = atom(l, b, ex_load(l, va, 0));
      IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
      if (tag == NULL || arms == NULL || !st_store(l, b, *flat_cur, tag))
        return arms == NULL ? oom(l) : 0;
      for (c = 0; c < fam->ctor_count; c++) {
        const CtorInfo *ci = &l->m->ctors[fam->first_ctor + c];
        uint32_t af = 0u;
        uint32_t k;
        for (k = 0; k < ci->field_count; k++) {
          const Value *ft = field_type_val(l->m, &ci->fields[k]);
          if (ft != NULL && !(val_is(ft, OP_FAMILY) && is_host_list_family(l->m, ft->inst))) {
            uint32_t fw = 0u;
            if (!host_inline_words(l->m, ft, 0u, &fw))
              return 0;
            af += fw;
          }
        }
        if (af > max_flat)
          max_flat = af;
      }
      for (c = 0; c < fam->ctor_count; c++) {
        const CtorInfo *ci = &l->m->ctors[fam->first_ctor + c];
        Buf arm = buf_under(b);
        uint32_t foff = *flat_cur + 1u;
        int wrote_list = 0;
        uint32_t k;
        for (k = 0; k < ci->field_count; k++) {
          const Value *ft = field_type_val(l->m, &ci->fields[k]);
          Operand fop;
          if (ft == NULL || !field_at(l, &arm, va, k, &fop))
            return 0;
          if (val_is(ft, OP_FAMILY) && is_host_list_family(l->m, ft->inst)) {
            if (!host_write_list_at(l, &arm, ft->inst, fop, ex_const(l, list_off), 0u))
              return 0;
            wrote_list = 1;
          } else {
            uint32_t fw = 0u;
            if (!host_inline_words(l->m, ft, 0u, &fw) ||
                !host_write_mem(l, &arm, ft, fop, NULL, foff, 0u))
              return 0;
            foff += fw;
          }
        }
        while (foff < *flat_cur + 1u + max_flat) {
          if (!st_store(l, &arm, foff++, ex_const(l, 0u)))
            return 0;
        }
        if (!wrote_list && !st_put(l, &arm, ex_const(l, list_off), 0u, ex_const(l, 0u)))
          return 0;
        arms[c] = block_of(&arm);
      }
      *flat_cur += 1u + max_flat;
      return st_switch(l, b, tag, arms, fam->ctor_count);
    }
  }
  return 0;
}

/* Deserializes inline value of type T from linear memory at BASE_ADDR + 8*WORD_OFF.
   Bounded lists are built back-to-front so element order is preserved in one pass. */
static int host_read_val(Low *l, Buf *b, const Value *t, const IrExpr *base_addr, uint32_t word_off, unsigned depth,
                         Operand *out) {
  const IrExpr *ba = atom(l, b, base_addr);
  if (ba == NULL || depth > HOST_NEST_MAX)
    return 0;
  if (val_is(t, OP_NAT)) {
    const IrExpr *v = atom(l, b, ex_load(l, ba, word_off));
    *out = operand(v);
    return v != NULL;
  }
  if (val_is(t, OP_FLAG)) {
    const IrExpr *v = atom(l, b, ex_bin(l, IR_OP_LE, ex_const(l, 1u), ex_load(l, ba, word_off)));
    *out = operand(v);
    return v != NULL;
  }
  if (val_is(t, OP_UNIT))
    return give(l, out, 0u);
  if (val_is(t, OP_WIDE)) {
    Operand ops[2];
    ops[0] = operand(atom(l, b, ex_load(l, ba, word_off)));
    ops[1] = operand(atom(l, b, ex_load(l, ba, word_off + 1u)));
    return ops[0].w != NULL && ops[1].w != NULL && block_ops(l, b, 0u, ops, 2u, out);
  }
  if (val_is(t, OP_PROD) && t->argc == 2u) {
    uint32_t aw = 0u;
    Operand ops[2];
    if (!host_inline_words(l->m, t->args[0], depth + 1u, &aw))
      return 0;
    return host_read_val(l, b, t->args[0], ba, word_off, depth + 1u, &ops[0]) &&
           host_read_val(l, b, t->args[1], ba, word_off + aw, depth + 1u, &ops[1]) &&
           block_ops(l, b, 0u, ops, 2u, out);
  }
  if (val_is(t, OP_OPTION) && t->argc == 1u) {
    const IrExpr *tag = atom(l, b, ex_load(l, ba, word_off));
    Buf over = buf_under(b);
    Buf okb = buf_under(b);
    Buf a0 = buf_under(b);
    Buf a1 = buf_under(b);
    IrBlock *arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
    Slot res = slot_new(l);
    Operand v0;
    Operand p;
    Operand v1;
    if (tag == NULL || arms == NULL)
      return arms == NULL ? oom(l) : 0;
    *out = slot_get(l, res);
    if (!st_overflow(l, &over) || !st_if(l, b, ex_bin(l, IR_OP_LE, ex_const(l, 2u), tag), &over, &okb) ||
        !block_ops(l, &a0, 0u, NULL, 0u, &v0) || !store(l, &a0, res, v0) ||
        !host_read_val(l, &a1, t->args[0], ba, word_off + 1u, depth + 1u, &p) ||
        !block_ops(l, &a1, 1u, &p, 1u, &v1) || !store(l, &a1, res, v1))
      return 0;
    arms[0] = block_of(&a0);
    arms[1] = block_of(&a1);
    return st_switch(l, b, tag, arms, 2u);
  }
  if (val_is(t, OP_SUM) && t->argc == 2u) {
    const IrExpr *tag = atom(l, b, ex_load(l, ba, word_off));
    Buf over = buf_under(b);
    Buf okb = buf_under(b);
    Buf a0 = buf_under(b);
    Buf a1 = buf_under(b);
    IrBlock *arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
    Slot res = slot_new(l);
    Operand p0;
    Operand v0;
    Operand p1;
    Operand v1;
    if (tag == NULL || arms == NULL)
      return arms == NULL ? oom(l) : 0;
    *out = slot_get(l, res);
    if (!st_overflow(l, &over) || !st_if(l, b, ex_bin(l, IR_OP_LE, ex_const(l, 2u), tag), &over, &okb) ||
        !host_read_val(l, &a0, t->args[0], ba, word_off + 1u, depth + 1u, &p0) ||
        !block_ops(l, &a0, 0u, &p0, 1u, &v0) || !store(l, &a0, res, v0) ||
        !host_read_val(l, &a1, t->args[1], ba, word_off + 1u, depth + 1u, &p1) ||
        !block_ops(l, &a1, 1u, &p1, 1u, &v1) || !store(l, &a1, res, v1))
      return 0;
    arms[0] = block_of(&a0);
    arms[1] = block_of(&a1);
    return st_switch(l, b, tag, arms, 2u);
  }
  if (val_is(t, OP_FAMILY)) {
    uint32_t fam_idx = t->inst;
    const FamilyInfo *fam = &l->m->families[fam_idx];
    if (is_host_list_family(l->m, fam_idx)) {
      const CtorInfo *c1 = &l->m->ctors[fam->first_ctor + 1u];
      uint64_t bound = family_bound(l->m, fam_idx);
      uint32_t ew = 0u;
      const IrExpr *cnt = atom(l, b, ex_load(l, ba, word_off));
      Buf over = buf_under(b);
      Buf okb = buf_under(b);
      Slot acc = slot_new(l);
      Operand nil_op;
      uint32_t idx = local_new(l);
      Buf body = buf_under(b);
      const IrExpr *data_base;
      const IrExpr *elem_addr;
      Operand *fops = arena_alloc(l->m->arena, ((size_t)c1->field_count + 1u) * sizeof *fops);
      Operand cons_op;
      uint32_t foff = 0u;
      uint32_t k;
      if (cnt == NULL || fops == NULL || !host_elem_words(l->m, fam_idx, depth, &ew))
        return fops == NULL ? oom(l) : 0;
      *out = slot_get(l, acc);
      if (!st_overflow(l, &over) ||
          !st_if(l, b, ex_bin(l, IR_OP_LE, ex_const(l, bound + 1u), cnt), &over, &okb) ||
          !block_ops(l, b, 0u, NULL, 0u, &nil_op) || !store(l, b, acc, nil_op) || !set(l, b, idx, cnt))
        return 0;
      data_base = atom(l, b, ex_bin(l, IR_OP_ADD, ba, ex_const(l, 8u * ((uint64_t)word_off + 1u))));
      if (data_base == NULL ||
          !set(l, &body, idx, ex_bin(l, IR_OP_SUB, ex_local(l, idx), ex_const(l, 1u))))
        return 0;
      elem_addr = atom(
          l, &body,
          ex_bin(l, IR_OP_ADD, data_base, ex_bin(l, IR_OP_MUL, ex_local(l, idx), ex_const(l, 8u * (uint64_t)ew))));
      if (elem_addr == NULL)
        return 0;
      for (k = 0; k + 1u < c1->field_count; k++) {
        const Value *ft = field_type_val(l->m, &c1->fields[k]);
        uint32_t fw = 0u;
        if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) ||
            !host_read_val(l, &body, ft, elem_addr, foff, depth + 1u, &fops[k]))
          return 0;
        foff += fw;
      }
      fops[c1->field_count - 1u] = slot_get(l, acc);
      return block_ops(l, &body, 1u, fops, c1->field_count, &cons_op) && store(l, &body, acc, cons_op) &&
             st_while(l, b, ex_const(l, bound), idx, &body);
    }
    if (fam->ctor_count == 1u) {
      const CtorInfo *ci = &l->m->ctors[fam->first_ctor];
      Operand *fops = arena_alloc(l->m->arena, ((size_t)ci->field_count + 1u) * sizeof *fops);
      uint32_t off = word_off;
      uint32_t k;
      if (fops == NULL)
        return oom(l);
      for (k = 0; k < ci->field_count; k++) {
        const Value *ft = field_type_val(l->m, &ci->fields[k]);
        uint32_t fw = 0u;
        if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) ||
            !host_read_val(l, b, ft, ba, off, depth + 1u, &fops[k]))
          return 0;
        off += fw;
      }
      return block_ops(l, b, 0u, fops, ci->field_count, out);
    }
    {
      const IrExpr *tag = atom(l, b, ex_load(l, ba, word_off));
      Buf over = buf_under(b);
      Buf okb = buf_under(b);
      IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
      Slot res = slot_new(l);
      uint32_t c;
      if (tag == NULL || arms == NULL)
        return arms == NULL ? oom(l) : 0;
      *out = slot_get(l, res);
      if (!st_overflow(l, &over) ||
          !st_if(l, b, ex_bin(l, IR_OP_LE, ex_const(l, fam->ctor_count), tag), &over, &okb))
        return 0;
      for (c = 0; c < fam->ctor_count; c++) {
        const CtorInfo *ci = &l->m->ctors[fam->first_ctor + c];
        Buf arm = buf_under(b);
        Operand *fops = arena_alloc(l->m->arena, ((size_t)ci->field_count + 1u) * sizeof *fops);
        Operand blk;
        uint32_t off = word_off + 1u;
        uint32_t k;
        if (fops == NULL)
          return oom(l);
        for (k = 0; k < ci->field_count; k++) {
          const Value *ft = field_type_val(l->m, &ci->fields[k]);
          uint32_t fw = 0u;
          if (ft == NULL || !host_inline_words(l->m, ft, depth + 1u, &fw) ||
              !host_read_val(l, &arm, ft, ba, off, depth + 1u, &fops[k]))
            return 0;
          off += fw;
        }
        if (!block_ops(l, &arm, c, fops, ci->field_count, &blk) || !store(l, &arm, res, blk))
          return 0;
        arms[c] = block_of(&arm);
      }
      return st_switch(l, b, tag, arms, fam->ctor_count);
    }
  }
  return 0;
}

typedef struct {
  uint32_t total_params;
  uint32_t scalar_count;
  uint32_t list_count;
  int param_kind[ENTRY_PARAMS_MAX];     /* 0 = Nat, 1 = Flag, 2 = List */
  uint32_t param_fam[ENTRY_PARAMS_MAX]; /* for List params: family index */
  const Value *ret_type;
  uint32_t out_words;
  IrHostList in_lists[ENTRY_PARAMS_MAX];
  IrHostList out_lists[HOST_OUT_LISTS_MAX];
  size_t out_list_count;
  uint64_t heap_base;
} HostEntry;

/* 1 when TYPE is a host-form entry: 0..64 Nat/Flag/LIST_BOUNDS params, and
   either a HOST_RESULTS domain family result OR (>= 1 list param and a
   Nat/Flag result). Old-form scalar entries return 0 here. */
static int host_entry_of(Machine *m, const Value *type, HostEntry *he) {
  const Value *t = type;
  uint64_t cursor = IR_HOST_IN_BASE;
  memset(he, 0, sizeof *he);
  while (t != NULL && t->kind == VAL_PI && he->total_params < ENTRY_PARAMS_MAX) {
    if (val_is(t->dom, OP_NAT)) {
      he->param_kind[he->total_params] = 0;
      he->scalar_count++;
    } else if (val_is(t->dom, OP_FLAG)) {
      he->param_kind[he->total_params] = 1;
      he->scalar_count++;
    } else if (val_is(t->dom, OP_FAMILY) && is_host_list_family(m, t->dom->inst)) {
      uint32_t fi = t->dom->inst;
      uint64_t bound = family_bound(m, fi);
      uint32_t ew = 0u;
      if (!host_elem_words(m, fi, 0u, &ew))
        return 0;
      he->param_kind[he->total_params] = 2;
      he->param_fam[he->total_params] = fi;
      he->in_lists[he->list_count].family = m->families[fi].name;
      he->in_lists[he->list_count].offset = cursor;
      he->in_lists[he->list_count].bound = bound;
      he->in_lists[he->list_count].elem_words = ew;
      he->list_count++;
      cursor += 8u * (1u + bound * (uint64_t)ew);
    } else {
      return 0;
    }
    t = closure_apply(m, t, val_var(m, he->total_params));
    he->total_params++;
  }
  if (t == NULL || t->kind == VAL_PI)
    return 0;
  if (val_is(t, OP_FAMILY) && is_host_result_name(m->families[t->inst].name)) {
    /* Eligible host-form domain result. */
  } else if (val_is(t, OP_PROD) && t->argc == 2u && val_is(t->args[0], OP_FAMILY) &&
             is_host_result_name(m->families[t->args[0]->inst].name)) {
    /* Compound host-form step result (carrier x verdict/flag). */
  } else if (he->list_count > 0u && (val_is(t, OP_NAT) || val_is(t, OP_FLAG))) {
    /* Host-list query returning a scalar Nat/Flag in out[0]. */
  } else {
    return 0;
  }
  he->ret_type = t;
  if (!host_plan_out(m, t, &he->out_words, he->out_lists, &he->out_list_count, &cursor, 0u))
    return 0;
  he->heap_base = cursor;
  return 1;
}

/* The old-form scalar entry INDEX, applied to a variable for each parameter. */
static int lower_entry(Machine *m, uint32_t index, const Entry *e, IrFunc *fn) {
  Low l;
  Buf body = buf_under(NULL);
  IrScalar *params = arena_alloc(m->arena, ((size_t)e->param_count + 1u) * sizeof *params);
  const Value *v;
  const Value *x;
  Operand r;
  uint32_t k;
  memset(&l, 0, sizeof l);
  memset(fn, 0, sizeof *fn);
  l.m = m;
  l.local_count = e->param_count;
  l.forbid_level = UINT32_MAX;
  m->def = m->defs[index].name;
  m->fuel = EVAL_FUEL_STEPS;
  if (params == NULL)
    return oom(&l);
  v = def_value(m, index);
  for (k = 0; k < e->param_count && v != NULL; k++) {
    params[k] = e->param_flag[k] ? IR_SCALAR_FLAG : IR_SCALAR_NAT;
    x = fresh(&l, operand(ex_local(&l, k)));
    v = x == NULL ? NULL : apply_value(m, v, x);
  }
  if (!got(&l, v) || !lower(&l, &body, v, &r) || !emit(&l, &body, stmt_expr(&l, IR_STMT_RETURN, r.w)))
    return 0;
  fn->name = m->defs[index].name;
  fn->params = params;
  fn->param_count = e->param_count;
  fn->result = e->result_flag ? IR_SCALAR_FLAG : IR_SCALAR_NAT;
  fn->local_count = l.local_count;
  fn->body = block_of(&body);
  fn->heap_words = 0;
  if (!heap_block(&fn->body, &fn->heap_words) || fn->heap_words > IR_HEAP_WORDS_MAX)
    return diag_fail(m->diag, "REFUSE_LOWER", m->def, "heap use has no static bound");
  return 1;
}

/* S13 host-form entry INDEX: scalar params map to Wasm locals 0..scalar_count-1,
   list params deserialize from linear memory into prologue locals, result writes
   to out[0..out_words-1] and out_lists[], returns status 0 (or 1 on overflow). */
static int lower_host_entry(Machine *m, uint32_t index, const HostEntry *he, HelperTab *htab, IrFunc *fn) {
  Low l;
  Buf body = buf_under(NULL);
  IrScalar *params = arena_alloc(m->arena, ((size_t)he->scalar_count + 1u) * sizeof *params);
  IrHostList *in_lists = he->list_count > 0u ? arena_alloc(m->arena, he->list_count * sizeof *in_lists) : NULL;
  IrHostList *out_lists = he->out_list_count > 0u ? arena_alloc(m->arena, he->out_list_count * sizeof *out_lists) : NULL;
  const Value *v;
  const Value *x;
  Operand r;
  uint32_t k;
  uint32_t sc = 0u;
  uint32_t lc = 0u;
  uint32_t flat_cur = 0u;
  size_t list_cur = 0u;
  memset(&l, 0, sizeof l);
  memset(fn, 0, sizeof *fn);
  l.m = m;
  l.local_count = he->scalar_count;
  l.host = 1;
  l.htab = htab;
  l.forbid_level = UINT32_MAX;
  m->def = m->defs[index].name;
  m->fuel = EVAL_FUEL_STEPS;
  if (params == NULL || (he->list_count > 0u && in_lists == NULL) || (he->out_list_count > 0u && out_lists == NULL))
    return oom(&l);
  for (k = 0; k < he->list_count; k++)
    in_lists[k] = he->in_lists[k];
  for (k = 0; k < he->out_list_count; k++)
    out_lists[k] = he->out_lists[k];
  v = def_value(m, index);
  for (k = 0; k < he->total_params && v != NULL; k++) {
    if (he->param_kind[k] == 2) {
      const Value *lt = val_make(m, OP_FAMILY, he->param_fam[k], 0, NULL, NULL, NULL);
      Operand lop;
      if (lt == NULL || !host_read_val(&l, &body, lt, ex_const(&l, in_lists[lc].offset), 0u, 0u, &lop))
        return 0;
      lc++;
      x = fresh(&l, lop);
    } else {
      params[sc] = he->param_kind[k] == 1 ? IR_SCALAR_FLAG : IR_SCALAR_NAT;
      x = fresh(&l, operand(ex_local(&l, sc)));
      sc++;
    }
    v = x == NULL ? NULL : apply_value(m, v, x);
  }
  if (!got(&l, v) || !lower(&l, &body, v, &r) ||
      !host_write_top(&l, &body, he->ret_type, r, &flat_cur, out_lists, &list_cur, 0u) ||
      !emit(&l, &body, stmt_expr(&l, IR_STMT_RETURN, ex_const(&l, 0u))))
    return 0;
  fn->name = m->defs[index].name;
  fn->params = params;
  fn->param_count = he->scalar_count;
  fn->result = IR_SCALAR_NAT;
  fn->local_count = l.local_count;
  fn->body = block_of(&body);
  fn->is_host = 1;
  fn->out_words = he->out_words;
  fn->in_lists = in_lists;
  fn->in_list_count = he->list_count;
  fn->out_lists = out_lists;
  fn->out_list_count = he->out_list_count;
  fn->heap_base = he->heap_base;
  if (!heap_block(&fn->body, &fn->heap_words) || fn->heap_words > IR_HEAP_WORDS_MAX)
    return diag_fail(m->diag, "REFUSE_LOWER", m->def, "heap use has no static bound");
  return 1;
}

int lower_program(Machine *m, IrProgram *prog) {
  IrFunc *funcs = arena_alloc(m->arena, ((size_t)m->def_count + 1u) * sizeof *funcs);
  HelperTab *htab = arena_alloc(m->arena, sizeof *htab);
  Entry e;
  HostEntry he;
  size_t n = 0u;
  int any_host = 0;
  uint32_t i;
  size_t k;
  memset(prog, 0, sizeof *prog);
  prog->funcs = funcs;
  if (funcs == NULL || htab == NULL)
    return diag_fail(m->diag, "OOM", m->def, "out of memory");
  memset(htab, 0, sizeof *htab);
  /* Pre-scan: enable helper sealing only if any host-form entry exists. */
  for (i = 0; i < m->def_count; i++) {
    m->fuel = EVAL_FUEL_STEPS;
    if (m->defs[i].origin == ORIGIN_PROGRAM &&
        !(entry_of(m, m->defs[i].type, &e) && !e.result_option) &&
        host_entry_of(m, m->defs[i].type, &he)) {
      any_host = 1;
      break;
    }
  }
  if (any_host)
    seal_register(m, HELPER_DEFS, sizeof HELPER_DEFS / sizeof HELPER_DEFS[0]);
  for (i = 0; i < m->def_count; i++) {
    int ok = 1;
    m->fuel = EVAL_FUEL_STEPS;
    if (m->defs[i].origin != ORIGIN_PROGRAM)
      continue;
    if (entry_of(m, m->defs[i].type, &e) && !e.result_option) {
      ok = lower_entry(m, i, &e, &funcs[n]);
      n++;
    } else if (host_entry_of(m, m->defs[i].type, &he)) {
      ok = lower_host_entry(m, i, &he, htab, &funcs[n]);
      n++;
    }
    if (!ok) {
      seal_clear(m);
      return 0;
    }
  }
  seal_clear(m);
  if (any_host) {
    for (k = 0; k < n; k++) {
      if (strcmp(funcs[k].name, "memory") == 0)
        return diag_fail(m->diag, "REFUSE_LOWER", "memory",
                         "a host-form module exports memory, so no entry can be named memory");
    }
  }
  prog->func_count = n;
  if (htab->count > 0u) {
    IrFunc *helpers = arena_alloc(m->arena, (size_t)htab->count * sizeof *helpers);
    if (helpers == NULL)
      return diag_fail(m->diag, "OOM", m->def, "out of memory");
    for (i = 0; i < htab->count; i++)
      helpers[i] = htab->items[i].fn;
    prog->helpers = helpers;
    prog->helper_count = htab->count;
  }
  return 1;
}
