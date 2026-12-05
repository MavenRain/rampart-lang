/* The Wasm back end. It writes a Wasm 1.0 (MVP) binary module directly.

   Module layout:
   - Function 0 is the internal allocator `alloc (bytes : i32) -> i64`. It
     bumps the mutable i64 global 0 (the heap pointer) over memory 0, with no
     check. Memory 0 has a fixed size (minimum = maximum): the pages of the
     largest heap bound of an entry (IrFunc heap_words), at least 1 page.
   - Function 1 + K is IR entry K, exported as its name. Each parameter and the
     result is an i64. Each entry first resets the heap pointer to 0, and it
     sets a Flag parameter to 1 when it is not 0.
   - A word is 8 bytes. Word K of the block at address A is at A + 8K.

   Each entry has three i64 scratch locals after the IR locals: S and S + 1
   hold the operands of SUB, ADD_CARRY and MUL_HI, and S + 2 holds the
   address of an ALLOC. An operator reads its operands into S and S + 1 only
   after both operand expressions are done, so a nested operator cannot
   overwrite them.

   Each sized part (a section, a function body) is written in two passes: the
   first pass counts the bytes, the second pass writes them after the size.
   So the back end needs no buffer. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "target.h"
#include "wasmop.h"

#define WASM_PAGE_BYTES 65536u
#define WASM_DEPTH_MAX 2000u
#define WASM_LOCALS_MAX 50000u
#define SLOT_NONE 0xFFFFFFFFu

/* The opcodes: the list of src/wasmop.h. */
#define WASM_OP_ENUM(name, byte, imm) name = byte,
enum {
  WASM_OPS(WASM_OP_ENUM)
  TYPE_I32 = 0x7F,
  TYPE_I64 = 0x7E,
  TYPE_FUNC = 0x60,
  TYPE_EMPTY = 0x40,
  ALIGN_WORD = 3
};
#undef WASM_OP_ENUM

enum {
  SECTION_TYPE = 1,
  SECTION_FUNCTION = 3,
  SECTION_MEMORY = 5,
  SECTION_GLOBAL = 6,
  SECTION_EXPORT = 7,
  SECTION_CODE = 10
};

/* A byte sink. With out == NULL it only counts. */
typedef struct {
  FILE *out;
  size_t count;
  FILE *err;
  const uint32_t *slot;
  int in_helper;
  int has_err_global;
} Sink;

typedef int (*Part)(Sink *s, const void *arg);

const char target_name[] = "wasm";

static int has_host(const IrProgram *prog) {
  size_t i;
  if (prog->helper_count > 0u) return 1;
  for (i = 0; i < prog->func_count; i++)
    if (prog->funcs[i].is_host) return 1;
  return 0;
}

static int put_byte(Sink *s, unsigned v) {
  s->count++;
  return s->out == NULL || fputc((int)(v & 0xFFu), s->out) != EOF;
}

static int put_uleb(Sink *s, uint64_t v) {
  int ok = 1;
  for (; ok && v >= 0x80u; v >>= 7) ok = put_byte(s, (unsigned)(v & 0x7Fu) | 0x80u);
  return ok && put_byte(s, (unsigned)v);
}

/* Signed LEB128 of the two's complement value of V. */
static int put_sleb(Sink *s, uint64_t v) {
  uint64_t fill = (v >> 63) != 0 ? ~(~(uint64_t)0 >> 7) : 0;
  unsigned low = (unsigned)(v & 0x7Fu);
  uint64_t rest = (v >> 7) | fill;
  int last = (rest == 0 && (low & 0x40u) == 0) || (rest == ~(uint64_t)0 && (low & 0x40u) != 0);
  int ok = put_byte(s, last ? low : low | 0x80u);
  return ok && (last || put_sleb(s, rest));
}

static int put_name(Sink *s, const char *name) {
  size_t i;
  size_t len = strlen(name);
  int ok = put_uleb(s, len);
  for (i = 0; i < len && ok; i++) ok = put_byte(s, (unsigned char)name[i]);
  return ok;
}

/* Writes the byte size of PART, then PART. */
static int sized(Sink *s, Part part, const void *arg) {
  Sink count = {NULL, 0, s->err, s->slot, s->in_helper, s->has_err_global};
  return part(&count, arg) && put_uleb(s, count.count) && part(s, arg);
}

static int section(Sink *s, unsigned id, Part part, const void *arg) {
  return put_byte(s, id) && sized(s, part, arg);
}

static int op2(Sink *s, unsigned op, uint64_t imm) {
  return put_byte(s, op) && put_uleb(s, imm);
}

static int i64_const(Sink *s, uint64_t v) {
  return put_byte(s, OP_I64_CONST) && put_sleb(s, v);
}

static int i32_const(Sink *s, uint64_t v) {
  return put_byte(s, OP_I32_CONST) && put_sleb(s, v);
}

static int memarg(Sink *s, unsigned op, uint32_t word) {
  return put_byte(s, op) && put_uleb(s, ALIGN_WORD) && put_uleb(s, 8u * (uint64_t)word);
}

static int deep(Sink *s) {
  fprintf(s->err, "langc: WASM_DEPTH: -: the IR nests deeper than %u levels\n", WASM_DEPTH_MAX);
  return 0;
}

/* Two-pass local-slot reuse (liveness): locals inside loops stay live until
   the outermost enclosing loop finishes. Parameters keep their indices. */
typedef struct {
  uint32_t *last;
  uint32_t *slot;
  uint32_t *free_slots;
  uint32_t *list;
  unsigned char *listed;
  uint32_t params;
  uint32_t free_count;
  uint32_t list_count;
  uint32_t slot_count;
  uint32_t pos;
  uint32_t loops;
  int assign;
  int deep;
} Live;

static void live_touch(Live *v, uint32_t l) {
  if (l < v->params) return;
  if (v->assign && v->slot[l] == SLOT_NONE)
    v->slot[l] = v->free_count != 0u ? v->free_slots[--v->free_count] : v->slot_count++;
  if (v->loops != 0u) {
    if (!v->listed[l]) v->list[v->list_count++] = l;
    v->listed[l] = 1;
    return;
  }
  if (!v->assign) {
    v->last[l] = v->pos;
    return;
  }
  if (v->last[l] == v->pos) {
    v->last[l] = SLOT_NONE;
    v->list[v->list_count++] = l;
  }
}

static void live_flush(Live *v) {
  uint32_t k;
  for (k = 0; k < v->list_count; k++) v->free_slots[v->free_count++] = v->slot[v->list[k]];
  v->list_count = 0;
}

static void live_loop_end(Live *v) {
  uint32_t k;
  v->pos++;
  for (k = 0; k < v->list_count; k++) {
    uint32_t l = v->list[k];
    v->listed[l] = 0;
    if (v->assign && v->last[l] == v->pos) v->free_slots[v->free_count++] = v->slot[l];
    if (!v->assign) v->last[l] = v->pos;
  }
  v->list_count = 0;
}

static void live_expr(Live *v, const IrExpr *e, unsigned depth) {
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  switch (e->kind) {
    case IR_EXPR_CONST:
      return;
    case IR_EXPR_LOCAL:
      live_touch(v, e->local);
      return;
    case IR_EXPR_BINARY:
      live_expr(v, e->left, depth + 1u);
      live_expr(v, e->right, depth + 1u);
      return;
    case IR_EXPR_LOAD:
      live_expr(v, e->left, depth + 1u);
      return;
  }
}

static void live_block(Live *v, const IrBlock *b, unsigned depth);

static void live_stmt(Live *v, const IrStmt *st, unsigned depth) {
  size_t k;
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  v->pos++;
  switch (st->kind) {
    case IR_STMT_SET:
      live_expr(v, st->expr, depth + 1u);
      live_touch(v, st->local);
      break;
    case IR_STMT_ALLOC:
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u);
      live_touch(v, st->local);
      break;
    case IR_STMT_IF:
      live_expr(v, st->expr, depth + 1u);
      if (v->loops == 0u) live_flush(v);
      live_block(v, &st->otherwise, depth + 1u);
      live_block(v, &st->body, depth + 1u);
      return;
    case IR_STMT_SWITCH:
      live_expr(v, st->expr, depth + 1u);
      if (v->loops == 0u) live_flush(v);
      for (k = 0; k < st->arm_count; k++) live_block(v, &st->arms[k], depth + 1u);
      return;
    case IR_STMT_REPEAT:
    case IR_STMT_WHILE:
      live_expr(v, st->expr, depth + 1u);
      if (v->loops == 0u) live_flush(v);
      v->loops++;
      live_touch(v, st->counter);
      if (st->kind == IR_STMT_WHILE) live_touch(v, st->local);
      live_block(v, &st->body, depth + 1u);
      v->loops--;
      if (v->loops == 0u) live_loop_end(v);
      return;
    case IR_STMT_RETURN:
      live_expr(v, st->expr, depth + 1u);
      break;
    case IR_STMT_STORE:
      live_expr(v, st->expr, depth + 1u);
      break;
    case IR_STMT_PUT:
      if (st->field_count == 1u) live_expr(v, st->fields[0], depth + 1u);
      live_expr(v, st->expr, depth + 1u);
      break;
    case IR_STMT_CALL:
      if (st->callee_flag != 0u) live_touch(v, st->mark);
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u);
      live_touch(v, st->local);
      break;
    case IR_STMT_OVERFLOW:
      break;
  }
  if (v->loops == 0u) live_flush(v);
}

static void live_block(Live *v, const IrBlock *b, unsigned depth) {
  size_t i;
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  for (i = 0; i < b->count && !v->deep; i++) live_stmt(v, b->items[i], depth + 1u);
}

static int alloc_slots(const IrFunc *fn, FILE *err, uint32_t **out_slot, uint32_t *out_count) {
  uint32_t n = fn->local_count;
  uint32_t params = (uint32_t)fn->param_count;
  Live v;
  uint32_t i;
  memset(&v, 0, sizeof v);
  if (n == 0u) {
    *out_slot = NULL;
    *out_count = 0u;
    return 1;
  }
  v.last = calloc(n, sizeof *v.last);
  v.slot = malloc((size_t)n * sizeof *v.slot);
  v.free_slots = calloc(n, sizeof *v.free_slots);
  v.list = calloc(n, sizeof *v.list);
  v.listed = calloc(n, sizeof *v.listed);
  if (v.last == NULL || v.slot == NULL || v.free_slots == NULL || v.list == NULL || v.listed == NULL) {
    free(v.last);
    free(v.slot);
    free(v.free_slots);
    free(v.list);
    free(v.listed);
    fputs("langc: OOM: -: out of memory\n", err);
    return 0;
  }
  for (i = 0; i < n; i++) v.slot[i] = i < params ? i : SLOT_NONE;
  v.params = params;
  v.slot_count = params;
  live_block(&v, &fn->body, 0u);
  if (!v.deep) {
    v.assign = 1;
    v.pos = 0;
    v.loops = 0;
    v.list_count = 0;
    memset(v.listed, 0, n);
    live_block(&v, &fn->body, 0u);
  }
  free(v.last);
  free(v.free_slots);
  free(v.list);
  free(v.listed);
  if (v.deep) {
    free(v.slot);
    fprintf(err, "langc: WASM_DEPTH: -: the IR nests deeper than %u levels\n", WASM_DEPTH_MAX);
    return 0;
  }
  for (i = params; i < n; i++)
    if (v.slot[i] == SLOT_NONE) v.slot[i] = v.slot_count++;
  if (v.slot_count + 3u > WASM_LOCALS_MAX) {
    free(v.slot);
    fprintf(err, "langc: WASM_LOCALS: %s: needs %u Wasm locals (max %u)\n", fn->name,
            (unsigned)(v.slot_count + 3u), WASM_LOCALS_MAX);
    return 0;
  }
  *out_slot = v.slot;
  *out_count = v.slot_count;
  return 1;
}

static int emit_expr(Sink *s, const IrExpr *e, uint32_t t, unsigned depth);

/* The operands are on the stack. Moves them to the scratch locals T, T + 1. */
static int operands(Sink *s, uint32_t t) {
  return op2(s, OP_LOCAL_SET, t + 1u) && op2(s, OP_LOCAL_SET, t);
}

/* The operands are on the stack. Leaves a, then b | (b = 0): the divisor is
   never 0, so div_u and rem_u can not trap. The lowering gives a NonZero b
   (S3); the guard stays for notraptool. */
static int divisor(Sink *s, uint32_t t) {
  return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && op2(s, OP_LOCAL_GET, t + 1u) &&
         put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_OR);
}

static int shr32(Sink *s) {
  return i64_const(s, 32) && put_byte(s, OP_I64_SHR_U);
}

/* The high (HIGH) or the low 32 bits of the scratch local L. */
static int half(Sink *s, uint32_t l, int high) {
  return op2(s, OP_LOCAL_GET, l) &&
         (high ? shr32(s) : i64_const(s, 0xFFFFFFFFu) && put_byte(s, OP_I64_AND));
}

/* A half of T times a half of T + 1: below 2^64, so it does not wrap. */
static int half_mul(Sink *s, uint32_t t, int a_high, int b_high) {
  return half(s, t, a_high) && half(s, t + 1u, b_high) && put_byte(s, OP_I64_MUL);
}

/* MUL_HI from four 32-bit partial products. With a = ah 2^32 + al and
   b = bh 2^32 + bl: mid = (al bl >> 32) + (ah bl & (2^32 - 1)) + al bh is
   below 2^64, and the high word is ah bh + (ah bl >> 32) + (mid >> 32). */
static int mul_hi(Sink *s, uint32_t t) {
  return operands(s, t) && half_mul(s, t, 1, 1) && half_mul(s, t, 1, 0) && shr32(s) && put_byte(s, OP_I64_ADD) &&
         half_mul(s, t, 0, 0) && shr32(s) && half_mul(s, t, 1, 0) && i64_const(s, 0xFFFFFFFFu) &&
         put_byte(s, OP_I64_AND) && put_byte(s, OP_I64_ADD) && half_mul(s, t, 0, 1) && put_byte(s, OP_I64_ADD) &&
         shr32(s) && put_byte(s, OP_I64_ADD);
}

static int emit_op(Sink *s, IrOp op, uint32_t t) {
  switch (op) {
    case IR_OP_ADD:
      return put_byte(s, OP_I64_ADD);
    case IR_OP_SUB: /* select(a - b, 0, a >= b) */
      return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_SUB) &&
             i64_const(s, 0) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_GE_U) &&
             put_byte(s, OP_SELECT);
    case IR_OP_MUL:
      return put_byte(s, OP_I64_MUL);
    case IR_OP_EQ:
      return put_byte(s, OP_I64_EQ) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_LE:
      return put_byte(s, OP_I64_LE_U) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_ADD_CARRY: /* a + b < a, modulo 2^64 */
      return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_ADD) &&
             op2(s, OP_LOCAL_GET, t) && put_byte(s, OP_I64_LT_U) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_DIV:
      return divisor(s, t) && put_byte(s, OP_I64_DIV_U);
    case IR_OP_MOD:
      return divisor(s, t) && put_byte(s, OP_I64_REM_U);
    case IR_OP_MUL_HI:
      return mul_hi(s, t);
  }
  return 0;
}

static int emit_expr(Sink *s, const IrExpr *e, uint32_t t, unsigned depth) {
  if (depth > WASM_DEPTH_MAX) return deep(s);
  switch (e->kind) {
    case IR_EXPR_CONST:
      return i64_const(s, e->value);
    case IR_EXPR_LOCAL:
      return op2(s, OP_LOCAL_GET, s->slot[e->local]);
    case IR_EXPR_BINARY:
      return emit_expr(s, e->left, t, depth + 1u) && emit_expr(s, e->right, t, depth + 1u) && emit_op(s, e->op, t);
    case IR_EXPR_LOAD:
      return emit_expr(s, e->left, t, depth + 1u) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, e->field);
  }
  return 0;
}

static int emit_block(Sink *s, const IrBlock *b, uint32_t t, unsigned depth);

/* local := alloc(8 * n); word k := fields[k]. The address waits in T + 2. */
static int emit_alloc(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  int ok = i32_const(s, 8u * (uint64_t)st->field_count) && op2(s, OP_CALL, 0) && op2(s, OP_LOCAL_SET, t + 2u);
  for (k = 0; k < st->field_count && ok; k++) {
    ok = op2(s, OP_LOCAL_GET, t + 2u) && put_byte(s, OP_I32_WRAP_I64) && emit_expr(s, st->fields[k], t, depth + 1u) &&
         memarg(s, OP_I64_STORE, (uint32_t)k);
  }
  return ok && op2(s, OP_LOCAL_GET, t + 2u) && op2(s, OP_LOCAL_SET, s->slot[st->local]);
}

/* Blocks: exit, then arm n - 1 down to arm 0 (the innermost). br_table
   label k ends the block of arm k, so the code of arm k follows. The last
   arm is the default label n - 1, so a value of n - 1 or more runs it. After
   arm k, label n - 1 - k is the exit block. With no arm, nothing runs: a
   value of a family with no constructor does not exist. */
static int emit_switch(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  size_t n = st->arm_count;
  int ok = 1;
  if (n == 0)
    return 1;
  for (k = 0; k <= n && ok; k++) ok = put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY);
  ok = ok && emit_expr(s, st->expr, t, depth + 1u) && op2(s, OP_LOCAL_TEE, t) && put_byte(s, OP_I32_WRAP_I64) &&
       i32_const(s, n) && op2(s, OP_LOCAL_GET, t) && i64_const(s, n) && put_byte(s, OP_I64_LT_U) &&
       put_byte(s, OP_SELECT) && op2(s, OP_BR_TABLE, n - 1u);
  for (k = 0; k < n && ok; k++) ok = put_uleb(s, k);
  for (k = 0; k < n && ok; k++) {
    ok = put_byte(s, OP_END) && emit_block(s, &st->arms[k], t, depth + 1u) && op2(s, OP_BR, n - 1u - k);
  }
  return ok && put_byte(s, OP_END);
}

/* counter := expr; then, at the top of each run, leave when counter = 0 or
   (for WHILE) local = 0. counter decreases by 1 after each run. */
static int emit_loop(Sink *s, const IrStmt *st, int is_while, uint32_t t, unsigned depth) {
  return emit_expr(s, st->expr, t, depth + 1u) && op2(s, OP_LOCAL_SET, s->slot[st->counter]) && put_byte(s, OP_BLOCK) &&
         put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) &&
         op2(s, OP_LOCAL_GET, s->slot[st->counter]) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) &&
         (!is_while || (op2(s, OP_LOCAL_GET, s->slot[st->local]) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1))) &&
         emit_block(s, &st->body, t, depth + 1u) && op2(s, OP_LOCAL_GET, s->slot[st->counter]) && i64_const(s, 1) &&
         put_byte(s, OP_I64_SUB) && op2(s, OP_LOCAL_SET, s->slot[st->counter]) && op2(s, OP_BR, 0) && put_byte(s, OP_END) &&
         put_byte(s, OP_END);
}

static int emit_args(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  int ok = 1;
  for (k = 0; k < st->field_count && ok; k++) ok = emit_expr(s, st->fields[k], t, depth + 1u);
  return ok;
}

static int emit_stmt(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  if (depth > WASM_DEPTH_MAX) return deep(s);
  switch (st->kind) {
    case IR_STMT_SET:
      return emit_expr(s, st->expr, t, depth + 1u) && op2(s, OP_LOCAL_SET, s->slot[st->local]);
    case IR_STMT_ALLOC:
      return emit_alloc(s, st, t, depth);
    case IR_STMT_IF: /* expr = 0: otherwise, else: body */
      return emit_expr(s, st->expr, t, depth + 1u) && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_IF) &&
             put_byte(s, TYPE_EMPTY) && emit_block(s, &st->otherwise, t, depth + 1u) && put_byte(s, OP_ELSE) &&
             emit_block(s, &st->body, t, depth + 1u) && put_byte(s, OP_END);
    case IR_STMT_SWITCH:
      return emit_switch(s, st, t, depth);
    case IR_STMT_REPEAT:
      return emit_loop(s, st, 0, t, depth);
    case IR_STMT_WHILE:
      return emit_loop(s, st, 1, t, depth);
    case IR_STMT_RETURN:
      return emit_expr(s, st->expr, t, depth + 1u) && put_byte(s, OP_RETURN);
    case IR_STMT_STORE: /* flat output word K at constant byte offset 8K */
      return i32_const(s, 0) && emit_expr(s, st->expr, t, depth + 1u) && memarg(s, OP_I64_STORE, st->local);
    case IR_STMT_PUT: /* store word K at dynamic byte address fields[0] + 8K */
      return st->field_count == 1u && emit_expr(s, st->fields[0], t, depth + 1u) && put_byte(s, OP_I32_WRAP_I64) &&
             emit_expr(s, st->expr, t, depth + 1u) && memarg(s, OP_I64_STORE, st->local);
    case IR_STMT_CALL: /* call internal helper 1 + callee; propagate global 1 overflow */
      return (st->callee_flag == 0u || (op2(s, OP_GLOBAL_GET, 0) && op2(s, OP_LOCAL_SET, s->slot[st->mark]))) &&
             emit_args(s, st, t, depth) && op2(s, OP_CALL, 1u + (uint64_t)st->callee) &&
             op2(s, OP_LOCAL_SET, s->slot[st->local]) &&
             (st->callee_flag == 0u || (op2(s, OP_LOCAL_GET, s->slot[st->mark]) && op2(s, OP_GLOBAL_SET, 0))) &&
             (!s->has_err_global ||
              (op2(s, OP_GLOBAL_GET, 1) && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_IF) && put_byte(s, TYPE_EMPTY) &&
               put_byte(s, OP_ELSE) && i64_const(s, s->in_helper ? 0u : 1u) && put_byte(s, OP_RETURN) &&
               put_byte(s, OP_END)));
    case IR_STMT_OVERFLOW:
      return s->in_helper
                 ? (i64_const(s, 1u) && op2(s, OP_GLOBAL_SET, 1) && i64_const(s, 0u) && put_byte(s, OP_RETURN))
                 : (i64_const(s, 1u) && put_byte(s, OP_RETURN));
  }
  return 0;
}

static int emit_block(Sink *s, const IrBlock *b, uint32_t t, unsigned depth) {
  size_t i;
  int ok = depth <= WASM_DEPTH_MAX || deep(s);
  for (i = 0; i < b->count && ok; i++) ok = emit_stmt(s, b->items[i], t, depth + 1u);
  return ok;
}

/* alloc (bytes : i32) -> i64: old := heap; heap := old + bytes; return old.
   No check: memory 0 holds the heap bound of each entry. */
static int part_alloc(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 0) && op2(s, OP_GLOBAL_GET, 0) && op2(s, OP_GLOBAL_GET, 0) && op2(s, OP_LOCAL_GET, 0) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_ADD) && op2(s, OP_GLOBAL_SET, 0) && put_byte(s, OP_END);
}

/* A Flag parameter K is true when it is not 0: K := K = 0 ? 0 : 1. */
static int flag_norm(Sink *s, const IrFunc *fn, size_t k) {
  switch (fn->params[k]) {
    case IR_SCALAR_NAT:
    case IR_SCALAR_LIST:
      return 1;
    case IR_SCALAR_FLAG:
      return i64_const(s, 0) && i64_const(s, 1) && op2(s, OP_LOCAL_GET, k) && put_byte(s, OP_I64_EQZ) &&
             put_byte(s, OP_SELECT) && op2(s, OP_LOCAL_SET, k);
  }
  return 0;
}

typedef struct {
  const IrFunc *fn;
  uint32_t slot_count;
} BodyArg;

static int part_func_body(Sink *s, const void *arg) {
  const BodyArg *ba = arg;
  const IrFunc *fn = ba->fn;
  uint32_t t = ba->slot_count;
  size_t k;
  int ok = put_uleb(s, 1) && put_uleb(s, (uint64_t)(ba->slot_count - fn->param_count) + 3u) &&
           put_byte(s, TYPE_I64);
  if (!s->in_helper) {
    ok = ok && i64_const(s, fn->heap_base) && op2(s, OP_GLOBAL_SET, 0);
    if (s->has_err_global) ok = ok && i64_const(s, 0) && op2(s, OP_GLOBAL_SET, 1);
  }
  for (k = 0; k < fn->param_count && ok; k++) ok = flag_norm(s, fn, k);
  return ok && emit_block(s, &fn->body, t, 0) && put_byte(s, OP_END);
}

static int emit_one_func(Sink *s, const IrFunc *fn, int in_helper) {
  uint32_t *slot = NULL;
  uint32_t slot_count = 0;
  BodyArg ba;
  int ok;
  if (!alloc_slots(fn, s->err, &slot, &slot_count)) return 0;
  ba.fn = fn;
  ba.slot_count = slot_count;
  s->slot = slot;
  s->in_helper = in_helper;
  ok = sized(s, part_func_body, &ba);
  s->slot = NULL;
  free(slot);
  return ok;
}

static int part_func_sig(Sink *s, const IrFunc *fn) {
  size_t k;
  int ok = put_byte(s, TYPE_FUNC) && put_uleb(s, fn->param_count);
  for (k = 0; k < fn->param_count && ok; k++) ok = put_byte(s, TYPE_I64);
  return ok && put_uleb(s, 1) && put_byte(s, TYPE_I64);
}

static int part_types(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t i;
  int ok = put_uleb(s, 1u + prog->helper_count + prog->func_count) && put_byte(s, TYPE_FUNC) && put_uleb(s, 1) &&
           put_byte(s, TYPE_I32) && put_uleb(s, 1) && put_byte(s, TYPE_I64);
  for (i = 0; i < prog->helper_count && ok; i++) ok = part_func_sig(s, &prog->helpers[i]);
  for (i = 0; i < prog->func_count && ok; i++) ok = part_func_sig(s, &prog->funcs[i]);
  return ok;
}

static int part_functions(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t total = 1u + prog->helper_count + prog->func_count;
  size_t i;
  int ok = put_uleb(s, total);
  for (i = 0; i < total && ok; i++) ok = put_uleb(s, i);
  return ok;
}

/* One memory: minimum = maximum = the pages of the largest entry memory bound
   (heap_base + 8 * heap_words), at least 1. */
static int part_memory(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  uint64_t bytes = 0;
  uint64_t pages;
  size_t i;
  for (i = 0; i < prog->func_count; i++) {
    uint64_t need = prog->funcs[i].heap_base + 8u * prog->funcs[i].heap_words;
    if (need > bytes) bytes = need;
  }
  pages = (bytes + WASM_PAGE_BYTES - 1u) / WASM_PAGE_BYTES;
  pages = pages == 0 ? 1u : pages;
  return put_uleb(s, 1) && put_byte(s, 1) && put_uleb(s, pages) && put_uleb(s, pages);
}

static int part_global(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  int host = has_host(prog);
  int ok = put_uleb(s, host ? 2u : 1u) && put_byte(s, TYPE_I64) && put_byte(s, 1) && i64_const(s, 0) &&
           put_byte(s, OP_END);
  if (host)
    ok = ok && put_byte(s, TYPE_I64) && put_byte(s, 1) && i64_const(s, 0) && put_byte(s, OP_END);
  return ok;
}

static int part_exports(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  int host = has_host(prog);
  size_t i;
  int ok = put_uleb(s, prog->func_count + (host ? 1u : 0u));
  for (i = 0; i < prog->func_count && ok; i++) {
    ok = put_name(s, prog->funcs[i].name) && put_byte(s, 0) && put_uleb(s, 1u + prog->helper_count + i);
  }
  if (host && ok) ok = put_name(s, "memory") && put_byte(s, 2) && put_uleb(s, 0);
  return ok;
}

static int part_code(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t i;
  int ok = put_uleb(s, 1u + prog->helper_count + prog->func_count) && sized(s, part_alloc, NULL);
  for (i = 0; i < prog->helper_count && ok; i++) ok = emit_one_func(s, &prog->helpers[i], 1);
  for (i = 0; i < prog->func_count && ok; i++) ok = emit_one_func(s, &prog->funcs[i], 0);
  return ok;
}

int target_abi_line(const IrFunc *fn, FILE *out, FILE *err) {
  (void)err;
  fprintf(out, "%s\n", fn->name);
  return 1;
}

/* Both parts are the module bytes. */
int target_write(const IrProgram *prog, TargetPart part, FILE *out, FILE *err) {
  static const unsigned char header[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  Sink s = {out, 0, err, NULL, 0, has_host(prog)};
  size_t i;
  int ok = 1;
  (void)part;
  for (i = 0; i < sizeof header && ok; i++) ok = put_byte(&s, header[i]);
  ok = ok && section(&s, SECTION_TYPE, part_types, prog) && section(&s, SECTION_FUNCTION, part_functions, prog) &&
       section(&s, SECTION_MEMORY, part_memory, prog) && section(&s, SECTION_GLOBAL, part_global, prog) &&
       section(&s, SECTION_EXPORT, part_exports, prog) && section(&s, SECTION_CODE, part_code, prog);
  if (!ok && ferror(out)) fputs("langc: IO: -: cannot write the wasm module\n", err);
  return ok;
}
