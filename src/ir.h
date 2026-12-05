/* The first-order IR between the front end and a target. SHARED by the tcc
   kits.

   Each value is one unsigned 64-bit word: a Nat, a Flag (0 or 1), a
   constructor tag, or a heap address. Locals are numbered from 0. The
   parameters of an entry are locals 0 to param_count - 1. A heap block is a
   run of words. A target sets its own word width in memory (Wasm: 8 bytes,
   EVM: 32 bytes) and resets its bump allocator at each call. An entry has a
   static heap bound (heap_words); the lowering refuses an entry without one.

   Each op is total (S3): no expression traps, and a value has no trap
   flag. ADD and MUL wrap; ADD_CARRY gives 1 on an overflow. MUL_HI gives
   the high word of a product, so MUL and MUL_HI give the full product. A
   heap block is word 0 = the tag, then field K at word 1 + K. */
#ifndef LANG_IR_H
#define LANG_IR_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
  IR_SCALAR_NAT,
  IR_SCALAR_FLAG,
  IR_SCALAR_LIST /* S13: host-form list parameter loaded in prologue */
} IrScalar;

typedef enum {
  IR_OP_ADD,       /* the sum modulo 2^64 */
  IR_OP_SUB,       /* truncates at 0 */
  IR_OP_MUL,       /* the product modulo 2^64 */
  IR_OP_EQ,        /* 1 when equal, else 0 */
  IR_OP_LE,        /* 1 when left <= right, else 0 */
  IR_OP_ADD_CARRY, /* 1 when the sum is larger than 2^64 - 1, else 0 */
  IR_OP_DIV,       /* the quotient; the right operand is a NonZero (S3) */
  IR_OP_MOD,       /* the remainder; the right operand is a NonZero (S3) */
  IR_OP_MUL_HI     /* the high 64 bits of the 128-bit product (S3, Wide) */
} IrOp;

typedef enum {
  IR_EXPR_CONST,  /* value */
  IR_EXPR_LOCAL,  /* local */
  IR_EXPR_BINARY, /* op left right */
  IR_EXPR_LOAD    /* word number field of the block at address left */
} IrExprKind;

typedef struct IrExpr IrExpr;
struct IrExpr {
  IrExprKind kind;
  uint64_t value;
  uint32_t local;
  IrOp op;
  uint32_t field;
  const IrExpr *left;
  const IrExpr *right;
};

typedef struct IrStmt IrStmt;

typedef struct {
  const IrStmt *const *items;
  size_t count;
} IrBlock;

typedef enum {
  IR_STMT_SET,     /* local := expr */
  IR_STMT_ALLOC,   /* local := address of a new block; word k := fields[k] */
  IR_STMT_IF,      /* expr != 0: body, else: otherwise */
  IR_STMT_SWITCH,  /* run arms[expr]; a value outside 0 to arm_count - 1 runs the last arm */
  IR_STMT_REPEAT,  /* counter := expr, then run body counter times */
  IR_STMT_WHILE,   /* counter := expr; run body while counter > 0 and local != 0,
                      counter decreasing by 1 at each run; body sets local */
  IR_STMT_RETURN,  /* return expr */
  IR_STMT_STORE,   /* S13: flat host output word local (byte 8*local) := expr */
  IR_STMT_PUT,     /* S13: word local of block at byte address fields[0] := expr */
  IR_STMT_CALL,    /* S13: local := call helper callee (fields[0..field_count-1]) */
  IR_STMT_OVERFLOW /* S13: static host bound exceeded (entry: return 1; helper: set err & return 0) */
} IrStmtKind;

struct IrStmt {
  IrStmtKind kind;
  uint32_t local;
  uint32_t counter;
  const IrExpr *expr;
  const IrExpr *const *fields;
  size_t field_count;
  IrBlock body;
  IrBlock otherwise;
  const IrBlock *arms;
  size_t arm_count;
  uint32_t callee;      /* S13 (CALL): helper index */
  uint64_t callee_heap; /* S13 (CALL): heap bound of helper */
  uint32_t callee_flag; /* S13 (CALL): 1 when helper returns scalar (reclaims scratch heap) */
  uint32_t mark;        /* S13 (CALL with callee_flag): local saving global 0 across call */
};

/* The largest heap bound: 1 GiB of 8-byte words. */
#define IR_HEAP_WORDS_MAX ((uint64_t)1 << 27)

/* S13 (Q-S13-2 (a)): host-form linear memory header. Bytes 0 to 255 hold up
   to 32 flat output words; input host lists start at IR_HOST_IN_BASE, followed
   by output host lists, followed by the per-call bump heap at heap_base. */
#define IR_OUT_WORDS_MAX 32u
#define IR_HOST_IN_BASE ((uint64_t)8u * IR_OUT_WORDS_MAX)

typedef struct {
  const char *family;
  uint64_t offset;
  uint64_t bound;
  uint32_t elem_words;
} IrHostList;

/* One exported entry (or internal helper when in IrProgram.helpers). */
typedef struct {
  const char *name;
  const IrScalar *params;
  size_t param_count;
  IrScalar result;
  uint32_t local_count; /* includes the parameters */
  IrBlock body;
  uint64_t heap_words;  /* the peak ALLOC words on the longest path (S3/S13) */
  int is_host;          /* 1 for host-form entries (Q-S13-2 (a)) */
  uint32_t out_words;   /* flat header words written at bytes 0..8*out_words-1 */
  const IrHostList *in_lists;
  size_t in_list_count;
  const IrHostList *out_lists;
  size_t out_list_count;
  uint64_t heap_base;   /* byte offset where per-call bump heap starts (0 for old-form) */
} IrFunc;

typedef struct {
  const IrFunc *funcs;
  size_t func_count;
  const IrFunc *helpers;
  size_t helper_count;
} IrProgram;

#endif
