/* rampartdtool: the unit tests of src/rampartd/ (S14 U2-U4, S15 U3).
 * Each interpreter test makes a small Wasm module in memory, then loads,
 * validates and runs it. The ABI, replay, and T2 report tests verify frozen
 * T1 metadata, depth-1 and depth-2 pack/unpack, flat output decoders, trace
 * reader error paths, in-process stream replay against a synthetic T1 module,
 * and RFC 8785 (JCS) T2 JSON report generation and --properties parsing.
 * The tool prints one FAIL line for each failed check, then one summary
 * line. Exit code: 0 when all checks pass, 1 if not. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jcs.h"
#include "jsonin.h"
#include "jsonout.h"
#include "rampartd/abi.h"
#include "rampartd/replay.h"
#include "rampartd/t2report.h"
#include "rampartd/wasm_interp.h"
#include "schema.h"
#include "wasmop.h"

#define T_ENUM(name, byte, imm) name = byte,
enum { WASM_OPS(T_ENUM) };
#undef T_ENUM

enum {
  BUF_CAP = 1 << 19,
  /* The module variants of build(). */
  M_HOST = 0,  /* host-form: memory of 1 page, exported; 2 globals */
  M_OLD,       /* old-form: memory of 1 page, not exported; 1 global */
  M_NO_MAX,    /* the memory has no maximum */
  M_MAX_ABOVE, /* the memory maximum is above the minimum */
  M_IMPORT,    /* the module has an import section */
  M_BAD_UTF8   /* an export name is not UTF-8 */
};

typedef struct { unsigned char b[BUF_CAP]; size_t n; } Buf;
/* One function: PARAMS i64 parameters, LOCALS i64 locals, one i64 result.
 * CODE has no last `end`. */
typedef struct { unsigned params, locals; const Buf *code; } Fn;

static Buf code_a, code_b, sec, mod;
static int passed, failed;

static void check(int ok, const char *what) {
  if (ok) passed++;
  else { failed++; printf("FAIL rampartd %s\n", what); }
}

static void check_err(WasmErr got, WasmErr want, const char *what) {
  if (got == want) passed++;
  else { failed++; printf("FAIL rampartd %s: want %s, got %s\n", what, wasm_err_str(want), wasm_err_str(got)); }
}

static void check_val(WasmErr err, uint64_t got, uint64_t want, const char *what) {
  if (err == WASM_OK && got == want) passed++;
  else {
    failed++;
    printf("FAIL rampartd %s: want %llu, got %llu (%s)\n", what, (unsigned long long)want,
           (unsigned long long)got, wasm_err_str(err));
  }
}

/* ---- The byte and instruction writers ---- */

static void put(Buf *b, unsigned v) {
  if (b->n < (size_t)BUF_CAP) b->b[b->n++] = (unsigned char)v;
}

static size_t uleb_len(uint64_t v) {
  size_t n = 1u;
  while (v >= 0x80u) { v >>= 7; n++; }
  return n;
}

static void put_uleb(Buf *b, uint64_t v) {
  do {
    unsigned c = (unsigned)(v & 0x7Fu);
    v >>= 7;
    put(b, v != 0u ? (c | 0x80u) : c);
  } while (v != 0u);
}

static void put_sleb(Buf *b, int64_t x) {
  uint64_t v = (uint64_t)x;
  int neg = x < 0;
  int more = 1;
  while (more) {
    unsigned c = (unsigned)(v & 0x7Fu);
    v >>= 7;
    if (neg) v |= ~(UINT64_MAX >> 7);
    more = !((v == 0u && (c & 0x40u) == 0u) || (v == UINT64_MAX && (c & 0x40u) != 0u));
    put(b, more ? (c | 0x80u) : c);
  }
}

static void put_buf(Buf *b, const Buf *s) {
  size_t i;
  for (i = 0u; i < s->n; i++) put(b, s->b[i]);
}

static void put_str(Buf *b, const char *s) {
  size_t i, n = strlen(s);
  put_uleb(b, n);
  for (i = 0u; i < n; i++) put(b, (unsigned char)s[i]);
}

/* Moves the bytes of `sec` to M as the section ID. */
static void end_section(Buf *m, unsigned id) {
  put(m, id);
  put_uleb(m, sec.n);
  put_buf(m, &sec);
  sec.n = 0u;
}

static Buf *begin(Buf *b) { b->n = 0u; return b; }
static void op(Buf *b, unsigned o) { put(b, o); }
static void op_u(Buf *b, unsigned o, uint64_t imm) { put(b, o); put_uleb(b, imm); }
static void c64(Buf *b, int64_t v) { put(b, OP_I64_CONST); put_sleb(b, v); }
static void c32(Buf *b, int64_t v) { put(b, OP_I32_CONST); put_sleb(b, v); }
static void blk(Buf *b, unsigned o, unsigned type) { put(b, o); put(b, type); }
static void mem_op(Buf *b, unsigned o) { put(b, o); put(b, 3u); put(b, 0u); }
static void get2(Buf *b) { op_u(b, OP_LOCAL_GET, 0u); op_u(b, OP_LOCAL_GET, 1u); }

/* The divisor guard of src/wasm.c for the local Y. */
static void guard(Buf *b, uint64_t y) {
  op_u(b, OP_LOCAL_GET, y); op_u(b, OP_LOCAL_GET, y); op(b, OP_I64_EQZ);
  op(b, OP_I64_EXTEND_I32_U); op(b, OP_I64_OR);
}

/* Writes the module of the NFNS functions to `mod`. Function 0 has the
 * export name `f`. */
static void build(const Fn *fns, unsigned nfns, int variant) {
  static const unsigned char head[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  unsigned i, k;
  unsigned globals = variant == M_OLD ? 1u : 2u;
  mod.n = 0u;
  sec.n = 0u;
  for (i = 0u; i < 8u; i++) put(&mod, head[i]);
  put_uleb(&sec, nfns);
  for (i = 0u; i < nfns; i++) {
    put(&sec, 0x60u);
    put_uleb(&sec, fns[i].params);
    for (k = 0u; k < fns[i].params; k++) put(&sec, WASM_VAL_I64);
    put(&sec, 1u);
    put(&sec, WASM_VAL_I64);
  }
  end_section(&mod, 1u);
  if (variant == M_IMPORT) {
    put(&sec, 1u); put_str(&sec, "a"); put_str(&sec, "b"); put(&sec, 0u); put(&sec, 0u);
    end_section(&mod, 2u);
  }
  put_uleb(&sec, nfns);
  for (i = 0u; i < nfns; i++) put_uleb(&sec, i);
  end_section(&mod, 3u);
  put(&sec, 1u);
  if (variant == M_NO_MAX) { put(&sec, 0u); put(&sec, 1u); }
  else { put(&sec, 1u); put(&sec, 1u); put(&sec, variant == M_MAX_ABOVE ? 2u : 1u); }
  end_section(&mod, 5u);
  put(&sec, globals);
  for (i = 0u; i < globals; i++) {
    put(&sec, WASM_VAL_I64); put(&sec, 1u); put(&sec, OP_I64_CONST); put(&sec, 0u); put(&sec, OP_END);
  }
  end_section(&mod, 6u);
  put(&sec, variant == M_OLD ? 1u : 2u);
  if (variant == M_BAD_UTF8) { put(&sec, 1u); put(&sec, 0xFFu); }
  else put_str(&sec, "f");
  put(&sec, 0u);
  put(&sec, 0u);
  if (variant != M_OLD) { put_str(&sec, "memory"); put(&sec, 2u); put(&sec, 0u); }
  end_section(&mod, 7u);
  put_uleb(&sec, nfns);
  for (i = 0u; i < nfns; i++) {
    size_t locals_len = fns[i].locals == 0u ? 1u : 2u + uleb_len(fns[i].locals);
    put_uleb(&sec, locals_len + fns[i].code->n + 1u);
    if (fns[i].locals == 0u) put(&sec, 0u);
    else { put(&sec, 1u); put_uleb(&sec, fns[i].locals); put(&sec, WASM_VAL_I64); }
    put_buf(&sec, fns[i].code);
    put(&sec, OP_END);
  }
  end_section(&mod, 10u);
}

/* ---- The load and run helpers ---- */

/* Loads the bytes of `mod`; with VALIDATE, also validates the module. *M
 * gets the module, or NULL. */
static WasmErr load_built(WasmModule **m, int validate) {
  char eb[128];
  uint32_t ctrl = 0u;
  WasmErr err;
  *m = NULL;
  err = wasm_module_load(mod.b, mod.n, m, eb, sizeof eb);
  if (err == WASM_OK && validate) err = wasm_module_validate_all(*m, &ctrl, eb, sizeof eb);
  if (err != WASM_OK && *m != NULL) { wasm_module_free(*m); *m = NULL; }
  return err;
}

static WasmErr run(const Fn *fns, unsigned nfns, int variant, const uint64_t *args, unsigned argc,
                   uint64_t limit, uint64_t *res) {
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  WasmStats st;
  char eb[128];
  uint32_t idx = 0u, np = 0u, nr = 0u;
  WasmErr err;
  *res = 0u;
  build(fns, nfns, variant);
  err = load_built(&m, 1);
  if (err != WASM_OK) return err;
  err = wasm_instance_new(m, &inst);
  if (err == WASM_OK && !wasm_find_export_func(m, "f", &idx, &np, &nr)) err = WASM_ERR_NO_EXPORT;
  if (err == WASM_OK) err = wasm_call(inst, idx, args, argc, limit, res, &st, eb, sizeof eb);
  if (inst != NULL) wasm_instance_free(inst);
  wasm_module_free(m);
  return err;
}

/* Runs the one function of `code_a` with the arguments A and B. */
static WasmErr run1(unsigned params, unsigned locals, uint64_t a, uint64_t b, uint64_t limit, uint64_t *res) {
  Fn fn;
  uint64_t args[2];
  fn.params = params; fn.locals = locals; fn.code = &code_a;
  args[0] = a; args[1] = b;
  return run(&fn, 1u, M_HOST, args, params, limit, res);
}

/* The result of the load and validation of the one function of `code_a`. */
static WasmErr reject1(unsigned params, int variant) {
  Fn fn;
  WasmModule *m = NULL;
  WasmErr err;
  fn.params = params; fn.locals = 0u; fn.code = &code_a;
  build(&fn, 1u, variant);
  err = load_built(&m, 1);
  if (m != NULL) wasm_module_free(m);
  return err;
}

/* The result of the static no-trap check of the one function of `code_a`. */
static WasmErr notrap1(void) {
  Fn fn;
  WasmModule *m = NULL;
  char eb[128];
  WasmErr err;
  fn.params = 2u; fn.locals = 0u; fn.code = &code_a;
  build(&fn, 1u, M_HOST);
  err = load_built(&m, 1);
  if (err == WASM_OK) err = wasm_module_check_notrap(m, eb, sizeof eb);
  if (m != NULL) wasm_module_free(m);
  return err;
}

/* ---- The tests ---- */

typedef struct { unsigned op; int is_cmp; uint64_t a, b, want; const char *name; } BinRow;

static void test_binops(void) {
  static const BinRow rows[] = {
    {OP_I64_ADD, 0, UINT64_MAX, 2u, 1u, "i64.add wraps"},
    {OP_I64_SUB, 0, 1u, 2u, UINT64_MAX, "i64.sub wraps"},
    {OP_I64_MUL, 0, UINT64_C(1) << 63, 2u, 0u, "i64.mul wraps"},
    {OP_I64_DIV_U, 0, UINT64_MAX, 2u, UINT64_MAX / 2u, "i64.div_u is unsigned"},
    {OP_I64_REM_U, 0, UINT64_MAX, 10u, 5u, "i64.rem_u is unsigned"},
    {OP_I64_AND, 0, 0xF0F0u, 0xFF00u, 0xF000u, "i64.and"},
    {OP_I64_OR, 0, 0xF0F0u, 0x0F00u, 0xFFF0u, "i64.or"},
    {OP_I64_SHR_U, 0, UINT64_C(1) << 63, 63u, 1u, "i64.shr_u"},
    {OP_I64_SHR_U, 0, 8u, 65u, 4u, "i64.shr_u count mod 64"},
    {OP_I64_EQ, 1, 7u, 7u, 1u, "i64.eq equal"},
    {OP_I64_EQ, 1, 7u, (UINT64_C(1) << 32) | 7u, 0u, "i64.eq compares 64 bits"},
    {OP_I64_LT_U, 1, 1u, UINT64_MAX, 1u, "i64.lt_u is unsigned"},
    {OP_I64_LT_U, 1, 5u, 5u, 0u, "i64.lt_u equal"},
    {OP_I64_LE_U, 1, 5u, 5u, 1u, "i64.le_u equal"},
    {OP_I64_LE_U, 1, UINT64_MAX, 1u, 0u, "i64.le_u is unsigned"},
    {OP_I64_GE_U, 1, UINT64_MAX, 1u, 1u, "i64.ge_u is unsigned"},
    {OP_I64_GE_U, 1, 1u, 2u, 0u, "i64.ge_u less"}
  };
  size_t i;
  for (i = 0u; i < sizeof rows / sizeof rows[0]; i++) {
    uint64_t res = 0u;
    WasmErr err;
    get2(begin(&code_a));
    op(&code_a, rows[i].op);
    if (rows[i].is_cmp) op(&code_a, OP_I64_EXTEND_I32_U);
    err = run1(2u, 0u, rows[i].a, rows[i].b, 0u, &res);
    check_val(err, res, rows[i].want, rows[i].name);
  }
}

static void test_values(void) {
  uint64_t res = 0u;
  WasmErr err;
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op(&code_a, OP_I64_EQZ); op(&code_a, OP_I64_EXTEND_I32_U);
  err = run1(1u, 0u, 0u, 0u, 0u, &res); check_val(err, res, 1u, "i64.eqz of 0");
  err = run1(1u, 0u, UINT64_C(1) << 32, 0u, 0u, &res); check_val(err, res, 0u, "i64.eqz tests 64 bits");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op(&code_a, OP_I32_WRAP_I64); op(&code_a, OP_I64_EXTEND_I32_U);
  err = run1(1u, 0u, (UINT64_C(1) << 32) | 5u, 0u, 0u, &res); check_val(err, res, 5u, "i32.wrap_i64");
  err = run1(1u, 0u, UINT64_MAX, 0u, 0u, &res); check_val(err, res, 0xFFFFFFFFu, "i64.extend_i32_u is unsigned");
  c64(begin(&code_a), 7); c64(&code_a, 9); op_u(&code_a, OP_LOCAL_GET, 0u); op(&code_a, OP_I32_WRAP_I64);
  op(&code_a, OP_SELECT);
  err = run1(1u, 0u, 1u, 0u, 0u, &res); check_val(err, res, 7u, "select takes the first value");
  err = run1(1u, 0u, 0u, 0u, 0u, &res); check_val(err, res, 9u, "select takes the second value");
  c32(begin(&code_a), -1); op(&code_a, OP_I64_EXTEND_I32_U);
  err = run1(0u, 0u, 0u, 0u, 0u, &res); check_val(err, res, 0xFFFFFFFFu, "i32.const -1");
  c64(begin(&code_a), -1);
  err = run1(0u, 0u, 0u, 0u, 0u, &res); check_val(err, res, UINT64_MAX, "i64.const -1");
  c64(begin(&code_a), INT64_MIN);
  err = run1(0u, 0u, 0u, 0u, 0u, &res); check_val(err, res, UINT64_C(1) << 63, "i64.const of the minimum");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); c64(&code_a, 3); op(&code_a, OP_I64_ADD);
  op_u(&code_a, OP_LOCAL_TEE, 1u); op_u(&code_a, OP_LOCAL_GET, 1u); op(&code_a, OP_I64_MUL);
  err = run1(1u, 1u, 2u, 0u, 0u, &res); check_val(err, res, 25u, "local.tee");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op_u(&code_a, OP_GLOBAL_SET, 1u);
  op_u(&code_a, OP_GLOBAL_GET, 1u); op_u(&code_a, OP_GLOBAL_GET, 1u); op(&code_a, OP_I64_ADD);
  err = run1(1u, 0u, 21u, 0u, 0u, &res); check_val(err, res, 42u, "global.set and global.get");
  c32(begin(&code_a), 8); op_u(&code_a, OP_LOCAL_GET, 0u); mem_op(&code_a, OP_I64_STORE);
  c32(&code_a, 8); mem_op(&code_a, OP_I64_LOAD);
  err = run1(1u, 0u, UINT64_C(0x0102030405060708), 0u, 0u, &res);
  check_val(err, res, UINT64_C(0x0102030405060708), "i64.store and i64.load");
}

/* The sum 1 + 2 + ... + local 0, in local 1. */
static void sum_loop(Buf *b) {
  blk(begin(b), OP_BLOCK, WASM_VAL_EMPTY); blk(b, OP_LOOP, WASM_VAL_EMPTY);
  op_u(b, OP_LOCAL_GET, 0u); op(b, OP_I64_EQZ); op_u(b, OP_BR_IF, 1u);
  op_u(b, OP_LOCAL_GET, 1u); op_u(b, OP_LOCAL_GET, 0u); op(b, OP_I64_ADD); op_u(b, OP_LOCAL_SET, 1u);
  op_u(b, OP_LOCAL_GET, 0u); c64(b, 1); op(b, OP_I64_SUB); op_u(b, OP_LOCAL_SET, 0u);
  op_u(b, OP_BR, 0u);
  op(b, OP_END); op(b, OP_END);
  op_u(b, OP_LOCAL_GET, 1u);
}

static void test_control(void) {
  static const uint64_t table_want[4] = {100u, 200u, 300u, 300u};
  static const uint64_t table_arg[4] = {0u, 1u, 2u, 9u};
  uint64_t res = 0u, arg = 20u;
  WasmErr err;
  Fn fns[2];
  size_t i;
  sum_loop(&code_a);
  err = run1(1u, 1u, 100u, 0u, 0u, &res); check_val(err, res, 5050u, "block, loop, br, br_if, local.set");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op(&code_a, OP_I64_EQZ); blk(&code_a, OP_IF, WASM_VAL_I64);
  c64(&code_a, 10); op(&code_a, OP_ELSE); c64(&code_a, 20); op(&code_a, OP_END);
  err = run1(1u, 0u, 0u, 0u, 0u, &res); check_val(err, res, 10u, "if takes the then part");
  err = run1(1u, 0u, 1u, 0u, 0u, &res); check_val(err, res, 20u, "if takes the else part");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op(&code_a, OP_I32_WRAP_I64); blk(&code_a, OP_IF, WASM_VAL_EMPTY);
  c64(&code_a, 5); op_u(&code_a, OP_LOCAL_SET, 0u); op(&code_a, OP_END); op_u(&code_a, OP_LOCAL_GET, 0u);
  err = run1(1u, 0u, 1u, 0u, 0u, &res); check_val(err, res, 5u, "if with no else, condition 1");
  err = run1(1u, 0u, 0u, 0u, 0u, &res); check_val(err, res, 0u, "if with no else, condition 0");
  blk(begin(&code_a), OP_BLOCK, WASM_VAL_EMPTY); blk(&code_a, OP_BLOCK, WASM_VAL_EMPTY);
  blk(&code_a, OP_BLOCK, WASM_VAL_EMPTY);
  op_u(&code_a, OP_LOCAL_GET, 0u); op(&code_a, OP_I32_WRAP_I64);
  op_u(&code_a, OP_BR_TABLE, 2u); put_uleb(&code_a, 0u); put_uleb(&code_a, 1u); put_uleb(&code_a, 2u);
  op(&code_a, OP_END); c64(&code_a, 100); op(&code_a, OP_RETURN);
  op(&code_a, OP_END); c64(&code_a, 200); op(&code_a, OP_RETURN);
  op(&code_a, OP_END); c64(&code_a, 300);
  for (i = 0u; i < 4u; i++) {
    err = run1(1u, 0u, table_arg[i], 0u, 0u, &res);
    check_val(err, res, table_want[i], "br_table and return");
  }
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op_u(&code_a, OP_CALL, 1u); c64(&code_a, 1); op(&code_a, OP_I64_ADD);
  op_u(begin(&code_b), OP_LOCAL_GET, 0u); c64(&code_b, 2); op(&code_b, OP_I64_MUL);
  fns[0].params = 1u; fns[0].locals = 0u; fns[0].code = &code_a;
  fns[1].params = 1u; fns[1].locals = 0u; fns[1].code = &code_b;
  err = run(fns, 2u, M_OLD, &arg, 1u, 0u, &res); check_val(err, res, 41u, "call");
}

static void test_traps(void) {
  uint64_t res = 0u;
  size_t i;
  get2(begin(&code_a)); op(&code_a, OP_I64_DIV_U);
  check_err(run1(2u, 0u, 1u, 0u, 0u, &res), WASM_TRAP_DIV_ZERO, "i64.div_u by 0 traps");
  get2(begin(&code_a)); op(&code_a, OP_I64_REM_U);
  check_err(run1(2u, 0u, 1u, 0u, 0u, &res), WASM_TRAP_DIV_ZERO, "i64.rem_u by 0 traps");
  c32(begin(&code_a), 65528); mem_op(&code_a, OP_I64_LOAD);
  check_val(run1(0u, 0u, 0u, 0u, 0u, &res), res, 0u, "i64.load of the last 8 bytes");
  c32(begin(&code_a), 65529); mem_op(&code_a, OP_I64_LOAD);
  check_err(run1(0u, 0u, 0u, 0u, 0u, &res), WASM_TRAP_OOB, "i64.load after the memory traps");
  c32(begin(&code_a), -1); mem_op(&code_a, OP_I64_LOAD);
  check_err(run1(0u, 0u, 0u, 0u, 0u, &res), WASM_TRAP_OOB, "i64.load at 0xFFFFFFFF traps");
  c32(begin(&code_a), 65529); c64(&code_a, 1); mem_op(&code_a, OP_I64_STORE); c64(&code_a, 0);
  check_err(run1(0u, 0u, 0u, 0u, 0u, &res), WASM_TRAP_OOB, "i64.store after the memory traps");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op_u(&code_a, OP_CALL, 0u);
  check_err(run1(1u, 0u, 0u, 0u, 0u, &res), WASM_TRAP_CALL_DEPTH, "recursion with no end traps");
  begin(&code_a);
  for (i = 0u; i < 300u; i++) c64(&code_a, 0);
  op_u(&code_a, OP_LOCAL_GET, 0u); op_u(&code_a, OP_CALL, 0u);
  for (i = 0u; i < 300u; i++) op(&code_a, OP_I64_ADD);
  check_err(run1(1u, 0u, 0u, 0u, 0u, &res), WASM_TRAP_STACK_OVERFLOW, "recursion with 300 operands traps");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op_u(&code_a, OP_CALL, 0u);
  check_err(run1(1u, 2000u, 0u, 0u, 0u, &res), WASM_TRAP_LOCALS_OVERFLOW, "recursion with 2000 locals traps");
  blk(begin(&code_a), OP_LOOP, WASM_VAL_EMPTY); op_u(&code_a, OP_BR, 0u); op(&code_a, OP_END); c64(&code_a, 0);
  check_err(run1(0u, 0u, 0u, 0u, 1000u, &res), WASM_TRAP_STEP_LIMIT, "a loop with no end stops at the step limit");
  sum_loop(&code_a);
  check_err(run1(1u, 1u, 100u, 0u, 100u, &res), WASM_TRAP_STEP_LIMIT, "the step limit 100 stops the sum loop");
  check_val(run1(1u, 1u, 100u, 0u, 100000u, &res), res, 5050u, "the step limit 100000 lets the sum loop end");
  check(wasm_err_is_trap(WASM_TRAP_DIV_ZERO) && wasm_err_is_trap(WASM_TRAP_OOB) &&
        wasm_err_is_trap(WASM_TRAP_CALL_DEPTH) && wasm_err_is_trap(WASM_TRAP_STACK_OVERFLOW) &&
        wasm_err_is_trap(WASM_TRAP_LOCALS_OVERFLOW) && wasm_err_is_trap(WASM_TRAP_STEP_LIMIT),
        "each trap code is a trap");
  check(!wasm_err_is_trap(WASM_OK) && !wasm_err_is_trap(WASM_ERR_NOTRAP) && !wasm_err_is_trap(WASM_ERR_VALIDATE),
        "an error code is not a trap");
}

static void test_reject(void) {
  static const unsigned bad_ops[6] = {0x85u, 0x86u, 0x00u, 0x01u, 0x1Au, 0x7Bu};
  static const unsigned char leb_u32[5] = {0x80u, 0x80u, 0x80u, 0x80u, 0x10u};
  WasmModule *m = NULL;
  uint64_t res = 0u;
  size_t i, k;
  c64(begin(&code_a), 0);
  check_err(reject1(0u, M_HOST), WASM_OK, "the host-form module loads");
  check_err(reject1(0u, M_OLD), WASM_OK, "the old-form module loads");
  check_err(reject1(0u, M_IMPORT), WASM_ERR_IMPORT_REFUSED, "an import section is refused");
  check_err(reject1(0u, M_NO_MAX), WASM_ERR_MEMORY_LIMIT, "a memory with no maximum is refused");
  check_err(reject1(0u, M_MAX_ABOVE), WASM_ERR_MEMORY_LIMIT, "a memory maximum above the minimum is refused");
  check_err(reject1(0u, M_BAD_UTF8), WASM_ERR_SECTION, "an export name that is not UTF-8 is refused");
  for (i = 0u; i < 6u; i++) {
    get2(begin(&code_a)); op(&code_a, bad_ops[i]);
    check_err(reject1(2u, M_HOST), WASM_ERR_OPCODE, "an opcode outside src/wasmop.h is refused (0x85 is i64.xor, 0x86 is i64.shl)");
  }
  put(begin(&code_a), OP_LOCAL_GET);
  for (k = 0u; k < 5u; k++) put(&code_a, leb_u32[k]);
  check_err(reject1(1u, M_HOST), WASM_ERR_LEB, "a u32 LEB128 with more than 32 bits is refused");
  put(begin(&code_a), OP_I64_CONST);
  for (k = 0u; k < 9u; k++) put(&code_a, 0x80u);
  put(&code_a, 0x02u);
  check_err(reject1(0u, M_HOST), WASM_ERR_LEB, "a non-canonical signed LEB128 is refused");
  put(begin(&code_a), OP_I64_CONST);
  for (k = 0u; k < 10u; k++) put(&code_a, 0x80u);
  put(&code_a, 0x00u);
  check_err(reject1(0u, M_HOST), WASM_ERR_LEB, "a signed LEB128 of 11 bytes is refused");
  c64(begin(&code_a), 0); op(&code_a, OP_RETURN); c32(&code_a, 0); op(&code_a, OP_I64_EQZ);
  op(&code_a, OP_I64_EXTEND_I32_U);
  check_err(reject1(0u, M_HOST), WASM_ERR_VALIDATE, "a type error in dead code is refused");
  c64(begin(&code_a), 0); op(&code_a, OP_RETURN); c64(&code_a, 0); op(&code_a, OP_I64_EQZ);
  op(&code_a, OP_I64_EXTEND_I32_U);
  check_val(run1(0u, 0u, 0u, 0u, 0u, &res), res, 0u, "dead code with correct types is accepted");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); op(&code_a, OP_I64_EQZ);
  check_err(reject1(1u, M_HOST), WASM_ERR_VALIDATE, "an i32 result of an i64 function is refused");
  op(begin(&code_a), OP_I64_ADD);
  check_err(reject1(0u, M_HOST), WASM_ERR_VALIDATE, "an operand stack underflow is refused");
  op_u(begin(&code_a), OP_LOCAL_GET, 5u);
  check_err(reject1(1u, M_HOST), WASM_ERR_VALIDATE, "a local index out of range is refused");
  c64(begin(&code_a), 0); op_u(&code_a, OP_BR, 3u);
  check_err(reject1(0u, M_HOST), WASM_ERR_VALIDATE, "a label out of range is refused");
  c64(begin(&code_a), 0);
  check_err(reject1(0u, M_HOST), WASM_OK, "the module before the changes loads");
  put(&mod, 1u); put(&mod, 1u); put(&mod, 0u);
  check_err(load_built(&m, 1), WASM_ERR_SECTION, "a type section after the code section is refused");
  check_err(reject1(0u, M_HOST), WASM_OK, "the module loads again");
  mod.n -= 3u;
  check(load_built(&m, 1) != WASM_OK && m == NULL, "a module with no last 3 bytes is refused");
  check_err(reject1(0u, M_HOST), WASM_OK, "the module loads a third time");
  mod.b[0] = 0x01u;
  check_err(load_built(&m, 1), WASM_ERR_MAGIC, "a bad magic number is refused");
}

/* COUNT times `i64.const 1`, then COUNT - 1 times `i64.add`: the operand
 * stack has COUNT values at its highest point. */
static void const_tower(size_t count) {
  size_t i;
  begin(&code_a);
  for (i = 0u; i < count; i++) c64(&code_a, 1);
  for (i = 1u; i < count; i++) op(&code_a, OP_I64_ADD);
}

static void test_vstack_cap(void) {
  uint64_t res = 0u;
  check(WASM_VSTACK_CAP == 65535u, "WASM_VSTACK_CAP is 65535");
  const_tower(65535u);
  check_val(run1(0u, 0u, 0u, 0u, 0u, &res), res, 65535u, "65535 operands are accepted");
  const_tower(65536u);
  check_err(reject1(0u, M_HOST), WASM_ERR_VALIDATE, "65536 operands are refused");
}

static void test_notrap(void) {
  WasmModule *m = NULL;
  Fn fn;
  char eb[128];
  uint64_t res = 0u;
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); guard(&code_a, 1u); op(&code_a, OP_I64_DIV_U);
  check_err(notrap1(), WASM_OK, "i64.div_u with the guard passes the no-trap check");
  check_val(run1(2u, 0u, 7u, 0u, 0u, &res), res, 7u, "the guard makes the divisor 0 into 1");
  check_val(run1(2u, 0u, 7u, 2u, 0u, &res), res, 3u, "the guard keeps a divisor that is not 0");
  op_u(begin(&code_a), OP_LOCAL_GET, 0u); guard(&code_a, 1u); op(&code_a, OP_I64_REM_U);
  check_err(notrap1(), WASM_OK, "i64.rem_u with the guard passes the no-trap check");
  c32(begin(&code_a), 8); c64(&code_a, -5); mem_op(&code_a, OP_I64_STORE);
  blk(&code_a, OP_BLOCK, WASM_VAL_EMPTY); op_u(&code_a, OP_LOCAL_GET, 0u); op(&code_a, OP_I32_WRAP_I64);
  op_u(&code_a, OP_BR_TABLE, 1u); put_uleb(&code_a, 0u); put_uleb(&code_a, 0u); op(&code_a, OP_END);
  op_u(&code_a, OP_LOCAL_GET, 0u); guard(&code_a, 1u); op(&code_a, OP_I64_DIV_U);
  check_err(notrap1(), WASM_OK, "the no-trap check reads each kind of immediate");
  get2(begin(&code_a)); op(&code_a, OP_I64_DIV_U);
  check_err(notrap1(), WASM_ERR_NOTRAP, "i64.div_u with no guard fails the no-trap check");
  get2(begin(&code_a)); op(&code_a, OP_I64_REM_U);
  check_err(notrap1(), WASM_ERR_NOTRAP, "i64.rem_u with no guard fails the no-trap check");
  get2(begin(&code_a)); op_u(&code_a, OP_LOCAL_GET, 0u); op(&code_a, OP_I64_EQZ);
  op(&code_a, OP_I64_EXTEND_I32_U); op(&code_a, OP_I64_OR); op(&code_a, OP_I64_DIV_U);
  check_err(notrap1(), WASM_ERR_NOTRAP, "a guard of a different local fails the no-trap check");
  c64(begin(&code_a), 0); op(&code_a, OP_RETURN); get2(&code_a); op(&code_a, OP_I64_DIV_U);
  check_err(notrap1(), WASM_ERR_NOTRAP, "i64.div_u with no guard in dead code fails the no-trap check");
  c64(begin(&code_a), 0);
  fn.params = 0u; fn.locals = 0u; fn.code = &code_a;
  build(&fn, 1u, M_HOST);
  check_err(load_built(&m, 0), WASM_OK, "a module loads with no validation");
  if (m != NULL) {
    check_err(wasm_module_check_notrap(m, eb, sizeof eb), WASM_ERR_VALIDATE,
              "the no-trap check refuses a module that is not validated");
    wasm_module_free(m);
  }
}

/* The module forms, the memory functions, and a call after a trap. */
static void test_instance(void) {
  static const uint64_t two[2] = {11u, 22u};
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  WasmInfo info;
  WasmStats st;
  Fn fns[2];
  char eb[128];
  uint64_t res = 0u, word = 0u, args[2] = {1u, 0u};
  uint32_t idx = 9u, np = 0u, nr = 0u;
  int variant;
  get2(begin(&code_a)); op(&code_a, OP_I64_DIV_U);
  c32(begin(&code_b), 16); mem_op(&code_b, OP_I64_LOAD);
  fns[0].params = 2u; fns[0].locals = 0u; fns[0].code = &code_a;
  fns[1].params = 0u; fns[1].locals = 0u; fns[1].code = &code_b;
  for (variant = M_HOST; variant <= M_OLD; variant++) {
    build(fns, 2u, variant);
    check_err(load_built(&m, 1), WASM_OK, "the module of 2 functions loads");
    if (m == NULL) return;
    memset(&info, 0, sizeof info);
    wasm_module_info(m, &info);
    check(info.func_count == 2u && info.type_count == 2u && info.has_memory && info.mem_pages == 1u,
          "the module summary has 2 functions and 1 page");
    check(info.global_count == (variant == M_OLD ? 1u : 2u) && info.memory_exported == (variant == M_OLD ? 0 : 1) &&
          info.export_count == (variant == M_OLD ? 1u : 2u),
          "the module summary has the globals and exports of its form");
    check(wasm_find_export_func(m, "f", &idx, &np, &nr) && idx == 0u && np == 2u && nr == 1u, "the export f is function 0");
    check(!wasm_find_export_func(m, "nope", &idx, &np, &nr), "an unknown export is not found");
    check_err(wasm_instance_new(m, &inst), WASM_OK, "the instance starts");
    if (inst != NULL) {
      check(wasm_mem_bytes(inst) == 65536u, "the memory has 65536 bytes");
      check_err(wasm_call(inst, 0u, args, 1u, 0u, &res, &st, eb, sizeof eb), WASM_ERR_ARITY, "a wrong argument count is refused");
      check_err(wasm_call(inst, 0u, args, 2u, 0u, &res, &st, eb, sizeof eb), WASM_TRAP_DIV_ZERO, "the first call traps");
      args[1] = 1u;
      check_val(wasm_call(inst, 0u, args, 2u, 0u, &res, &st, eb, sizeof eb), res, 1u, "a call after a trap runs");
      args[1] = 0u;
      check_err(wasm_mem_write_u64s(inst, 16u, two, 2u), WASM_OK, "a memory write in range");
      check_val(wasm_call(inst, 1u, args, 0u, 0u, &res, &st, eb, sizeof eb), res, 11u, "the function reads the word of the host");
      check_val(wasm_mem_read_u64s(inst, 24u, &word, 1u), word, 22u, "a memory read in range");
      check_err(wasm_mem_write_u64s(inst, 65536u, two, 1u), WASM_TRAP_OOB, "a memory write out of range is refused");
      check_err(wasm_mem_read_u64s(inst, 65529u, &word, 1u), WASM_TRAP_OOB, "a memory read out of range is refused");
      wasm_instance_free(inst);
      inst = NULL;
    }
    wasm_module_free(m);
    m = NULL;
  }
}

/* ---- ABI metadata, enum tables, pack/unpack, decoders, and replay helpers ---- */

static void check_abi_err(AbiErr got, AbiErr want, const char *what) {
  if (got == want) passed++;
  else {
    failed++;
    printf("FAIL rampartd %s: want %s, got %s\n", what, abi_err_str(want), abi_err_str(got));
  }
}

static void test_abi_meta(void) {
  uint32_t i, j;
  int lists_ok = 1, entries_ok = 1, enums_ok = 1;
  AbiEntryId got_id = ABI_ENTRY_COUNT;
  for (i = 0u; i < ABI_LIST_FAMILY_COUNT; i++) {
    const AbiListDesc *ld = abi_list_desc((AbiListFamily)i);
    uint32_t want_bytes = ld != NULL ? 8u * (1u + ld->bound * ld->elem_words) : 0u;
    if (ld == NULL || ld->family != (AbiListFamily)i || ld->buffer_bytes != want_bytes)
      lists_ok = 0;
  }
  check(lists_ok && abi_list_desc(ABI_LIST_FAMILY_COUNT) == NULL,
        "all 23 ABI list descriptors match 8*(1+B*k)");

  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    const AbiEntryDesc *d = abi_entry_desc((AbiEntryId)i);
    uint64_t end_off = ABI_HOST_IN_BASE;
    if (d == NULL || d->id != (AbiEntryId)i || !abi_entry_by_name(d->name, &got_id) ||
        got_id != (AbiEntryId)i) {
      entries_ok = 0;
      continue;
    }
    if (!d->is_host) {
      if (d->out_words != 0u || d->n_in_lists != 0u || d->n_out_lists != 0u || d->heap_base != 0u)
        entries_ok = 0;
    } else {
      for (j = 0u; j < d->n_in_lists; j++) end_off += abi_list_desc(d->in_lists[j])->buffer_bytes;
      for (j = 0u; j < d->n_out_lists; j++) end_off += abi_list_desc(d->out_lists[j])->buffer_bytes;
      if (end_off != d->heap_base) entries_ok = 0;
    }
  }
  check(entries_ok && !abi_entry_by_name("noSuchT1Entry", &got_id),
        "all 47 ABI entry descriptors match docs/T1-ABI.md heap_base");
  check(abi_entry_in_offset(ABI_ENTRY_PROCESS_PENALTY, 1u) == 27912u &&
        abi_entry_out_offset(ABI_ENTRY_PROCESS_PENALTY, 2u) == 59680u &&
        abi_entry_out_offset(ABI_ENTRY_REPORT_PENALTY, 3u) == 64952u &&
        abi_entry_in_offset(ABI_ENTRY_CONN_HOOK, 5u) == 40808u &&
        abi_entry_out_offset(ABI_ENTRY_CONN_HOOK, 0u) == 42864u &&
        abi_entry_in_offset(ABI_ENTRY_EXCHANGE, 2u) == 30992u &&
        abi_entry_out_offset(ABI_ENTRY_EXCHANGE, 0u) == 57624u &&
        abi_entry_out_offset(ABI_ENTRY_PRUNE, 3u) == 73160u &&
        abi_entry_out_offset(ABI_ENTRY_KAD_PUT, 0u) == 41744u &&
        abi_entry_out_offset(ABI_ENTRY_CERT_TALLY, 0u) == 35080u,
        "frozen ABI byte offsets match docs/T1-ABI.md");

  for (i = 0u; i < ABI_ENUM_FAMILY_COUNT; i++) {
    uint32_t cnt = abi_enum_count((AbiEnumFamily)i);
    if (cnt == 0u || abi_enum_name((AbiEnumFamily)i, cnt) != NULL) enums_ok = 0;
    for (j = 0u; j < cnt; j++) {
      const char *nm = abi_enum_name((AbiEnumFamily)i, j);
      uint64_t parsed = 999u;
      if (nm == NULL || !abi_enum_parse((AbiEnumFamily)i, nm, &parsed) || parsed != (uint64_t)j)
        enums_ok = 0;
    }
  }
  check(enums_ok &&
        strcmp(abi_enum_name(ABI_ENUM_REPUTATION, 2u), "Banned") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_HOOK_RESULT, 3u), "ShareFull") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_SYNC_ADMIT, 2u), "DenyAtCapacity") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_KAD_VERDICT, 3u), "kadValueTooLarge") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_CERT_TALLY_VERDICT, 1u), "ctQuorumCleared") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_DECODE_VERDICT, 4u), "decLenMismatch") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_PRIMARY_GOSSIP_VERDICT, 7u), "InvalidEpochVote") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_WORKER_GOSSIP_VERDICT, 0u), "wgPrefetch") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_PEER_ACTION, 3u), "DisconnectPx") == 0 &&
        strcmp(abi_enum_name(ABI_ENUM_PENALTY_HISTORY, 1u), "histProtocol") == 0,
        "all 21 ABI enum tables round-trip and match frozen names");
}

static void fill_canary(WasmInstance *inst, uint64_t off, size_t nwords) {
  static const uint64_t canary = 0xDEADBEEFCAFEBABEULL;
  size_t i;
  for (i = 0u; i < nwords; i++) wasm_mem_write_u64s(inst, off + 8u * (uint64_t)i, &canary, 1u);
}

static void test_abi_pack_unpack(void) {
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  Fn fn;
  uint64_t bad_cnt = 0u, w = 0u;
  AbiExports exp;
  char eb[128];

  /* Build a minimal 1-page host module (65536 bytes >= largest carrier 40968 bytes). */
  c64(begin(&code_a), 0);
  fn.params = 0u; fn.locals = 0u; fn.code = &code_a;
  build(&fn, 1u, M_HOST);
  check_err(load_built(&m, 1), WASM_OK, "abi host test module loads");
  if (m == NULL) return;
  check_abi_err(abi_bind(m, &exp, eb, sizeof eb), ABI_ERR_EXPORT,
                "abi_bind rejects module missing T1 exports");
  check_err(wasm_instance_new(m, &inst), WASM_OK, "abi host test instance starts");
  if (inst == NULL) { wasm_module_free(m); return; }

  /* Depth-1 single-word and multi-word round-trips. */
  {
    AbiIpList ip_in, ip_out;
    AbiPrefetchPool pf_in, pf_out;
    AbiTempBans tb_in, tb_out;
    AbiCmdQueue cq_in, cq_out;
    AbiHeld h_in, h_out;
    AbiReserves r_in, r_out;
    AbiBlsKeys bk_in, bk_out;
    AbiKeyCounts kc_in, kc_out;
    AbiIpCounts ic_in, ic_out;
    AbiPeerIds pid_in, pid_out;
    AbiAddrs ad_in, ad_out;
    AbiRecordKeys rk_in, rk_out;
    AbiAttempts at_in, at_out;
    AbiGapSteps gs_in, gs_out;
    AbiEventQueue eq_in, eq_out;

    memset(&ip_in, 0, sizeof ip_in); ip_in.len = 2u; ip_in.items[0] = 10u; ip_in.items[1] = 20u;
    check_abi_err(abi_pack_ip_list(inst, 256u, &ip_in), ABI_OK, "pack IpList");
    check_abi_err(abi_unpack_ip_list(inst, 256u, &ip_out), ABI_OK, "unpack IpList");
    check(ip_out.len == 2u && ip_out.items[0] == 10u && ip_out.items[1] == 20u, "IpList round-trip");

    memset(&pf_in, 0, sizeof pf_in); pf_in.len = 1u; pf_in.items[0] = 777u;
    check_abi_err(abi_pack_prefetch_pool(inst, 256u, &pf_in), ABI_OK, "pack PrefetchPool");
    check_abi_err(abi_unpack_prefetch_pool(inst, 256u, &pf_out), ABI_OK, "unpack PrefetchPool");
    check(pf_out.len == 1u && pf_out.items[0] == 777u, "PrefetchPool round-trip");

    memset(&tb_in, 0, sizeof tb_in); tb_in.len = 2u;
    tb_in.items[0].peer = 7u; tb_in.items[0].tick = 40u;
    tb_in.items[1].peer = 9u; tb_in.items[1].tick = 80u;
    check_abi_err(abi_pack_temp_bans(inst, 256u, &tb_in), ABI_OK, "pack TempBans");
    check_abi_err(abi_unpack_temp_bans(inst, 256u, &tb_out), ABI_OK, "unpack TempBans");
    check(tb_out.len == 2u && tb_out.items[1].peer == 9u && tb_out.items[1].tick == 80u,
          "TempBans round-trip");

    memset(&cq_in, 0, sizeof cq_in); cq_in.len = 2u; cq_in.items[0] = 11u; cq_in.items[1] = 22u;
    check(abi_pack_cmd_queue(inst, 256u, &cq_in) == ABI_OK &&
          abi_unpack_cmd_queue(inst, 256u, &cq_out) == ABI_OK &&
          cq_out.len == 2u && cq_out.items[1] == 22u, "CmdQueue round-trip");

    memset(&h_in, 0, sizeof h_in); h_in.len = 1u; h_in.items[0].conn_id = 101u; h_in.items[0].peer = 7u;
    check(abi_pack_held(inst, 256u, &h_in) == ABI_OK &&
          abi_unpack_held(inst, 256u, &h_out) == ABI_OK &&
          h_out.len == 1u && h_out.items[0].conn_id == 101u && h_out.items[0].peer == 7u, "Held round-trip");

    memset(&r_in, 0, sizeof r_in); r_in.len = 1u; r_in.items[0].bls_key = 55u; r_in.items[0].free_count = 3u;
    check(abi_pack_reserves(inst, 256u, &r_in) == ABI_OK &&
          abi_unpack_reserves(inst, 256u, &r_out) == ABI_OK &&
          r_out.len == 1u && r_out.items[0].bls_key == 55u && r_out.items[0].free_count == 3u, "Reserves round-trip");

    memset(&bk_in, 0, sizeof bk_in); bk_in.len = 1u; bk_in.items[0] = 88u;
    check(abi_pack_bls_keys(inst, 256u, &bk_in) == ABI_OK &&
          abi_unpack_bls_keys(inst, 256u, &bk_out) == ABI_OK &&
          bk_out.len == 1u && bk_out.items[0] == 88u, "BlsKeys round-trip");

    memset(&kc_in, 0, sizeof kc_in); kc_in.len = 1u; kc_in.items[0].key = 100u; kc_in.items[0].count = 2u;
    check(abi_pack_key_counts(inst, 256u, &kc_in) == ABI_OK &&
          abi_unpack_key_counts(inst, 256u, &kc_out) == ABI_OK &&
          kc_out.len == 1u && kc_out.items[0].key == 100u && kc_out.items[0].count == 2u, "KeyCounts round-trip");

    memset(&ic_in, 0, sizeof ic_in); ic_in.len = 1u; ic_in.items[0].ip = 555u; ic_in.items[0].count = 4u;
    check(abi_pack_ip_counts(inst, 256u, &ic_in) == ABI_OK &&
          abi_unpack_ip_counts(inst, 256u, &ic_out) == ABI_OK &&
          ic_out.len == 1u && ic_out.items[0].ip == 555u && ic_out.items[0].count == 4u, "IpCounts round-trip");

    memset(&pid_in, 0, sizeof pid_in); pid_in.len = 1u; pid_in.items[0] = 42u;
    check(abi_pack_peer_ids(inst, 256u, &pid_in) == ABI_OK &&
          abi_unpack_peer_ids(inst, 256u, &pid_out) == ABI_OK &&
          pid_out.len == 1u && pid_out.items[0] == 42u, "PeerIds round-trip");

    memset(&ad_in, 0, sizeof ad_in); ad_in.len = 1u;
    ad_in.items[0].multiaddr = 91u; ad_in.items[0].ip.tag = 1u; ad_in.items[0].ip.ip = 555u;
    check(abi_pack_addrs(inst, 256u, &ad_in) == ABI_OK &&
          abi_unpack_addrs(inst, 256u, &ad_out) == ABI_OK &&
          ad_out.len == 1u && ad_out.items[0].multiaddr == 91u &&
          ad_out.items[0].ip.tag == 1u && ad_out.items[0].ip.ip == 555u, "Addrs round-trip");

    memset(&rk_in, 0, sizeof rk_in); rk_in.len = 1u; rk_in.items[0] = 19u;
    check(abi_pack_record_keys(inst, 256u, &rk_in) == ABI_OK &&
          abi_unpack_record_keys(inst, 256u, &rk_out) == ABI_OK &&
          rk_out.len == 1u && rk_out.items[0] == 19u, "RecordKeys round-trip");

    memset(&at_in, 0, sizeof at_in); at_in.len = 1u; at_in.items[0].peer = 7u; at_in.items[0].tick = 99u;
    check(abi_pack_attempts(inst, 256u, &at_in) == ABI_OK &&
          abi_unpack_attempts(inst, 256u, &at_out) == ABI_OK &&
          at_out.len == 1u && at_out.items[0].peer == 7u && at_out.items[0].tick == 99u, "Attempts round-trip");

    memset(&gs_in, 0, sizeof gs_in); gs_in.len = 1u; gs_in.items[0] = 12u;
    check(abi_pack_gap_steps(inst, 256u, &gs_in) == ABI_OK &&
          abi_unpack_gap_steps(inst, 256u, &gs_out) == ABI_OK &&
          gs_out.len == 1u && gs_out.items[0] == 12u, "GapSteps round-trip");

    memset(&eq_in, 0, sizeof eq_in); eq_in.len = 1u; eq_in.items[0].tag = 4u; eq_in.items[0].peer = 77u;
    check(abi_pack_event_queue(inst, 256u, &eq_in) == ABI_OK &&
          abi_unpack_event_queue(inst, 256u, &eq_out) == ABI_OK &&
          eq_out.len == 1u && eq_out.items[0].tag == 4u && eq_out.items[0].peer == 77u, "EventQueue round-trip");

    /* Bound rejection on pack, decode rejection on unpack, and memory alignment/range checks. */
    pf_in.len = ABI_CAP_PREFETCH_POOL + 1u;
    check_abi_err(abi_pack_prefetch_pool(inst, 256u, &pf_in), ABI_ERR_BOUND,
                  "pack PrefetchPool rejects len > 8");
    bad_cnt = ABI_CAP_PREFETCH_POOL + 1u;
    wasm_mem_write_u64s(inst, 256u, &bad_cnt, 1u);
    check_abi_err(abi_unpack_prefetch_pool(inst, 256u, &pf_out), ABI_ERR_DECODE,
                  "unpack PrefetchPool rejects count > 8");
    pf_in.len = 0u;
    check_abi_err(abi_pack_prefetch_pool(inst, 260u, &pf_in), ABI_ERR_MEMORY,
                  "pack rejects unaligned byte offset");
    check_abi_err(abi_pack_prefetch_pool(inst, 65528u, &pf_in), ABI_ERR_MEMORY,
                  "pack rejects buffer exceeding memory");
  }

  /* Larger depth-1 carriers (Roles, KadStore, EpochVotes, RejectedBatches) on heap. */
  {
    AbiRoles *rl_in = calloc(1u, sizeof *rl_in), *rl_out = calloc(1u, sizeof *rl_out);
    AbiKadStore *ks_in = calloc(1u, sizeof *ks_in), *ks_out = calloc(1u, sizeof *ks_out);
    AbiEpochVotes *ev_in = calloc(1u, sizeof *ev_in), *ev_out = calloc(1u, sizeof *ev_out);
    AbiRejectedBatches *rb_in = calloc(1u, sizeof *rb_in), *rb_out = calloc(1u, sizeof *rb_out);
    if (rl_in && rl_out && ks_in && ks_out && ev_in && ev_out && rb_in && rb_out) {
      rl_in->len = 1u;
      rl_in->items[0].peer = 7u;
      rl_in->items[0].policy.admission = 5u; /* normalizes to 1 */
      rl_in->items[0].policy.retention = 1u;
      rl_in->items[0].policy.protocol_exempt = 1u;
      rl_in->items[0].admitted = 9u; /* normalizes to 1 */
      check(abi_pack_roles(inst, 256u, rl_in) == ABI_OK &&
            abi_unpack_roles(inst, 256u, rl_out) == ABI_OK &&
            rl_out->len == 1u && rl_out->items[0].peer == 7u &&
            rl_out->items[0].policy.admission == 1u &&
            rl_out->items[0].policy.load_exempt == 0u &&
            rl_out->items[0].admitted == 1u, "Roles round-trip and Flag normalization");

      ks_in->len = 1u;
      ks_in->items[0].rec_key = 10u; ks_in->items[0].rec_val = 88u;
      ks_in->items[0].rec_bytes = 500u; ks_in->items[0].sig = 60u; ks_in->items[0].eff = 61u;
      check(abi_pack_kad_store(inst, 256u, ks_in) == ABI_OK &&
            abi_unpack_kad_store(inst, 256u, ks_out) == ABI_OK &&
            ks_out->len == 1u && ks_out->items[0].rec_key == 10u &&
            ks_out->items[0].eff == 61u, "KadStore round-trip");

      ev_in->len = 1u;
      ev_in->items[0].author = 5u; ev_in->items[0].epoch = 2u; ev_in->items[0].seq = 3u;
      check(abi_pack_epoch_votes(inst, 256u, ev_in) == ABI_OK &&
            abi_unpack_epoch_votes(inst, 256u, ev_out) == ABI_OK &&
            ev_out->len == 1u && ev_out->items[0].author == 5u &&
            ev_out->items[0].seq == 3u, "EpochVotes round-trip");

      rb_in->len = 2u; rb_in->items[0] = 11u; rb_in->items[1] = 22u;
      check(abi_pack_rejected_batches(inst, 256u, rb_in) == ABI_OK &&
            abi_unpack_rejected_batches(inst, 256u, rb_out) == ABI_OK &&
            rb_out->len == 2u && rb_out->items[1] == 22u, "RejectedBatches round-trip");
    }
    free(rl_in); free(rl_out); free(ks_in); free(ks_out);
    free(ev_in); free(ev_out); free(rb_in); free(rb_out);
  }

  /* Depth-2 carriers: PeerTable, Discovery, Exchange, CertTallies. */
  {
    AbiPeerTable *pt_in = calloc(1u, sizeof *pt_in), *pt_out = calloc(1u, sizeof *pt_out);
    AbiDiscovery *ds_in = calloc(1u, sizeof *ds_in), *ds_out = calloc(1u, sizeof *ds_out);
    AbiExchange *ex_in = calloc(1u, sizeof *ex_in), *ex_out = calloc(1u, sizeof *ex_out);
    AbiCertTallies *ct_in = calloc(1u, sizeof *ct_in), *ct_out = calloc(1u, sizeof *ct_out);
    if (pt_in && pt_out && ds_in && ds_out && ex_in && ex_out && ct_in && ct_out) {
      /* PeerTable: 27-word fixed stride, inner IpList zero-padded. */
      pt_in->len = 1u;
      pt_in->items[0].peer = 7u;
      pt_in->items[0].score.tel.neg = 1u; pt_in->items[0].score.tel.mag = 25u;
      pt_in->items[0].score.agg.neg = 0u; pt_in->items[0].score.agg.mag = 5u;
      pt_in->items[0].score.last_updated = 10u;
      pt_in->items[0].history = 1u;
      pt_in->items[0].status.tag = 5u; pt_in->items[0].status.payload = 50u;
      pt_in->items[0].ips.len = 2u;
      pt_in->items[0].ips.items[0] = 555u; pt_in->items[0].ips.items[1] = 666u;
      pt_in->items[0].routable = 1u;
      fill_canary(inst, 256u, 30u);
      check_abi_err(abi_pack_peer_table(inst, 256u, pt_in), ABI_OK, "pack PeerTable");
      wasm_mem_read_u64s(inst, 256u + 8u * (1u + 12u), &w, 1u);
      check(w == 0u, "PeerTable unused inner IpList slot is zero-padded");
      check_abi_err(abi_unpack_peer_table(inst, 256u, pt_out), ABI_OK, "unpack PeerTable");
      check(pt_out->len == 1u && pt_out->items[0].peer == 7u &&
            pt_out->items[0].score.tel.neg == 1u && pt_out->items[0].score.tel.mag == 25u &&
            pt_out->items[0].history == 1u && pt_out->items[0].status.tag == 5u &&
            pt_out->items[0].status.payload == 50u && pt_out->items[0].ips.len == 2u &&
            pt_out->items[0].ips.items[1] == 666u && pt_out->items[0].routable == 1u,
            "PeerTable depth-2 round-trip");
      pt_in->items[0].ips.len = ABI_CAP_IP_LIST + 1u;
      check_abi_err(abi_pack_peer_table(inst, 256u, pt_in), ABI_ERR_BOUND,
                    "pack PeerTable rejects inner ips.len > 16");
      bad_cnt = ABI_CAP_IP_LIST + 1u;
      wasm_mem_write_u64s(inst, 256u + 8u * (1u + 9u), &bad_cnt, 1u);
      check_abi_err(abi_unpack_peer_table(inst, 256u, pt_out), ABI_ERR_DECODE,
                    "unpack PeerTable rejects corrupt inner ips.len > 16");

      /* Discovery: 26-word fixed stride, inner Addrs zero-padded. */
      ds_in->len = 1u;
      ds_in->items[0].peer = 9u;
      ds_in->items[0].addrs.len = 1u;
      ds_in->items[0].addrs.items[0].multiaddr = 77u;
      ds_in->items[0].addrs.items[0].ip.tag = 1u;
      ds_in->items[0].addrs.items[0].ip.ip = 555u;
      fill_canary(inst, 256u, 30u);
      check_abi_err(abi_pack_discovery(inst, 256u, ds_in), ABI_OK, "pack Discovery");
      wasm_mem_read_u64s(inst, 256u + 8u * (1u + 5u), &w, 1u);
      check(w == 0u, "Discovery unused inner Addrs slot is zero-padded");
      check_abi_err(abi_unpack_discovery(inst, 256u, ds_out), ABI_OK, "unpack Discovery");
      check(ds_out->len == 1u && ds_out->items[0].peer == 9u &&
            ds_out->items[0].addrs.len == 1u && ds_out->items[0].addrs.items[0].ip.ip == 555u,
            "Discovery depth-2 round-trip");
      ds_in->items[0].addrs.len = ABI_CAP_ADDRS + 1u;
      check_abi_err(abi_pack_discovery(inst, 256u, ds_in), ABI_ERR_BOUND,
                    "pack Discovery rejects inner addrs.len > 8");

      /* Exchange: 28-word fixed stride. */
      ex_in->len = 1u;
      ex_in->items[0].peer = 12u;
      ex_in->items[0].addrs.len = 1u;
      ex_in->items[0].addrs.items[0].multiaddr = 33u;
      ex_in->items[0].addrs.items[0].ip.tag = 1u;
      ex_in->items[0].addrs.items[0].ip.ip = 444u;
      ex_in->items[0].dialable = 1u;
      ex_in->items[0].in_scope = 1u;
      check_abi_err(abi_pack_exchange(inst, 256u, ex_in), ABI_OK, "pack Exchange");
      check_abi_err(abi_unpack_exchange(inst, 256u, ex_out), ABI_OK, "unpack Exchange");
      check(ex_out->len == 1u && ex_out->items[0].peer == 12u &&
            ex_out->items[0].addrs.items[0].multiaddr == 33u &&
            ex_out->items[0].dialable == 1u && ex_out->items[0].in_scope == 1u,
            "Exchange depth-2 round-trip");

      /* CertTallies: 68-word fixed stride, inner BlsKeys zero-padded. */
      ct_in->len = 1u;
      ct_in->items[0].digest = 99u;
      ct_in->items[0].seq = 2u;
      ct_in->items[0].count = 2u;
      ct_in->items[0].signers.len = 2u;
      ct_in->items[0].signers.items[0] = 11u;
      ct_in->items[0].signers.items[1] = 22u;
      fill_canary(inst, 256u, 70u);
      check_abi_err(abi_pack_cert_tallies(inst, 256u, ct_in), ABI_OK, "pack CertTallies");
      wasm_mem_read_u64s(inst, 256u + 8u * (1u + 6u), &w, 1u);
      check(w == 0u, "CertTallies unused inner BlsKeys slot is zero-padded");
      check_abi_err(abi_unpack_cert_tallies(inst, 256u, ct_out), ABI_OK, "unpack CertTallies");
      check(ct_out->len == 1u && ct_out->items[0].digest == 99u &&
            ct_out->items[0].count == 2u && ct_out->items[0].signers.len == 2u &&
            ct_out->items[0].signers.items[1] == 22u, "CertTallies depth-2 round-trip");
      ct_in->items[0].signers.len = ABI_CAP_BLS_KEYS + 1u;
      check_abi_err(abi_pack_cert_tallies(inst, 256u, ct_in), ABI_ERR_BOUND,
                    "pack CertTallies rejects inner signers.len > 64");
      bad_cnt = ABI_CAP_BLS_KEYS + 1u;
      wasm_mem_write_u64s(inst, 256u + 8u * (1u + 3u), &bad_cnt, 1u);
      check_abi_err(abi_unpack_cert_tallies(inst, 256u, ct_out), ABI_ERR_DECODE,
                    "unpack CertTallies rejects corrupt inner signers.len > 64");
    }
    free(pt_in); free(pt_out); free(ds_in); free(ds_out);
    free(ex_in); free(ex_out); free(ct_in); free(ct_out);
  }
  wasm_instance_free(inst);
  wasm_module_free(m);
}

static void test_abi_decoders(void) {
  static const uint64_t w6[6] = {1u, 45u, 0u, 12u, 300u, 2u};
  static const uint64_t w5[5] = {1u, 0u, 1u, 1u, 0u};
  static const uint64_t w3[3] = {10u, 20u, 3u};
  static const uint64_t w2[2] = {7u, 8u};
  AbiScoreOut sc;
  AbiPolicy pol;
  AbiProcessPenaltyOut pp;
  AbiBanStateOut bs;
  AbiEvicted ev;
  AbiShareOut sh;
  AbiPublicShareOut ps;
  AbiPoolOut po;
  AbiReservedPoolOut rp;
  AbiBudgetOut bo;
  AbiConnConnectedOut cc;
  AbiHoldStepOut hs;
  AbiHoldUse hu;
  AbiClassUse cu;
  AbiAmpStepOut am;
  AbiDecodeFrameOut df;

  abi_decode_score_out(w6, &sc);
  check(sc.score.tel.neg == 1u && sc.score.tel.mag == 45u && sc.score.agg.neg == 0u &&
        sc.score.agg.mag == 12u && sc.score.last_updated == 300u && sc.rep_tag == 2u,
        "abi_decode_score_out");
  abi_decode_policy(w5, &pol);
  check(pol.admission == 1u && pol.retention == 0u && pol.load_exempt == 1u &&
        pol.protocol_exempt == 1u && pol.record_budget == 0u, "abi_decode_policy");
  abi_decode_process_penalty(w3, &pp);
  check(pp.banned_total == 10u && pp.disconnected == 20u && pp.action_tag == 3u,
        "abi_decode_process_penalty");
  abi_decode_ban_state(w2, &bs);
  check(bs.banned_total == 7u && bs.disconnected == 8u, "abi_decode_ban_state");
  abi_decode_evicted(w2, &ev);
  check(ev.tag == 7u && ev.peer == 8u, "abi_decode_evicted");
  abi_decode_share_out(w3, &sh);
  check(sh.share_cap == 10u && sh.share_per_peer == 20u && sh.result_tag == 3u,
        "abi_decode_share_out");
  abi_decode_public_share(w2, &ps);
  check(ps.share_cap == 7u && ps.share_per_peer == 8u, "abi_decode_public_share");
  abi_decode_pool_out(w3, &po);
  check(po.pub_free == 10u && po.per_key == 20u && po.permit_source_tag == 3u,
        "abi_decode_pool_out");
  abi_decode_reserved_pool(w2, &rp);
  check(rp.pub_free == 7u && rp.per_key == 8u, "abi_decode_reserved_pool");
  abi_decode_budget_out(w2, &bo);
  check(bo.occ_connections == 7u && bo.admit_result_tag == 8u, "abi_decode_budget_out");
  abi_decode_conn_connected(w3, &cc);
  check(cc.banned_total == 10u && cc.disconnected == 20u && cc.connect_result_tag == 3u,
        "abi_decode_conn_connected");
  abi_decode_hold_step(w3, &hs);
  check(hs.hold.used == 10u && hs.hold.at == 20u && hs.lease_flag == 3u, "abi_decode_hold_step");
  abi_decode_hold_use(w2, &hu);
  check(hu.used == 7u && hu.at == 8u, "abi_decode_hold_use");
  abi_decode_class_use(w2, &cu);
  check(cu.held == 7u && cu.mine == 8u, "abi_decode_class_use");
  abi_decode_amp_step(w3, &am);
  check(am.ledger.work == 10u && am.ledger.bytes == 20u && am.amp_ok_flag == 3u,
        "abi_decode_amp_step");
  abi_decode_decode_frame(w3, &df);
  check(df.ledger.work == 10u && df.ledger.bytes == 20u && df.verdict_tag == 3u,
        "abi_decode_decode_frame");
}

static void test_replay_helpers(void) {
  RampartConfig cfg;
  uint64_t v = 0u;
  FILE *f;
  char *line;
  RampartLineErr lerr = REPLAY_LINE_OK;
  const unsigned char raw[] = {'a', 'b', '\r', '\n', 'c', '\0', 'd', '\n'};

  rampart_config_defaults(&cfg);
  check(cfg.scale == 1u && cfg.halflife == 300u && cfg.ban_ticks == 1800u &&
        cfg.share_cap == 78u && cfg.max_body == 4194304u && cfg.gossip_max_bytes == 24579u &&
        cfg.class_cap[5] == 10u, "rampart_config_defaults match frozen values");

  check(rampart_parse_u64("0", &v) && v == 0u &&
        rampart_parse_u64("0x1aF", &v) && v == 431u &&
        rampart_parse_u64("18446744073709551615", &v) && v == UINT64_MAX &&
        !rampart_parse_u64("18446744073709551616", &v) &&
        !rampart_parse_u64("-1", &v) && !rampart_parse_u64("", &v),
        "rampart_parse_u64 accepts strict decimal/hex and rejects overflow");

  f = tmpfile();
  check(f != NULL, "tmpfile opens for rampart_read_line test");
  if (f != NULL) {
    fwrite(raw, 1u, sizeof raw, f);
    rewind(f);
    line = rampart_read_line(f, &lerr);
    check(line != NULL && lerr == REPLAY_LINE_OK && strcmp(line, "ab") == 0,
          "rampart_read_line strips CRLF");
    free(line);
    line = rampart_read_line(f, &lerr);
    check(line == NULL && lerr == REPLAY_LINE_NUL,
          "rampart_read_line rejects NUL byte with REPLAY_LINE_NUL");
    fclose(f);
  }
}

/* ---- Synthetic T1 module and in-process replay stream tests ---- */

/* Builds a 2-page module with all T1 exports. The first function's type
 * and the linear memory export name can vary for ABI binding tests. */
static void build_t1(const Fn fns[ABI_ENTRY_COUNT], uint8_t first_param_type,
                     uint8_t first_result_type, const char *memory_name) {
  static const unsigned char head[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  uint32_t i, k;
  mod.n = 0u;
  sec.n = 0u;
  for (i = 0u; i < 8u; i++) put(&mod, head[i]);
  put_uleb(&sec, ABI_ENTRY_COUNT);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    put(&sec, 0x60u);
    put_uleb(&sec, fns[i].params);
    for (k = 0u; k < fns[i].params; k++)
      put(&sec, i == 0u && k == 0u ? first_param_type : WASM_VAL_I64);
    put(&sec, 1u);
    put(&sec, i == 0u ? first_result_type : WASM_VAL_I64);
  }
  end_section(&mod, 1u);
  put_uleb(&sec, ABI_ENTRY_COUNT);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) put_uleb(&sec, i);
  end_section(&mod, 3u);
  put(&sec, 1u); put(&sec, 1u); put(&sec, 2u); put(&sec, 2u);
  end_section(&mod, 5u);
  put(&sec, 2u);
  for (i = 0u; i < 2u; i++) {
    put(&sec, WASM_VAL_I64); put(&sec, 1u); put(&sec, OP_I64_CONST); put(&sec, 0u); put(&sec, OP_END);
  }
  end_section(&mod, 6u);
  put_uleb(&sec, ABI_ENTRY_COUNT + 1u);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    const AbiEntryDesc *d = abi_entry_desc((AbiEntryId)i);
    put_str(&sec, d->name);
    put(&sec, 0u);
    put_uleb(&sec, i);
  }
  put_str(&sec, memory_name); put(&sec, 2u); put(&sec, 0u);
  end_section(&mod, 7u);
  put_uleb(&sec, ABI_ENTRY_COUNT);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    size_t locals_len = fns[i].locals == 0u ? 1u : 2u + uleb_len(fns[i].locals);
    put_uleb(&sec, locals_len + fns[i].code->n + 1u);
    if (fns[i].locals == 0u) put(&sec, 0u);
    else { put(&sec, 1u); put_uleb(&sec, fns[i].locals); put(&sec, WASM_VAL_I64); }
    put_buf(&sec, fns[i].code);
    put(&sec, OP_END);
  }
  end_section(&mod, 10u);
}

/* Builds and loads the synthetic T1 probe module. holdStepT1 stores
 * (charge, tick, old_used) into the flat out words [0, 8, 16] and returns
 * status 1 when charge == 1, status 2 when charge == 2, else status 0. */
static int make_t1_probe(WasmModule **m_out, WasmInstance **inst_out) {
  Fn fns[ABI_ENTRY_COUNT];
  char eb[128];
  uint32_t i;
  WasmErr err;
  *m_out = NULL;
  *inst_out = NULL;
  c64(begin(&code_a), 0);
  begin(&code_b);
  c32(&code_b, 0); op_u(&code_b, OP_LOCAL_GET, 6u); mem_op(&code_b, OP_I64_STORE);
  c32(&code_b, 8); op_u(&code_b, OP_LOCAL_GET, 5u); mem_op(&code_b, OP_I64_STORE);
  c32(&code_b, 16); op_u(&code_b, OP_LOCAL_GET, 3u); mem_op(&code_b, OP_I64_STORE);
  op_u(&code_b, OP_LOCAL_GET, 6u); c64(&code_b, 1); op(&code_b, OP_I64_EQ);
  op(&code_b, OP_I64_EXTEND_I32_U);
  op_u(&code_b, OP_LOCAL_GET, 6u); c64(&code_b, 2); op(&code_b, OP_I64_EQ);
  op(&code_b, OP_I64_EXTEND_I32_U); c64(&code_b, 2); op(&code_b, OP_I64_MUL);
  op(&code_b, OP_I64_ADD);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    const AbiEntryDesc *d = abi_entry_desc((AbiEntryId)i);
    fns[i].params = d->scalar_params;
    fns[i].locals = 0u;
    fns[i].code = i == (uint32_t)ABI_ENTRY_HOLD_STEP ? &code_b : &code_a;
  }
  build_t1(fns, WASM_VAL_I64, WASM_VAL_I64, "memory");
  err = load_built(m_out, 1);
  if (err != WASM_OK || *m_out == NULL) return 0;
  if (wasm_module_check_notrap(*m_out, eb, sizeof eb) != WASM_OK) {
    wasm_module_free(*m_out); *m_out = NULL;
    return 0;
  }
  if (wasm_instance_new(*m_out, inst_out) != WASM_OK || *inst_out == NULL) {
    wasm_module_free(*m_out); *m_out = NULL;
    return 0;
  }
  return 1;
}

static void test_abi_binding(void) {
  static const struct {
    uint8_t param_type, result_type;
    const char *memory_name;
    AbiErr expected;
    const char *description;
  } cases[] = {
    {WASM_VAL_I32, WASM_VAL_I64, "memory", ABI_ERR_EXPORT, "abi_bind rejects an i32 parameter"},
    {WASM_VAL_I64, WASM_VAL_I32, "memory", ABI_ERR_EXPORT, "abi_bind rejects an i32 result"},
    {WASM_VAL_I64, WASM_VAL_I64, "mem", ABI_ERR_MEMORY, "abi_bind requires the memory export name"}
  };
  Fn fns[ABI_ENTRY_COUNT];
  size_t k;
  uint32_t i;

  c32(begin(&code_a), 0);
  c64(begin(&code_b), 0);
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    fns[i].params = abi_entry_desc((AbiEntryId)i)->scalar_params;
    fns[i].locals = 0u;
    fns[i].code = &code_b;
  }
  for (k = 0u; k < sizeof cases / sizeof cases[0]; k++) {
    WasmModule *m = NULL;
    AbiExports exp;
    char eb[128];
    WasmErr err;
    fns[0].code = cases[k].result_type == WASM_VAL_I32 ? &code_a : &code_b;
    build_t1(fns, cases[k].param_type, cases[k].result_type, cases[k].memory_name);
    err = load_built(&m, 1);
    check_err(err, WASM_OK, "ABI binding fixture validates as Wasm");
    if (err == WASM_OK)
      check_abi_err(abi_bind(m, &exp, eb, sizeof eb), cases[k].expected, cases[k].description);
    wasm_module_free(m);
  }
}

static void check_replay_status(RampartReplayStatus got, RampartReplayStatus want,
                                const char *what) {
  if (got == want) passed++;
  else {
    failed++;
    printf("FAIL rampartd %s: want %d, got %d\n", what, (int)want, (int)got);
  }
}

static RampartReplayStatus run_trace_bytes(WasmModule *m, WasmInstance *inst,
                                           const void *data, size_t len,
                                           RampartReplayReport *rep,
                                           char *errbuf, size_t errcap) {
  RampartReplayOpts opts;
  RampartReplayStatus st;
  FILE *f = tmpfile();
  opts.verbose = 0;
  opts.step_limit = WASM_STEP_LIMIT_DEFAULT;
  if (f == NULL) {
    memset(rep, 0, sizeof *rep);
    rep->status = REPLAY_ERROR;
    if (errbuf != NULL && errcap > 0u) snprintf(errbuf, errcap, "tmpfile failed");
    return REPLAY_ERROR;
  }
  if (len > 0u) fwrite(data, 1u, len, f);
  rewind(f);
  st = rampart_replay_stream(m, inst, f, &opts, rep, errbuf, errcap);
  fclose(f);
  return st;
}

static RampartReplayStatus run_trace_str(WasmModule *m, WasmInstance *inst,
                                         const char *trace,
                                         RampartReplayReport *rep,
                                         char *errbuf, size_t errcap) {
  return run_trace_bytes(m, inst, trace, strlen(trace), rep, errbuf, errcap);
}

static int capture_report_out(const RampartReplayReport *rep, int verbose,
                              char *buf, size_t cap, size_t *n_out) {
  FILE *f = tmpfile();
  int rc;
  size_t n = 0u;
  if (cap > 0u) buf[0] = '\0';
  *n_out = 0u;
  if (f == NULL) return -1;
  rc = verbose ? rampart_replay_write_verbose(f, rep) : rampart_replay_write_summary(f, rep);
  rewind(f);
  if (cap > 1u) {
    n = fread(buf, 1u, cap - 1u, f);
    buf[n] = '\0';
  }
  *n_out = n;
  fclose(f);
  return rc;
}

static void test_replay_errors(void) {
  static const unsigned char nul_trace[] = {
    't', 'i', 'c', 'k', ' ', '1', '\n',
    'h', 'o', 'l', 'd', '_', 's', 't', 'e', 'p', ' ', '\0', '5', '\n'
  };
  WasmModule *m = NULL, *bad_m = NULL;
  WasmInstance *inst = NULL, *bad_inst = NULL;
  RampartReplayReport rep;
  Fn fn;
  char eb[256], out[256], long_line[1024];
  size_t i, pos = 0u, n = 0u;
  int wrc;

  check(make_t1_probe(&m, &inst), "synthetic T1 probe module builds, validates, and passes notrap");
  if (m == NULL || inst == NULL) return;

  check_replay_status(run_trace_bytes(m, inst, nul_trace, sizeof nul_trace, &rep, eb, sizeof eb),
                      REPLAY_ERROR, "NUL byte in trace input returns REPLAY_ERROR");
  check(rep.status == REPLAY_ERROR && strcmp(eb, "line 2: NUL byte in trace input") == 0,
        "NUL byte error message names line 2 and NUL byte");
  wrc = capture_report_out(&rep, 0, out, sizeof out, &n);
  check(wrc == 0 && n == 0u, "summary writer writes nothing for REPLAY_ERROR");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "unknown_cmd 1\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "unknown trace directive returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: unknown trace directive") == 0, "unknown trace directive message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "tick nope\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "bad tick argument returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: usage: tick <u64>") == 0, "bad tick message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "tick\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "tick without argument returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: usage: tick <u64>") == 0, "missing tick argument message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "expect val\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "short expect directive returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: bad expect directive") == 0, "short expect message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "expect bogus 1\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "unknown expect kind returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: unknown expect kind") == 0, "unknown expect kind message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "expect metric no_such == 0\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "unknown expect metric returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: unknown metric name") == 0, "unknown metric name message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "expect status 0\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "expect status with no prior step returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: expect status requires a preceding step") == 0,
        "expect status without step message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "allow_overflow 1\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "allow_overflow with argument returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: allow_overflow takes no arguments") == 0,
        "allow_overflow argument message");
  rampart_replay_report_free(&rep);

  for (i = 0u; i < 257u && pos + 2u < sizeof long_line; i++) {
    long_line[pos++] = 'a';
    long_line[pos++] = ' ';
  }
  long_line[pos++] = '\n';
  long_line[pos] = '\0';
  check_replay_status(run_trace_str(m, inst, long_line, &rep, eb, sizeof eb),
                      REPLAY_ERROR, "line with 257 tokens returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: too many tokens on one line") == 0, "too many tokens message");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "hold_step 2\n", &rep, eb, sizeof eb),
                      REPLAY_ERROR, "host status > 1 returns REPLAY_ERROR");
  check(strcmp(eb, "line 1: unexpected host status from Wasm") == 0,
        "unexpected host status message");
  rampart_replay_report_free(&rep);

  check_replay_status(rampart_replay_file(m, inst, NULL, NULL, &rep, eb, sizeof eb),
                      REPLAY_ERROR, "rampart_replay_file rejects NULL path");
  check(strcmp(eb, "null trace path") == 0, "NULL trace path message");
  rampart_replay_report_free(&rep);

  c64(begin(&code_a), 0);
  fn.params = 0u; fn.locals = 0u; fn.code = &code_a;
  build(&fn, 1u, M_HOST);
  if (load_built(&bad_m, 1) == WASM_OK && wasm_instance_new(bad_m, &bad_inst) == WASM_OK) {
    check_replay_status(run_trace_str(bad_m, bad_inst, "tick 1\n", &rep, eb, sizeof eb),
                        REPLAY_ERROR, "non-T1 module fails abi_bind before trace parsing");
    check(strstr(eb, "missing export") != NULL, "abi_bind failure names missing export");
    rampart_replay_report_free(&rep);
  }
  if (bad_inst != NULL) wasm_instance_free(bad_inst);
  if (bad_m != NULL) wasm_module_free(bad_m);
  wasm_instance_free(inst);
  wasm_module_free(m);
}

static void test_replay_fail_and_overflow(void) {
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  RampartReplayReport rep;
  char eb[256], out[256];
  size_t n = 0u;
  int wrc;

  if (!make_t1_probe(&m, &inst)) {
    check(0, "synthetic T1 probe builds for fail and overflow tests");
    return;
  }

  check_replay_status(run_trace_str(m, inst, "# comment\nhold_step 5\nexpect val 99\n",
                                    &rep, eb, sizeof eb),
                      REPLAY_FAIL, "failing expect val returns REPLAY_FAIL");
  check(rep.status == REPLAY_FAIL && rep.steps_total == 1u && rep.wasm_calls == 1u &&
        rep.asserts_passed == 0u && rep.asserts_failed == 1u && rep.fail_step == 1u &&
        rep.fail_line == 3u && strcmp(rep.fail_reason, "expect val got 0 want 99") == 0,
        "failing expect val sets asserts_failed, fail_step, fail_line, fail_reason");
  wrc = capture_report_out(&rep, 0, out, sizeof out, &n);
  check(wrc == 1 && strcmp(out, "fail step=1 line=3 reason=expect val got 0 want 99\n") == 0,
        "summary writer formats failing expect val");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "hold_step 5\nexpect status 1\n",
                                    &rep, eb, sizeof eb),
                      REPLAY_FAIL, "failing expect status returns REPLAY_FAIL");
  check(rep.asserts_failed == 1u && rep.fail_step == 1u && rep.fail_line == 2u &&
        strcmp(rep.fail_reason, "expect status got 0 want 1") == 0,
        "failing expect status records reason");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "hold_step 5\nexpect verdict yes\n",
                                    &rep, eb, sizeof eb),
                      REPLAY_FAIL, "failing expect verdict returns REPLAY_FAIL");
  check(rep.asserts_failed == 1u && rep.fail_step == 1u && rep.fail_line == 2u &&
        strcmp(rep.fail_reason, "expect verdict got no want yes") == 0,
        "failing expect verdict records reason");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "hold_step 5\nexpect metric hold_used == 9\n",
                                    &rep, eb, sizeof eb),
                      REPLAY_FAIL, "failing expect metric returns REPLAY_FAIL");
  check(rep.asserts_failed == 1u && rep.fail_step == 1u && rep.fail_line == 2u &&
        strcmp(rep.fail_reason, "expect metric hold_used got 5 want == 9") == 0,
        "failing expect metric records reason");
  rampart_replay_report_free(&rep);

  check_replay_status(run_trace_str(m, inst, "hold_step 5\nhold_step 1\nhold_step 7\n",
                                    &rep, eb, sizeof eb),
                      REPLAY_FAIL, "status 1 without allow_overflow returns REPLAY_FAIL");
  check(rep.status == REPLAY_FAIL && rep.steps_total == 2u && rep.wasm_calls == 2u &&
        rep.overflows == 1u && rep.fail_step == 2u && rep.fail_line == 2u &&
        strcmp(rep.fail_reason, "unexpected overflow (status=1)") == 0,
        "disallowed overflow stops replay and records step, line, reason");
  wrc = capture_report_out(&rep, 0, out, sizeof out, &n);
  check(wrc == 1 && strcmp(out, "fail step=2 line=2 reason=unexpected overflow (status=1)\n") == 0,
        "summary writer formats disallowed overflow");
  rampart_replay_report_free(&rep);

  wasm_instance_free(inst);
  wasm_module_free(m);
}

static void test_replay_rollback_and_report(void) {
  static const char trace[] =
    "tick 10\n"
    "allow_overflow\n"
    "hold_step 5\n"
    "expect status 0\n"
    "expect verdict no\n"
    "expect val 0\n"
    "expect metric hold_used == 5\n"
    "expect metric hold_at == 10\n"
    "tick 20\n"
    "hold_step 1\n"
    "expect status 1\n"
    "expect verdict overflow\n"
    "expect val 0\n"
    "expect metric hold_used == 5\n"
    "expect metric hold_at == 10\n"
    "expect metric overflows == 1\n"
    "tick 30\n"
    "hold_step 7\n"
    "expect status 0\n"
    "expect verdict yes\n"
    "expect val 5\n"
    "expect metric hold_used == 7\n"
    "expect metric hold_at == 30\n";
  static const char want_verbose[] =
    "step 1 line=3 tick=10 hold_step status=0 verdict=no val=0\n"
    "step 2 line=10 tick=20 hold_step status=1 verdict=overflow val=0\n"
    "step 3 line=18 tick=30 hold_step status=0 verdict=yes val=5\n";
  static const char want_summary[] =
    "ok steps=3 calls=3 asserts=16 overflows=1 peers=0/0 held=0/0 temp_bans=0/0"
    " kad=0/0 cmd=0/0 events=0 banned=0\n";
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  RampartReplayReport rep;
  char eb[256], out[512];
  size_t n = 0u;
  int wrc;

  if (!make_t1_probe(&m, &inst)) {
    check(0, "synthetic T1 probe builds for rollback and report test");
    return;
  }

  check_replay_status(run_trace_str(m, inst, trace, &rep, eb, sizeof eb),
                      REPLAY_OK, "allow_overflow rollback probe returns REPLAY_OK");
  check(rep.status == REPLAY_OK && eb[0] == '\0' && rep.steps_total == 3u &&
        rep.wasm_calls == 3u && rep.asserts_passed == 16u && rep.asserts_failed == 0u &&
        rep.overflows == 1u && rep.fail_step == 0u && rep.fail_line == 0u &&
        rep.fail_reason[0] == '\0' && rep.n_steps == 3u,
        "report counters match 3 steps, 16 asserts, 1 overflow");
  if (rep.n_steps == 3u) {
    check(rep.steps[0].step_idx == 1u && rep.steps[0].line_no == 3u &&
          rep.steps[0].tick == 10u && rep.steps[0].entry_id == ABI_ENTRY_HOLD_STEP &&
          strcmp(rep.steps[0].cmd_name, "hold_step") == 0 && rep.steps[0].wasm_status == 0u &&
          rep.steps[0].verdict_tag == 0u && strcmp(rep.steps[0].verdict_str, "no") == 0 &&
          rep.steps[0].scalar_val == 0u,
          "step 1 record matches hold_step 5");
    check(rep.steps[1].step_idx == 2u && rep.steps[1].line_no == 10u &&
          rep.steps[1].tick == 20u && rep.steps[1].entry_id == ABI_ENTRY_HOLD_STEP &&
          strcmp(rep.steps[1].cmd_name, "hold_step") == 0 && rep.steps[1].wasm_status == 1u &&
          rep.steps[1].verdict_tag == 0u && strcmp(rep.steps[1].verdict_str, "overflow") == 0 &&
          rep.steps[1].scalar_val == 0u,
          "step 2 record matches overflow hold_step 1");
    check(rep.steps[2].step_idx == 3u && rep.steps[2].line_no == 18u &&
          rep.steps[2].tick == 30u && rep.steps[2].entry_id == ABI_ENTRY_HOLD_STEP &&
          strcmp(rep.steps[2].cmd_name, "hold_step") == 0 && rep.steps[2].wasm_status == 0u &&
          rep.steps[2].verdict_tag == 5u && strcmp(rep.steps[2].verdict_str, "yes") == 0 &&
          rep.steps[2].scalar_val == 5u,
          "step 3 record confirms atomic rollback kept hold_used == 5");
  }
  wrc = capture_report_out(&rep, 1, out, sizeof out, &n);
  check(wrc == 1 && strcmp(out, want_verbose) == 0,
        "verbose writer matches all 3 step lines");
  wrc = capture_report_out(&rep, 0, out, sizeof out, &n);
  check(wrc == 1 && strcmp(out, want_summary) == 0,
        "summary writer matches ok line");
  rampart_replay_report_free(&rep);
  check(rep.steps == NULL && rep.n_steps == 0u && rep.steps_total == 0u,
        "rampart_replay_report_free zeroes report");

  wasm_instance_free(inst);
  wasm_module_free(m);
}

/* ---- S15 T2 JSON report unit tests (design section 6, tests 1..9) ---- */

static int capture_t2_line(const RampartReplayReport *rep, int with_records,
                           const JsonValue *props, char *buf, size_t cap,
                           size_t *n_out, Diag *diag_out) {
  Arena arena;
  Diag diag;
  JsonOut out;
  FILE *f = tmpfile();
  size_t n = 0u;
  int ok = 0;
  if (cap > 0u) buf[0] = '\0';
  *n_out = 0u;
  arena_init(&arena, (size_t)1u << 22);
  diag_init(&diag);
  if (f == NULL) {
    diag_fail(&diag, "IO", NULL, "tmpfile failed");
    if (diag_out != NULL) *diag_out = diag;
    arena_release(&arena);
    return 0;
  }
  out.arena = &arena;
  out.diag = &diag;
  out.def = "replay";
  out.data = NULL;
  out.len = 0u;
  out.cap = 0u;
  ok = t2_write_report(&out, rep, with_records, props) && out_line(&out, f);
  rewind(f);
  if (cap > 1u) {
    n = fread(buf, 1u, cap - 1u, f);
    buf[n] = '\0';
  }
  *n_out = n;
  fclose(f);
  if (diag_out != NULL) *diag_out = diag;
  arena_release(&arena);
  return ok;
}

static int json_num_eq(const JsonValue *v, const char *want) {
  return v != NULL && v->kind == JSON_NUMBER && v->len == strlen(want) &&
         memcmp(v->text, want, v->len) == 0;
}

static int json_str_eq(const JsonValue *v, const char *want) {
  return v != NULL && v->kind == JSON_STRING && v->len == strlen(want) &&
         memcmp(v->text, want, v->len) == 0;
}

static int write_tmp_file(const char *path, const char *bytes, size_t len) {
  FILE *f = fopen(path, "wb");
  size_t wrote;
  if (f == NULL) return 0;
  wrote = len == 0u ? 0u : fwrite(bytes, 1u, len, f);
  return fclose(f) == 0 && wrote == len;
}

static void test_t2_ok_fail_error_escape(void) {
  static const char want_ok[] =
    "{\"findings\":[],\"measures\":{\"amp_ok\":\"1\",\"ban_evasion_blocks\":1,"
    "\"banned_total\":\"1\",\"committee_permits_granted\":1,\"disconnected\":\"0\","
    "\"public_permits_denied\":2,\"score_min_seen\":\"-10\"},\"properties\":null,"
    "\"resource_bound\":{\"attempts\":{\"cap\":64,\"cur\":0,\"peak\":0},"
    "\"cert_tallies\":{\"cap\":64,\"cur\":0,\"peak\":0},"
    "\"cmd_queue\":{\"cap\":100,\"cur\":0,\"peak\":0},"
    "\"discovery\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"epoch_votes\":{\"cap\":1024,\"cur\":0,\"peak\":0},"
    "\"event_queue\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"held\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"ip_counts\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"kad_store\":{\"cap\":1024,\"cur\":0,\"peak\":0},"
    "\"occ_addrs\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"occ_peers\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"occ_prefixes\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"peer_table\":{\"cap\":128,\"cur\":2,\"peak\":3},"
    "\"prefetch_pool\":{\"cap\":8,\"cur\":0,\"peak\":0},"
    "\"rejected_batches\":{\"cap\":1024,\"cur\":0,\"peak\":0},"
    "\"reserves\":{\"cap\":64,\"cur\":1,\"peak\":2},"
    "\"roles\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"rx_pending\":{\"cap\":128,\"cur\":0,\"peak\":0},"
    "\"temp_bans\":{\"cap\":100,\"cur\":0,\"peak\":0}},"
    "\"schema_version\":1,\"trace\":{\"asserts_failed\":0,\"asserts_passed\":3,"
    "\"calls\":2,\"failure\":null,\"overflows\":0,\"records\":null,"
    "\"status\":\"OK\",\"steps\":2}}\n";
  RampartReplayReport rep;
  Arena arena;
  Diag diag;
  JsonOut jout;
  JsonValue root;
  const JsonValue *tr, *fl, *ms, *rb;
  char line[4096];
  size_t n = 0u;
  int ok;

  /* Test 1: hand-built OK report equals exact fixed JCS line. */
  memset(&rep, 0, sizeof rep);
  rep.status = REPLAY_OK;
  rep.steps_total = 2u;
  rep.wasm_calls = 2u;
  rep.asserts_passed = 3u;
  rep.measures.peer_table.cur = 2u;
  rep.measures.peer_table.peak = 3u;
  rep.measures.reserves.cur = 1u;
  rep.measures.reserves.peak = 2u;
  rep.measures.amp_ok = 1u;
  rep.measures.ban_evasion_blocks = 1u;
  rep.measures.banned_total = 1u;
  rep.measures.committee_permits_granted = 1u;
  rep.measures.public_permits_denied = 2u;
  rep.measures.score_min_seen = -10;
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  check(ok == 1 && !diag.set && n == strlen(want_ok) && strcmp(line, want_ok) == 0,
        "T2 test 1: hand-built OK report matches exact fixed JCS line");

  /* Test 2: FAIL report carries status, failure, asserts_failed, and measures. */
  memset(&rep, 0, sizeof rep);
  rep.status = REPLAY_FAIL;
  rep.steps_total = 2u;
  rep.wasm_calls = 2u;
  rep.asserts_passed = 4u;
  rep.asserts_failed = 1u;
  rep.fail_step = 2u;
  rep.fail_line = 9u;
  snprintf(rep.fail_reason, sizeof rep.fail_reason, "expect verdict got no want yes");
  rep.measures.score_min_seen = -50;
  rep.measures.peer_table.cur = 1u;
  rep.measures.peer_table.peak = 1u;
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  arena_init(&arena, (size_t)1u << 20);
  diag_init(&diag);
  check(ok == 1 && n > 1u && json_parse(&arena, line, n - 1u, &root, &diag),
        "T2 test 2: FAIL report emits valid JSON");
  tr = json_member(&root, "trace");
  fl = tr != NULL ? json_member(tr, "failure") : NULL;
  ms = json_member(&root, "measures");
  rb = json_member(&root, "resource_bound");
  check(tr != NULL && json_str_eq(json_member(tr, "status"), "FAIL") &&
        json_num_eq(json_member(tr, "asserts_failed"), "1") &&
        json_num_eq(json_member(tr, "asserts_passed"), "4"),
        "T2 test 2: FAIL trace status and assert counts");
  check(fl != NULL && fl->kind == JSON_OBJECT &&
        json_num_eq(json_member(fl, "line"), "9") &&
        json_num_eq(json_member(fl, "step"), "2") &&
        json_str_eq(json_member(fl, "reason"), "expect verdict got no want yes"),
        "T2 test 2: FAIL failure object holds line, step, reason");
  check(ms != NULL && json_str_eq(json_member(ms, "score_min_seen"), "-50") &&
        rb != NULL && json_num_eq(json_member(json_member(rb, "peer_table"), "cur"), "1"),
        "T2 test 2: FAIL report preserves measures and resource_bound");
  arena_release(&arena);

  /* Test 3: REPLAY_ERROR report returns 0 and writes nothing. */
  memset(&rep, 0, sizeof rep);
  rep.status = REPLAY_ERROR;
  arena_init(&arena, (size_t)1u << 20);
  diag_init(&diag);
  jout.arena = &arena;
  jout.diag = &diag;
  jout.def = "replay";
  jout.data = NULL;
  jout.len = 0u;
  jout.cap = 0u;
  ok = t2_write_report(&jout, &rep, 0, NULL);
  check(ok == 0 && jout.len == 0u && jout.data == NULL &&
        diag.set && strcmp(diag.code, "INTERNAL") == 0,
        "T2 test 3: REPLAY_ERROR returns 0 and writes nothing");
  arena_release(&arena);

  /* Test 4: fail_reason with quote, backslash, control char, invalid UTF-8. */
  memset(&rep, 0, sizeof rep);
  rep.status = REPLAY_FAIL;
  rep.steps_total = 1u;
  rep.wasm_calls = 1u;
  rep.asserts_failed = 1u;
  rep.fail_step = 1u;
  rep.fail_line = 3u;
  {
    static const unsigned char raw_reason[] = {
      'a', '"', 'b', '\\', 'c', 0x01, '\n', 'd', 0xff, 'e', '\0'
    };
    static const unsigned char want_decoded[] = {
      'a', '"', 'b', '\\', 'c', 0x01, '\n', 'd', 0xef, 0xbf, 0xbd, 'e', '\0'
    };
    FILE *f = tmpfile();
    memcpy(rep.fail_reason, raw_reason, sizeof raw_reason);
    arena_init(&arena, (size_t)1u << 20);
    diag_init(&diag);
    jout.arena = &arena;
    jout.diag = &diag;
    jout.def = "replay";
    jout.data = NULL;
    jout.len = 0u;
    jout.cap = 0u;
    ok = t2_write_report(&jout, &rep, 0, NULL);
    check(ok == 1 && jout.data != NULL && strstr(jout.data, "\\ufffd") != NULL &&
          strstr(jout.data, "\\u0001") != NULL,
          "T2 test 4: raw writer escapes control byte and invalid UTF-8 as U+FFFD");
    ok = ok && f != NULL && out_line(&jout, f);
    n = 0u;
    if (f != NULL) {
      rewind(f);
      n = fread(line, 1u, sizeof line - 1u, f);
      line[n] = '\0';
      fclose(f);
    }
    check(ok == 1 && n > 1u && strstr(line, "\\\"") != NULL &&
          strstr(line, "\\\\") != NULL && strstr(line, "\\u0001") != NULL &&
          strstr(line, "\\n") != NULL,
          "T2 test 4: JCS line escapes quote, backslash, control char, newline");
    diag_init(&diag);
    ok = n > 1u && json_parse(&arena, line, n - 1u, &root, &diag);
    tr = ok ? json_member(&root, "trace") : NULL;
    fl = tr != NULL ? json_member(tr, "failure") : NULL;
    check(fl != NULL && json_str_eq(json_member(fl, "reason"), (const char *)want_decoded),
          "T2 test 4: parsed reason decodes invalid UTF-8 byte to U+FFFD");
    arena_release(&arena);
  }
}

static void test_t2_numbers_records_caps_jcs(void) {
  static const struct {
    const char *name;
    uint64_t cap;
  } CAPS[19] = {
    {"attempts", ABI_CAP_ATTEMPTS},
    {"cert_tallies", ABI_CAP_CERT_TALLIES},
    {"cmd_queue", ABI_CAP_CMD_QUEUE},
    {"discovery", ABI_CAP_DISCOVERY},
    {"epoch_votes", ABI_CAP_EPOCH_VOTES},
    {"event_queue", ABI_CAP_EVENT_QUEUE},
    {"held", ABI_CAP_HELD},
    {"ip_counts", ABI_CAP_IP_COUNTS},
    {"kad_store", ABI_CAP_KAD_STORE},
    {"occ_addrs", ABI_CAP_KEY_COUNTS},
    {"occ_peers", ABI_CAP_KEY_COUNTS},
    {"occ_prefixes", ABI_CAP_KEY_COUNTS},
    {"peer_table", ABI_CAP_PEER_TABLE},
    {"prefetch_pool", ABI_CAP_PREFETCH_POOL},
    {"rejected_batches", ABI_CAP_REJECTED_BATCHES},
    {"reserves", ABI_CAP_RESERVES},
    {"roles", ABI_CAP_ROLES},
    {"rx_pending", ABI_CAP_PEER_IDS},
    {"temp_bans", ABI_CAP_TEMP_BANS}
  };
  RampartReplayReport rep;
  RampartStep steps[2];
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *ms, *rb, *tr, *recs, *s0, *s1;
  char line[8192];
  size_t n = 0u, i;
  int ok, all_caps_ok;

  /* Test 5: words > 2^53-1 are decimal strings; counts > 2^53-1 fail INTERNAL;
   * score_min_seen handles negative, 0, INT64_MIN. */
  memset(&rep, 0, sizeof rep);
  memset(steps, 0, sizeof steps);
  rep.status = REPLAY_OK;
  rep.steps_total = 2u;
  rep.wasm_calls = 2u;
  rep.measures.amp_ok = UINT64_MAX;
  rep.measures.banned_total = ((uint64_t)1u << 53) + 7u;
  rep.measures.disconnected = ((uint64_t)1u << 53);
  rep.measures.score_min_seen = INT64_MIN;
  steps[0].step_idx = 1u;
  steps[0].line_no = 4u;
  steps[0].tick = UINT64_MAX;
  steps[0].cmd_name = "score_penalty";
  steps[0].wasm_status = ((uint64_t)1u << 53) + 1u;
  steps[0].verdict_str = "Trusted";
  steps[0].scalar_val = UINT64_MAX - 1u;
  steps[1].step_idx = 2u;
  steps[1].line_no = 7u;
  steps[1].tick = 42u;
  steps[1].cmd_name = "pool_acquire";
  steps[1].wasm_status = 0u;
  steps[1].verdict_str = "Reserve";
  steps[1].scalar_val = 9u;
  rep.steps = steps;
  rep.n_steps = 2u;

  ok = capture_t2_line(&rep, 1, NULL, line, sizeof line, &n, &diag);
  arena_init(&arena, (size_t)1u << 20);
  diag_init(&diag);
  check(ok == 1 && n > 1u && json_parse(&arena, line, n - 1u, &root, &diag),
        "T2 test 5: words above 2^53-1 and INT64_MIN serialize cleanly");
  ms = json_member(&root, "measures");
  tr = json_member(&root, "trace");
  recs = tr != NULL ? json_member(tr, "records") : NULL;
  check(ms != NULL &&
        json_str_eq(json_member(ms, "amp_ok"), "18446744073709551615") &&
        json_str_eq(json_member(ms, "banned_total"), "9007199254740999") &&
        json_str_eq(json_member(ms, "disconnected"), "9007199254740992") &&
        json_str_eq(json_member(ms, "score_min_seen"), "-9223372036854775808"),
        "T2 test 5: measure words and INT64_MIN match exact decimal strings");

  /* Test 6: records array order and 7 fields with flag; null without flag. */
  check(recs != NULL && recs->kind == JSON_ARRAY && recs->count == 2u,
        "T2 test 6: trace.records has 2 elements when with_records is 1");
  s0 = recs != NULL ? recs->first : NULL;
  s1 = s0 != NULL ? s0->next : NULL;
  check(s0 != NULL && s0->kind == JSON_OBJECT && s0->count == 7u &&
        json_str_eq(json_member(s0, "entry"), "score_penalty") &&
        json_num_eq(json_member(s0, "line"), "4") &&
        json_str_eq(json_member(s0, "status"), "9007199254740993") &&
        json_num_eq(json_member(s0, "step"), "1") &&
        json_str_eq(json_member(s0, "tick"), "18446744073709551615") &&
        json_str_eq(json_member(s0, "val"), "18446744073709551614") &&
        json_str_eq(json_member(s0, "verdict"), "Trusted"),
        "T2 test 6: record 0 has all 7 fields and large-word strings");
  check(s1 != NULL && s1->kind == JSON_OBJECT && s1->count == 7u &&
        json_str_eq(json_member(s1, "entry"), "pool_acquire") &&
        json_num_eq(json_member(s1, "line"), "7") &&
        json_str_eq(json_member(s1, "status"), "0") &&
        json_num_eq(json_member(s1, "step"), "2") &&
        json_str_eq(json_member(s1, "tick"), "42") &&
        json_str_eq(json_member(s1, "val"), "9") &&
        json_str_eq(json_member(s1, "verdict"), "Reserve"),
        "T2 test 6: record 1 preserves step order and all 7 fields");

  /* Test 7: resource_bound has 19 keys and each cap equals ABI_CAP_*. */
  rb = json_member(&root, "resource_bound");
  all_caps_ok = rb != NULL && rb->kind == JSON_OBJECT && rb->count == 19u;
  for (i = 0u; all_caps_ok && i < 19u; i++) {
    char cap_s[32];
    const JsonValue *e = json_member(rb, CAPS[i].name);
    snprintf(cap_s, sizeof cap_s, "%llu", (unsigned long long)CAPS[i].cap);
    if (e == NULL || e->kind != JSON_OBJECT || e->count != 3u ||
        !json_num_eq(json_member(e, "cap"), cap_s) ||
        json_member(e, "cur") == NULL || json_member(e, "peak") == NULL)
      all_caps_ok = 0;
  }
  check(all_caps_ok, "T2 test 7: resource_bound has 19 keys with exact ABI_CAP_* caps");

  /* Test 8: JCS round trip gives identical bytes; keys are in JCS order. */
  {
    unsigned char jbytes[8192];
    JcsBuf jbuf = {jbytes, sizeof jbytes, 0u};
    JcsResult jr = jcs_write(&root, &jbuf);
    const char *p_find = strstr(line, "\"findings\":");
    const char *p_meas = strstr(line, "\"measures\":");
    const char *p_prop = strstr(line, "\"properties\":");
    const char *p_rb = strstr(line, "\"resource_bound\":");
    const char *p_sv = strstr(line, "\"schema_version\":");
    const char *p_tr = strstr(line, "\"trace\":");
    const char *p_rej = strstr(line, "\"rejected_batches\":");
    const char *p_res = strstr(line, "\"reserves\":");
    check(jr == JCS_OK && jbuf.len == n - 1u && memcmp(jbuf.bytes, line, n - 1u) == 0,
          "T2 test 8: json_parse then jcs_write round-trips byte-identically");
    check(p_find != NULL && p_meas > p_find && p_prop > p_meas && p_rb > p_prop &&
          p_sv > p_rb && p_tr > p_sv && p_rej != NULL && p_res > p_rej,
          "T2 test 8: top-level and resource_bound keys are in JCS order");
  }
  arena_release(&arena);

  /* Test 6 cont: records is null without flag even when n_steps > 0. */
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  arena_init(&arena, (size_t)1u << 20);
  diag_init(&diag);
  check(ok == 1 && json_parse(&arena, line, n - 1u, &root, &diag) &&
        json_member(json_member(&root, "trace"), "records")->kind == JSON_NULL,
        "T2 test 6: trace.records is null when with_records is 0");
  arena_release(&arena);

  /* Test 5 cont: score_min_seen = 0 and negative (-100). */
  rep.measures.score_min_seen = 0;
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  check(ok == 1 && strstr(line, "\"score_min_seen\":\"0\"") != NULL,
        "T2 test 5: score_min_seen 0 formats as \"0\"");
  rep.measures.score_min_seen = -100;
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  check(ok == 1 && strstr(line, "\"score_min_seen\":\"-100\"") != NULL,
        "T2 test 5: score_min_seen -100 formats as \"-100\"");

  /* Test 5 cont: host count > 2^53-1 fails out_line with INTERNAL and empty output. */
  rep.steps_total = ((uint64_t)1u << 53);
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  check(ok == 0 && n == 0u && diag.set && strcmp(diag.code, "INTERNAL") == 0,
        "T2 test 5: steps_total above 2^53-1 fails out_line with INTERNAL");
  rep.steps_total = 2u;
  rep.measures.ban_evasion_blocks = ((uint64_t)1u << 53);
  ok = capture_t2_line(&rep, 0, NULL, line, sizeof line, &n, &diag);
  check(ok == 0 && n == 0u && diag.set && strcmp(diag.code, "INTERNAL") == 0,
        "T2 test 5: ban_evasion_blocks above 2^53-1 fails out_line with INTERNAL");
}

static void test_t2_properties_and_replay(void) {
  static const char tmp_path[] = "/tmp/rampartdtool_t2_props.json";
  static const char good_props_line[] =
    "{\"diagnostics\":[],\"progress\":{\"laws_discharged\":1,\"laws_total\":1,"
    "\"parsed\":2,\"typed\":2},\"properties\":{\"cited_spans\":[{\"name\":\"Score\","
    "\"span\":\"crates/network-libp2p/src/peers/score.rs:18-33\",\"status\":\"SAME\"}],"
    "\"law_counts\":{\"assumed\":2,\"at_target\":2,\"discharged\":1,\"external\":3},"
    "\"properties\":[{\"class\":\"A1\",\"name\":\"scoreLawFloor\","
    "\"resource_bound\":null,\"trace\":null,\"verdict\":\"PROVED\"}],"
    "\"schema_version\":1},\"schema_version\":1}\n";
  static const char *bad_cases[] = {
    "{\"schema_version\":1,\"diagnostics\":[]}\n",
    "{\"schema_version\":1,\"properties\":null}\n",
    "{\"schema_version\":2,\"properties\":{}}\n",
    "{\"schema_version\":1,\"properties\":{\"a\":1,\"a\":2}}\n",
    "[1,2,3]\n",
    ""
  };
  static const char *bad_names[] = {
    "T2 test 9: rejects missing properties member",
    "T2 test 9: rejects null properties member",
    "T2 test 9: rejects schema_version 2",
    "T2 test 9: rejects duplicate key in properties",
    "T2 test 9: rejects non-object JSON root",
    "T2 test 9: rejects empty properties file"
  };
  Arena arena;
  Diag diag;
  const JsonValue *props = NULL;
  RampartReplayReport rep;
  char line[4096];
  size_t n = 0u, k;
  int ok;

  /* Test 9a: good --properties line embeds member unchanged. */
  check(write_tmp_file(tmp_path, good_props_line, strlen(good_props_line)),
        "T2 test 9: writes good properties temp file");
  arena_init(&arena, (size_t)1u << 20);
  diag_init(&diag);
  ok = t2_read_properties(&arena, tmp_path, &props, &diag);
  check(ok == 1 && props != NULL && props->kind == JSON_OBJECT && !diag.set,
        "T2 test 9: reads good properties line");
  if (ok) {
    unsigned char want_j[2048], got_j[2048];
    JcsBuf wb = {want_j, sizeof want_j, 0u};
    JcsBuf gb = {got_j, sizeof got_j, 0u};
    JsonValue root;
    const JsonValue *emb;
    memset(&rep, 0, sizeof rep);
    rep.status = REPLAY_OK;
    ok = capture_t2_line(&rep, 0, props, line, sizeof line, &n, &diag);
    check(ok == 1 && n > 1u && json_parse(&arena, line, n - 1u, &root, &diag),
          "T2 test 9: T2 report with properties emits valid JSON");
    emb = json_member(&root, "properties");
    check(emb != NULL && jcs_write(props, &wb) == JCS_OK &&
          jcs_write(emb, &gb) == JCS_OK && wb.len == gb.len &&
          memcmp(wb.bytes, gb.bytes, wb.len) == 0,
          "T2 test 9: embedded properties member is byte-identical to input");
  }
  arena_release(&arena);

  /* Test 9b..g: malformed --properties files fail cleanly. */
  for (k = 0u; k < sizeof bad_cases / sizeof bad_cases[0]; k++) {
    JsonValue sentinel;
    memset(&sentinel, 0, sizeof sentinel);
    check(write_tmp_file(tmp_path, bad_cases[k], strlen(bad_cases[k])),
          "T2 test 9: writes bad properties temp file");
    arena_init(&arena, (size_t)1u << 20);
    diag_init(&diag);
    props = &sentinel;
    ok = t2_read_properties(&arena, tmp_path, &props, &diag);
    check(ok == 0 && props == NULL && diag.set, bad_names[k]);
    arena_release(&arena);
  }
  remove(tmp_path);

  /* Test 9h: missing file fails cleanly. */
  {
    JsonValue sentinel;
    memset(&sentinel, 0, sizeof sentinel);
    arena_init(&arena, (size_t)1u << 20);
    diag_init(&diag);
    props = &sentinel;
    ok = t2_read_properties(&arena, "/tmp/rampartdtool_t2_missing_999.json", &props, &diag);
    check(ok == 0 && props == NULL && diag.set && strcmp(diag.code, "IO") == 0,
          "T2 test 9: rejects missing properties file with IO diagnostic");
    arena_release(&arena);
  }

  /* In-process synthetic replay -> T2 JSON report with records. */
  {
    WasmModule *m = NULL;
    WasmInstance *inst = NULL;
    char eb[256];
    if (make_t1_probe(&m, &inst)) {
      check_replay_status(run_trace_str(m, inst,
                                        "tick 10\nallow_overflow\nhold_step 5\n"
                                        "expect status 0\nhold_step 1\nexpect status 1\n",
                                        &rep, eb, sizeof eb),
                          REPLAY_OK, "T2 replay probe runs to REPLAY_OK");
      ok = capture_t2_line(&rep, 1, NULL, line, sizeof line, &n, &diag);
      arena_init(&arena, (size_t)1u << 20);
      diag_init(&diag);
      {
        JsonValue root;
        const JsonValue *tr, *recs;
        check(ok == 1 && n > 1u && json_parse(&arena, line, n - 1u, &root, &diag),
              "T2 replay probe emits valid JSON");
        tr = json_member(&root, "trace");
        recs = tr != NULL ? json_member(tr, "records") : NULL;
        check(tr != NULL && json_str_eq(json_member(tr, "status"), "OK") &&
              json_num_eq(json_member(tr, "steps"), "2") &&
              json_num_eq(json_member(tr, "overflows"), "1") &&
              json_num_eq(json_member(tr, "asserts_passed"), "2") &&
              recs != NULL && recs->kind == JSON_ARRAY && recs->count == 2u,
              "T2 replay probe records match 2 steps and 1 overflow");
      }
      arena_release(&arena);
      rampart_replay_report_free(&rep);
      wasm_instance_free(inst);
      wasm_module_free(m);
    } else {
      check(0, "T2 replay probe module builds");
    }
  }
}

int main(void) {
  test_binops();
  test_values();
  test_control();
  test_traps();
  test_reject();
  test_vstack_cap();
  test_notrap();
  test_instance();
  test_abi_meta();
  test_abi_pack_unpack();
  test_abi_decoders();
  test_abi_binding();
  test_replay_helpers();
  test_replay_errors();
  test_replay_fail_and_overflow();
  test_replay_rollback_and_report();
  test_t2_ok_fail_error_escape();
  test_t2_numbers_records_caps_jcs();
  test_t2_properties_and_replay();
  printf(failed == 0 ? "rampartd tests: %d passed\n" : "rampartd tests: %d passed, %d failed\n", passed, failed);
  return failed == 0 ? 0 : 1;
}
