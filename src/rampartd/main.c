/* rampartd: the C99 host of the Wasm modules of rampart-lang (S14).
 *   rampartd check MODULE.wasm
 *   rampartd call [--limit N] [--stats] MODULE.wasm ENTRY [ARGS...]
 *   rampartd call [--limit N] [--stats] MODULE.wasm -
 *   rampartd replay [--json] [--verbose] [--limit N] [--properties FILE] MODULE.wasm TRACE
 * `check` loads and validates the module, then does the static no-trap
 * check. It prints one summary line.
 * `call` prints the same lines as test/run-wasm.mjs. Each ARG is one of:
 *   a u64 (decimal, or 0x and hex digits): a scalar argument of ENTRY
 *   at:B:W0,W1,...  write the u64 words at memory byte B before the call
 *   out:N           after a call of status 0, print N words at byte 0 (N <= 32)
 *   mem:B:N         after a call of status 0, print N words at byte B
 * A call that has an at:, out: or mem: token is a host-form call. Before a
 * host-form call, rampartd sets each out: and mem: region to 0, then does
 * the at: writes. It prints `STATUS` (not host-form, or STATUS != 0),
 * `STATUS W0 W1 ...` (host-form and STATUS = 0), or `trap`. With `-`, each
 * line of stdin is one call `ENTRY [ARGS...]` on the same instance.
 * `replay` validates MODULE.wasm with the static no-trap check and replays
 * TRACE (or stdin with `-`) across all 47 frozen T1 entries.
 * `--limit N` sets the step limit of each call (0: no limit). `--stats`
 * prints one STATS line for each call on stderr. `--verbose` prints one line
 * for each event step before the replay summary line, or populates
 * `trace.records` when `--json` is set. `--json` prints one RFC 8785 (JCS)
 * T2 report line on stdout. `--properties FILE` (only with `--json`) embeds
 * the `properties` member of a `langc check --json` line unchanged.
 * Exit codes: 0 ok (for `call`, a trap is a result and gives 0), 1 `check`
 * rejects the module or `replay` fails an assertion or unallowed overflow,
 * 2 usage, IO, OOM, a bad call, a bad trace, a bad properties file, a trap
 * in `replay`, or a bad module. */
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "replay.h"
#include "t2report.h"
#include "wasm_interp.h"

enum {
  FILE_BYTES_MAX = 1 << 26, /* the largest module file: 64 MiB */
  T2_ARENA_LIMIT = 1 << 26, /* the T2 JSON arena limit: 64 MiB */
  SCALARS_MAX = 1024,       /* the most scalar arguments of one call */
  REGIONS_MAX = 64,         /* the most read regions, and the most at: tokens */
  TOKENS_MAX = 2048,        /* the most tokens of one stdin line */
  OUT_WORDS_MAX = 32,       /* the flat output header: IR_OUT_WORDS_MAX */
  ERR_CAP = 256
};

/* N words at memory byte AT. */
typedef struct { uint64_t at, n; } Region;
/* One at: token: COUNT words, from words.v[START], go to memory byte AT. */
typedef struct { uint64_t at; size_t start, count; } Write;
typedef struct { uint64_t *v; size_t len, cap; } Words;

/* One parsed call. */
typedef struct {
  uint64_t scalars[SCALARS_MAX];
  Region reads[REGIONS_MAX];
  Write writes[REGIONS_MAX];
  uint32_t nscalars, nreads, nwrites;
  Words words;
  int host;
} Call;

static const char replay_synopsis[] =
  "rampartd replay [--json] [--verbose] [--limit N] [--properties FILE] MODULE.wasm TRACE";

static int usage(void) {
  fputs("usage: rampartd check MODULE.wasm\n"
        "       rampartd call [--limit N] [--stats] MODULE.wasm ENTRY [ARGS...]\n"
        "       rampartd call [--limit N] [--stats] MODULE.wasm -\n", stderr);
  fprintf(stderr, "       %s\n", replay_synopsis);
  return 2;
}

/* Prints `rampartd: MSG` or `rampartd: MSG: ARG` on stderr. Returns 0. */
static int fail(const char *msg, const char *arg) {
  fprintf(stderr, "rampartd: %s%s%s\n", msg, arg == NULL ? "" : ": ", arg == NULL ? "" : arg);
  return 0;
}

static int replay_usage(int argc, char **argv) {
  int i;
  for (i = 0; i < argc && strncmp(argv[i], "--", 2u) == 0; i++) {
    if (strcmp(argv[i], "--json") == 0) {
      fail("usage", replay_synopsis);
      return 2;
    }
    if (strcmp(argv[i], "--limit") == 0 || strcmp(argv[i], "--properties") == 0)
      i++;
  }
  return usage();
}

/* A strict u64 in the N bytes at S: decimal digits, or 0x and hex digits.
 * No sign and no space. A value above UINT64_MAX is an error. */
static int parse_u64(const char *s, size_t n, uint64_t *out) {
  uint64_t v = 0u;
  unsigned base = 10u;
  size_t i = 0u;
  if (n > 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16u; i = 2u; }
  if (i >= n) return 0;
  for (; i < n; i++) {
    char c = s[i];
    unsigned d = 16u;
    if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
    if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a') + 10u;
    if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A') + 10u;
    if (d >= base || v > (UINT64_MAX - d) / base) return 0;
    v = v * base + d;
  }
  *out = v;
  return 1;
}

static int words_push(Words *w, uint64_t x) {
  if (w->len == w->cap) {
    size_t nc = w->cap == 0u ? 64u : w->cap * 2u;
    uint64_t *nv = nc <= SIZE_MAX / sizeof *nv ? realloc(w->v, nc * sizeof *nv) : NULL;
    if (nv == NULL) return 0;
    w->v = nv;
    w->cap = nc;
  }
  w->v[w->len++] = x;
  return 1;
}

/* Adds the read region of an out: or mem: token. A region of 0 words gives
 * no output, as in test/run-wasm.mjs. */
static int add_read(Call *c, uint64_t at, uint64_t n, const char *tok) {
  if (n == 0u) return 1;
  if (c->nreads == REGIONS_MAX) return fail("too many out: and mem: tokens", tok);
  c->reads[c->nreads].at = at;
  c->reads[c->nreads].n = n;
  c->nreads++;
  return 1;
}

/* at:B:W0,W1,... The word list can be empty. */
static int parse_at(Call *c, const char *tok) {
  const char *p = tok + 3;
  const char *colon = strchr(p, ':');
  Write *w = &c->writes[c->nwrites < REGIONS_MAX ? c->nwrites : 0u];
  if (colon == NULL || c->nwrites == REGIONS_MAX) return fail("bad at: token", tok);
  if (!parse_u64(p, (size_t)(colon - p), &w->at)) return fail("bad at: token", tok);
  w->start = c->words.len;
  w->count = 0u;
  p = colon + 1;
  while (*p != '\0') {
    size_t len = strcspn(p, ",");
    uint64_t v = 0u;
    if (!parse_u64(p, len, &v) || !words_push(&c->words, v)) return fail("bad at: token", tok);
    w->count++;
    p += len;
    if (p[0] == ',' && p[1] == '\0') return fail("bad at: token", tok);
    if (p[0] == ',') p++;
  }
  c->nwrites++;
  return 1;
}

static int parse_token(Call *c, const char *tok) {
  uint64_t a = 0u, n = 0u;
  const char *colon;
  if (strncmp(tok, "at:", 3u) == 0) {
    c->host = 1;
    return parse_at(c, tok);
  }
  if (strncmp(tok, "out:", 4u) == 0) {
    c->host = 1;
    if (!parse_u64(tok + 4, strlen(tok + 4), &n) || n > OUT_WORDS_MAX) return fail("bad out: token", tok);
    return add_read(c, 0u, n, tok);
  }
  if (strncmp(tok, "mem:", 4u) == 0) {
    c->host = 1;
    colon = strchr(tok + 4, ':');
    if (colon == NULL || !parse_u64(tok + 4, (size_t)(colon - (tok + 4)), &a) ||
        !parse_u64(colon + 1, strlen(colon + 1), &n))
      return fail("bad mem: token", tok);
    return add_read(c, a, n, tok);
  }
  if (c->nscalars == SCALARS_MAX || !parse_u64(tok, strlen(tok), &a)) return fail("bad argument", tok);
  c->scalars[c->nscalars++] = a;
  return 1;
}

/* N words at byte AT are in a memory of MEM bytes, and AT is a multiple of 8
 * (the rule of a BigUint64Array view in test/run-wasm.mjs). */
static int region_ok(uint64_t mem, uint64_t at, uint64_t n) {
  return at % 8u == 0u && at <= mem && n <= (mem - at) / 8u;
}

/* Sets the read regions of a host-form call to 0, then does its writes. */
static int prepare_host(WasmModule *m, WasmInstance *inst, const Call *c, const char *entry) {
  static const uint64_t zero = 0u;
  uint64_t mem = (uint64_t)wasm_mem_bytes(inst);
  uint64_t k;
  uint32_t i;
  WasmInfo info;
  wasm_module_info(m, &info);
  if (!info.memory_exported) return fail("a host-form call needs a module that exports its memory", entry);
  for (i = 0u; i < c->nreads; i++)
    if (!region_ok(mem, c->reads[i].at, c->reads[i].n)) return fail("a read region is not in the memory", entry);
  for (i = 0u; i < c->nwrites; i++)
    if (!region_ok(mem, c->writes[i].at, (uint64_t)c->writes[i].count))
      return fail("an at: region is not in the memory", entry);
  for (i = 0u; i < c->nreads; i++)
    for (k = 0u; k < c->reads[i].n; k++)
      if (wasm_mem_write_u64s(inst, c->reads[i].at + 8u * k, &zero, 1u) != WASM_OK)
        return fail("cannot write the memory", entry);
  for (i = 0u; i < c->nwrites; i++)
    if (c->writes[i].count > 0u &&
        wasm_mem_write_u64s(inst, c->writes[i].at, c->words.v + c->writes[i].start, c->writes[i].count) != WASM_OK)
      return fail("cannot write the memory", entry);
  return 1;
}

/* Runs the call TOKS[0] with the arguments TOKS[1..NTOK-1] and prints its
 * result line. Returns 0 when the call cannot run. */
static int run_call(WasmModule *m, WasmInstance *inst, Call *c, char **toks, size_t ntok,
                    uint64_t limit, int stats) {
  uint32_t fidx = 0u, params = 0u, results = 0u, i;
  uint64_t res = 0u, word = 0u, k;
  WasmStats st;
  WasmErr err;
  char eb[ERR_CAP];
  size_t t;
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  c->nscalars = c->nreads = c->nwrites = 0u;
  c->words.len = 0u;
  c->host = 0;
  if (!wasm_find_export_func(m, toks[0], &fidx, &params, &results)) return fail("no exported entry", toks[0]);
  for (t = 1u; t < ntok; t++)
    if (!parse_token(c, toks[t])) return 0;
  if (c->nscalars != params || results != 1u) return fail("wrong argument count for the entry", toks[0]);
  if (c->host && !prepare_host(m, inst, c, toks[0])) return 0;
  err = wasm_call(inst, fidx, c->scalars, c->nscalars, limit, &res, &st, eb, sizeof eb);
  if (stats)
    fprintf(stderr, "STATS %s err=%s steps=%llu call_depth=%u vstack=%u lstack=%u ctrl=%u\n", toks[0],
            wasm_err_str(err), (unsigned long long)st.steps, (unsigned)st.max_call_depth,
            (unsigned)st.max_vstack, (unsigned)st.max_lstack, (unsigned)st.max_ctrl_depth);
  if (wasm_err_is_trap(err)) {
    puts("trap");
    return 1;
  }
  if (err != WASM_OK) {
    fprintf(stderr, "rampartd: call %s: %s (%s)\n", toks[0], wasm_err_str(err), eb);
    return 0;
  }
  printf("%llu", (unsigned long long)res);
  if (c->host && res == 0u)
    for (i = 0u; i < c->nreads; i++)
      for (k = 0u; k < c->reads[i].n; k++) {
        if (wasm_mem_read_u64s(inst, c->reads[i].at + 8u * k, &word, 1u) != WASM_OK) word = 0u;
        printf(" %llu", (unsigned long long)word);
      }
  putchar('\n');
  return 1;
}

/* Reads one line of F into *BUF, with no newline. Returns 1 for a line, 0 at
 * the end of the input, -1 for a NUL byte, an IO error, or no memory. */
static int read_line(FILE *f, char **buf, size_t *cap) {
  size_t len = 0u;
  int ch;
  for (;;) {
    if (len + 1u >= *cap) {
      size_t nc = *cap == 0u ? 256u : *cap * 2u;
      char *nb = nc > *cap ? realloc(*buf, nc) : NULL;
      if (nb == NULL) return -1;
      *buf = nb;
      *cap = nc;
    }
    ch = fgetc(f);
    if (ch == EOF || ch == '\n') break;
    if (ch == '\0') return -1;
    (*buf)[len++] = (char)ch;
  }
  (*buf)[len] = '\0';
  if (ch == EOF && ferror(f)) return -1;
  return ch == EOF && len == 0u ? 0 : 1;
}

/* One call for each line of stdin that is not empty. Spaces and tabs divide
 * the tokens of a line. */
static int run_batch(WasmModule *m, WasmInstance *inst, Call *c, uint64_t limit, int stats) {
  static char *toks[TOKENS_MAX];
  char *line = NULL;
  size_t cap = 0u;
  int got = 0;
  int ok = 1;
  while (ok && (got = read_line(stdin, &line, &cap)) > 0) {
    size_t ntok = 0u;
    char *p = line;
    while (ok && *p != '\0') {
      while (*p == ' ' || *p == '\t') p++;
      if (*p == '\0') break;
      if (ntok == TOKENS_MAX) {
        ok = fail("too many tokens on one line", NULL);
        break;
      }
      toks[ntok++] = p;
      while (*p != '\0' && *p != ' ' && *p != '\t') p++;
      if (*p != '\0') *p++ = '\0';
    }
    if (ok && ntok > 0u) ok = run_call(m, inst, c, toks, ntok, limit, stats);
  }
  if (ok && got < 0) ok = fail("cannot read stdin (a NUL byte, an IO error, or no memory)", NULL);
  free(line);
  return ok;
}

/* The bytes of the file PATH, or NULL. */
static unsigned char *read_file(const char *path, size_t *len_out) {
  FILE *f = fopen(path, "rb");
  unsigned char *buf = NULL;
  size_t len = 0u, cap = 0u, got = 1u;
  if (f == NULL) return NULL;
  while (got > 0u) {
    if (len == cap) {
      size_t nc = cap == 0u ? 65536u : cap * 2u;
      unsigned char *nb = nc <= (size_t)FILE_BYTES_MAX ? realloc(buf, nc) : NULL;
      if (nb == NULL) {
        free(buf);
        fclose(f);
        return NULL;
      }
      buf = nb;
      cap = nc;
    }
    got = fread(buf + len, 1u, cap - len, f);
    len += got;
  }
  if (ferror(f)) {
    free(buf);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len_out = len;
  return buf;
}

/* Loads and validates the module of PATH; with NOTRAP, also does the static
 * no-trap check. Returns 0, or the exit code: 2 when rampartd cannot read the
 * file, FAIL_RC when the module is bad. */
static int load_module(const char *path, int fail_rc, int notrap, WasmModule **out, uint32_t *max_ctrl) {
  size_t len = 0u;
  char eb[ERR_CAP];
  WasmErr err;
  unsigned char *bytes = read_file(path, &len);
  eb[0] = '\0';
  *out = NULL;
  if (bytes == NULL) {
    fail("cannot read the file", path);
    return 2;
  }
  err = wasm_module_load(bytes, len, out, eb, sizeof eb);
  free(bytes);
  if (err == WASM_OK) err = wasm_module_validate_all(*out, max_ctrl, eb, sizeof eb);
  if (err == WASM_OK && notrap) err = wasm_module_check_notrap(*out, eb, sizeof eb);
  if (err == WASM_OK) return 0;
  fprintf(stderr, "rampartd: %s: %s (%s)\n", path, wasm_err_str(err), eb);
  wasm_module_free(*out);
  *out = NULL;
  return fail_rc;
}

static int cmd_check(int argc, char **argv) {
  WasmModule *m = NULL;
  WasmInfo info;
  uint32_t max_ctrl = 0u;
  int rc;
  if (argc != 1) return usage();
  rc = load_module(argv[0], 1, 1, &m, &max_ctrl);
  if (rc != 0) return rc;
  wasm_module_info(m, &info);
  printf("ok funcs=%u exports=%u globals=%u pages=%u max_ctrl=%u\n", (unsigned)info.func_count,
         (unsigned)info.export_count, (unsigned)info.global_count, (unsigned)info.mem_pages,
         (unsigned)max_ctrl);
  wasm_module_free(m);
  return 0;
}

static int cmd_call(int argc, char **argv) {
  static Call call;
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  uint64_t limit = WASM_STEP_LIMIT_DEFAULT;
  int stats = 0;
  int i = 0;
  int rc;
  int ok;
  while (i < argc && strncmp(argv[i], "--", 2u) == 0) {
    int is_limit = strcmp(argv[i], "--limit") == 0 && i + 1 < argc &&
                   parse_u64(argv[i + 1], strlen(argv[i + 1]), &limit);
    int is_stats = strcmp(argv[i], "--stats") == 0;
    if (!is_limit && !is_stats) return usage();
    stats = stats || is_stats;
    i += is_limit ? 2 : 1;
  }
  if (argc - i < 2) return usage();
  if (strcmp(argv[i + 1], "-") == 0 && argc - i != 2) return usage();
  rc = load_module(argv[i], 2, 0, &m, NULL);
  if (rc != 0) return rc;
  if (wasm_instance_new(m, &inst) != WASM_OK) {
    wasm_module_free(m);
    fail("cannot make the instance", argv[i]);
    return 2;
  }
  if (strcmp(argv[i + 1], "-") == 0) ok = run_batch(m, inst, &call, limit, stats);
  else ok = run_call(m, inst, &call, argv + i + 1, (size_t)(argc - i - 1), limit, stats);
  free(call.words.v);
  wasm_instance_free(inst);
  wasm_module_free(m);
  return ok ? 0 : 2;
}

static int cmd_replay(int argc, char **argv) {
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  RampartReplayOpts opts;
  RampartReplayReport rep;
  RampartReplayStatus st;
  Arena arena;
  Diag diag;
  const JsonValue *props = NULL;
  const char *props_path = NULL;
  char eb[ERR_CAP];
  int json_mode = 0;
  int i = 0;
  int rc;
  opts.verbose = 0;
  opts.step_limit = WASM_STEP_LIMIT_DEFAULT;
  eb[0] = '\0';
  while (i < argc && strncmp(argv[i], "--", 2u) == 0) {
    if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc &&
        parse_u64(argv[i + 1], strlen(argv[i + 1]), &opts.step_limit)) {
      i += 2;
    } else if (strcmp(argv[i], "--verbose") == 0) {
      opts.verbose = 1;
      i++;
    } else if (strcmp(argv[i], "--json") == 0) {
      json_mode = 1;
      i++;
    } else if (strcmp(argv[i], "--properties") == 0 && props_path == NULL && i + 1 < argc) {
      props_path = argv[i + 1];
      i += 2;
    } else {
      return replay_usage(argc, argv);
    }
  }
  if (props_path != NULL && !json_mode) return usage();
  if (argc - i != 2) return replay_usage(argc, argv);
  if (json_mode) {
    /* Let out_line report EPIPE through the JSON replay error path. */
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
      fail("cannot handle a closed JSON output pipe", NULL);
      return 2;
    }
    arena_init(&arena, (size_t)T2_ARENA_LIMIT);
    diag_init(&diag);
    if (props_path != NULL && !t2_read_properties(&arena, props_path, &props, &diag)) {
      fail(diag.set && diag.msg[0] != '\0' ? diag.msg : "invalid properties file", NULL);
      arena_release(&arena);
      return 2;
    }
  }
  rc = load_module(argv[i], 2, 1, &m, NULL);
  if (rc != 0) {
    if (json_mode) arena_release(&arena);
    return rc;
  }
  if (wasm_instance_new(m, &inst) != WASM_OK) {
    wasm_module_free(m);
    if (json_mode) arena_release(&arena);
    fail("cannot make the instance", argv[i]);
    return 2;
  }
  st = rampart_replay_file(m, inst, argv[i + 1], &opts, &rep, eb, sizeof eb);
  if (st == REPLAY_ERROR) {
    fail(eb[0] != '\0' ? eb : "replay error", NULL);
    rc = 2;
  } else if (json_mode) {
    JsonOut out = {&arena, &diag, "replay", NULL, 0u, 0u};
    if (!t2_write_report(&out, &rep, opts.verbose, props) || !out_line(&out, stdout)) {
      fail(diag.set && diag.msg[0] != '\0' ? diag.msg : "cannot write JSON report", NULL);
      rc = 2;
    } else {
      rc = st == REPLAY_OK ? 0 : 1;
    }
  } else {
    if (opts.verbose) rampart_replay_write_verbose(stdout, &rep);
    rampart_replay_write_summary(stdout, &rep);
    rc = st == REPLAY_OK ? 0 : 1;
  }
  rampart_replay_report_free(&rep);
  wasm_instance_free(inst);
  wasm_module_free(m);
  if (json_mode) arena_release(&arena);
  return rc;
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "check") == 0) return cmd_check(argc - 2, argv + 2);
  if (argc >= 2 && strcmp(argv[1], "call") == 0) return cmd_call(argc - 2, argv + 2);
  if (argc >= 2 && strcmp(argv[1], "replay") == 0) return cmd_replay(argc - 2, argv + 2);
  return usage();
}
