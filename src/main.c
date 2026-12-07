/* The langc command line. SHARED by the tcc kits.
   Exit 0: ok. Exit 1: the program is refused. Exit 2: usage or IO. */
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "front/check.h"
#include "front/codes.h"
#include "front/fmt.h"
#include "front/front.h"
#include "front/lexer.h"
#include "front/lower.h"
#include "front/parser.h"
#include "front/plantab.h"
#include "jsonout.h"
#include "lia.h"
#include "mcp.h"
#include "pinmap.h"
#include "pins.h"
#include "report.h"
#include "serve.h"
#include "target.h"

#define ARENA_LIMIT_BYTES ((size_t)3 << 30)

typedef enum {
  CMD_CHECK,
  CMD_EVAL,
  CMD_IR,
  CMD_ABI,
  CMD_BUILD,
  CMD_FMT,
  CMD_MCP,
} Command;

typedef struct {
  Command command;
  const char *prog_path;
  const char *pins_path; /* check --pins FILE (S12, Q-S12-4 (a)) */
  const char *entry;
  char **args;
  int arg_count;
  const char *out_path;
  int runtime;
  int json;      /* check --json (S12, Q-S12-7 (a)) */
  int fmt_check; /* fmt --check (S12, Q-S12-8 (a)) */
  CheckMode mode; /* orbit-lang S3: --kit selects the kit mode */
} Options;

static const struct {
  const char *word;
  Command command;
} COMMANDS[] = {
  {"check", CMD_CHECK},
  {"eval", CMD_EVAL},
  {"ir", CMD_IR},
  {"abi", CMD_ABI},
  {"build", CMD_BUILD},
  {"fmt", CMD_FMT},
  {"mcp", CMD_MCP},
};

static int usage(FILE *err) {
  fputs("usage: langc [--kit] check [--json] [--pins FILE] PROG\n"
        "       langc [--kit] eval PROG NAME [ARGS...]\n"
        "       langc [--kit] ir PROG\n"
        "       langc [--kit] abi PROG\n"
        "       langc [--kit] build PROG -o OUT [--runtime]\n"
        "       langc [--kit] fmt PROG [--check]\n"
        "       langc [--kit] mcp\n"
        "       langc [--kit] serve --pay-to ADDR --facilitator URL [OPTIONS]\n"
        "       langc explain CODE\n"
        "       langc base\n"
        "       langc law ID\n"
        "       langc span NAME\n"
        "       langc pins hash|verify|bump|gate ... (langc pins for its usage)\n"
        "       langc lia FILE NAME\n"
        "--kit: the kit mode, the trusted test scope of the kit gate\n", err);
  return 2;
}

static int find_command(const char *word, Command *out) {
  for (size_t i = 0; i < sizeof COMMANDS / sizeof COMMANDS[0]; i++) {
    if (strcmp(COMMANDS[i].word, word) == 0) {
      *out = COMMANDS[i].command;
      return 1;
    }
  }
  return 0;
}

static int parse_check_options(int argc, char **argv, Options *opt, Diag *diag) {
  int i = 2;
  while (i < argc) {
    if (strcmp(argv[i], "--json") == 0 && !opt->json) {
      opt->json = 1;
      i++;
    } else if (strcmp(argv[i], "--pins") == 0 && opt->pins_path == NULL && i + 1 < argc) {
      opt->pins_path = argv[i + 1];
      i += 2;
    } else {
      break;
    }
  }
  if (i >= argc)
    return diag_fail(diag, "USAGE", NULL, "check needs a program path");
  if (i + 1 != argc)
    return diag_fail(diag, "USAGE", NULL, "unexpected check argument '%s'", argv[i + 1]);
  opt->prog_path = argv[i];
  return 1;
}

static int parse_build_options(int argc, char **argv, Options *opt, Diag *diag) {
  for (int i = 3; i < argc; i++) {
    int is_out = strcmp(argv[i], "-o") == 0 && i + 1 < argc;
    int is_runtime = strcmp(argv[i], "--runtime") == 0;
    if (!is_out && !is_runtime) return diag_fail(diag, "USAGE", NULL, "unknown build argument '%s'", argv[i]);
    opt->out_path = is_out ? argv[i + 1] : opt->out_path;
    opt->runtime |= is_runtime;
    i += is_out;
  }
  return opt->out_path != NULL ? 1 : diag_fail(diag, "USAGE", NULL, "build needs -o OUT");
}

static int parse_options(int argc, char **argv, Options *opt, Diag *diag) {
  memset(opt, 0, sizeof *opt);
  /* mcp takes no program path (S16 U2c, Q-S16-1 (a)). */
  if (argc < 2 || !find_command(argv[1], &opt->command) || (argc < 3 && opt->command != CMD_MCP)) {
    return diag_fail(diag, "USAGE", NULL, "expected a command and a program path");
  }
  opt->prog_path = argc >= 3 ? argv[2] : NULL;
  switch (opt->command) {
    case CMD_CHECK:
      return parse_check_options(argc, argv, opt, diag);
    case CMD_IR:
    case CMD_ABI:
      /* abi has one form: the name of each entry, one for each line. */
      return argc == 3 ? 1 : diag_fail(diag, "USAGE", NULL, "too many arguments");
    case CMD_EVAL:
      if (argc < 4) return diag_fail(diag, "USAGE", NULL, "eval needs a definition name");
      opt->entry = argv[3];
      opt->args = argv + 4;
      opt->arg_count = argc - 4;
      return 1;
    case CMD_BUILD:
      return parse_build_options(argc, argv, opt, diag);
    case CMD_FMT:
      opt->fmt_check = argc == 4;
      return argc == 3 || (argc == 4 && strcmp(argv[3], "--check") == 0) ? 1
        : diag_fail(diag, "USAGE", NULL, "fmt takes only --check after the program");
    case CMD_MCP:
      return argc == 2 ? 1 : diag_fail(diag, "USAGE", NULL, "mcp takes no arguments");
  }
  return 0;
}

static int read_source(Arena *arena, const char *path, char **out, size_t *len, Diag *diag) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) return diag_fail(diag, "IO", NULL, "cannot open %s", path);
  char *buf = arena_alloc(arena, SOURCE_MAX_BYTES + 1);
  size_t count = buf == NULL ? 0 : fread(buf, 1, SOURCE_MAX_BYTES + 1, file);
  int read_error = ferror(file);
  fclose(file);
  if (buf == NULL) return diag_fail(diag, "OOM", NULL, "no memory for %s", path);
  if (read_error) return diag_fail(diag, "IO", NULL, "cannot read %s", path);
  if (count > SOURCE_MAX_BYTES) return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", path, SOURCE_MAX_BYTES);
  *out = buf;
  *len = count;
  return 1;
}

/* Lowers the entries, then runs the ir, abi or build command. */
static int run_target(const Options *opt, Machine *machine, Diag *diag) {
  IrProgram prog;
  FILE *out;
  size_t i;
  int ok = 1;
  if (!lower_program(machine, &prog)) return 1;
  switch (opt->command) {
    case CMD_IR:
      ir_print(&prog, stdout);
      return 0;
    case CMD_ABI:
      for (i = 0; i < prog.func_count && ok; i++) ok = target_abi_line(&prog.funcs[i], stdout, stderr);
      return ok ? 0 : 1;
    case CMD_CHECK:
    case CMD_EVAL:
    case CMD_BUILD:
    case CMD_FMT:
    case CMD_MCP:
      break;
  }
  out = fopen(opt->out_path, "wb");
  if (out == NULL) return diag_fail(diag, "IO", NULL, "cannot write '%s'", opt->out_path) + 1;
  ok = target_write(&prog, opt->runtime ? TARGET_PART_RUNTIME : TARGET_PART_MAIN, out, stderr);
  return fclose(out) == 0 && ok ? 0 : 1;
}

static int out_span(JsonOut *out, const char *path, Span span) {
  char nums[128];
  snprintf(nums, sizeof nums, ",\"line\":%d,\"col\":%d,\"end_line\":%d,\"end_col\":%d}",
           span.line, span.col, span.end_line, span.end_col);
  return span.line == 0 ? out_text(out, "null")
                        : out_text(out, "{\"file\":") && out_string(out, path) && out_text(out, nums);
}

static int out_fix(JsonOut *out, const char *path, const Diag *diag) {
  return !diag->fix_set ? out_text(out, "null")
                        : out_text(out, "{\"span\":") && out_span(out, path, diag->fix_span) &&
                              out_text(out, ",\"text\":") && out_string(out, diag->fix) && out_text(out, "}");
}

static int out_check(JsonOut *out, const char *path, const Diag *diag, const CheckProgress *progress,
                     Machine *machine, const DeclList *decls, const PinTable *pins) {
  char message[sizeof diag->def + sizeof diag->msg + 2];
  char counts[180];
  char ver[48];
  const char *refusal = diag->set ? code_refusal_class(diag->code, progress->fail_in_bound, progress->fail_in_law) : NULL;
  const char *hint = diag->set ? code_hint(diag->code, refusal) : NULL;
  const char *def_name = (diag->set && strcmp(diag->def, "-") != 0) ? diag->def : NULL;
  snprintf(message, sizeof message, "%s: %s", diag->def, diag->msg);
  snprintf(counts, sizeof counts, "],\"progress\":{\"parsed\":%d,\"typed\":%d,\"laws_discharged\":%d,\"laws_total\":%d},\"properties\":",
           progress->parsed, progress->typed, progress->laws_discharged, progress->laws_total);
  snprintf(ver, sizeof ver, ",\"schema_version\":%d}", RAMPART_SCHEMA_VERSION);
  return out_text(out, "{\"diagnostics\":[") &&
         (!diag->set ||
          (out_text(out, "{\"code\":") && out_string(out, diag->code) &&
           out_text(out, ",\"def\":") && out_string(out, def_name) &&
           out_text(out, ",\"fix\":") && out_fix(out, path, diag) &&
           out_text(out, ",\"hint\":") && out_string(out, hint) &&
           out_text(out, ",\"message\":") && out_string(out, message) &&
           out_text(out, ",\"refusal_code\":") && out_string(out, refusal) &&
           out_text(out, ",\"span\":") && out_span(out, path, diag->span) &&
           out_text(out, "}"))) &&
         out_text(out, counts) &&
         report_write_properties(out, machine, decls, progress, pins) &&
         out_text(out, ver);
}

static void count_parsed_progress(const DeclList *decls, CheckProgress *progress) {
  for (size_t j = 0; j < decls->count; j++) {
    int is_prog = decls->items[j].origin == ORIGIN_PROGRAM;
    progress->parsed += is_prog;
    progress->laws_total += is_prog && decls->items[j].kind == DECL_DEF && check_syntax_is_law(decls->items[j].type);
  }
  progress->stop = 0;
}

/* Checks the LEN bytes of TEXT as SOURCE_NAME and writes one JCS line on
   OUT_STREAM (S12 Q-S12-7, S16 U2c). Exit 0 or 1 with one JCS line and empty
   stderr; exit 2 on IO, IO_SIZE, or OOM with DIAG set. */
static int check_json_buf(const char *source_name, const char *text, size_t len, CheckMode mode,
                          const PinTable *pins, Arena *arena, Diag *diag, FILE *out_stream) {
  CheckProgress progress;
  DeclList decls;
  Machine machine;
  Diag line_diag;
  JsonOut out = {arena, &line_diag, "check", NULL, 0, 0};
  int loaded;
  int pins_ok;
  int checked;
  if (len > SOURCE_MAX_BYTES)
    return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", source_name, SOURCE_MAX_BYTES) + 2;
  memset(&progress, 0, sizeof progress);
  memset(&decls, 0, sizeof decls);
  memset(&machine, 0, sizeof machine);
  diag_init(&line_diag);
  loaded = front_load(arena, source_name, text, len, &decls, diag);
  pins_ok = loaded && pinmap_verify_program(&decls, pins, diag);
  checked = pins_ok && check_program_progress(arena, &decls, &machine, diag, mode, &progress);
  if (loaded && !pins_ok) count_parsed_progress(&decls, &progress);
  if (!checked && diag->set && strcmp(diag->code, "OOM") == 0) return 2;
  if (!out_check(&out, source_name, diag, &progress, pins_ok ? &machine : NULL, loaded ? &decls : NULL, pins) ||
      !out_line(&out, out_stream)) {
    *diag = line_diag;
    return 2;
  }
  return checked ? 0 : 1;
}

static size_t first_diff_line(const char *text, size_t len, const FmtText *canon) {
  size_t same = 0;
  size_t line = 1;
  for (; same < len && same < canon->len && text[same] == canon->data[same]; same++)
    line += text[same] == '\n' ? 1u : 0u;
  return same == len && same == canon->len ? 0 : line;
}

static int fmt_check_diff(const char *source_name, const char *text, size_t len, const FmtText *canon, FILE *err_stream) {
  size_t line = first_diff_line(text, len, canon);
  if (line != 0) fprintf(err_stream, "%s:%zu: not canonical\n", source_name, line);
  return line != 0 ? 1 : 0;
}

/* Formats the LEN bytes of TEXT as SOURCE_NAME (S12 Q-S12-8, S16 U2c):
   lexes and parses TEXT only (no domain, no check), writes canonical text to
   OUT_STREAM, or with FMT_CHECK compares byte-for-byte and prints
   `SOURCE_NAME:LINE: not canonical` on ERR_STREAM (exit 1). */
static int fmt_buf(const char *source_name, const char *text, size_t len, int fmt_check,
                   Arena *arena, Diag *diag, FILE *out_stream, FILE *err_stream) {
  TokenList toks = {0};
  DeclList decls = {NULL, 0, 0};
  FmtText out;
  if (len > SOURCE_MAX_BYTES)
    return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", source_name, SOURCE_MAX_BYTES) + 2;
  if (!lex_source(arena, source_name, text, len, &toks, diag))
    return diag->set && strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  if (!parse_source(arena, source_name, ORIGIN_PROGRAM, &toks, &decls, diag))
    return diag->set && strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  fmt_text_init(&out, arena);
  if (!fmt_program(&out, decls.items, decls.count, &toks))
    return diag_fail(diag, "OOM", NULL, "no memory for the canonical text of %s", source_name) + 2;
  if (!fmt_validate(&out, source_name, diag))
    return strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  if (fmt_check) return fmt_check_diff(source_name, text, len, &out, err_stream);
  size_t written = out.len == 0 ? 0 : fwrite(out.data, 1, out.len, out_stream);
  if (written != out.len || fflush(out_stream) != 0)
    return diag_fail(diag, "IO", NULL, "cannot write the canonical text") + 2;
  return 0;
}

static int run_fmt(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  return fmt_buf(opt->prog_path, text, len, opt->fmt_check, arena, diag, stdout, stderr);
}

static int run(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  PinTable pins;
  pinmap_table_init(&pins);
  if (opt->command == CMD_CHECK && opt->pins_path != NULL && !pinmap_load_file(opt->pins_path, &pins, diag))
    return 2;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  if (opt->command == CMD_CHECK && opt->json)
    return check_json_buf(opt->prog_path, text, len, opt->mode, &pins, arena, diag, stdout);
  DeclList decls;
  if (!front_load(arena, opt->prog_path, text, len, &decls, diag)) return 1;
  if (opt->command == CMD_CHECK && !pinmap_verify_program(&decls, &pins, diag)) return 1;
  Machine machine;
  if (!check_program(arena, &decls, &machine, diag, opt->mode)) return 1;
  switch (opt->command) {
    case CMD_CHECK:
      puts("ok");
      return 0;
    case CMD_EVAL:
      return eval_command(&machine, opt->entry, opt->args, opt->arg_count, stdout, stderr);
    case CMD_IR:
    case CMD_ABI:
    case CMD_BUILD:
    case CMD_FMT:
    case CMD_MCP:
      break;
  }
  return run_target(opt, &machine, diag);
}

static int finish_status(const Options *opt, Diag *diag, int status, FILE *err) {
  int in_json = opt->command == CMD_CHECK && opt->json && status == 1;
  if (status != 0 && !in_json && (opt->command != CMD_FMT || diag->set)) diag_print(diag, err);
  return status;
}

/* `langc explain CODE` (S16 U2a, Q-S16-4 (a)): writes one explanation line
   on OUT and returns 0. Returns 1 with one line on ERR for an unknown code,
   or 2 on a write failure. */
static int run_explain(const char *code, FILE *out, FILE *err) {
  const CodeRow *row = code == NULL ? NULL : code_find(code);
  if (row == NULL) {
    fprintf(err, "langc: EXPLAIN: -: '%s' is not a known refusal code\n", code == NULL ? "" : code);
    return 1;
  }
  fprintf(out, "%s: %s (%s) | hint: %s\n", row->code, row->meaning, row->section, row->hint);
  if (ferror(out) || fflush(out) != 0) {
    fprintf(err, "langc: IO: -: cannot write the explain line\n");
    return 2;
  }
  return 0;
}

/* `langc base` (S16 U2a, Q-S16-4 (a)): writes the 54 base-span rows of
   docs/PLAN.md section 13 on OUT and returns 0, or 2 on a write failure. */
static int run_base(FILE *out, FILE *err) {
  for (size_t i = 0; i < base_count(); i++) {
    const BaseRow *row = base_at(i);
    fprintf(out, "%zu\t%s\t%s\t%s\t%s\t%s\n", i + 1u, row->name, row->kind, row->span, row->examples, row->note);
  }
  if (ferror(out) || fflush(out) != 0) {
    fprintf(err, "langc: IO: -: cannot write the base lines\n");
    return 2;
  }
  return 0;
}

/* `langc law ID` (S16 U2a, Q-S16-4 (a)): writes one law line across the 17
   laws of docs/PLAN.md section 6 and design/DESIGN.md section 4 on OUT and
   returns 0. Returns 1 with one line on ERR for an unknown id, or 2 on a
   write failure. */
static int run_law(const char *id, FILE *out, FILE *err) {
  const LawRow *row = id == NULL ? NULL : law_find(id);
  if (row == NULL) {
    fprintf(err, "langc: LAW: -: '%s' is not a known law id\n", id == NULL ? "" : id);
    return 1;
  }
  fprintf(out, "%s [%s] %s: %s\n", row->id, row->bucket, row->law_class, row->statement);
  if (ferror(out) || fflush(out) != 0) {
    fprintf(err, "langc: IO: -: cannot write the law line\n");
    return 2;
  }
  return 0;
}

/* The row number in TEXT, from 1 to base_count(), or 0 when TEXT is not one.
   TEXT has decimal digits only: no sign, no space and no 0 at the start. */
static size_t span_index(const char *text) {
  size_t value = 0;
  size_t i = 0;
  if (text[0] == '0') return 0;
  for (; text[i] >= '0' && text[i] <= '9' && value <= base_count(); i++) {
    value = value * 10u + (size_t)(text[i] - '0');
  }
  return i > 0 && text[i] == '\0' && value <= base_count() ? value : 0;
}

/* `langc span NAME` (S16 U2b, Q-S16-4 (a)): NAME is the exact name of a base
   row or its row number, from 1 to 54. Writes one line on OUT and returns 0:
   name, kind, span, pin, sha256, examples and note, TAB-separated. The pin
   and the sha256 come from pins/spans.tsv. Each is UNAVAILABLE when that
   file is absent or has no such row. Returns 1 with one line on ERR for an
   unknown span, or 2 on a write failure. */
static int run_span(const char *query, FILE *out, FILE *err) {
  const BaseRow *named = query == NULL ? NULL : base_find(query);
  size_t index = query == NULL || named != NULL ? 0 : span_index(query);
  const BaseRow *row = index > 0 ? base_at(index - 1u) : named;
  char pin[65] = "UNAVAILABLE";
  char sha[65] = "UNAVAILABLE";
  if (row == NULL) {
    fprintf(err, "langc: SPAN: -: '%s' is not a known base span\n", query == NULL ? "" : query);
    return 1;
  }
  /* A miss changes no buffer: the two values stay UNAVAILABLE. */
  (void)pins_lookup_row("pins/spans.tsv", row->name, pin, sha);
  fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", row->name, row->kind, row->span, pin, sha, row->examples, row->note);
  if (ferror(out) || fflush(out) != 0) {
    fprintf(err, "langc: IO: -: cannot write the span line\n");
    return 2;
  }
  return 0;
}

/* The check mode of `langc [--kit] mcp`: run_mcp sets it before mcp_serve. */
static CheckMode mcp_mode = CHECK_GUEST;

static int mcp_check(const McpArgs *args, Arena *arena, Diag *diag, FILE *out) {
  PinTable pins;
  char *buf = NULL;
  size_t len = args->source_len;
  const char *text = args->source;
  const char *name = args->path != NULL ? args->path
                   : (args->name != NULL && args->name[0] != '\0' ? args->name : "<mcp>");
  pinmap_table_init(&pins);
  if (args->pins != NULL && !pinmap_load_file(args->pins, &pins, diag)) return 2;
  if (args->path != NULL && !read_source(arena, args->path, &buf, &len, diag)) return 2;
  if (args->path != NULL) text = buf;
  return check_json_buf(name, text, len, mcp_mode, &pins, arena, diag, out);
}

static int mcp_fmt(const McpArgs *args, Arena *arena, Diag *diag, FILE *out, FILE *err) {
  char *buf = NULL;
  size_t len = args->source_len;
  const char *text = args->source;
  const char *name = args->path != NULL ? args->path
                   : (args->name != NULL && args->name[0] != '\0' ? args->name : "<mcp>");
  if (args->path != NULL && !read_source(arena, args->path, &buf, &len, diag)) return 2;
  if (args->path != NULL) text = buf;
  return fmt_buf(name, text, len, args->fmt_check, arena, diag, out, err);
}

static int mcp_program_tool(McpTool tool, const McpArgs *args, FILE *out, FILE *err) {
  Options opt;
  Diag diag;
  Arena arena;
  memset(&opt, 0, sizeof opt);
  opt.command = tool == MCP_TOOL_CHECK ? CMD_CHECK : CMD_FMT;
  opt.json = tool == MCP_TOOL_CHECK;
  opt.mode = mcp_mode;
  diag_init(&diag);
  arena_init(&arena, MCP_TOOL_ARENA_BYTES);
  int status = tool == MCP_TOOL_CHECK ? mcp_check(args, &arena, &diag, out)
                                      : mcp_fmt(args, &arena, &diag, out, err);
  arena_release(&arena);
  return finish_status(&opt, &diag, status, err);
}

/* Tool callback of `langc [--kit] mcp` (S16 U2c, Q-S16-1 to Q-S16-4 (a)). */
static int mcp_tool(McpTool tool, const McpArgs *args, FILE *out, FILE *err) {
  switch (tool) {
    case MCP_TOOL_CHECK:
    case MCP_TOOL_FMT:
      return mcp_program_tool(tool, args, out, err);
    case MCP_TOOL_EXPLAIN:
      return run_explain(args->code, out, err);
    case MCP_TOOL_LIST_BASE:
      return run_base(out, err);
    case MCP_TOOL_SHOW_LAW:
      return run_law(args->law, out, err);
    case MCP_TOOL_SHOW_SPAN:
      return run_span(args->span, out, err);
    case MCP_TOOL_DRIFT:
      return pins_drift_to("pins/spans.tsv", args->sha, out, err);
  }
  return 2;
}

/* Runs the stdio MCP server with SIGPIPE ignored so a closed stdout pipe
   returns exit 2 with one IO diagnostic line instead of dying on signal 13. */
static int run_mcp(CheckMode mode) {
  McpConfig cfg = {1};
  mcp_mode = mode;
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
    fprintf(stderr, "langc: IO: mcp: cannot write the JSON line\n");
    return 2;
  }
  int status = mcp_serve(stdin, stdout, &cfg, mcp_tool);
  if (status != 0) fprintf(stderr, "langc: IO: mcp: cannot write the JSON line\n");
  return status;
}

int main(int argc, char **argv) {
  Diag diag;
  diag_init(&diag);
  Options opt;
  /* S5: the span pins take no program (src/pins.c). */
  if (argc > 1 && strcmp(argv[1], "pins") == 0) return pins_main(argc - 1, argv + 1);
  /* S11b U3: the LIA proof emitter parses FILE and checks nothing (src/lia.c). */
  if (argc > 1 && strcmp(argv[1], "lia") == 0) return lia_main(argc - 1, argv + 1);
  /* S16 U2a, U2b: catalog verbs take no program and run without --kit. */
  if (argc > 1 && strcmp(argv[1], "explain") == 0) return argc == 3 ? run_explain(argv[2], stdout, stderr) : usage(stderr);
  if (argc > 1 && strcmp(argv[1], "base") == 0) return argc == 2 ? run_base(stdout, stderr) : usage(stderr);
  if (argc > 1 && strcmp(argv[1], "law") == 0) return argc == 3 ? run_law(argv[2], stdout, stderr) : usage(stderr);
  if (argc > 1 && strcmp(argv[1], "span") == 0) return argc == 3 ? run_span(argv[2], stdout, stderr) : usage(stderr);
  int kit = argc > 1 && strcmp(argv[1], "--kit") == 0;
  /* S17 U2b: the HTTP server takes no program (src/serve.c). The tool
     callback is the callback of `langc mcp` (Q-S17-3 and Q-S17-4 (a)). */
  if (argc - kit > 1 && strcmp(argv[1 + kit], "serve") == 0) {
    mcp_mode = kit ? CHECK_KIT : CHECK_GUEST;
    return serve_main(argc - kit - 1, argv + kit + 1, mcp_tool);
  }
  if (!parse_options(argc - kit, argv + kit, &opt, &diag)) {
    diag_print(&diag, stderr);
    return usage(stderr);
  }
  opt.mode = kit ? CHECK_KIT : CHECK_GUEST;
  if (opt.command == CMD_MCP) return run_mcp(opt.mode);
  Arena arena;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  int status = opt.command == CMD_FMT ? run_fmt(&opt, &arena, &diag) : run(&opt, &arena, &diag);
  arena_release(&arena);
  return finish_status(&opt, &diag, status, stderr);
}
