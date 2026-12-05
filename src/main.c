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
#include "jsonout.h"
#include "lia.h"
#include "pinmap.h"
#include "pins.h"
#include "report.h"
#include "target.h"

#define ARENA_LIMIT_BYTES ((size_t)3 << 30)

typedef enum {
  CMD_CHECK,
  CMD_EVAL,
  CMD_IR,
  CMD_ABI,
  CMD_BUILD,
  CMD_FMT,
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
};

static int usage(FILE *err) {
  fputs("usage: langc [--kit] check [--json] [--pins FILE] PROG\n"
        "       langc [--kit] eval PROG NAME [ARGS...]\n"
        "       langc [--kit] ir PROG\n"
        "       langc [--kit] abi PROG\n"
        "       langc [--kit] build PROG -o OUT [--runtime]\n"
        "       langc [--kit] fmt PROG [--check]\n"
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
  if (argc < 3 || !find_command(argv[1], &opt->command)) {
    return diag_fail(diag, "USAGE", NULL, "expected a command and a program path");
  }
  opt->prog_path = argv[2];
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

/* langc [--kit] check --json [--pins FILE] PROG (S12, Q-S12-4, Q-S12-7):
   exit 0 or 1 with one JCS line on stdout and empty stderr; exit 2 on IO,
   USAGE, or OOM with text diag on stderr and empty stdout. */
static int check_json(const Options *opt, Arena *arena, const char *text, size_t len, const PinTable *pins, Diag *diag) {
  CheckProgress progress;
  DeclList decls;
  Machine machine;
  Diag line_diag;
  JsonOut out = {arena, &line_diag, "check", NULL, 0, 0};
  int loaded;
  int pins_ok;
  int checked;
  memset(&progress, 0, sizeof progress);
  memset(&decls, 0, sizeof decls);
  memset(&machine, 0, sizeof machine);
  diag_init(&line_diag);
  loaded = front_load(arena, opt->prog_path, text, len, &decls, diag);
  pins_ok = loaded && pinmap_verify_program(&decls, pins, diag);
  checked = pins_ok && check_program_progress(arena, &decls, &machine, diag, opt->mode, &progress);
  if (loaded && !pins_ok) {
    size_t j;
    for (j = 0; j < decls.count; j++) {
      if (decls.items[j].origin != ORIGIN_PROGRAM) continue;
      progress.parsed++;
      if (decls.items[j].kind == DECL_DEF && check_syntax_is_law(decls.items[j].type))
        progress.laws_total++;
    }
    progress.stop = 0;
  }
  if (!checked && diag->set && strcmp(diag->code, "OOM") == 0) return 2;
  if (!out_check(&out, opt->prog_path, diag, &progress, pins_ok ? &machine : NULL, loaded ? &decls : NULL, pins) ||
      !out_line(&out, stdout)) {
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

/* langc [--kit] fmt PROG [--check] (S12, Q-S12-8 (a)): lexes and parses
   PROG only (no domain, no check), writes canonical text to stdout, or with
   --check compares byte-for-byte and prints `PROG:LINE: not canonical` on
   stderr (exit 1). */
static int run_fmt(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  TokenList toks = {0};
  DeclList decls = {NULL, 0, 0};
  FmtText out;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  if (!lex_source(arena, opt->prog_path, text, len, &toks, diag))
    return diag->set && strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  if (!parse_source(arena, opt->prog_path, ORIGIN_PROGRAM, &toks, &decls, diag))
    return diag->set && strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  fmt_text_init(&out, arena);
  if (!fmt_program(&out, decls.items, decls.count, &toks))
    return diag_fail(diag, "OOM", NULL, "no memory for the canonical text of %s", opt->prog_path) + 2;
  if (!fmt_validate(&out, opt->prog_path, diag))
    return strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  if (opt->fmt_check) {
    size_t line = first_diff_line(text, len, &out);
    if (line != 0) fprintf(stderr, "%s:%zu: not canonical\n", opt->prog_path, line);
    return line != 0 ? 1 : 0;
  }
  size_t written = out.len == 0 ? 0 : fwrite(out.data, 1, out.len, stdout);
  if (written != out.len || fflush(stdout) != 0)
    return diag_fail(diag, "IO", NULL, "cannot write the canonical text") + 2;
  return 0;
}

static int run(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  PinTable pins;
  pinmap_table_init(&pins);
  if (opt->command == CMD_CHECK && opt->pins_path != NULL && !pinmap_load_file(opt->pins_path, &pins, diag))
    return 2;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  if (opt->command == CMD_CHECK && opt->json) return check_json(opt, arena, text, len, &pins, diag);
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
      break;
  }
  return run_target(opt, &machine, diag);
}

static int finish_status(const Options *opt, Diag *diag, int status) {
  int in_json = opt->command == CMD_CHECK && opt->json && status == 1;
  if (status != 0 && !in_json && (opt->command != CMD_FMT || diag->set)) diag_print(diag, stderr);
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
  int kit = argc > 1 && strcmp(argv[1], "--kit") == 0;
  if (!parse_options(argc - kit, argv + kit, &opt, &diag)) {
    diag_print(&diag, stderr);
    return usage(stderr);
  }
  opt.mode = kit ? CHECK_KIT : CHECK_GUEST;
  Arena arena;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  int status = opt.command == CMD_FMT ? run_fmt(&opt, &arena, &diag) : run(&opt, &arena, &diag);
  arena_release(&arena);
  return finish_status(&opt, &diag, status);
}
