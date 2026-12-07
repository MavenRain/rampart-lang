/* The MCP stdio server of `langc mcp` (S16, Q-S16-1 to Q-S16-3 (a)). Ported
   from permit-lang 279f3c2 src/mcp.h. This file calls no function of main.c:
   main.c passes the tool callback and config. */
#ifndef RAMPART_MCP_H
#define RAMPART_MCP_H

#include <stddef.h>
#include <stdio.h>

/* The longest request line that the server reads, without the newline. A
   longer line gives -32700 with id null; the server drops the rest of the
   line and reads on. */
#define MCP_LINE_MAX_BYTES ((size_t)1 << 20)

/* The protocol revision that `initialize` always gives (Q-S16-3 (a)). */
#define MCP_PROTOCOL_VERSION "2025-11-25"

/* The arena limits of the MCP server (Q-S16-3 (a)): 64 MiB for one request
   line and 2 GiB for one program tool call (check or fmt). */
#define MCP_PARSE_ARENA_BYTES ((size_t)64 << 20)
#define MCP_TOOL_ARENA_BYTES ((size_t)2 << 30)

/* Configuration for mcp_serve (Q-S16-2 (a)): allow_path is 1 for local stdio
   `langc mcp` and 0 for HTTP `langc serve` (rejects path and pins). */
typedef struct {
  int allow_path;
} McpConfig;

typedef enum {
  MCP_TOOL_CHECK,
  MCP_TOOL_FMT,
  MCP_TOOL_EXPLAIN,
  MCP_TOOL_LIST_BASE,
  MCP_TOOL_SHOW_LAW,
  MCP_TOOL_SHOW_SPAN,
  MCP_TOOL_DRIFT
} McpTool;

/* The arguments of one tools/call. The callback reads only the fields of its
   tool. mcp.c validates types, NUL bytes, path XOR source, allow_path, and
   sha before calling the callback. */
typedef struct {
  const char *path;   /* check, fmt: program file path, or NULL when source is set */
  const char *source; /* check, fmt: inline program text, or NULL when path is set */
  size_t source_len;  /* check, fmt: byte length of source */
  const char *name;   /* check, fmt: optional display name for source, or NULL */
  const char *pins;   /* check: optional pins/spans.tsv path, or NULL */
  int fmt_check;      /* fmt: 1 for canonical check mode, 0 to print canonical text */
  const char *code;   /* explain: refusal code */
  const char *law;    /* show-law: law id */
  const char *span;   /* show-span: base span name or 1-based index 1..54 */
  const char *sha;    /* drift: optional 4 to 40 lowercase hex SHA, or NULL */
} McpArgs;

/* Runs the verb of TOOL with fresh state per call. Writes the CLI stdout to
   OUT and the CLI stderr to ERR. Returns the CLI exit code. */
typedef int (*McpRunTool)(McpTool tool, const McpArgs *args, FILE *out, FILE *err);

/* Reads one JSON-RPC 2.0 message on each line of IN until EOF and writes
   each reply on one line of OUT. Returns 0, or 2 when IN cannot be read,
   OUT cannot be written, or the line buffer cannot be allocated. */
int mcp_serve(FILE *in, FILE *out, const McpConfig *cfg, McpRunTool run_tool);

#endif
