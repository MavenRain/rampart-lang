#define _POSIX_C_SOURCE 200809L
/* The MCP stdio server of `langc mcp` (mcp.h): framing, lifecycle, and the
   seven tools check, fmt, explain, list-base, show-law, show-span, and drift
   (S16, Q-S16-1 to Q-S16-4 (a)). Ported from permit-lang 279f3c2 src/mcp.c
   with McpConfig.allow_path, path XOR source, and pre-call sha validation. */
#include "mcp.h"

#include <stdlib.h>
#include <string.h>

#include "front/base.h"
#include "jsonin.h"
#include "jsonout.h"

/* JSON-RPC 2.0 error codes. */
enum {
  RPC_PARSE = -32700,
  RPC_BAD_REQUEST = -32600,
  RPC_UNKNOWN_METHOD = -32601,
  RPC_BAD_PARAMS = -32602,
  RPC_INTERNAL = -32603
};

static const char MCP_HEX[] = "0123456789abcdef";

/* The tools/list result (Q-S16-1 (a), Q-S16-2 (a)). */
static const char MCP_TOOLS[] =
  "{\"tools\":["
  "{\"name\":\"check\",\"description\":\"Checks a rampart-lang program from path or source. The text is the langc check --json line.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"source\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"},\"pins\":{\"type\":\"string\"}}}},"
  "{\"name\":\"fmt\",\"description\":\"Formats a rampart-lang program from path or source, or checks canonical form, as langc fmt.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"source\":{\"type\":\"string\"},\"name\":{\"type\":\"string\"},\"check\":{\"type\":\"boolean\"}}}},"
  "{\"name\":\"explain\",\"description\":\"Gives the meaning, section, and hint of a refusal code, as langc explain.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"code\":{\"type\":\"string\"}},\"required\":[\"code\"]}},"
  "{\"name\":\"list-base\",\"description\":\"Gives the 54 base-span rows of docs/PLAN.md section 13, as langc base.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
  "{\"name\":\"show-law\",\"description\":\"Gives one law statement across the 17 laws of docs/PLAN.md section 6, as langc law.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"law\":{\"type\":\"string\"}},\"required\":[\"law\"]}},"
  "{\"name\":\"show-span\",\"description\":\"Gives metadata, pin commit, and SHA-256 for one base span by name or index 1 to 54, as langc span.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"span\":{\"type\":\"string\"}},\"required\":[\"span\"]}},"
  "{\"name\":\"drift\",\"description\":\"Checks or previews span drift against the local checkout in RAMPART_TN without writing pins/spans.tsv.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"sha\":{\"type\":\"string\"}}}}"
  "]}";

/* The shared writer replaces invalid UTF-8 bytes in captured CLI output
   (including truncated diagnostics) so every reply remains valid JSON. */
static void put_string(const char *text, size_t len, FILE *out) {
  json_string_n(text, len, out);
}

/* Writes the id of a request: a string, an integer (its source text), or
   null. */
static void put_id(const JsonValue *id, FILE *out) {
  if (id != NULL && id->kind == JSON_STRING) {
    put_string(id->text, id->len, out);
    return;
  }
  fputs(id != NULL && id->kind == JSON_NUMBER ? id->text : "null", out);
}

static void rpc_head(const JsonValue *id, FILE *out) {
  fputs("{\"jsonrpc\":\"2.0\",\"id\":", out);
  put_id(id, out);
}

static void rpc_error(const JsonValue *id, int code, const char *message, FILE *out) {
  rpc_head(id, out);
  fprintf(out, ",\"error\":{\"code\":%d,\"message\":", code);
  put_string(message, strlen(message), out);
  fputs("}}\n", out);
}

/* `initialize` always gives MCP_PROTOCOL_VERSION, whatever revision the
   client asks for (Q-S16-3 (a)). */
static void mcp_initialize(const JsonValue *id, const JsonValue *params, int allow_path, McpRunTool run_tool, FILE *out) {
  (void)allow_path;
  (void)run_tool;
  if (json_get_string(json_member(params, "protocolVersion")) == NULL) {
    rpc_error(id, RPC_BAD_PARAMS, "Invalid params", out);
    return;
  }
  rpc_head(id, out);
  fputs(",\"result\":{\"protocolVersion\":\"" MCP_PROTOCOL_VERSION "\",\"capabilities\":{\"tools\":{}},"
        "\"serverInfo\":{\"name\":\"rampart-lang\",\"version\":\"S16\"}}}\n",
        out);
}

static void mcp_ping(const JsonValue *id, const JsonValue *params, int allow_path, McpRunTool run_tool, FILE *out) {
  (void)params;
  (void)allow_path;
  (void)run_tool;
  rpc_head(id, out);
  fputs(",\"result\":{}}\n", out);
}

static void mcp_tools_list(const JsonValue *id, const JsonValue *params, int allow_path, McpRunTool run_tool, FILE *out) {
  (void)params;
  (void)allow_path;
  (void)run_tool;
  rpc_head(id, out);
  fputs(",\"result\":", out);
  fputs(MCP_TOOLS, out);
  fputs("}\n", out);
}

/* True when SHA has 4 to 40 lowercase hex digits (matches src/pins.c). */
static int safe_sha(const char *sha) {
  size_t n = strlen(sha);
  return n >= 4 && n <= 40 && strspn(sha, MCP_HEX) == n;
}

/* Reads an optional NUL-free string member KEY of ARGS into *OUT. Returns 1
   when KEY is absent or valid, or 0 when KEY has a wrong type or NUL byte. */
static int opt_string(const JsonValue *args, const char *key, const char **out) {
  const JsonValue *v = json_member(args, key);
  if (v == NULL) return 1;
  const char *s = json_get_string(v);
  if (s == NULL) return 0;
  *out = s;
  return 1;
}

/* As opt_string, and stores the decoded byte length in *LEN. */
static int opt_string_len(const JsonValue *args, const char *key, const char **out, size_t *len) {
  const JsonValue *v = json_member(args, key);
  if (v == NULL) return 1;
  const char *s = json_get_string(v);
  if (s == NULL) return 0;
  *out = s;
  *len = v->len;
  return 1;
}

/* Reads a required NUL-free string member KEY of ARGS into *OUT. */
static int req_string(const JsonValue *args, const char *key, const char **out) {
  const char *s = json_get_string(json_member(args, key));
  if (s == NULL) return 0;
  *out = s;
  return 1;
}

/* Reads an optional boolean member KEY of ARGS into *OUT (default 0). */
static int opt_bool(const JsonValue *args, const char *key, int *out) {
  const JsonValue *v = json_member(args, key);
  if (v == NULL) return 1;
  if (v->kind != JSON_TRUE && v->kind != JSON_FALSE) return 0;
  *out = v->kind == JSON_TRUE;
  return 1;
}

/* Validates and runs `check` or `fmt`: requires path XOR source, checks
   allow_path for path and pins, and rejects wrong types or NUL bytes. */
static int call_program_tool(McpTool tool, const JsonValue *args, int allow_path, McpRunTool run_tool, FILE *out, FILE *err) {
  McpArgs in;
  memset(&in, 0, sizeof in);
  int ok = opt_string(args, "path", &in.path) &&
           opt_string_len(args, "source", &in.source, &in.source_len) &&
           opt_string(args, "name", &in.name);
  ok = ok && (tool == MCP_TOOL_CHECK ? opt_string(args, "pins", &in.pins) : opt_bool(args, "check", &in.fmt_check));
  int xor_ok = (in.path != NULL) != (in.source != NULL);
  int path_ok = allow_path || (in.path == NULL && in.pins == NULL);
  if (!ok || !xor_ok || !path_ok) return -1;
  return run_tool(tool, &in, out, err);
}

/* Runs the tool NAME with ARGS. Returns the exit code of the verb, or -1
   for an unknown tool or a missing or wrong argument. */
static int call_tool(const char *name, const JsonValue *args, int allow_path, McpRunTool run_tool, FILE *out, FILE *err) {
  McpArgs in;
  memset(&in, 0, sizeof in);
  if (strcmp(name, "check") == 0) return call_program_tool(MCP_TOOL_CHECK, args, allow_path, run_tool, out, err);
  if (strcmp(name, "fmt") == 0) return call_program_tool(MCP_TOOL_FMT, args, allow_path, run_tool, out, err);
  if (strcmp(name, "explain") == 0) return req_string(args, "code", &in.code) ? run_tool(MCP_TOOL_EXPLAIN, &in, out, err) : -1;
  if (strcmp(name, "list-base") == 0) return run_tool(MCP_TOOL_LIST_BASE, &in, out, err);
  if (strcmp(name, "show-law") == 0) return req_string(args, "law", &in.law) ? run_tool(MCP_TOOL_SHOW_LAW, &in, out, err) : -1;
  if (strcmp(name, "show-span") == 0) return req_string(args, "span", &in.span) ? run_tool(MCP_TOOL_SHOW_SPAN, &in, out, err) : -1;
  if (strcmp(name, "drift") == 0) {
    int ok = opt_string(args, "sha", &in.sha) && (in.sha == NULL || safe_sha(in.sha));
    return ok ? run_tool(MCP_TOOL_DRIFT, &in, out, err) : -1;
  }
  return -1;
}

/* Writes one tools/call result: item 1 is captured stdout, item 2 is captured
   stderr when non-empty, and isError is status != 0. */
static void write_tool_result(const JsonValue *id, const char *text, size_t len, const char *err_text, size_t err_len,
                              int status, FILE *out) {
  rpc_head(id, out);
  fputs(",\"result\":{\"content\":[{\"type\":\"text\",\"text\":", out);
  put_string(text != NULL ? text : "", text != NULL ? len : 0, out);
  if (err_text != NULL && err_len > 0) {
    fputs("},{\"type\":\"text\",\"text\":", out);
    put_string(err_text, err_len, out);
  }
  fprintf(out, "}],\"isError\":%s}}\n", status != 0 ? "true" : "false");
}

/* `tools/call`: validates params.name and optional params.arguments, captures
   tool stdout and stderr in memory, and writes the JSON-RPC reply. */
static void mcp_call(const JsonValue *id, const JsonValue *params, int allow_path, McpRunTool run_tool, FILE *out) {
  const char *name = json_get_string(json_member(params, "name"));
  const JsonValue *args = json_member(params, "arguments");
  if (name == NULL || (args != NULL && args->kind != JSON_OBJECT)) {
    rpc_error(id, RPC_BAD_PARAMS, "Invalid params", out);
    return;
  }
  char *text = NULL;
  size_t len = 0;
  char *err_text = NULL;
  size_t err_len = 0;
  FILE *capture = open_memstream(&text, &len);
  FILE *err_capture = open_memstream(&err_text, &err_len);
  int opened = capture != NULL && err_capture != NULL;
  int status = opened ? call_tool(name, args, allow_path, run_tool, capture, err_capture) : 0;
  /* Close both captures, also when the first close fails. */
  int closed = capture == NULL || fclose(capture) == 0;
  closed = (err_capture == NULL || fclose(err_capture) == 0) && closed;
  if (!opened || !closed) rpc_error(id, RPC_INTERNAL, "Internal error", out);
  if (opened && closed && status < 0) rpc_error(id, RPC_BAD_PARAMS, "Invalid params", out);
  if (opened && closed && status >= 0) write_tool_result(id, text, len, err_text, err_len, status, out);
  free(text);
  free(err_text);
}

typedef void (*McpMethod)(const JsonValue *id, const JsonValue *params, int allow_path, McpRunTool run_tool, FILE *out);

static const struct {
  const char *name;
  McpMethod run;
} MCP_METHODS[] = {
  {"initialize", mcp_initialize},
  {"ping", mcp_ping},
  {"tools/list", mcp_tools_list},
  {"tools/call", mcp_call},
};

/* An id is absent, a string, or an integer (no float, exponent, or null). */
static int id_ok(const JsonValue *id) {
  return id == NULL || id->kind == JSON_STRING || (id->kind == JSON_NUMBER && strpbrk(id->text, ".eE") == NULL);
}

/* Answers the message in the LEN bytes of LINE on OUT. A notification (a
   valid request without an id) gets no reply. Any other method gives
   -32601 (Q-S16-3 (a)). */
static void mcp_message(Arena *arena, const char *line, size_t len, int allow_path, McpRunTool run_tool, FILE *out) {
  JsonValue msg;
  Diag diag;
  diag_init(&diag);
  if (!json_parse(arena, line, len, &msg, &diag)) {
    rpc_error(NULL, RPC_PARSE, "Parse error", out);
    return;
  }
  const JsonValue *id = json_member(&msg, "id");
  const JsonValue *params = json_member(&msg, "params");
  const char *version = json_get_string(json_member(&msg, "jsonrpc"));
  const JsonValue *method = json_member(&msg, "method");
  int valid = version != NULL && strcmp(version, "2.0") == 0 && method != NULL && method->kind == JSON_STRING &&
              id_ok(id) && (params == NULL || params->kind == JSON_OBJECT || params->kind == JSON_ARRAY);
  if (!valid) {
    rpc_error(id_ok(id) ? id : NULL, RPC_BAD_REQUEST, "Invalid Request", out);
    return;
  }
  if (id == NULL) return;
  for (size_t i = 0; i < sizeof MCP_METHODS / sizeof MCP_METHODS[0]; i++) {
    if (strlen(MCP_METHODS[i].name) == method->len && memcmp(MCP_METHODS[i].name, method->text, method->len) == 0) {
      MCP_METHODS[i].run(id, params, allow_path, run_tool, out);
      return;
    }
  }
  rpc_error(id, RPC_UNKNOWN_METHOD, "Method not found", out);
}

/* Reads one line of IN without its LF or CRLF into LINE and sets *LEN.
   LINE has one extra byte for the CR at the limit. Returns 0 at EOF
   before the first byte, 1 for a line, or -1 after discarding an overlong
   line through its newline or EOF. */
static int read_line(FILE *in, char *line, size_t *len) {
  int c = getc(in);
  if (c == EOF) return 0;
  size_t n = 0;
  int over = 0;
  for (; c != EOF && c != '\n'; c = getc(in)) {
    over |= n == MCP_LINE_MAX_BYTES + 1;
    if (!over) line[n++] = (char)c;
  }
  if (!over && c == '\n' && n > 0 && line[n - 1] == '\r') n--;
  *len = n;
  return over || n > MCP_LINE_MAX_BYTES ? -1 : 1;
}

int mcp_serve(FILE *in, FILE *out, const McpConfig *cfg, McpRunTool run_tool) {
  if (in == NULL || out == NULL || run_tool == NULL) return 2;
  int allow_path = cfg != NULL && cfg->allow_path != 0;
  char *line = malloc(MCP_LINE_MAX_BYTES + 1);
  if (line == NULL) return 2;
  size_t len = 0;
  int got;
  int ok = 1;
  while (ok && (got = read_line(in, line, &len)) != 0) {
    Arena arena;
    arena_init(&arena, MCP_PARSE_ARENA_BYTES);
    if (got < 0) rpc_error(NULL, RPC_PARSE, "Parse error", out);
    if (got > 0 && len > 0) mcp_message(&arena, line, len, allow_path, run_tool, out);
    arena_release(&arena);
    ok = fflush(out) == 0 && !ferror(out);
  }
  free(line);
  return ok && !ferror(in) ? 0 : 2;
}
