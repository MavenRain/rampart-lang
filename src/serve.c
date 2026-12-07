/* The HTTP server of `langc serve` (S17, Q-S17-3 to Q-S17-6 (a)). See
   serve.h. The server handles one connection at a time: it reads one
   request, writes one reply and closes the connection. */
#define _POSIX_C_SOURCE 200809L
#include "serve.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "front/base.h"
#include "jsonin.h"
#include "jsonout.h"

/* The length of "/v1/tools/": the tool name of a tool route starts there. */
#define TOOL_PREFIX_LEN 10
/* The time limit and the byte limit to drop a body that was not read. */
#define DRAIN_TIMEOUT_MS 2000
#define DRAIN_MAX_BYTES ((size_t)4 << 20)

static const char HEALTH_BODY[] = "{\"status\":\"ok\",\"version\":\"" SERVE_VERSION "\"}";
static const char ROUTE_HEALTH[] = "/health";
static const char ROUTE_MCP[] = "/mcp";
static const char *const TOOL_ROUTES[X402_TOOL_COUNT] = {
  "/v1/tools/check",    "/v1/tools/fmt",       "/v1/tools/explain", "/v1/tools/list-base",
  "/v1/tools/show-law", "/v1/tools/show-span", "/v1/tools/drift"};

/* One request. The text fields are the fields of the count log row: each
   is a constant of this file, never text of the caller. */
typedef struct {
  int fd;
  ServeConfig *cfg;
  const char *method; /* "GET", "POST" or "-" */
  const char *route;  /* a route of the table or "-" */
  const char *tool;   /* a tool name or "-" */
  const char *state;  /* the x402 state */
  const char *amount; /* the price in atomic units, or "0" */
  int status;         /* the HTTP status of the reply, 0 before the reply */
  int unread;         /* 1 while a part of the request can be unread */
  const char *sig;    /* the PAYMENT-SIGNATURE value, or NULL */
  size_t sig_len;
  long long read_deadline; /* the absolute time limit to read the request */
} Req;

/* The parts of a request head that the server uses. */
typedef struct {
  char method[16];
  char target[SERVE_LINE_MAX + 1];
  int has_len;
  int has_te;
  size_t content_len;
  const char *type; /* the first Content-Type value, or NULL */
  size_t type_len;
  const char *sig;
  size_t sig_len;
} Head;

static long long now_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Waits until FD is ready for EVENTS. Returns 0 at the time DEADLINE. */
static int wait_fd(int fd, short events, long long deadline) {
  for (;;) {
    long long left = deadline - now_ms();
    if (left <= 0) return 0;
    struct pollfd p = {fd, events, 0};
    int rc = poll(&p, 1, (int)left);
    if (rc > 0) return 1;
    if (rc < 0 && errno != EINTR) return 0;
  }
}

/* Reads at most CAP bytes. Returns the count, 0 at the end of the stream,
   or -1 on an error or at the time DEADLINE. */
static long read_some(int fd, char *dst, size_t cap, long long deadline) {
  for (;;) {
    if (!wait_fd(fd, POLLIN, deadline)) return -1;
    ssize_t n = read(fd, dst, cap);
    if (n >= 0) return (long)n;
    if (errno != EINTR && errno != EAGAIN) return -1;
  }
}

static int write_all(int fd, const char *p, size_t n, long long deadline) {
  while (n > 0) {
    if (!wait_fd(fd, POLLOUT, deadline)) return 0;
    ssize_t w = write(fd, p, n);
    if (w < 0 && errno != EINTR && errno != EAGAIN) return 0;
    if (w > 0) {
      p += w;
      n -= (size_t)w;
    }
  }
  return 1;
}

static const char *reason_of(int status) {
  switch (status) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 402: return "Payment Required";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 411: return "Length Required";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default: return "Internal Server Error";
  }
}

/* Writes one reply. EXTRA is NULL or complete header lines, each with its
   CRLF. A body is always JSON. Returns 0 always, so that a caller can
   write `return reply(...)`. */
static int reply(Req *rq, int status, const char *extra, const char *body, size_t n) {
  char head[256];
  long long deadline = now_ms() + rq->cfg->io_timeout_ms;
  int hn = snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\n%sContent-Length: %lu\r\nConnection: close\r\n", status,
                    reason_of(status), n > 0 ? "Content-Type: application/json\r\n" : "", (unsigned long)n);
  rq->status = status;
  if (hn <= 0 || (size_t)hn >= sizeof head) return 0;
  if (!write_all(rq->fd, head, (size_t)hn, deadline)) return 0;
  if (extra != NULL && !write_all(rq->fd, extra, strlen(extra), deadline)) return 0;
  if (!write_all(rq->fd, "\r\n", 2, deadline)) return 0;
  (void)write_all(rq->fd, body, n, deadline);
  return 0;
}

/* Writes the reply {"error":MSG}. MSG can be text of a tool: the JSON
   writer escapes it. Returns 0 always. */
static int reply_error(Req *rq, int status, const char *extra, const char *msg) {
  char *body = NULL;
  size_t n = 0;
  FILE *mem = open_memstream(&body, &n);
  if (mem != NULL) {
    fputs("{\"error\":", mem);
    json_string_n(msg, strlen(msg), mem);
    fputc('}', mem);
  }
  if (mem == NULL || fclose(mem) != 0) n = 0;
  reply(rq, n > 0 ? status : 500, extra, body, n);
  free(body);
  return 0;
}

int serve_normalize_json(char *buf, size_t n) {
  int in_string = 0;
  int escaped = 0;
  int blank = 1;
  for (size_t i = 0; i < n; i++) {
    char c = buf[i];
    int eol = c == '\r' || c == '\n';
    if (c == '\0') return 0;
    if (eol) buf[i] = in_string ? '\x01' : ' ';
    if (c != ' ' && c != '\t' && !eol) blank = 0;
    if (!in_string) {
      in_string = c == '"';
      continue;
    }
    if (escaped) {
      escaped = 0;
      continue;
    }
    escaped = c == '\\';
    if (c == '"') in_string = 0;
  }
  return !blank;
}

int serve_count_line(FILE *out, unsigned long seq, const char *method, const char *route, const char *tool,
                     int http_status, const char *x402_state, const char *amount) {
  int n = fprintf(out, "%lu\t%s\t%s\t%s\t%d\t%s\t%s\n", seq, method, route, tool, http_status, x402_state, amount);
  return fflush(out) == 0 && n > 0;
}

/* Returns the offset of the first CRLF in the N bytes at P, or N. */
static size_t find_crlf(const char *p, size_t n) {
  for (size_t i = 0; i + 2 <= n; i++) {
    if (p[i] == '\r' && p[i + 1] == '\n') return i;
  }
  return n;
}

/* Reads the head to BUF (SERVE_HEAD_MAX bytes). Sets *LEN to the count of
   the bytes read and *HEAD_LEN to the length of the head with its empty
   line. Returns 0, the HTTP status of the error, or -1 for no reply. */
static int read_head(int fd, char *buf, size_t *len, size_t *head_len, long long deadline) {
  size_t n = 0;
  for (;;) {
    size_t line = find_crlf(buf, n);
    size_t end = 0;
    for (size_t i = line; end == 0 && i + 4 <= n; i++) {
      if (memcmp(buf + i, "\r\n\r\n", 4) == 0) end = i + 4;
    }
    *len = n;
    *head_len = end;
    /* A first line of SERVE_LINE_MAX bytes can wait for its LF. */
    if (line > SERVE_LINE_MAX && (line < n || n > SERVE_LINE_MAX + 1)) return 414;
    if (end > 0) return line > 0 ? 0 : 400;
    if (n == SERVE_HEAD_MAX) return 431;
    long got = read_some(fd, buf + n, SERVE_HEAD_MAX - n, deadline);
    if (got < 0) return -1;
    if (got == 0) return n > 0 ? 400 : -1;
    n += (size_t)got;
  }
}

static int ascii_ieq(const char *a, size_t n, const char *lower) {
  if (strlen(lower) != n) return 0;
  for (size_t i = 0; i < n; i++) {
    char c = a[i] >= 'A' && a[i] <= 'Z' ? (char)(a[i] - 'A' + 'a') : a[i];
    if (c != lower[i]) return 0;
  }
  return 1;
}

static int is_ctl(char c) {
  return (unsigned char)c < 0x20 || c == 0x7f;
}

/* Returns 1 for a byte of an RFC 9110 token (a header name). */
static int is_tchar(char c) {
  if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return 1;
  return c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

/* Reads `METHOD SP TARGET SP HTTP/1.x`. Returns 0 or the HTTP status. */
static int parse_request_line(const char *p, size_t n, Head *h) {
  const char *end = p + n;
  const char *sp1 = memchr(p, ' ', n);
  const char *sp2 = sp1 != NULL ? memchr(sp1 + 1, ' ', (size_t)(end - sp1 - 1)) : NULL;
  if (sp2 == NULL) return 400;
  size_t mlen = (size_t)(sp1 - p);
  size_t tlen = (size_t)(sp2 - sp1 - 1);
  size_t vlen = (size_t)(end - sp2 - 1);
  if (mlen == 0 || mlen >= sizeof h->method) return 400;
  for (size_t i = 0; i < mlen; i++) {
    if (p[i] < 'A' || p[i] > 'Z') return 400;
  }
  if (vlen < 5 || memcmp(sp2 + 1, "HTTP/", 5) != 0) return 400;
  /* A space or a control byte (a bare LF) is not a part of a version. */
  for (size_t i = 0; i < vlen; i++) {
    if (is_ctl(sp2[1 + i]) || sp2[1 + i] == ' ') return 400;
  }
  if (vlen != 8 || (memcmp(sp2 + 1, "HTTP/1.1", 8) != 0 && memcmp(sp2 + 1, "HTTP/1.0", 8) != 0)) return 505;
  if (tlen == 0 || sp1[1] != '/') return 400;
  for (size_t i = 0; i < tlen; i++) {
    char c = sp1[1 + i];
    if (is_ctl(c) || c == '?' || (c == '.' && i + 1 < tlen && sp1[2 + i] == '.')) return 400;
  }
  memcpy(h->method, p, mlen);
  h->method[mlen] = '\0';
  memcpy(h->target, sp1 + 1, tlen);
  h->target[tlen] = '\0';
  return 0;
}

/* Reads the digits of a Content-Length. A value above 100000000 stays
   above it, so each body limit refuses it. */
static int parse_length(const char *v, size_t n, size_t *out) {
  size_t x = 0;
  if (n == 0) return 0;
  for (size_t i = 0; i < n; i++) {
    if (v[i] < '0' || v[i] > '9') return 0;
    if (x <= 100000000) x = x * 10 + (size_t)(v[i] - '0');
  }
  *out = x;
  return 1;
}

/* Reads one header line of N bytes. Returns 0 or the HTTP status. */
static int parse_header(const char *p, size_t n, Head *h) {
  const char *colon = memchr(p, ':', n);
  if (colon == NULL || colon == p) return 400;
  size_t name_len = (size_t)(colon - p);
  /* The space or the tab at the start of an obs-fold is not a name byte. */
  for (size_t i = 0; i < name_len; i++) {
    if (!is_tchar(p[i])) return 400;
  }
  const char *v = colon + 1;
  size_t vn = n - name_len - 1;
  size_t lead = 0;
  while (lead < vn && (v[lead] == ' ' || v[lead] == '\t')) lead++;
  v += lead;
  vn -= lead;
  while (vn > 0 && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) vn--;
  for (size_t i = 0; i < vn; i++) {
    if (is_ctl(v[i]) && v[i] != '\t') return 400;
  }
  if (ascii_ieq(p, name_len, "transfer-encoding")) h->has_te = 1;
  if (ascii_ieq(p, name_len, "content-length")) {
    if (h->has_len || !parse_length(v, vn, &h->content_len)) return 400;
    h->has_len = 1;
  }
  if (ascii_ieq(p, name_len, "content-type") && h->type == NULL) {
    h->type = v;
    h->type_len = vn;
  }
  if (ascii_ieq(p, name_len, "payment-signature")) {
    if (h->sig != NULL) return 400;
    h->sig = v;
    h->sig_len = vn;
  }
  return 0;
}

/* Reads the head of HEAD_LEN bytes. Returns 0 or the HTTP status. */
static int parse_head(const char *buf, size_t head_len, Head *h) {
  size_t line = find_crlf(buf, head_len);
  size_t count = 0;
  int st = parse_request_line(buf, line, h);
  const char *p = buf + line + 2;
  const char *stop = buf + head_len - 2;
  while (st == 0 && p < stop) {
    size_t n = find_crlf(p, (size_t)(stop - p) + 2);
    st = ++count > SERVE_HEADER_COUNT_MAX ? 431 : parse_header(p, n, h);
    p += n + 2;
  }
  return st;
}

static int type_is_json(const Head *h) {
  static const char want[] = "application/json";
  size_t wn = sizeof want - 1;
  if (h->type == NULL || h->type_len < wn || !ascii_ieq(h->type, wn, want)) return 0;
  while (wn < h->type_len && (h->type[wn] == ' ' || h->type[wn] == '\t')) wn++;
  return wn == h->type_len || h->type[wn] == ';';
}

/* The x402 states of the count log (Q-S17-5 (a)). STATE_FREE is each reply
   with no payment step: a free route, an error before the gate, or a tool
   that did not run to its end. A PAYMENT-SIGNATURE that does not decode is
   STATE_VERIFY_FAIL: the payment was given and refused. */
static const char STATE_FREE[] = "free";
static const char STATE_CHALLENGE[] = "challenge";
static const char STATE_VERIFY_FAIL[] = "verify_fail";
static const char STATE_SETTLE_FAIL[] = "settle_fail";
static const char STATE_SETTLED[] = "settled";
static const char STATE_UPSTREAM[] = "upstream_err";

static const char RPC_HEAD[] = "{\"jsonrpc\":\"2.0\",\"id\":";
static const char RPC_RESULT[] = ",\"result\":";
static const char RPC_ERROR[] = ",\"error\":{\"code\":";

/* The probe pass. mcp.c checks each argument before it calls the tool
   callback. Thus a call of this callback shows a valid `tools/call` that
   has an id, and no call shows a request that is free: the reply of the
   probe pass is then the reply to the client. This file has no copy of
   the argument rules of mcp.c. */
static McpTool probe_tool = MCP_TOOL_CHECK;
static int probe_calls = 0;

static int probe_run(McpTool tool, const McpArgs *args, FILE *out, FILE *err) {
  (void)args;
  (void)out;
  (void)err;
  probe_tool = tool;
  probe_calls++;
  return 0;
}

static const char *tool_name(McpTool tool) {
  switch (tool) {
    case MCP_TOOL_CHECK: return "check";
    case MCP_TOOL_FMT: return "fmt";
    case MCP_TOOL_EXPLAIN: return "explain";
    case MCP_TOOL_LIST_BASE: return "list-base";
    case MCP_TOOL_SHOW_LAW: return "show-law";
    case MCP_TOOL_SHOW_SPAN: return "show-span";
    case MCP_TOOL_DRIFT: return "drift";
  }
  return "-";
}

/* Runs mcp_serve with allow_path = 0 on one line of N bytes with its LF.
   Sets *OUT to the reply, which the caller frees. Returns 0 on an error. */
static int run_mcp_line(char *line, size_t n, McpRunTool run, char **out, size_t *out_len) {
  McpConfig mc = {0};
  FILE *in = fmemopen(line, n, "r");
  FILE *mem = in != NULL ? open_memstream(out, out_len) : NULL;
  int ok = mem != NULL && mcp_serve(in, mem, &mc, run) == 0 && !ferror(mem);
  if (in != NULL) fclose(in);
  if (mem != NULL && fclose(mem) != 0) ok = 0;
  return ok;
}

/* Finds the member KEY that follows the id of the JSON-RPC reply LINE.
   Returns the offset of the byte after KEY, or 0. The JSON writer escapes
   each quote of a string id, so KEY cannot be in the id. */
static size_t rpc_value_at(const char *line, size_t n, const char *key) {
  size_t i = sizeof RPC_HEAD - 1;
  size_t kn = strlen(key);
  if (n < i + 1 || memcmp(line, RPC_HEAD, i) != 0) return 0;
  int quoted = line[i] == '"';
  for (i += (size_t)quoted; i < n && line[i] != (quoted ? '"' : ','); i++) {
    if (quoted && line[i] == '\\') i++;
  }
  i += (size_t)quoted;
  if (i + kn > n || memcmp(line + i, key, kn) != 0) return 0;
  return i + kn;
}

/* Writes the 400 reply of a tool route from the JSON-RPC error LINE of
   mcp.c: the body is {"error":MESSAGE} with the message of that line. */
static int reply_rpc_error(Req *rq, const char *line, size_t n) {
  static const char key[] = ",\"message\":";
  static const char open[] = "{\"error\":";
  size_t kn = sizeof key - 1;
  size_t on = sizeof open - 1;
  size_t code = rpc_value_at(line, n, RPC_ERROR);
  size_t i = code;
  while (i > 0 && i < n && (line[i] == '-' || (line[i] >= '0' && line[i] <= '9'))) i++;
  /* The code -32603 is an internal error of the MCP layer: 500, not 400. */
  int status = i - code == 6 && memcmp(line + code, "-32603", 6) == 0 ? 500 : 400;
  /* The message ends before the 3 bytes `}}` and LF. */
  if (i == 0 || i + kn + 3 > n || memcmp(line + i, key, kn) != 0) return reply_error(rq, 500, NULL, "internal error");
  size_t mn = n - i - kn - 3;
  char *body = malloc(on + mn + 1);
  if (body == NULL) return reply_error(rq, 500, NULL, "internal error");
  memcpy(body, open, on);
  memcpy(body + on, line + i + kn, mn);
  body[on + mn] = '}';
  reply(rq, status, NULL, body, on + mn + 1);
  free(body);
  return 0;
}

/* Writes the 402 reply (Q-S17-1 (a)): the PaymentRequired body, and the
   same bytes in Base64 in the PAYMENT-REQUIRED header. */
static int reply_402(Req *rq, const X402Price *price, const char *error, const char *state) {
  static const char name[] = "Cache-Control: no-store\r\nPAYMENT-REQUIRED: ";
  static char body[4096];
  static char extra[8192];
  char url[SERVE_URL_MAX + 32];
  const ServeConfig *cfg = rq->cfg;
  size_t at = sizeof name - 1;
  size_t bn = 0;
  size_t hn = 0;
  snprintf(url, sizeof url, "%s%s", cfg->public_url, rq->route);
  memcpy(extra, name, at);
  if (!x402_required_json(cfg->network, cfg->pay_to, price, url, error, body, sizeof body, &bn) ||
      !x402_header_encode(body, bn, extra + at, sizeof extra - at - 2, &hn)) {
    return reply_error(rq, 500, NULL, "internal error");
  }
  memcpy(extra + at + hn, "\r\n", 3);
  rq->state = state;
  return reply(rq, 402, extra, body, bn);
}

static int reply_upstream(Req *rq, const char *msg) {
  rq->state = STATE_UPSTREAM;
  return reply_error(rq, 502, NULL, msg);
}

static const char *refusal(const X402Reply *r) {
  return r->reason[0] != '\0' ? r->reason : "payment refused";
}

/* Runs one valid tool call behind the x402 gate (Q-S17-6 (a)): pre-flight,
   /verify, the tool, /settle, the reply. LINE is the JSON-RPC line of N
   bytes with its LF. DIRECT is 1 for a `/v1/tools/<tool>` route: the body
   of the reply is then the `result` object of the line of mcp.c. */
static int paid_call(Req *rq, McpTool tool, char *line, size_t n, int direct) {
  static const char name[] = "PAYMENT-RESPONSE: ";
  static char reqs[2048];
  static char payment[X402_HEADER_MAX + 1];
  static char extra[sizeof name + X402_RESPONSE_HEADER_MAX + 2];
  static X402Reply fac;
  const ServeConfig *cfg = rq->cfg;
  const X402Price *price = x402_price(tool_name(tool));
  const char *tn = getenv("RAMPART_TN");
  size_t at = sizeof name - 1;
  size_t len = 0;
  char *out = NULL;
  size_t out_len = 0;
  rq->tool = tool_name(tool);
  if (tool == MCP_TOOL_DRIFT && (tn == NULL || tn[0] == '\0')) {
    return reply_error(rq, 503, NULL, "drift unavailable: RAMPART_TN is not set");
  }
  if (price == NULL || !x402_requirements_json(cfg->network, cfg->pay_to, price, reqs, sizeof reqs, &len)) {
    return reply_error(rq, 500, NULL, "internal error");
  }
  if (rq->sig == NULL) return reply_402(rq, price, NULL, STATE_CHALLENGE);
  if (!x402_payment_decode(rq->sig, rq->sig_len, payment, sizeof payment, &len)) {
    return reply_402(rq, price, "invalid PAYMENT-SIGNATURE header", STATE_VERIFY_FAIL);
  }
  X402Result paid = x402_verify(&cfg->facilitator, payment, reqs, cfg->call_timeout_ms, &fac);
  if (paid == X402_UPSTREAM) return reply_upstream(rq, "the facilitator did not verify the payment");
  if (paid == X402_REFUSED) return reply_402(rq, price, refusal(&fac), STATE_VERIFY_FAIL);
  /* A tool that does not run to its end is never settled. */
  int ran = run_mcp_line(line, n, cfg->run_tool, &out, &out_len);
  size_t off = ran ? rpc_value_at(out, out_len, RPC_RESULT) : 0;
  if (!ran || out_len < 2) {
    free(out);
    return reply_error(rq, 500, NULL, "internal error");
  }
  /* The tool refused its arguments after the probe pass: no charge. */
  if (off == 0) {
    int rc = direct ? reply_rpc_error(rq, out, out_len) : reply(rq, 200, NULL, out, out_len - 1);
    free(out);
    return rc;
  }
  paid = x402_settle(&cfg->facilitator, payment, reqs, cfg->call_timeout_ms, &fac);
  memcpy(extra, name, at);
  int enc = paid == X402_PAID &&
            x402_header_encode(fac.body, fac.body_len, extra + at, X402_RESPONSE_HEADER_MAX + 1, &len);
  if (paid == X402_REFUSED) reply_402(rq, price, refusal(&fac), STATE_SETTLE_FAIL);
  if (paid != X402_REFUSED && !enc) reply_upstream(rq, "the facilitator did not settle the payment");
  if (enc) {
    memcpy(extra + at + len, "\r\n", 3);
    rq->state = STATE_SETTLED;
    rq->amount = price->amount;
    reply(rq, 200, extra, direct ? out + off : out, direct ? out_len - off - 2 : out_len - 1);
  }
  free(out);
  return 0;
}

/* `POST /mcp`: BODY is one line of N bytes with 2 spare bytes. */
static int route_mcp(Req *rq, char *body, size_t n) {
  char *out = NULL;
  size_t out_len = 0;
  body[n] = '\n';
  probe_calls = 0;
  int ran = run_mcp_line(body, n + 1, probe_run, &out, &out_len);
  if (!ran || probe_calls > 1) reply_error(rq, ran ? 400 : 500, NULL, ran ? "one request only" : "internal error");
  /* A notification has no reply line: 202 with no body. */
  if (ran && probe_calls == 0) reply(rq, out_len > 0 ? 200 : 202, NULL, out, out_len > 0 ? out_len - 1 : 0);
  if (ran && probe_calls == 1) paid_call(rq, probe_tool, body, n + 1, 0);
  free(out);
  return 0;
}

static int body_is_object(const char *body, size_t n) {
  Arena arena;
  Diag diag;
  JsonValue root;
  arena_init(&arena, MCP_PARSE_ARENA_BYTES);
  diag_init(&diag);
  int ok = json_parse(&arena, body, n, &root, &diag) && root.kind == JSON_OBJECT;
  arena_release(&arena);
  return ok;
}

/* `POST /v1/tools/<tool>`: BODY is the `arguments` object. The route makes
   the `tools/call` line of mcp.c. The body must be one JSON object before
   that, so that no byte of the body can change the line around it. */
static int route_tool(Req *rq, int idx, char *body, size_t n) {
  static const char head[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"";
  static const char mid[] = "\",\"arguments\":";
  const char *name = TOOL_ROUTES[idx] + TOOL_PREFIX_LEN;
  size_t cap = n + sizeof head + sizeof mid + 32;
  char *out = NULL;
  size_t out_len = 0;
  rq->tool = name;
  if (!body_is_object(body, n)) return reply_error(rq, 400, NULL, "the body must be one JSON object");
  char *line = malloc(cap);
  if (line == NULL) return reply_error(rq, 500, NULL, "internal error");
  size_t hn = (size_t)snprintf(line, cap, "%s%s%s", head, name, mid);
  memcpy(line + hn, body, n);
  memcpy(line + hn + n, "}}\n", 3);
  probe_calls = 0;
  int ran = run_mcp_line(line, hn + n + 3, probe_run, &out, &out_len);
  if (!ran) reply_error(rq, 500, NULL, "internal error");
  if (ran && probe_calls != 1) reply_rpc_error(rq, out, out_len);
  if (ran && probe_calls == 1) paid_call(rq, probe_tool, line, hn + n + 3, 1);
  free(out);
  free(line);
  return 0;
}

/* Reads the body of H to a new buffer with 2 spare bytes. REST is the part
   of the body that came with the head. On an error, returns NULL with the
   HTTP status in *ST, or -1 there for no reply. */
static char *read_body(Req *rq, const Head *h, const char *rest, size_t rest_len, int *st) {
  size_t n = h->content_len;
  size_t have = rest_len < n ? rest_len : n;
  long long deadline = rq->read_deadline;
  char *body = malloc(n + 2);
  *st = 500;
  if (body == NULL) return NULL;
  memcpy(body, rest, have);
  while (have < n) {
    long got = read_some(rq->fd, body + have, n - have, deadline);
    if (got <= 0) {
      *st = got == 0 ? 400 : -1;
      free(body);
      return NULL;
    }
    have += (size_t)got;
  }
  return body;
}

/* Finds the route of TARGET. Returns 0 when there is no such route. Sets
   *TOOL to the index of the tool route, or to -1. */
static int find_route(const char *target, const char **route, int *tool) {
  *tool = -1;
  *route = strcmp(target, ROUTE_HEALTH) == 0 ? ROUTE_HEALTH : NULL;
  if (strcmp(target, ROUTE_MCP) == 0) *route = ROUTE_MCP;
  for (int i = 0; i < X402_TOOL_COUNT && *route == NULL; i++) {
    if (strcmp(target, TOOL_ROUTES[i]) != 0) continue;
    *route = TOOL_ROUTES[i];
    *tool = i;
  }
  return *route != NULL;
}

/* Checks the head in the order of the contract, reads the body and calls
   the route. */
static int dispatch(Req *rq, const Head *h, const char *rest, size_t rest_len) {
  int tool = -1;
  int st = 0;
  const char *route = NULL;
  if (strcmp(h->method, "GET") == 0) rq->method = "GET";
  if (strcmp(h->method, "POST") == 0) rq->method = "POST";
  /* A request that is not a GET can have a body with no length: the drain
     keeps a connection reset away from its error reply. */
  rq->unread = h->has_te || (h->has_len ? h->content_len > 0 : rq->method[0] != 'G');
  if (h->has_te) return reply_error(rq, 501, NULL, "Transfer-Encoding is not supported");
  if (!find_route(h->target, &route, &tool)) return reply_error(rq, 404, NULL, "no such route");
  rq->route = route;
  if (route == ROUTE_HEALTH && rq->method[0] != 'G') return reply_error(rq, 405, "Allow: GET\r\n", "use GET");
  if (route != ROUTE_HEALTH && rq->method[0] != 'P') return reply_error(rq, 405, "Allow: POST\r\n", "use POST");
  if (route == ROUTE_HEALTH) return reply(rq, 200, NULL, HEALTH_BODY, sizeof HEALTH_BODY - 1);
  if (!h->has_len) return reply_error(rq, 411, NULL, "Content-Length is necessary");
  if (!type_is_json(h)) return reply_error(rq, 415, NULL, "Content-Type must be application/json");
  if (h->content_len > (tool < 0 ? SERVE_MCP_BODY_MAX : SERVE_TOOL_BODY_MAX)) {
    return reply_error(rq, 413, NULL, "the body is too large");
  }
  char *body = read_body(rq, h, rest, rest_len, &st);
  if (body == NULL && st < 0) return 0;
  if (body == NULL) return reply_error(rq, st, NULL, st == 400 ? "the body is short" : "internal error");
  rq->unread = 0;
  rq->sig = h->sig;
  rq->sig_len = h->sig_len;
  if (!serve_normalize_json(body, h->content_len)) {
    free(body);
    return reply_error(rq, 400, NULL, "the body is empty or has a NUL byte");
  }
  if (tool < 0) route_mcp(rq, body, h->content_len);
  if (tool >= 0) route_tool(rq, tool, body, h->content_len);
  free(body);
  return 0;
}

/* Drops the part of the request that was not read, so that the peer gets
   the reply and not a connection reset. */
static void drain(int fd) {
  char buf[4096];
  size_t total = 0;
  long long deadline = now_ms() + DRAIN_TIMEOUT_MS;
  long got = 1;
  (void)shutdown(fd, SHUT_WR);
  while (got > 0 && total < DRAIN_MAX_BYTES) {
    got = read_some(fd, buf, sizeof buf, deadline);
    total += got > 0 ? (size_t)got : 0;
  }
}

int serve_handle_http(int fd, ServeConfig *cfg) {
  static char buf[SERVE_HEAD_MAX];
  Req rq = {fd, cfg, "-", "-", "-", STATE_FREE, "0", 0, 1, NULL, 0, 0};
  Head h;
  size_t len = 0;
  size_t head_len = 0;
  int flags = fcntl(fd, F_GETFL);
  memset(&h, 0, sizeof h);
  if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  /* One time limit applies to the head and the body together. */
  rq.read_deadline = now_ms() + cfg->io_timeout_ms;
  int st = read_head(fd, buf, &len, &head_len, rq.read_deadline);
  if (st < 0) return 0;
  if (st == 0) st = parse_head(buf, head_len, &h);
  if (st != 0) reply_error(&rq, st, NULL, "bad request head");
  if (st == 0) dispatch(&rq, &h, buf + head_len, len - head_len);
  if (rq.status == 0) return 0;
  if (rq.unread) drain(fd);
  if (cfg->count_log != NULL) {
    cfg->seq++;
    (void)serve_count_line(cfg->count_log, cfg->seq, rq.method, rq.route, rq.tool, rq.status, rq.state, rq.amount);
  }
  return 1;
}

static volatile sig_atomic_t stop_flag = 0;

static void on_stop(int sig) {
  (void)sig;
  stop_flag = 1;
}

static int serve_fail(const char *what, const char *value) {
  fprintf(stderr, "langc: serve: %s%s%s\n", what, value != NULL ? ": " : "", value != NULL ? value : "");
  return 2;
}

/* Reads decimal digits with a value of at most MAX_V. */
static int parse_ulong(const char *s, unsigned long max_v, unsigned long *out) {
  unsigned long v = 0;
  size_t n = strlen(s);
  if (n == 0 || n > 9) return 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return 0;
    v = v * 10 + (unsigned long)(s[i] - '0');
  }
  *out = v;
  return v <= max_v;
}

/* Matches a network by short name or CAIP-2 chain id. */
static const X402Network *find_network(const char *s) {
  for (size_t i = 0; i < X402_NETWORK_COUNT; i++) {
    const X402Network *n = x402_network_at(i);
    if (n != NULL && (strcmp(s, n->name) == 0 || strcmp(s, n->caip2) == 0)) return n;
  }
  return NULL;
}

/* Copies a public base URL to DST without the '/' bytes at its end.
   Returns 0 when it is not `http://` or `https://` with a non-empty host
   and letters, digits and "-._~/:" only. */
static int public_url_copy(const char *s, char *dst) {
  size_t n = strlen(s);
  size_t hstart = strncmp(s, "https://", 8) == 0 ? 8 : 7;
  if (n > SERVE_URL_MAX || (strncmp(s, "http://", 7) != 0 && strncmp(s, "https://", 8) != 0)) return 0;
  for (size_t i = 0; i < n; i++) {
    int alnum = (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9');
    if (!alnum && strchr("-._~/:", s[i]) == NULL) return 0;
  }
  while (n > hstart && s[n - 1] == '/') n--;
  const char *host = s + hstart;
  size_t host_len = strcspn(host, ":/");
  if (host_len == 0) return 0;
  const char *port = host + host_len;
  if (*port == ':') {
    port++;
    if (*port < '0' || *port > '9') return 0;
    char *end;
    unsigned long value = strtoul(port, &end, 10);
    if (value == 0 || value > 65535 || (*end != '\0' && *end != '/')) return 0;
  }
  memcpy(dst, s, n);
  dst[n] = '\0';
  return 1;
}

enum {
  OPT_PAY_TO,
  OPT_FACILITATOR,
  OPT_BIND,
  OPT_PORT,
  OPT_NETWORK,
  OPT_PUBLIC_URL,
  OPT_COUNT_LOG,
  OPT_MAX,
  OPT_COUNT
};

static const char *const OPT_NAMES[OPT_COUNT] = {"--pay-to", "--facilitator", "--bind",      "--port",
                                                 "--network", "--public-url",  "--count-log", "--max-requests"};

/* Reads the options: each is a flag and its value. Returns 0 on an
   unknown flag, a flag given 2 times or a flag with no value. */
static int parse_serve_args(int argc, char **argv, const char **val) {
  for (int i = 1; i < argc; i += 2) {
    int k = 0;
    while (k < OPT_COUNT && strcmp(argv[i], OPT_NAMES[k]) != 0) k++;
    if (k == OPT_COUNT || i + 1 >= argc || val[k] != NULL) return 0;
    val[k] = argv[i + 1];
  }
  return 1;
}

/* Opens the listen socket on BIND_IP and *PORT, and sets *PORT to the
   port in use. Returns -1 on an error. */
static int open_listener(const char *bind_ip, unsigned long *port) {
  struct sockaddr_in addr;
  socklen_t alen = sizeof addr;
  int one = 1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((unsigned short)*port);
  if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) return -1;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  int flags = fcntl(fd, F_GETFL);
  int ok = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0 && flags >= 0 &&
           fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 && bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0 &&
           listen(fd, 16) == 0 && getsockname(fd, (struct sockaddr *)&addr, &alen) == 0;
  if (!ok) {
    close(fd);
    return -1;
  }
  *port = ntohs(addr.sin_port);
  return fd;
}

static int serve_loop(int lfd, ServeConfig *cfg, unsigned long max_requests) {
  unsigned long served = 0;
  while (!stop_flag && (max_requests == 0 || served < max_requests)) {
    struct pollfd p = {lfd, POLLIN, 0};
    int rc = poll(&p, 1, 200);
    if (rc < 0 && errno != EINTR) return 2;
    if (rc <= 0) continue;
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) continue;
    served += (unsigned long)serve_handle_http(fd, cfg);
    close(fd);
  }
  return 0;
}

int serve_main(int argc, char **argv, McpRunTool run_tool) {
  static char public_url[SERVE_URL_MAX + 1];
  const char *val[OPT_COUNT] = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL};
  ServeConfig cfg;
  struct sigaction sa;
  unsigned long port = 8080;
  unsigned long max_requests = 0;
  memset(&cfg, 0, sizeof cfg);
  if (!parse_serve_args(argc, argv, val)) {
    return serve_fail("usage: langc [--kit] serve --pay-to ADDR --facilitator URL [--bind IP] [--port PORT] "
                      "[--network NET] [--public-url URL] [--count-log PATH] [--max-requests N]", NULL);
  }
  const char *pay_to = val[OPT_PAY_TO] != NULL ? val[OPT_PAY_TO] : getenv("RAMPART_PAY_TO");
  const char *fac = val[OPT_FACILITATOR] != NULL ? val[OPT_FACILITATOR] : getenv("RAMPART_FACILITATOR_URL");
  const char *bind_ip = val[OPT_BIND] != NULL ? val[OPT_BIND] : "127.0.0.1";
  struct in_addr probe;
  if (pay_to == NULL || pay_to[0] == '\0') return serve_fail("--pay-to or RAMPART_PAY_TO is necessary", NULL);
  if (!x402_address_ok(pay_to)) return serve_fail("the pay-to address must be 0x and 40 hex digits", pay_to);
  if (fac == NULL || fac[0] == '\0') return serve_fail("--facilitator or RAMPART_FACILITATOR_URL is necessary", NULL);
  if (!x402_url_parse(fac, &cfg.facilitator)) return serve_fail("the facilitator must be an http:// base URL", fac);
  cfg.network = find_network(val[OPT_NETWORK] != NULL ? val[OPT_NETWORK] : "base");
  if (cfg.network == NULL) return serve_fail("unknown network", val[OPT_NETWORK]);
  if (inet_pton(AF_INET, bind_ip, &probe) != 1) return serve_fail("--bind must be an IPv4 address", bind_ip);
  if (val[OPT_PORT] != NULL && !parse_ulong(val[OPT_PORT], 65535, &port)) {
    return serve_fail("--port must be 0 to 65535", val[OPT_PORT]);
  }
  if (val[OPT_MAX] != NULL && !parse_ulong(val[OPT_MAX], 999999999UL, &max_requests)) {
    return serve_fail("--max-requests must be a decimal count", val[OPT_MAX]);
  }
  if (val[OPT_PUBLIC_URL] != NULL && !public_url_copy(val[OPT_PUBLIC_URL], public_url)) {
    return serve_fail("--public-url must be an http:// or https:// base URL", val[OPT_PUBLIC_URL]);
  }
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return serve_fail("cannot ignore SIGPIPE", NULL);
  int lfd = open_listener(bind_ip, &port);
  if (lfd < 0) return serve_fail("cannot listen on the address", bind_ip);
  if (val[OPT_PUBLIC_URL] == NULL) snprintf(public_url, sizeof public_url, "http://%s:%lu", bind_ip, port);
  int log_fd = val[OPT_COUNT_LOG] != NULL ? open(val[OPT_COUNT_LOG], O_WRONLY | O_APPEND | O_CREAT, 0644) : -1;
  cfg.count_log = log_fd >= 0 ? fdopen(log_fd, "a") : NULL;
  if (val[OPT_COUNT_LOG] != NULL && cfg.count_log == NULL) {
    if (log_fd >= 0) close(log_fd);
    close(lfd);
    return serve_fail("cannot open the count log", val[OPT_COUNT_LOG]);
  }
  stop_flag = 0;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_stop;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) {
    close(lfd);
    if (cfg.count_log != NULL) fclose(cfg.count_log);
    return serve_fail("cannot install signal handlers", NULL);
  }
  cfg.pay_to = pay_to;
  cfg.public_url = public_url;
  cfg.io_timeout_ms = SERVE_IO_TIMEOUT_MS;
  cfg.call_timeout_ms = X402_CALL_TIMEOUT_MS;
  cfg.run_tool = run_tool;
  printf("listening http://%s:%lu\n", bind_ip, port);
  int status = fflush(stdout) == 0 ? serve_loop(lfd, &cfg, max_requests) : 2;
  close(lfd);
  if (cfg.count_log != NULL && fclose(cfg.count_log) != 0) status = 2;
  return status;
}
