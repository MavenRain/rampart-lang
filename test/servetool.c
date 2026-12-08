/* servetool: unit, stub, integration, and negative checks for `langc serve`
 * (S17, Q-S17-1 to Q-S17-6 (a)).
 *
 * `servetool --unit` runs UNIT_CHECKS in-process checks and prints
 * `serve unit: N passed`. It exits 0 when N is UNIT_CHECKS, else 1.
 *
 * `servetool --stub` starts `build/x402stub`, runs STUB_CHECKS checks
 * against it over loopback 127.0.0.1, and prints `serve stub: N passed`.
 * It exits 0 when N is STUB_CHECKS, else 1.
 *
 * `servetool --integration [--count-log PATH]` starts `build/x402stub` and
 * `build/langc serve` over loopback 127.0.0.1 and prints the 5 S17 gate
 * rows (startup, routes, http, x402, count log). It exits 0 when all pass.
 *
 * `servetool --negative KIND` (`bad-402`, `bad-replay`, `bad-path`) injects
 * a defect against the harness validators and exits 1 with a FAIL: line.
 *
 * The tool uses pipe, fork, execv and poll, with no shell and no
 * temporary file. Run it from the repo root.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "b64.h"
#include "jsonin.h"
#include "mcp.h"
#include "serve.h"
#include "sha256.h"
#include "x402.h"

#define UNIT_CHECKS 6
#define STUB_CHECKS 10
#define STARTUP_CHECKS 5
#define ROUTE_CHECKS 7
#define HTTP_CHECKS 6
#define X402_CHECKS 14
#define CLOG_CHECKS 1
#define TESTNET_CHECKS 4
#define TN_GUARD_CHECKS 35
#define TN_SPEND_CAP 10000UL
#define TN_PRICE "10000"
#define TN_NETWORK "base-sepolia"
#define TN_CAIP2 "eip155:84532"
#define TN_TOOL_TARGET "/v1/tools/list-base"
#define TN_IO_TIMEOUT_MS 70000
#define TN_VALID_MARGIN_S 60
#define SERVE_ARENA_BYTES ((size_t)8 << 20)
#define IO_TIMEOUT_MS 10000

static const char TEST_PAY_TO[] = "0x1111111111111111111111111111111111111111";
static const char TEST_PAYER[] = "0x2222222222222222222222222222222222222222";
#define TN_BOGUS_PAYER TEST_PAYER
/* Well-formed secp256k1 signature (r on curve with even y, low-s, v=0x1b)
   starting with 0xbad so x402stub refuses it and a live facilitator recovers
   a non-matching signer without throwing. */
static const char TN_BOGUS_SIG[] =
    "0xbad0000000000000000000000000000000000000000000000000000000000002"
    "1111111111111111111111111111111111111111111111111111111111111111"
    "1b";

/* A byte buffer that grows. */
typedef struct {
  char *data;
  size_t len;
  size_t cap;
} Buf;

static int buf_add(Buf *b, const char *p, size_t n) {
  size_t need = b->len + n;
  size_t cap = need >= b->cap ? need * 2 + 64 : b->cap;
  char *d = cap != b->cap ? realloc(b->data, cap) : b->data;
  if (d == NULL) {
    return 0;
  }
  b->data = d;
  b->cap = cap;
  if (n > 0) {
    memcpy(d + b->len, p, n);
  }
  b->len = need;
  b->data[b->len] = '\0';
  return 1;
}

static long long now_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (long long)ts.tv_sec * 1000 + (long long)(ts.tv_nsec / 1000000);
}

static int json_str_is(const JsonValue *obj, const char *key, const char *want) {
  const char *s = json_get_string(json_member(obj, key));
  return s != NULL && strcmp(s, want) == 0;
}

static int json_num_is(const JsonValue *obj, const char *key, const char *want) {
  const JsonValue *v = json_member(obj, key);
  return v != NULL && v->kind == JSON_NUMBER && strcmp(v->text, want) == 0;
}

static int json_ulong_is(const JsonValue *obj, const char *key, unsigned long want) {
  char num[32];
  snprintf(num, sizeof num, "%lu", want);
  return json_num_is(obj, key, num);
}

/* ---- Unit check 1: strict RFC 4648 Base64 ---- */

static int unit_base64(void) {
  static const struct {
    const char *raw;
    const char *enc;
  } vectors[7] = {
    {"", ""},       {"f", "Zg=="},     {"fo", "Zm8="},       {"foo", "Zm9v"},
    {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"},
  };
  static const struct {
    const char *text;
    size_t len;
  } rejects[14] = {
    {"Zg", 2},           {"Zg=", 3},       {"Zg=a", 4},   {"=Zg=", 4},    {"Z===", 4},
    {"====", 4},         {"Zm9vYg==A", 9}, {"Zm9vYg==Zm9v", 12}, {"Zm9v\n", 5}, {"Zh==", 4},
    {"Zm9=", 4},         {"Zm-_", 4},      {" Zg=", 4},   {"Zm\0v", 4},
  };
  unsigned char raw[304];
  unsigned char dec[304];
  char enc[512];
  size_t out_len = 0;
  size_t i;
  for (i = 0; i < 7; i++) {
    size_t rlen = strlen(vectors[i].raw);
    size_t elen = strlen(vectors[i].enc);
    if (b64_encoded_len(rlen) != elen || b64_decoded_max(elen) < rlen) {
      return 0;
    }
    if (!b64_encode((const unsigned char *)vectors[i].raw, rlen, enc, sizeof enc) ||
        strcmp(enc, vectors[i].enc) != 0) {
      return 0;
    }
    out_len = 99999;
    if (!b64_decode(vectors[i].enc, elen, dec, sizeof dec, &out_len) || out_len != rlen ||
        (rlen > 0 && memcmp(dec, vectors[i].raw, rlen) != 0)) {
      return 0;
    }
  }
  for (i = 0; i <= 300; i++) {
    size_t j;
    size_t elen = b64_encoded_len(i);
    for (j = 0; j < i; j++) {
      raw[j] = (unsigned char)((i * 37 + j) & 255);
    }
    if (!b64_encode(raw, i, enc, sizeof enc) || strlen(enc) != elen) {
      return 0;
    }
    out_len = 99999;
    if (!b64_decode(enc, elen, dec, sizeof dec, &out_len) || out_len != i || (i > 0 && memcmp(dec, raw, i) != 0)) {
      return 0;
    }
  }
  for (i = 0; i < 14; i++) {
    out_len = 99999;
    if (b64_decode(rejects[i].text, rejects[i].len, dec, sizeof dec, &out_len) != 0 || out_len != 99999) {
      return 0;
    }
  }
  out_len = 777;
  if (b64_decode("Zm9v", 4, dec, 2, &out_len) != 0 || out_len != 777) {
    return 0;
  }
  if (!b64_decode("Zm9v", 4, dec, 3, &out_len) || out_len != 3 || memcmp(dec, "foo", 3) != 0) {
    return 0;
  }
  if (b64_encode((const unsigned char *)"foo", 3, enc, 4) != 0) {
    return 0;
  }
  if (!b64_encode((const unsigned char *)"foo", 3, enc, 5) || strcmp(enc, "Zm9v") != 0) {
    return 0;
  }
  return 1;
}

/* ---- Unit check 2: x402 wire tables, 402 body and PAYMENT-SIGNATURE ---- */

static int check_required_entry(const X402Network *net, const X402Price *price) {
  char url[128];
  char want_desc[128];
  char body[1024];
  char hdr[2048];
  unsigned char dec[1024];
  size_t body_len = 0;
  size_t hdr_len = 0;
  size_t dec_len = 0;
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *res;
  const JsonValue *acc;
  const JsonValue *item;
  const JsonValue *extra;
  int ok = 0;
  snprintf(url, sizeof url, "http://127.0.0.1:8080/v1/tools/%s", price->tool);
  snprintf(want_desc, sizeof want_desc, "rampart-lang %s tool", price->tool);
  if (!x402_required_json(net, TEST_PAY_TO, price, url, NULL, body, sizeof body, &body_len)) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, body, body_len, &root, &diag) && root.kind == JSON_OBJECT) {
    res = json_member(&root, "resource");
    acc = json_member(&root, "accepts");
    item = (acc != NULL && acc->kind == JSON_ARRAY && acc->count == 1) ? acc->first : NULL;
    extra = (item != NULL && item->kind == JSON_OBJECT) ? json_member(item, "extra") : NULL;
    ok = json_num_is(&root, "x402Version", "2") && json_str_is(&root, "error", "payment required") && res != NULL &&
         res->kind == JSON_OBJECT && json_str_is(res, "url", url) && json_str_is(res, "description", want_desc) &&
         json_str_is(res, "mimeType", "application/json") && item != NULL && item->kind == JSON_OBJECT &&
         json_str_is(item, "scheme", "exact") && json_str_is(item, "network", net->caip2) &&
         json_str_is(item, "amount", price->amount) && json_str_is(item, "asset", net->asset) &&
         json_str_is(item, "payTo", TEST_PAY_TO) && json_num_is(item, "maxTimeoutSeconds", "60") && extra != NULL &&
         extra->kind == JSON_OBJECT && json_str_is(extra, "name", net->eip712_name) &&
         json_str_is(extra, "version", net->eip712_version);
  }
  arena_release(&arena);
  if (!ok) {
    return 0;
  }
  if (!x402_header_encode(body, body_len, hdr, sizeof hdr, &hdr_len)) {
    return 0;
  }
  if (!b64_decode(hdr, hdr_len, dec, sizeof dec, &dec_len)) {
    return 0;
  }
  return dec_len == body_len && memcmp(dec, body, body_len) == 0;
}

static int check_payment_reject(const char *json_text) {
  char hdr[1024];
  char dec[1024];
  size_t hdr_len = 0;
  size_t dec_len = 0;
  if (!x402_header_encode(json_text, strlen(json_text), hdr, sizeof hdr, &hdr_len)) {
    return 0;
  }
  return x402_payment_decode(hdr, hdr_len, dec, sizeof dec, &dec_len) == 0;
}

static int unit_x402_wire(void) {
  static const char *bad_addrs[7] = {
    "",
    "0x",
    "0x111111111111111111111111111111111111111",
    "0x11111111111111111111111111111111111111111",
    "0X1111111111111111111111111111111111111111",
    "0x111111111111111111111111111111111111111g",
    NULL,
  };
  static const char *bad_urls[12] = {
    "https://x",   "http://",      "http://h:0",    "http://h:65536", "http://h:80a", "http://h/p?q=1",
    "http://h/p#f", "http://u@h",  "http://h:",     "http://h/a b",   "http://h/a\nb", NULL,
  };
  static const struct {
    const char *tool;
    const char *usd;
    const char *amount;
  } want_prices[X402_TOOL_COUNT] = {
    {"check", "$0.05", "50000"},     {"fmt", "$0.01", "10000"},      {"explain", "$0.01", "10000"},
    {"list-base", "$0.01", "10000"}, {"show-law", "$0.01", "10000"}, {"show-span", "$0.01", "10000"},
    {"drift", "$0.20", "200000"},
  };
  static char oversized[X402_HEADER_MAX + 2];
  X402Url u;
  const X402Network *n0;
  const X402Network *n1;
  char body[1024];
  char hdr[2048];
  char dec[2048];
  size_t len = 0;
  size_t hlen = 0;
  size_t dlen = 0;
  size_t i;
  size_t j;
  if (!x402_address_ok(TEST_PAY_TO) || !x402_address_ok("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")) {
    return 0;
  }
  for (i = 0; i < 7; i++) {
    if (x402_address_ok(bad_addrs[i]) != 0) {
      return 0;
    }
  }
  if (!x402_url_parse("http://127.0.0.1:8402", &u) || strcmp(u.host, "127.0.0.1") != 0 ||
      strcmp(u.port, "8402") != 0 || strcmp(u.base, "") != 0) {
    return 0;
  }
  if (!x402_url_parse("http://localhost", &u) || strcmp(u.host, "localhost") != 0 || strcmp(u.port, "80") != 0 ||
      strcmp(u.base, "") != 0) {
    return 0;
  }
  if (!x402_url_parse("http://proxy.local:9000/x402/", &u) || strcmp(u.host, "proxy.local") != 0 ||
      strcmp(u.port, "9000") != 0 || strcmp(u.base, "/x402") != 0) {
    return 0;
  }
  for (i = 0; i < 12; i++) {
    if (x402_url_parse(bad_urls[i], &u) != 0) {
      return 0;
    }
  }
  n0 = x402_network("base");
  n1 = x402_network("base-sepolia");
  if (n0 == NULL || n0 != x402_network_at(0) || strcmp(n0->caip2, "eip155:8453") != 0 ||
      strcmp(n0->asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913") != 0 ||
      strcmp(n0->eip712_name, "USD Coin") != 0 || strcmp(n0->eip712_version, "2") != 0) {
    return 0;
  }
  if (n1 == NULL || n1 != x402_network_at(1) || strcmp(n1->caip2, "eip155:84532") != 0 ||
      strcmp(n1->asset, "0x036CbD53842c5426634e7929541eC2318f3dCF7e") != 0 ||
      strcmp(n1->eip712_name, "USDC") != 0 || strcmp(n1->eip712_version, "2") != 0) {
    return 0;
  }
  if (x402_network_at(2) != NULL || x402_network("mainnet") != NULL || x402_network(NULL) != NULL) {
    return 0;
  }
  for (i = 0; i < X402_TOOL_COUNT; i++) {
    const X402Price *p = x402_price_at(i);
    if (p == NULL || strcmp(p->tool, want_prices[i].tool) != 0 || strcmp(p->usd, want_prices[i].usd) != 0 ||
        strcmp(p->amount, want_prices[i].amount) != 0 || x402_price(want_prices[i].tool) != p) {
      return 0;
    }
  }
  if (x402_price_at(X402_TOOL_COUNT) != NULL || x402_price("unknown") != NULL || x402_price(NULL) != NULL) {
    return 0;
  }
  for (i = 0; i < X402_NETWORK_COUNT; i++) {
    for (j = 0; j < X402_TOOL_COUNT; j++) {
      if (!check_required_entry(x402_network_at(i), x402_price_at(j))) {
        return 0;
      }
    }
  }
  {
    Arena arena;
    Diag diag;
    JsonValue root;
    const JsonValue *res;
    int ok;
    if (!x402_required_json(n1, TEST_PAY_TO, x402_price("fmt"), "http://127.0.0.1:8080/\"\\\x01", NULL, body,
                            sizeof body, &len)) {
      return 0;
    }
    arena_init(&arena, SERVE_ARENA_BYTES);
    diag_init(&diag);
    ok = json_parse(&arena, body, len, &root, &diag) && root.kind == JSON_OBJECT;
    res = ok ? json_member(&root, "resource") : NULL;
    ok = ok && res != NULL && res->kind == JSON_OBJECT &&
         json_str_is(res, "url", "http://127.0.0.1:8080/\"\\?");
    arena_release(&arena);
    if (!ok) {
      return 0;
    }
  }
  if (x402_required_json(n1, TEST_PAY_TO, x402_price("fmt"), "http://127.0.0.1/x", NULL, body, 32, &len) != 0 ||
      x402_requirements_json(n1, TEST_PAY_TO, x402_price("fmt"), body, 32, &len) != 0 ||
      x402_header_encode("{\"a\":1}", 7, hdr, 4, &hlen) != 0) {
    return 0;
  }
  {
    static const char good_pay[] = "{\"x402Version\":2,\"accepted\":{\"scheme\":\"exact\"},\"payload\":{\"signature\":"
                                   "\"0x1234\"}}";
    if (!x402_header_encode(good_pay, sizeof good_pay - 1, hdr, sizeof hdr, &hlen) ||
        !x402_payment_decode(hdr, hlen, dec, sizeof dec, &dlen) || dlen != sizeof good_pay - 1 ||
        memcmp(dec, good_pay, dlen) != 0) {
      return 0;
    }
  }
  if (x402_payment_decode("not!base64!!", 12, dec, sizeof dec, &dlen) != 0 || !check_payment_reject("{bad") ||
      !check_payment_reject("{\"x402Version\":1,\"accepted\":{},\"payload\":{}}") ||
      !check_payment_reject("{\"x402Version\":2,\"payload\":{}}") ||
      !check_payment_reject("{\"x402Version\":2,\"accepted\":{},\"payload\":[]}") ||
      x402_payment_decode("", 0, dec, sizeof dec, &dlen) != 0) {
    return 0;
  }
  memset(oversized, 'A', X402_HEADER_MAX + 1);
  oversized[X402_HEADER_MAX + 1] = '\0';
  if (x402_payment_decode(oversized, X402_HEADER_MAX + 1, dec, sizeof dec, &dlen) != 0) {
    return 0;
  }
  return 1;
}

/* ---- Stub facilitator helpers ---- */

typedef struct {
  pid_t pid;
  int out_fd;
  X402Url url;
  int alive;
} StubProc;

static int reap_pid(pid_t pid, int *st) {
  pid_t r;
  do {
    r = waitpid(pid, st, 0);
  } while (r < 0 && errno == EINTR);
  return r == pid;
}

static void kill_stub(StubProc *sp) {
  int st = 0;
  if (!sp->alive) {
    return;
  }
  kill(sp->pid, SIGKILL);
  reap_pid(sp->pid, &st);
  if (sp->out_fd >= 0) {
    close(sp->out_fd);
    sp->out_fd = -1;
  }
  sp->alive = 0;
}

static int read_line_timeout(int fd, char *dst, size_t cap, int timeout_ms) {
  long long deadline = now_ms() + timeout_ms;
  size_t len = 0;
  while (len + 1 < cap) {
    long long left = deadline - now_ms();
    struct pollfd p;
    int pr;
    ssize_t r;
    if (left <= 0) {
      return 0;
    }
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    pr = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      return 0;
    }
    r = read(fd, dst + len, 1);
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      return 0;
    }
    if (dst[len] == '\n') {
      dst[len] = '\0';
      return 1;
    }
    len++;
  }
  return 0;
}

static int start_stub(StubProc *sp, const char *max_req) {
  int pfd[2];
  pid_t pid;
  char line[256];
  memset(sp, 0, sizeof *sp);
  sp->out_fd = -1;
  if (pipe(pfd) != 0) {
    return 0;
  }
  pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return 0;
  }
  if (pid == 0) {
    char *argv[6];
    argv[0] = "build/x402stub";
    argv[1] = "--port";
    argv[2] = "0";
    argv[3] = max_req != NULL ? "--max-requests" : NULL;
    argv[4] = max_req != NULL ? (char *)max_req : NULL;
    argv[5] = NULL;
    close(pfd[0]);
    if (dup2(pfd[1], STDOUT_FILENO) < 0) {
      _exit(127);
    }
    close(pfd[1]);
    execv(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  sp->pid = pid;
  sp->out_fd = pfd[0];
  sp->alive = 1;
  if (!read_line_timeout(sp->out_fd, line, sizeof line, IO_TIMEOUT_MS) || strncmp(line, "listening ", 10) != 0 ||
      !x402_url_parse(line + 10, &sp->url)) {
    kill_stub(sp);
    return 0;
  }
  return 1;
}

static int wait_stub_exit(StubProc *sp, int timeout_ms, int *exit_code) {
  long long deadline = now_ms() + timeout_ms;
  char sink[64];
  int st = 0;
  for (;;) {
    long long left = deadline - now_ms();
    struct pollfd p;
    int pr;
    ssize_t r;
    if (left <= 0) {
      kill_stub(sp);
      return 0;
    }
    p.fd = sp->out_fd;
    p.events = POLLIN;
    p.revents = 0;
    pr = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      kill_stub(sp);
      return 0;
    }
    r = read(sp->out_fd, sink, sizeof sink);
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      break;
    }
  }
  close(sp->out_fd);
  sp->out_fd = -1;
  if (!reap_pid(sp->pid, &st)) {
    kill_stub(sp);
    return 0;
  }
  sp->alive = 0;
  if (!WIFEXITED(st)) {
    return 0;
  }
  *exit_code = WEXITSTATUS(st);
  return 1;
}

/* http_get performs one raw HTTP/1.1 GET on a TCP socket and splits out
   the status code and body. */
static int http_get(const X402Url *url, const char *target, int *status_out, Buf *body_out) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  char req[512];
  int req_len;
  int fd = -1;
  Buf raw = {0};
  long long deadline = now_ms() + IO_TIMEOUT_MS;
  size_t off = 0;
  size_t i;
  size_t head_end = 0;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(url->host, url->port, &hints, &res) != 0 || res == NULL) {
    return 0;
  }
  fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd >= 0 && connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    return 0;
  }
  req_len = snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n\r\n", target, url->host,
                     url->port);
  if (req_len <= 0 || (size_t)req_len >= sizeof req) {
    close(fd);
    return 0;
  }
  while (off < (size_t)req_len) {
    ssize_t w = write(fd, req + off, (size_t)req_len - off);
    if (w > 0) {
      off += (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) {
      continue;
    }
    close(fd);
    return 0;
  }
  for (;;) {
    long long left = deadline - now_ms();
    struct pollfd p;
    int pr;
    char chunk[1024];
    ssize_t r;
    if (left <= 0) {
      close(fd);
      free(raw.data);
      return 0;
    }
    p.fd = fd;
    p.events = POLLIN;
    p.revents = 0;
    pr = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      close(fd);
      free(raw.data);
      return 0;
    }
    r = read(fd, chunk, sizeof chunk);
    if (r > 0) {
      if (!buf_add(&raw, chunk, (size_t)r)) {
        close(fd);
        free(raw.data);
        return 0;
      }
      continue;
    }
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r == 0) {
      break;
    }
    close(fd);
    free(raw.data);
    return 0;
  }
  close(fd);
  for (i = 0; i + 4 <= raw.len; i++) {
    if (memcmp(raw.data + i, "\r\n\r\n", 4) == 0) {
      head_end = i + 4;
      break;
    }
  }
  if (head_end < 16 || (memcmp(raw.data, "HTTP/1.1 ", 9) != 0 && memcmp(raw.data, "HTTP/1.0 ", 9) != 0) ||
      raw.data[9] < '0' || raw.data[9] > '9' || raw.data[10] < '0' || raw.data[10] > '9' || raw.data[11] < '0' ||
      raw.data[11] > '9' || (raw.data[12] != ' ' && raw.data[12] != '\r')) {
    free(raw.data);
    return 0;
  }
  *status_out = (raw.data[9] - '0') * 100 + (raw.data[10] - '0') * 10 + (raw.data[11] - '0');
  body_out->len = 0;
  if (!buf_add(body_out, raw.data + head_end, raw.len - head_end)) {
    free(raw.data);
    return 0;
  }
  free(raw.data);
  return 1;
}

static int make_payment_for(char *dst, size_t cap, const char *accepted, const char *sig, const char *from,
                            const char *to, const char *val, const char *valid_before, const char *nonce) {
  int n = snprintf(dst, cap,
                   "{\"x402Version\":2,\"accepted\":%s,\"payload\":{\"signature\":\"%s\","
                   "\"authorization\":{\"from\":\"%s\",\"to\":\"%s\",\"value\":\"%s\","
                   "\"validAfter\":\"0\",\"validBefore\":\"%s\",\"nonce\":\"%s\"}}}",
                   accepted, sig, from, to, val, valid_before, nonce);
  return n > 0 && (size_t)n < cap;
}

static int make_payment(char *dst, size_t cap, const char *accepted, const char *sig, const char *val,
                        const char *nonce) {
  return make_payment_for(dst, cap, accepted, sig, TEST_PAYER, TEST_PAY_TO, val, "9999999999", nonce);
}

static void hex_sha256_str(const char *text, char out[67]) {
  static const char hex[] = "0123456789abcdef";
  unsigned char d[32];
  size_t i;
  sha256((const unsigned char *)text, strlen(text), d);
  out[0] = '0';
  out[1] = 'x';
  for (i = 0; i < 32; i++) {
    out[2 + i * 2] = hex[(d[i] >> 4) & 15];
    out[3 + i * 2] = hex[d[i] & 15];
  }
  out[66] = '\0';
}

static int check_stats(const X402Url *url, unsigned long want_v, unsigned long want_s, unsigned long want_n) {
  Buf body = {0};
  int st = 0;
  Arena arena;
  Diag diag;
  JsonValue root;
  int ok = 0;
  if (!http_get(url, "/stats", &st, &body) || st != 200) {
    free(body.data);
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, body.data, body.len, &root, &diag) && root.kind == JSON_OBJECT) {
    ok = json_ulong_is(&root, "verify_calls", want_v) && json_ulong_is(&root, "settle_calls", want_s) &&
         json_ulong_is(&root, "settled_nonces", want_n);
  }
  arena_release(&arena);
  free(body.data);
  return ok;
}

static int bind_loopback_ephemeral(int do_listen, unsigned *port_out) {
  struct sockaddr_in sa;
  socklen_t slen = (socklen_t)sizeof sa;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  memset(&sa, 0, sizeof sa);
  sa.sin_family = AF_INET;
  sa.sin_port = 0;
  if (inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1 || bind(fd, (struct sockaddr *)&sa, slen) != 0 ||
      (do_listen && listen(fd, 4) != 0) || getsockname(fd, (struct sockaddr *)&sa, &slen) != 0) {
    close(fd);
    return -1;
  }
  *port_out = (unsigned)ntohs(sa.sin_port);
  return fd;
}

static int check_report(const char *suite, const char *name, int ok) {
  if (!ok) {
    fprintf(stderr, "FAIL: %s: %s\n", suite, name);
  }
  return ok;
}

/* ---- General HTTP reply parser, socketpair and TCP client ---- */

typedef struct {
  int status;
  Buf body;
  Buf hdr_required;
  Buf hdr_response;
  Buf hdr_allow;
  Buf hdr_cache;
  Buf hdr_conn;
  int has_required;
  int has_response;
  int has_allow;
  int has_cache;
  int has_conn;
} HttpReply;

static void http_reply_free(HttpReply *r) {
  free(r->body.data);
  free(r->hdr_required.data);
  free(r->hdr_response.data);
  free(r->hdr_allow.data);
  free(r->hdr_cache.data);
  free(r->hdr_conn.data);
  memset(r, 0, sizeof *r);
}

static int ascii_ieq_n(const char *a, size_t n, const char *lower) {
  size_t i;
  if (strlen(lower) != n) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    char c = a[i] >= 'A' && a[i] <= 'Z' ? (char)(a[i] - 'A' + 'a') : a[i];
    if (c != lower[i]) {
      return 0;
    }
  }
  return 1;
}

static int store_hdr(Buf *dst, int *flag, const char *v, size_t vn) {
  dst->len = 0;
  *flag = 1;
  return buf_add(dst, v, vn);
}

static int parse_http_reply(const char *raw, size_t len, HttpReply *out) {
  size_t head_end = 0;
  size_t i;
  size_t pos = 0;
  memset(out, 0, sizeof *out);
  for (i = 0; i + 4 <= len; i++) {
    if (memcmp(raw + i, "\r\n\r\n", 4) == 0) {
      head_end = i + 4;
      break;
    }
  }
  if (head_end < 16 || (memcmp(raw, "HTTP/1.1 ", 9) != 0 && memcmp(raw, "HTTP/1.0 ", 9) != 0) ||
      raw[9] < '0' || raw[9] > '9' || raw[10] < '0' || raw[10] > '9' || raw[11] < '0' || raw[11] > '9' ||
      (raw[12] != ' ' && raw[12] != '\r')) {
    return 0;
  }
  out->status = (raw[9] - '0') * 100 + (raw[10] - '0') * 10 + (raw[11] - '0');
  while (pos + 2 <= head_end && !(raw[pos] == '\r' && raw[pos + 1] == '\n')) {
    pos++;
  }
  pos += 2;
  while (pos + 2 < head_end) {
    size_t line_end = pos;
    const char *colon;
    size_t nlen;
    const char *v;
    size_t vn;
    while (line_end + 2 <= head_end && !(raw[line_end] == '\r' && raw[line_end + 1] == '\n')) {
      line_end++;
    }
    colon = memchr(raw + pos, ':', line_end - pos);
    if (colon != NULL) {
      nlen = (size_t)(colon - (raw + pos));
      v = colon + 1;
      vn = (size_t)((raw + line_end) - v);
      while (vn > 0 && (*v == ' ' || *v == '\t')) {
        v++;
        vn--;
      }
      while (vn > 0 && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) {
        vn--;
      }
      if (ascii_ieq_n(raw + pos, nlen, "payment-required") &&
          !store_hdr(&out->hdr_required, &out->has_required, v, vn)) {
        http_reply_free(out);
        return 0;
      }
      if (ascii_ieq_n(raw + pos, nlen, "payment-response") &&
          !store_hdr(&out->hdr_response, &out->has_response, v, vn)) {
        http_reply_free(out);
        return 0;
      }
      if (ascii_ieq_n(raw + pos, nlen, "allow") && !store_hdr(&out->hdr_allow, &out->has_allow, v, vn)) {
        http_reply_free(out);
        return 0;
      }
      if (ascii_ieq_n(raw + pos, nlen, "cache-control") && !store_hdr(&out->hdr_cache, &out->has_cache, v, vn)) {
        http_reply_free(out);
        return 0;
      }
      if (ascii_ieq_n(raw + pos, nlen, "connection") && !store_hdr(&out->hdr_conn, &out->has_conn, v, vn)) {
        http_reply_free(out);
        return 0;
      }
    }
    pos = line_end + 2;
  }
  if (!buf_add(&out->body, raw + head_end, len - head_end)) {
    http_reply_free(out);
    return 0;
  }
  return 1;
}

static int http_raw_tcp_ms(const X402Url *url, const char *req, size_t req_len, HttpReply *rep, int timeout_ms) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  int fd = -1;
  int flags;
  Buf raw = {0};
  size_t off = 0;
  int writing = req_len > 0;
  long long deadline = now_ms() + timeout_ms;
  int ok = 0;
  memset(rep, 0, sizeof *rep);
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(url->host, url->port, &hints, &res) != 0 || res == NULL) {
    return 0;
  }
  fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd >= 0 && connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd < 0) {
    return 0;
  }
  flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
    close(fd);
    return 0;
  }
  for (;;) {
    long long left = deadline - now_ms();
    struct pollfd p;
    int pr;
    if (left <= 0) {
      break;
    }
    p.fd = fd;
    p.events = (short)(POLLIN | (writing ? POLLOUT : 0));
    p.revents = 0;
    pr = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      break;
    }
    if (writing && (p.revents & (POLLOUT | POLLERR | POLLHUP))) {
      ssize_t w = write(fd, req + off, req_len - off);
      if (w > 0) {
        off += (size_t)w;
        if (off == req_len) {
          writing = 0;
          (void)shutdown(fd, SHUT_WR);
        }
      }
      if (w < 0 && errno != EINTR && errno != EAGAIN) {
        writing = 0;
      }
    }
    if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
      char chunk[4096];
      ssize_t r = read(fd, chunk, sizeof chunk);
      if (r > 0) {
        if (!buf_add(&raw, chunk, (size_t)r)) {
          break;
        }
        continue;
      }
      if (r < 0 && (errno == EINTR || errno == EAGAIN)) {
        continue;
      }
      if (r == 0) {
        ok = 1;
      }
      break;
    }
  }
  close(fd);
  if (ok) {
    ok = parse_http_reply(raw.data, raw.len, rep);
  }
  free(raw.data);
  return ok;
}

static int http_raw_tcp(const X402Url *url, const char *req, size_t req_len, HttpReply *rep) {
  return http_raw_tcp_ms(url, req, req_len, rep, IO_TIMEOUT_MS);
}

static int http_request(const X402Url *url, const char *method, const char *target, const char *ctype,
                        const char *pay_sig, const char *body, size_t body_len, HttpReply *rep) {
  Buf req = {0};
  char line[512];
  int n;
  int ok = 1;
  memset(rep, 0, sizeof *rep);
  n = snprintf(line, sizeof line, "%s %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\n", method, target, url->host,
               url->port);
  ok = n > 0 && (size_t)n < sizeof line && buf_add(&req, line, (size_t)n);
  if (ok && ctype != NULL) {
    n = snprintf(line, sizeof line, "Content-Type: %s\r\n", ctype);
    ok = n > 0 && (size_t)n < sizeof line && buf_add(&req, line, (size_t)n);
  }
  if (ok && pay_sig != NULL) {
    ok = buf_add(&req, "PAYMENT-SIGNATURE: ", 19) && buf_add(&req, pay_sig, strlen(pay_sig)) &&
         buf_add(&req, "\r\n", 2);
  }
  if (ok && (body != NULL || strcmp(method, "POST") == 0)) {
    n = snprintf(line, sizeof line, "Content-Length: %lu\r\n", (unsigned long)body_len);
    ok = n > 0 && (size_t)n < sizeof line && buf_add(&req, line, (size_t)n);
  }
  ok = ok && buf_add(&req, "\r\n", 2);
  if (ok && body != NULL && body_len > 0) {
    ok = buf_add(&req, body, body_len);
  }
  ok = ok && http_raw_tcp(url, req.data, req.len, rep);
  free(req.data);
  return ok;
}

static int socketpair_http(ServeConfig *cfg, const char *raw_req, size_t req_len, int *handled_out, HttpReply *rep) {
  int sv[2];
  size_t off = 0;
  Buf raw = {0};
  int ok = 1;
  memset(rep, 0, sizeof *rep);
  *handled_out = 0;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    return 0;
  }
  if (req_len > 4096) {
    int sz = 65536;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, (socklen_t)sizeof sz);
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, (socklen_t)sizeof sz);
  }
  while (off < req_len) {
    ssize_t w = write(sv[0], raw_req + off, req_len - off);
    if (w > 0) {
      off += (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) {
      continue;
    }
    ok = 0;
    break;
  }
  (void)shutdown(sv[0], SHUT_WR);
  if (ok) {
    *handled_out = serve_handle_http(sv[1], cfg);
  }
  close(sv[1]);
  for (;;) {
    char chunk[2048];
    ssize_t r = read(sv[0], chunk, sizeof chunk);
    if (r > 0) {
      ok = ok && buf_add(&raw, chunk, (size_t)r);
      continue;
    }
    if (r < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  close(sv[0]);
  if (ok && *handled_out != 0) {
    ok = parse_http_reply(raw.data, raw.len, rep);
  }
  free(raw.data);
  return ok;
}

/* ---- Shared validators (used by --unit, --integration, and --negative) ---- */

static int check_402_reply_to(const HttpReply *rep, const X402Network *net, const X402Price *price,
                              const char *want_url, const char *want_err, const char *pay_to) {
  const char *err_txt = want_err != NULL ? want_err : "payment required";
  unsigned char dec[4096];
  size_t dec_len = 0;
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *res;
  const JsonValue *acc;
  const JsonValue *item;
  const JsonValue *extra;
  int ok = 0;
  if (rep->status != 402 || !rep->has_required || rep->has_response || !rep->has_cache ||
      strcmp(rep->hdr_cache.data, "no-store") != 0) {
    return 0;
  }
  if (!b64_decode(rep->hdr_required.data, rep->hdr_required.len, dec, sizeof dec, &dec_len) ||
      dec_len != rep->body.len || (dec_len > 0 && memcmp(dec, rep->body.data, dec_len) != 0)) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, rep->body.data, rep->body.len, &root, &diag) && root.kind == JSON_OBJECT) {
    res = json_member(&root, "resource");
    acc = json_member(&root, "accepts");
    item = (acc != NULL && acc->kind == JSON_ARRAY && acc->count == 1) ? acc->first : NULL;
    extra = (item != NULL && item->kind == JSON_OBJECT) ? json_member(item, "extra") : NULL;
    ok = json_num_is(&root, "x402Version", "2") && json_str_is(&root, "error", err_txt) && res != NULL &&
         res->kind == JSON_OBJECT && json_str_is(res, "url", want_url) &&
         json_str_is(res, "mimeType", "application/json") && item != NULL && item->kind == JSON_OBJECT &&
         json_str_is(item, "scheme", "exact") && json_str_is(item, "network", net->caip2) &&
         json_str_is(item, "amount", price->amount) && json_str_is(item, "asset", net->asset) &&
         json_str_is(item, "payTo", pay_to) && json_num_is(item, "maxTimeoutSeconds", "60") && extra != NULL &&
         extra->kind == JSON_OBJECT && json_str_is(extra, "name", net->eip712_name) &&
         json_str_is(extra, "version", net->eip712_version);
  }
  arena_release(&arena);
  return ok;
}

static int check_402_reply(const HttpReply *rep, const X402Network *net, const X402Price *price, const char *want_url,
                           const char *want_err) {
  return check_402_reply_to(rep, net, price, want_url, want_err, TEST_PAY_TO);
}

static int check_payment_response(const HttpReply *rep, const X402Network *net, const char *nonce) {
  static unsigned char dec[X402_REPLY_MAX];
  size_t dec_len = 0;
  char want_tx[67];
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *suc;
  int ok = 0;
  if (rep->status != 200 || !rep->has_response || rep->has_required) {
    return 0;
  }
  if (!b64_decode(rep->hdr_response.data, rep->hdr_response.len, dec, sizeof dec, &dec_len)) {
    return 0;
  }
  hex_sha256_str(nonce, want_tx);
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, (const char *)dec, dec_len, &root, &diag) && root.kind == JSON_OBJECT) {
    suc = json_member(&root, "success");
    ok = suc != NULL && suc->kind == JSON_TRUE && json_str_is(&root, "transaction", want_tx) &&
         json_str_is(&root, "network", net->caip2) && json_str_is(&root, "payer", TEST_PAYER);
  }
  arena_release(&arena);
  return ok;
}

static int check_jsonrpc_err(const char *body, size_t len, const char *want_code) {
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *err;
  int ok = 0;
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, body, len, &root, &diag) && root.kind == JSON_OBJECT) {
    err = json_member(&root, "error");
    ok = json_str_is(&root, "jsonrpc", "2.0") && err != NULL && err->kind == JSON_OBJECT &&
         json_num_is(err, "code", want_code);
  }
  arena_release(&arena);
  return ok;
}

static int extract_mcp_result_text(const char *body, size_t len, int is_mcp, const char *want_id_str,
                                   int want_is_error, Buf *text_out) {
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *res;
  const JsonValue *content;
  const JsonValue *first;
  const JsonValue *is_err;
  const JsonValue *txt;
  int ok = 0;
  text_out->len = 0;
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, body, len, &root, &diag) && root.kind == JSON_OBJECT) {
    res = is_mcp ? json_member(&root, "result") : &root;
    ok = !is_mcp || (json_str_is(&root, "jsonrpc", "2.0") &&
                     (want_id_str == NULL || json_str_is(&root, "id", want_id_str)));
    content = (ok && res != NULL && res->kind == JSON_OBJECT) ? json_member(res, "content") : NULL;
    is_err = (ok && res != NULL && res->kind == JSON_OBJECT) ? json_member(res, "isError") : NULL;
    first = (content != NULL && content->kind == JSON_ARRAY && content->count >= 1) ? content->first : NULL;
    txt = (first != NULL && first->kind == JSON_OBJECT) ? json_member(first, "text") : NULL;
    ok = ok && is_err != NULL && is_err->kind == (want_is_error ? JSON_TRUE : JSON_FALSE) && first != NULL &&
         json_str_is(first, "type", "text") && txt != NULL && txt->kind == JSON_STRING &&
         buf_add(text_out, txt->text, txt->len);
  }
  arena_release(&arena);
  return ok;
}

static int encode_payment_hdr(const X402Network *net, const X402Price *price, const char *sig, const char *val,
                              const char *nonce, char *hdr, size_t hdr_cap) {
  char reqs[1024];
  char pay[2048];
  size_t rlen = 0;
  size_t hlen = 0;
  if (!x402_requirements_json(net, TEST_PAY_TO, price, reqs, sizeof reqs, &rlen) ||
      !make_payment(pay, sizeof pay, reqs, sig, val != NULL ? val : price->amount, nonce) ||
      !x402_header_encode(pay, strlen(pay), hdr, hdr_cap, &hlen)) {
    return 0;
  }
  return 1;
}

/* ---- Unit checks 3 to 6 ---- */

static int unit_stub_calls = 0;

static int unit_stub_tool(McpTool tool, const McpArgs *args, FILE *out, FILE *err) {
  (void)tool;
  (void)args;
  (void)err;
  unit_stub_calls++;
  fputs("stub-ran", out);
  return 0;
}

static int run_mcp_one_line(const char *line, size_t len, int allow_path, int *calls_out, Buf *reply_out) {
  char *buf = malloc(len + 1);
  char *out_ptr = NULL;
  size_t out_len = 0;
  McpConfig mc;
  FILE *in;
  FILE *out;
  int ok;
  mc.allow_path = allow_path;
  if (buf == NULL) {
    return 0;
  }
  memcpy(buf, line, len);
  buf[len] = '\n';
  unit_stub_calls = 0;
  in = fmemopen(buf, len + 1, "r");
  out = in != NULL ? open_memstream(&out_ptr, &out_len) : NULL;
  ok = out != NULL && mcp_serve(in, out, &mc, unit_stub_tool) == 0 && !ferror(out);
  if (in != NULL) {
    fclose(in);
  }
  if (out != NULL && fclose(out) != 0) {
    ok = 0;
  }
  *calls_out = unit_stub_calls;
  reply_out->len = 0;
  if (ok && out_len > 0) {
    ok = buf_add(reply_out, out_ptr, out_len);
  }
  free(out_ptr);
  free(buf);
  return ok;
}

static int unit_json_normalizer(void) {
  char pretty[] = "{\n  \"jsonrpc\": \"2.0\",\r\n  \"id\": 7,\n  \"method\": \"ping\"\n}\n";
  char esc_q[] = "{\"a\":\"x\\\"y\"\n}";
  char esc_bs[] = "{\"a\":\"x\\\\\"\n}";
  char raw_lf[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"pi\nng\"}";
  char raw_cr[] = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"pi\rng\"}";
  char bs_lf[] = "{\"a\":\"x\\\n\"}";
  char blank[] = " \t\r\n ";
  char nul_body[8] = {'{', '"', 'a', '"', ':', '\0', '1', '}'};
  Arena arena;
  Diag diag;
  JsonValue root;
  Buf out = {0};
  int calls = 0;
  int ok = 1;
  if (!serve_normalize_json(pretty, sizeof pretty - 1) || memchr(pretty, '\n', sizeof pretty - 1) != NULL ||
      memchr(pretty, '\r', sizeof pretty - 1) != NULL) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  ok = json_parse(&arena, pretty, sizeof pretty - 1, &root, &diag) && root.kind == JSON_OBJECT &&
       json_str_is(&root, "method", "ping") && json_num_is(&root, "id", "7");
  arena_release(&arena);
  if (!ok || !serve_normalize_json(esc_q, sizeof esc_q - 1) || !serve_normalize_json(esc_bs, sizeof esc_bs - 1)) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  ok = json_parse(&arena, esc_q, sizeof esc_q - 1, &root, &diag) &&
       json_parse(&arena, esc_bs, sizeof esc_bs - 1, &root, &diag);
  arena_release(&arena);
  if (!ok) {
    return 0;
  }
  if (!serve_normalize_json(raw_lf, sizeof raw_lf - 1) || !serve_normalize_json(raw_cr, sizeof raw_cr - 1) ||
      !serve_normalize_json(bs_lf, sizeof bs_lf - 1) || memchr(raw_lf, '\x01', sizeof raw_lf - 1) == NULL ||
      memchr(raw_cr, '\x01', sizeof raw_cr - 1) == NULL || memchr(bs_lf, '\x01', sizeof bs_lf - 1) == NULL) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  ok = !json_parse(&arena, raw_lf, sizeof raw_lf - 1, &root, &diag) &&
       !json_parse(&arena, raw_cr, sizeof raw_cr - 1, &root, &diag) &&
       !json_parse(&arena, bs_lf, sizeof bs_lf - 1, &root, &diag);
  arena_release(&arena);
  if (!ok || !run_mcp_one_line(raw_lf, sizeof raw_lf - 1, 0, &calls, &out) || calls != 0 ||
      !check_jsonrpc_err(out.data, out.len, "-32700")) {
    free(out.data);
    return 0;
  }
  free(out.data);
  if (serve_normalize_json(blank, 0) != 0 || serve_normalize_json(blank, sizeof blank - 1) != 0 ||
      serve_normalize_json(nul_body, sizeof nul_body) != 0) {
    return 0;
  }
  return 1;
}

static void init_unit_cfg(ServeConfig *cfg) {
  memset(cfg, 0, sizeof *cfg);
  cfg->network = x402_network("base-sepolia");
  cfg->pay_to = TEST_PAY_TO;
  (void)x402_url_parse("http://127.0.0.1:1", &cfg->facilitator);
  cfg->public_url = "http://127.0.0.1:8080";
  cfg->io_timeout_ms = 2000;
  cfg->call_timeout_ms = 2000;
  cfg->run_tool = unit_stub_tool;
}

static int sp_expect(ServeConfig *cfg, const char *req, size_t req_len, int want_status) {
  HttpReply rep;
  int handled = 0;
  int ok = socketpair_http(cfg, req, req_len, &handled, &rep) && handled == 1 && rep.status == want_status;
  http_reply_free(&rep);
  return ok;
}

static int unit_http_parser(void) {
  ServeConfig cfg;
  HttpReply rep;
  Buf big = {0};
  int handled = 0;
  int ok = 1;
  int i;
  init_unit_cfg(&cfg);
  /* Empty close: serve_handle_http returns 0. */
  ok = ok && socketpair_http(&cfg, "", 0, &handled, &rep) && handled == 0;
  http_reply_free(&rep);
  /* GET /health -> 200 + JSON + Connection: close. */
  {
    static const char r[] = "GET /health HTTP/1.1\r\nHost: x\r\n\r\n";
    ok = ok && socketpair_http(&cfg, r, sizeof r - 1, &handled, &rep) && handled == 1 && rep.status == 200 &&
         rep.has_conn && strcmp(rep.hdr_conn.data, "close") == 0 &&
         strcmp(rep.body.data, "{\"status\":\"ok\",\"version\":\"S17\"}") == 0;
    http_reply_free(&rep);
  }
  /* Bad request lines and targets -> 400. */
  ok = ok && sp_expect(&cfg, "BADLINE\r\n\r\n", 11, 400);
  ok = ok && sp_expect(&cfg, "GET /../health HTTP/1.1\r\n\r\n", 27, 400);
  ok = ok && sp_expect(&cfg, "GET /health?a=1 HTTP/1.1\r\n\r\n", 28, 400);
  ok = ok && sp_expect(&cfg, "GET health HTTP/1.1\r\n\r\n", 23, 400);
  ok = ok && sp_expect(&cfg, "GET /h\x01 HTTP/1.1\r\n\r\n", 20, 400);
  /* Bad HTTP version -> 505. */
  ok = ok && sp_expect(&cfg, "GET /health HTTP/2.0\r\n\r\n", 24, 505);
  /* Request line > 2048 -> 414. */
  ok = ok && buf_add(&big, "GET /", 5);
  for (i = 0; ok && i < 2050; i++) {
    ok = buf_add(&big, "a", 1);
  }
  ok = ok && buf_add(&big, " HTTP/1.1\r\n\r\n", 13) && sp_expect(&cfg, big.data, big.len, 414);
  big.len = 0;
  /* Obs-fold, dup Content-Length, dup PAYMENT-SIGNATURE -> 400. */
  {
    static const char r1[] = "GET /health HTTP/1.1\r\nX-A: 1\r\n fold\r\n\r\n";
    static const char r2[] = "POST /mcp HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n"
                             "Content-Type: application/json\r\n\r\n{}";
    static const char r3[] = "POST /v1/tools/list-base HTTP/1.1\r\nContent-Length: 2\r\n"
                             "Content-Type: application/json\r\nPAYMENT-SIGNATURE: a\r\nPAYMENT-SIGNATURE: b\r\n\r\n{}";
    ok = ok && sp_expect(&cfg, r1, sizeof r1 - 1, 400);
    ok = ok && sp_expect(&cfg, r2, sizeof r2 - 1, 400);
    ok = ok && sp_expect(&cfg, r3, sizeof r3 - 1, 400);
  }
  /* Transfer-Encoding: chunked -> 501. */
  {
    static const char r[] = "POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n"
                            "Content-Type: application/json\r\n\r\n";
    ok = ok && sp_expect(&cfg, r, sizeof r - 1, 501);
  }
  /* Oversized header count (> 64) and oversized head (> 16384) -> 431. */
  ok = ok && buf_add(&big, "GET /health HTTP/1.1\r\n", 22);
  for (i = 0; ok && i < 65; i++) {
    ok = buf_add(&big, "X-H: 1\r\n", 8);
  }
  ok = ok && buf_add(&big, "\r\n", 2) && sp_expect(&cfg, big.data, big.len, 431);
  big.len = 0;
  ok = ok && buf_add(&big, "GET /health HTTP/1.1\r\n", 22);
  for (i = 0; ok && i < 200; i++) {
    static const char pad[] = "X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                              "aaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    ok = buf_add(&big, pad, sizeof pad - 1);
  }
  ok = ok && sp_expect(&cfg, big.data, big.len, 431);
  free(big.data);
  /* 404, 405 + Allow, 411, 415, 413, empty/blank body 400. */
  ok = ok && sp_expect(&cfg, "GET /nope HTTP/1.1\r\n\r\n", 22, 404);
  {
    static const char r1[] = "POST /health HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    static const char r2[] = "GET /mcp HTTP/1.1\r\n\r\n";
    ok = ok && socketpair_http(&cfg, r1, sizeof r1 - 1, &handled, &rep) && handled == 1 && rep.status == 405 &&
         rep.has_allow && strcmp(rep.hdr_allow.data, "GET") == 0;
    http_reply_free(&rep);
    ok = ok && socketpair_http(&cfg, r2, sizeof r2 - 1, &handled, &rep) && handled == 1 && rep.status == 405 &&
         rep.has_allow && strcmp(rep.hdr_allow.data, "POST") == 0;
    http_reply_free(&rep);
  }
  {
    static const char r411[] = "POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}";
    static const char r415[] = "POST /mcp HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\n{}";
    static const char r415_suffix[] = "POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n"
                                      "Content-Type: application/json garbage\r\n\r\n{}";
    static const char r200_param[] = "POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n"
                                     "Content-Type: APPLICATION/JSON \t; charset=utf-8\r\n\r\n{}";
    static const char r413a[] = "POST /mcp HTTP/1.1\r\nContent-Length: 1048577\r\n"
                                "Content-Type: application/json\r\n\r\n";
    static const char r413b[] = "POST /v1/tools/list-base HTTP/1.1\r\nContent-Length: 1048321\r\n"
                                "Content-Type: application/json\r\n\r\n";
    static const char r0[] = "POST /mcp HTTP/1.1\r\nContent-Length: 0\r\nContent-Type: application/json\r\n\r\n";
    static const char rbl[] = "POST /mcp HTTP/1.1\r\nContent-Length: 3\r\nContent-Type: application/json\r\n\r\n \r\n";
    ok = ok && sp_expect(&cfg, r411, sizeof r411 - 1, 411);
    ok = ok && sp_expect(&cfg, r415, sizeof r415 - 1, 415);
    ok = ok && sp_expect(&cfg, r415_suffix, sizeof r415_suffix - 1, 415);
    ok = ok && sp_expect(&cfg, r200_param, sizeof r200_param - 1, 200);
    ok = ok && sp_expect(&cfg, r413a, sizeof r413a - 1, 413);
    ok = ok && sp_expect(&cfg, r413b, sizeof r413b - 1, 413);
    ok = ok && sp_expect(&cfg, r0, sizeof r0 - 1, 400);
    ok = ok && sp_expect(&cfg, rbl, sizeof rbl - 1, 400);
  }
  return ok;
}

static int check_mcp_path_blocked(const char *line, size_t len, int stub_calls) {
  return stub_calls == 0 && check_jsonrpc_err(line, len, "-32602");
}

static int sp_post_json(ServeConfig *cfg, const char *target, const char *sig, const char *body, HttpReply *rep) {
  Buf req = {0};
  char head[512];
  size_t blen = strlen(body);
  int n;
  int handled = 0;
  int ok;
  memset(rep, 0, sizeof *rep);
  n = snprintf(head, sizeof head, "POST %s HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\n"
                                  "Content-Length: %lu\r\n%s%s%s\r\n",
               target, (unsigned long)blen, sig != NULL ? "PAYMENT-SIGNATURE: " : "", sig != NULL ? sig : "",
               sig != NULL ? "\r\n" : "");
  ok = n > 0 && (size_t)n < sizeof head && buf_add(&req, head, (size_t)n) && buf_add(&req, body, blen) &&
       socketpair_http(cfg, req.data, req.len, &handled, rep) && handled == 1;
  free(req.data);
  return ok;
}

static int unit_allow_path(void) {
  static const char mcp_path[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                                 "\"params\":{\"name\":\"check\",\"arguments\":"
                                 "{\"path\":\"examples/functions.lang\"}}}";
  static const char mcp_pins[] = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\","
                                 "\"params\":{\"name\":\"check\",\"arguments\":{\"source\":\"x\","
                                 "\"pins\":\"pins/spans.tsv\"}}}";
  static const char mcp_fmt[] = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
                                "\"params\":{\"name\":\"fmt\",\"arguments\":{\"path\":\"test/fmt/lambda.lang\"}}}";
  static const char want_err[] = "{\"error\":\"Invalid params\"}";
  ServeConfig cfg;
  HttpReply rep;
  int ok = 1;
  memset(&rep, 0, sizeof rep);
  init_unit_cfg(&cfg);
  unit_stub_calls = 0;
  ok = ok && sp_post_json(&cfg, "/mcp", "e30=", mcp_path, &rep) && rep.status == 200 &&
       check_mcp_path_blocked(rep.body.data, rep.body.len, unit_stub_calls);
  http_reply_free(&rep);
  ok = ok && sp_post_json(&cfg, "/mcp", NULL, mcp_pins, &rep) && rep.status == 200 &&
       check_mcp_path_blocked(rep.body.data, rep.body.len, unit_stub_calls);
  http_reply_free(&rep);
  ok = ok && sp_post_json(&cfg, "/mcp", NULL, mcp_fmt, &rep) && rep.status == 200 &&
       check_mcp_path_blocked(rep.body.data, rep.body.len, unit_stub_calls);
  http_reply_free(&rep);
  ok = ok && sp_post_json(&cfg, "/v1/tools/check", "e30=", "{\"path\":\"examples/functions.lang\"}", &rep) &&
       rep.status == 400 && strcmp(rep.body.data, want_err) == 0 && unit_stub_calls == 0;
  http_reply_free(&rep);
  ok = ok && sp_post_json(&cfg, "/v1/tools/check", NULL, "{\"source\":\"x\",\"pins\":\"pins/spans.tsv\"}", &rep) &&
       rep.status == 400 && strcmp(rep.body.data, want_err) == 0 && unit_stub_calls == 0;
  http_reply_free(&rep);
  ok = ok && sp_post_json(&cfg, "/v1/tools/fmt", NULL, "{\"path\":\"test/fmt/lambda.lang\"}", &rep) &&
       rep.status == 400 && strcmp(rep.body.data, want_err) == 0 && unit_stub_calls == 0;
  http_reply_free(&rep);
  /* Positive check: source reaches the 402 gate (still 0 tool calls). */
  ok = ok && sp_post_json(&cfg, "/v1/tools/check", NULL, "{\"source\":\"def x : Unit := unit\\n\"}", &rep) &&
       check_402_reply(&rep, cfg.network, x402_price("check"), "http://127.0.0.1:8080/v1/tools/check", NULL) &&
       unit_stub_calls == 0;
  http_reply_free(&rep);
  return ok;
}

static int unit_count_log(void) {
  static const char want1[] = "1\tGET\t/health\t-\t200\tfree\t0\n"
                              "2\tPOST\t/v1/tools/check\tcheck\t402\tchallenge\t0\n"
                              "3\tPOST\t/mcp\tcheck\t200\tsettled\t50000\n";
  static const char want2[] = "1\tGET\t/health\t-\t200\tfree\t0\n"
                              "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n";
  char *buf = NULL;
  size_t len = 0;
  FILE *mem = open_memstream(&buf, &len);
  int ok = mem != NULL;
  if (ok) {
    ok = serve_count_line(mem, 1, "GET", "/health", "-", 200, "free", "0") &&
         serve_count_line(mem, 2, "POST", "/v1/tools/check", "check", 402, "challenge", "0") &&
         serve_count_line(mem, 3, "POST", "/mcp", "check", 200, "settled", "50000");
  }
  if (mem != NULL && fclose(mem) != 0) {
    ok = 0;
  }
  ok = ok && len == sizeof want1 - 1 && memcmp(buf, want1, len) == 0;
  free(buf);
  buf = NULL;
  len = 0;
  mem = open_memstream(&buf, &len);
  if (ok && mem != NULL) {
    ServeConfig cfg;
    HttpReply rep;
    int handled = 0;
    static const char r1[] = "GET /health HTTP/1.1\r\n\r\n";
    init_unit_cfg(&cfg);
    cfg.count_log = mem;
    ok = socketpair_http(&cfg, r1, sizeof r1 - 1, &handled, &rep) && handled == 1 && rep.status == 200;
    http_reply_free(&rep);
    ok = ok && sp_post_json(&cfg, "/v1/tools/list-base", NULL, "{}", &rep) && rep.status == 402;
    http_reply_free(&rep);
    ok = ok && cfg.seq == 2;
  }
  if (mem != NULL && fclose(mem) != 0) {
    ok = 0;
  }
  ok = ok && mem != NULL && len == sizeof want2 - 1 && memcmp(buf, want2, len) == 0;
  free(buf);
  return ok;
}

static int run_unit(void) {
  int passed = check_report("serve unit", "base64", unit_base64());
  passed += check_report("serve unit", "json normalizer", unit_json_normalizer());
  passed += check_report("serve unit", "http parser", unit_http_parser());
  passed += check_report("serve unit", "x402 wire", unit_x402_wire());
  passed += check_report("serve unit", "allow_path 0", unit_allow_path());
  passed += check_report("serve unit", "count log", unit_count_log());
  printf("serve unit: %d passed\n", passed);
  return passed == UNIT_CHECKS ? 0 : 1;
}

static int run_stub(void) {
  static X402Reply reply;
  StubProc stub;
  const X402Network *net = x402_network("base-sepolia");
  const X402Price *p_fmt = x402_price("fmt");
  const X402Price *p_check = x402_price("check");
  char req_fmt[512];
  char req_check[512];
  char pay1[1024];
  char pay2[1024];
  char pay3[1024];
  size_t rlen = 0;
  unsigned long want_v = 0;
  unsigned long want_s = 0;
  unsigned long want_n = 0;
  int passed = 0;
  if (net == NULL || p_fmt == NULL || p_check == NULL ||
      !x402_requirements_json(net, TEST_PAY_TO, p_fmt, req_fmt, sizeof req_fmt, &rlen) ||
      !x402_requirements_json(net, TEST_PAY_TO, p_check, req_check, sizeof req_check, &rlen) ||
      !make_payment(pay1, sizeof pay1, req_fmt, "0x1234abcd", "10000", "0xaaaa0001") || !start_stub(&stub, NULL)) {
    fprintf(stderr, "FAIL: serve stub: start stub\n");
    printf("serve stub: 0 passed\n");
    return 1;
  }

  /* 1: health and zero stats. */
  {
    Buf body = {0};
    int st = 0;
    Arena arena;
    Diag diag;
    JsonValue root;
    int ok = http_get(&stub.url, "/health", &st, &body) && st == 200;
    if (ok) {
      arena_init(&arena, SERVE_ARENA_BYTES);
      diag_init(&diag);
      ok = json_parse(&arena, body.data, body.len, &root, &diag) && root.kind == JSON_OBJECT &&
           json_str_is(&root, "status", "ok") && json_str_is(&root, "stub", "x402");
      arena_release(&arena);
    }
    free(body.data);
    ok = ok && check_stats(&stub.url, 0, 0, 0);
    passed += check_report("serve stub", "health and zero stats", ok);
  }

  /* 2: verify 2 times before settle = PAID. */
  {
    int r1 = x402_verify(&stub.url, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_PAID;
    int r2 = x402_verify(&stub.url, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_PAID;
    want_v += 2;
    passed += check_report("serve stub", "verify twice before settle", r1 && r2);
  }

  /* 3: settle = PAID with expected sha256(nonce), network and payer. */
  {
    char want_tx[67];
    Arena arena;
    Diag diag;
    JsonValue root;
    int ok = x402_settle(&stub.url, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_PAID;
    want_s++;
    if (ok) {
      want_n++;
      hex_sha256_str("0xaaaa0001", want_tx);
      arena_init(&arena, SERVE_ARENA_BYTES);
      diag_init(&diag);
      ok = json_parse(&arena, reply.body, reply.body_len, &root, &diag) && root.kind == JSON_OBJECT &&
           json_member(&root, "success") != NULL && json_member(&root, "success")->kind == JSON_TRUE &&
           json_str_is(&root, "transaction", want_tx) && json_str_is(&root, "network", "eip155:84532") &&
           json_str_is(&root, "payer", TEST_PAYER);
      arena_release(&arena);
    }
    passed += check_report("serve stub", "settle ok", ok);
  }

  /* 4: second settle = REFUSED replay. */
  {
    int ok = x402_settle(&stub.url, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "replay") == 0;
    want_s++;
    passed += check_report("serve stub", "second settle replay", ok);
  }

  /* 5: verify after settle = REFUSED replay. */
  {
    int ok = x402_verify(&stub.url, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "replay") == 0;
    want_v++;
    passed += check_report("serve stub", "verify after settle replay", ok);
  }

  /* 6: 0xbad.. = REFUSED invalid_signature on verify and on settle. */
  {
    int m = make_payment(pay2, sizeof pay2, req_fmt, "0xbad1234", "10000", "0xaaaa0002");
    int r1 = m && x402_verify(&stub.url, pay2, req_fmt, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "invalid_signature") == 0;
    int r2 = m && x402_settle(&stub.url, pay2, req_fmt, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "invalid_signature") == 0;
    want_v += (unsigned long)m;
    want_s += (unsigned long)m;
    passed += check_report("serve stub", "invalid signature", r1 && r2);
  }

  /* 7: wrong amount = REFUSED insufficient_funds (accepted and value). */
  {
    int m1 = make_payment(pay2, sizeof pay2, req_fmt, "0x1234", "10000", "0xaaaa0003");
    int r1 = m1 && x402_verify(&stub.url, pay2, req_check, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "insufficient_funds") == 0;
    int m2 = make_payment(pay3, sizeof pay3, req_check, "0x1234", "10000", "0xaaaa0004");
    int r2 = m2 && x402_verify(&stub.url, pay3, req_check, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "insufficient_funds") == 0;
    want_v += (unsigned long)(m1 + m2);
    passed += check_report("serve stub", "insufficient funds", r1 && r2);
  }

  /* 8: 0xfailsettle.. verify PAID, settle settlement_failed, verify PAID. */
  {
    int m = make_payment(pay2, sizeof pay2, req_fmt, "0xfailsettle99", "10000", "0xaaaa0005");
    int r1 = m && x402_verify(&stub.url, pay2, req_fmt, IO_TIMEOUT_MS, &reply) == X402_PAID;
    int r2 = m && x402_settle(&stub.url, pay2, req_fmt, IO_TIMEOUT_MS, &reply) == X402_REFUSED &&
             strcmp(reply.reason, "settlement_failed") == 0;
    int r3 = m && x402_verify(&stub.url, pay2, req_fmt, IO_TIMEOUT_MS, &reply) == X402_PAID;
    want_v += (unsigned long)(m * 2);
    want_s += (unsigned long)m;
    passed += check_report("serve stub", "settlement failed no replay", r1 && r2 && r3);
  }

  /* 9: upstream errors (http_status, connect, timeout). */
  {
    X402Url u = stub.url;
    unsigned closed_port = 0;
    unsigned hang_port = 0;
    int closed_fd = bind_loopback_ephemeral(0, &closed_port);
    int hang_fd = bind_loopback_ephemeral(1, &hang_port);
    char url_text[64];
    int ok = 1;
    memcpy(u.base, "/nope", 6);
    ok = ok && x402_verify(&u, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_UPSTREAM &&
         strcmp(reply.reason, "http_status") == 0;
    if (closed_fd >= 0) {
      close(closed_fd);
    }
    snprintf(url_text, sizeof url_text, "http://127.0.0.1:%u", closed_port);
    ok = ok && closed_fd >= 0 && x402_url_parse(url_text, &u) &&
         x402_verify(&u, pay1, req_fmt, IO_TIMEOUT_MS, &reply) == X402_UPSTREAM &&
         strcmp(reply.reason, "connect") == 0;
    snprintf(url_text, sizeof url_text, "http://127.0.0.1:%u", hang_port);
    ok = ok && hang_fd >= 0 && x402_url_parse(url_text, &u) &&
         x402_verify(&u, pay1, req_fmt, 300, &reply) == X402_UPSTREAM && strcmp(reply.reason, "timeout") == 0;
    if (hang_fd >= 0) {
      close(hang_fd);
    }
    passed += check_report("serve stub", "upstream errors", ok);
  }

  /* 10: stats, SIGTERM exit 0, second stub with --max-requests 1. */
  {
    StubProc stub2;
    Buf body = {0};
    int st = 0;
    int code1 = -1;
    int code2 = -1;
    int s_ok = check_stats(&stub.url, want_v, want_s, want_n);
    int w_ok;
    int ok;
    kill(stub.pid, SIGTERM);
    w_ok = wait_stub_exit(&stub, IO_TIMEOUT_MS, &code1) && code1 == 0;
    ok = s_ok && w_ok;
    memset(&stub2, 0, sizeof stub2);
    stub2.out_fd = -1;
    if (start_stub(&stub2, "1")) {
      int h_ok = http_get(&stub2.url, "/health", &st, &body) && st == 200;
      int w2_ok = wait_stub_exit(&stub2, IO_TIMEOUT_MS, &code2) && code2 == 0;
      ok = ok && h_ok && w2_ok;
      kill_stub(&stub2);
    }
    if (!stub2.alive && code2 != 0) {
      ok = 0;
    }
    free(body.data);
    passed += check_report("serve stub", "stats sigterm max-requests", ok);
  }

  kill_stub(&stub);
  printf("serve stub: %d passed\n", passed);
  return passed == STUB_CHECKS ? 0 : 1;
}

/* ---- Server spawner, integration checks, and negative controls ---- */

static int start_serve(StubProc *sp, char *const *argv, const char *tn_val, char *url_out, size_t url_cap) {
  int pfd[2];
  pid_t pid;
  char line[256];
  int n;
  memset(sp, 0, sizeof *sp);
  sp->out_fd = -1;
  if (pipe(pfd) != 0) {
    return 0;
  }
  pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return 0;
  }
  if (pid == 0) {
    unsetenv("RAMPART_TN");
    unsetenv("RAMPART_PAY_TO");
    unsetenv("RAMPART_FACILITATOR_URL");
    if (tn_val != NULL) {
      setenv("RAMPART_TN", tn_val, 1);
    }
    close(pfd[0]);
    if (dup2(pfd[1], STDOUT_FILENO) < 0) {
      _exit(127);
    }
    close(pfd[1]);
    execv(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  sp->pid = pid;
  sp->out_fd = pfd[0];
  sp->alive = 1;
  if (!read_line_timeout(sp->out_fd, line, sizeof line, IO_TIMEOUT_MS) || strncmp(line, "listening ", 10) != 0 ||
      !x402_url_parse(line + 10, &sp->url)) {
    kill_stub(sp);
    return 0;
  }
  if (url_out != NULL) {
    n = snprintf(url_out, url_cap, "http://%s:%s", sp->url.host, sp->url.port);
    if (n <= 0 || (size_t)n >= url_cap) {
      kill_stub(sp);
      return 0;
    }
  }
  return 1;
}

static int run_serve_cli_fail(char *const *argv, int want_exit) {
  int efd[2];
  int ofd[2];
  pid_t pid;
  Buf err = {0};
  long long deadline = now_ms() + IO_TIMEOUT_MS;
  int st = 0;
  int ok = 0;
  if (pipe(efd) != 0) {
    return 0;
  }
  if (pipe(ofd) != 0) {
    close(efd[0]);
    close(efd[1]);
    return 0;
  }
  pid = fork();
  if (pid < 0) {
    close(efd[0]);
    close(efd[1]);
    close(ofd[0]);
    close(ofd[1]);
    return 0;
  }
  if (pid == 0) {
    unsetenv("RAMPART_TN");
    unsetenv("RAMPART_PAY_TO");
    unsetenv("RAMPART_FACILITATOR_URL");
    close(efd[0]);
    close(ofd[0]);
    if (dup2(ofd[1], STDOUT_FILENO) < 0 || dup2(efd[1], STDERR_FILENO) < 0) {
      _exit(127);
    }
    close(efd[1]);
    close(ofd[1]);
    execv(argv[0], argv);
    _exit(127);
  }
  close(efd[1]);
  close(ofd[1]);
  close(ofd[0]);
  for (;;) {
    long long left = deadline - now_ms();
    struct pollfd p;
    int pr;
    char chunk[256];
    ssize_t r;
    if (left <= 0) {
      kill(pid, SIGKILL);
      break;
    }
    p.fd = efd[0];
    p.events = POLLIN;
    p.revents = 0;
    pr = poll(&p, 1, left > INT_MAX ? INT_MAX : (int)left);
    if (pr < 0 && errno == EINTR) {
      continue;
    }
    if (pr <= 0) {
      kill(pid, SIGKILL);
      break;
    }
    r = read(efd[0], chunk, sizeof chunk);
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      break;
    }
    (void)buf_add(&err, chunk, (size_t)r);
  }
  close(efd[0]);
  if (reap_pid(pid, &st) && WIFEXITED(st) && WEXITSTATUS(st) == want_exit && err.len > 0) {
    ok = 1;
  }
  free(err.data);
  return ok;
}

typedef struct {
  StubProc stub;
  StubProc srv;
  char stub_url[128];
  char srv_url[128];
  const X402Network *net;
  unsigned long want_v;
  unsigned long want_s;
  unsigned long want_n;
  unsigned long log_rows;
  unsigned long settled_rows;
} IntCtx;

static int srv_req(IntCtx *ctx, const char *method, const char *target, const char *ctype, const char *pay_sig,
                   const char *body, size_t body_len, HttpReply *rep) {
  int sent = http_request(&ctx->srv.url, method, target, ctype, pay_sig, body, body_len, rep);
  if (sent) {
    ctx->log_rows++;
  }
  return sent;
}

static int srv_raw(IntCtx *ctx, const char *raw, size_t raw_len, HttpReply *rep) {
  int sent = http_raw_tcp(&ctx->srv.url, raw, raw_len, rep);
  if (sent) {
    ctx->log_rows++;
  }
  return sent;
}

static int run_integration_startup(void) {
  int passed = 0;
  /* 1: missing --pay-to -> exit 2. */
  {
    char *av[] = {"build/langc", "serve", "--facilitator", "http://127.0.0.1:8402", "--port", "0", NULL};
    passed += check_report("serve startup", "missing pay-to", run_serve_cli_fail(av, 2));
  }
  /* 2: missing --facilitator -> exit 2. */
  {
    char *av[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--port", "0", NULL};
    passed += check_report("serve startup", "missing facilitator", run_serve_cli_fail(av, 2));
  }
  /* 3: invalid --pay-to -> exit 2. */
  {
    char *av[] = {"build/langc", "serve", "--pay-to", "0x1234", "--facilitator", "http://127.0.0.1:8402",
                  "--port", "0", NULL};
    passed += check_report("serve startup", "invalid pay-to", run_serve_cli_fail(av, 2));
  }
  /* 4: invalid --facilitator, --network, or --public-url -> exit 2. */
  {
    char *av1[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                   "https://127.0.0.1:8402", "--port", "0", NULL};
    char *av2[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                   "http://127.0.0.1:8402", "--network", "mainnet", "--port", "0", NULL};
    char *av3[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                   "http://127.0.0.1:8402", "--public-url", "http://", "--port", "0", NULL};
    char *av4[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                   "http://127.0.0.1:8402", "--public-url", "https://example.test:65536/path", "--port", "0", NULL};
    int ok = run_serve_cli_fail(av1, 2) && run_serve_cli_fail(av2, 2) && run_serve_cli_fail(av3, 2) &&
             run_serve_cli_fail(av4, 2);
    passed += check_report("serve startup", "invalid facilitator network public-url", ok);
  }
  /* 5: CAIP-2 --network and immediate SIGTERM clean shutdown -> exit 0. */
  {
    StubProc sp;
    int code = -1;
    char *av[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                  "http://127.0.0.1:8402", "--port", "0", "--network", "eip155:84532", NULL};
    int ok = start_serve(&sp, av, NULL, NULL, 0);
    if (ok) {
      kill(sp.pid, SIGTERM);
      ok = wait_stub_exit(&sp, IO_TIMEOUT_MS, &code) && code == 0;
      kill_stub(&sp);
    }
    passed += check_report("serve startup", "sigterm clean exit", ok);
  }
  printf("serve startup: %d of %d\n", passed, STARTUP_CHECKS);
  return passed;
}

static int run_integration_routes(IntCtx *ctx) {
  static const struct {
    const char *tool;
    const char *args;
    const char *needle;
  } offline[6] = {
    {"check", "{\"source\":\"def okPeer : PeerId -> PeerId -> Sum Unit Unit := peerIdEq\\n\",\"name\":\"inline.lang\"}",
     "\"typed\":1"},
    {"fmt", "{\"source\":\"def bare : Unit -> Unit -> Unit := fun x => fun y => x\\n\"}",
     "def bare : Unit -> Unit -> Unit := fun x y => x\n"},
    {"explain", "{\"code\":\"REFUSE_CLOCK\"}", "REFUSE_CLOCK"},
    {"list-base", "{}", "1\tScore\tstruct\t"},
    {"show-law", "{\"law\":\"O1\"}", "O1 ["},
    {"show-span", "{\"span\":\"Score\"}", "Score\tstruct\t"},
  };
  int passed = 0;
  size_t i;
  for (i = 0; i < 6; i++) {
    const X402Price *price = x402_price(offline[i].tool);
    char route[64];
    char want_url[256];
    char nonce_d[32];
    char nonce_m[32];
    char hdr_d[4096];
    char hdr_m[4096];
    char mcp_body[512];
    HttpReply rep_u;
    HttpReply rep_d;
    HttpReply rep_m;
    Buf txt_d = {0};
    Buf txt_m = {0};
    int ok = price != NULL;
    int sent_d = 0;
    int paid_d = 0;
    int sent_m = 0;
    int paid_m = 0;
    snprintf(route, sizeof route, "/v1/tools/%s", offline[i].tool);
    snprintf(want_url, sizeof want_url, "%s%s", ctx->srv_url, route);
    snprintf(nonce_d, sizeof nonce_d, "0xroute_d_%lu", (unsigned long)i);
    snprintf(nonce_m, sizeof nonce_m, "0xroute_m_%lu", (unsigned long)i);
    snprintf(mcp_body, sizeof mcp_body,
             "{\"jsonrpc\":\"2.0\",\"id\":%lu,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\",\"arguments\":%s}}",
             (unsigned long)(i + 10), offline[i].tool, offline[i].args);
    memset(&rep_u, 0, sizeof rep_u);
    memset(&rep_d, 0, sizeof rep_d);
    memset(&rep_m, 0, sizeof rep_m);
    ok = ok &&
         srv_req(ctx, "POST", route, "application/json", NULL, offline[i].args, strlen(offline[i].args), &rep_u) &&
         check_402_reply(&rep_u, ctx->net, price, want_url, NULL);
    if (price != NULL && encode_payment_hdr(ctx->net, price, "0x1234abcd", NULL, nonce_d, hdr_d, sizeof hdr_d)) {
      sent_d = srv_req(ctx, "POST", route, "application/json", hdr_d, offline[i].args, strlen(offline[i].args), &rep_d);
      paid_d = sent_d && check_payment_response(&rep_d, ctx->net, nonce_d);
    }
    if (paid_d) {
      ctx->want_v++;
      ctx->want_s++;
      ctx->want_n++;
      ctx->settled_rows++;
    }
    ok = ok && paid_d && extract_mcp_result_text(rep_d.body.data, rep_d.body.len, 0, NULL, 0, &txt_d) &&
         strstr(txt_d.data, offline[i].needle) != NULL;
    if (price != NULL && encode_payment_hdr(ctx->net, price, "0x1234abcd", NULL, nonce_m, hdr_m, sizeof hdr_m)) {
      sent_m = srv_req(ctx, "POST", "/mcp", "application/json", hdr_m, mcp_body, strlen(mcp_body), &rep_m);
      paid_m = sent_m && check_payment_response(&rep_m, ctx->net, nonce_m);
    }
    if (paid_m) {
      ctx->want_v++;
      ctx->want_s++;
      ctx->want_n++;
      ctx->settled_rows++;
    }
    ok = ok && paid_m && extract_mcp_result_text(rep_m.body.data, rep_m.body.len, 1, NULL, 0, &txt_m) &&
         txt_m.len == txt_d.len && memcmp(txt_m.data, txt_d.data, txt_d.len) == 0;
    http_reply_free(&rep_u);
    http_reply_free(&rep_d);
    http_reply_free(&rep_m);
    free(txt_d.data);
    free(txt_m.data);
    passed += check_report("serve routes", offline[i].tool, ok);
  }
  /* 7: drift with RAMPART_TN unset -> 503 pre-charge, 0 stub calls. */
  {
    const X402Price *p_drift = x402_price("drift");
    char hdr[4096];
    static const char mcp_drift[] = "{\"jsonrpc\":\"2.0\",\"id\":70,\"method\":\"tools/call\","
                                    "\"params\":{\"name\":\"drift\",\"arguments\":{}}}";
    HttpReply r1;
    HttpReply r2;
    HttpReply r3;
    int ok = p_drift != NULL &&
             encode_payment_hdr(ctx->net, p_drift, "0x1234abcd", NULL, "0xroute_drift", hdr, sizeof hdr);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    memset(&r3, 0, sizeof r3);
    ok = ok && srv_req(ctx, "POST", "/v1/tools/drift", "application/json", NULL, "{}", 2, &r1) && r1.status == 503;
    ok = ok && srv_req(ctx, "POST", "/v1/tools/drift", "application/json", hdr, "{}", 2, &r2) && r2.status == 503;
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", hdr, mcp_drift, sizeof mcp_drift - 1, &r3) &&
         r3.status == 503;
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    http_reply_free(&r3);
    passed += check_report("serve routes", "drift unset 503", ok);
  }
  printf("serve routes: %d of %d\n", passed, ROUTE_CHECKS);
  return passed;
}

static int run_integration_http(IntCtx *ctx) {
  int passed = 0;
  /* 1: GET /health -> 200 OK, free. */
  {
    HttpReply rep;
    memset(&rep, 0, sizeof rep);
    int ok = srv_req(ctx, "GET", "/health", NULL, NULL, NULL, 0, &rep) && rep.status == 200 && rep.has_conn &&
             strcmp(rep.hdr_conn.data, "close") == 0 &&
             strcmp(rep.body.data, "{\"status\":\"ok\",\"version\":\"S17\"}") == 0 &&
             check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    passed += check_report("serve http", "health", ok);
  }
  /* 2: POST /mcp initialize, ping, tools/list -> 200 OK, free. */
  {
    static const char init_b[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\","
                                 "\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}";
    static const char ping_b[] = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
    static const char list_b[] = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}";
    HttpReply r1;
    HttpReply r2;
    HttpReply r3;
    Arena arena;
    Diag diag;
    JsonValue root;
    int ok = 1;
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    memset(&r3, 0, sizeof r3);
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, init_b, sizeof init_b - 1, &r1) &&
         r1.status == 200;
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, ping_b, sizeof ping_b - 1, &r2) &&
         r2.status == 200;
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, list_b, sizeof list_b - 1, &r3) &&
         r3.status == 200;
    if (ok) {
      const JsonValue *res;
      const JsonValue *info;
      const JsonValue *tools;
      arena_init(&arena, SERVE_ARENA_BYTES);
      diag_init(&diag);
      ok = json_parse(&arena, r1.body.data, r1.body.len, &root, &diag) && root.kind == JSON_OBJECT;
      res = ok ? json_member(&root, "result") : NULL;
      info = (res != NULL && res->kind == JSON_OBJECT) ? json_member(res, "serverInfo") : NULL;
      ok = ok && res != NULL && json_str_is(res, "protocolVersion", "2025-11-25") && info != NULL &&
           info->kind == JSON_OBJECT && json_str_is(info, "version", "S16");
      ok = ok && json_parse(&arena, r2.body.data, r2.body.len, &root, &diag) && json_member(&root, "result") != NULL;
      ok = ok && json_parse(&arena, r3.body.data, r3.body.len, &root, &diag) && root.kind == JSON_OBJECT;
      res = ok ? json_member(&root, "result") : NULL;
      tools = (res != NULL && res->kind == JSON_OBJECT) ? json_member(res, "tools") : NULL;
      ok = ok && tools != NULL && tools->kind == JSON_ARRAY && tools->count == 7;
      arena_release(&arena);
    }
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    http_reply_free(&r3);
    passed += check_report("serve http", "mcp discovery", ok);
  }
  /* 3: POST /mcp notifications/initialized -> 202 empty body. */
  {
    static const char nb[] = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    HttpReply rep;
    memset(&rep, 0, sizeof rep);
    int ok = srv_req(ctx, "POST", "/mcp", "application/json", NULL, nb, sizeof nb - 1, &rep) && rep.status == 202 &&
             rep.body.len == 0 && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    passed += check_report("serve http", "notification 202", ok);
  }
  /* 4: POST /mcp pretty-printed JSON -> 200; raw LF in string -> -32700. */
  {
    static const char pretty[] = "{\n  \"jsonrpc\": \"2.0\",\r\n  \"id\": 42,\n  \"method\": \"ping\"\n}\n";
    static const char raw_lf[] = "{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"pi\nng\"}";
    HttpReply r1;
    HttpReply r2;
    Arena arena;
    Diag diag;
    JsonValue root;
    int ok = 1;
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, pretty, sizeof pretty - 1, &r1) &&
         r1.status == 200;
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, raw_lf, sizeof raw_lf - 1, &r2) &&
         r2.status == 200 && check_jsonrpc_err(r2.body.data, r2.body.len, "-32700");
    if (ok) {
      arena_init(&arena, SERVE_ARENA_BYTES);
      diag_init(&diag);
      ok = json_parse(&arena, r1.body.data, r1.body.len, &root, &diag) && json_num_is(&root, "id", "42") &&
           json_member(&root, "result") != NULL;
      arena_release(&arena);
    }
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve http", "pretty json and raw lf", ok);
  }
  /* 5: POST /mcp exact 1048576 -> 200; 1048577 -> 413; tool 1048321 -> 413. */
  {
    static const char tail[] = "\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}";
    static const char over_tool[] = "POST /v1/tools/list-base HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                    "Content-Type: application/json\r\nContent-Length: 1048321\r\n"
                                    "Connection: close\r\n\r\n";
    size_t tlen = sizeof tail - 1;
    char *big = malloc(MCP_LINE_MAX_BYTES + 1);
    HttpReply r1;
    HttpReply r2;
    HttpReply r3;
    int ok = big != NULL;
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    memset(&r3, 0, sizeof r3);
    if (ok) {
      big[0] = '{';
      memset(big + 1, ' ', MCP_LINE_MAX_BYTES - 1 - tlen);
      memcpy(big + MCP_LINE_MAX_BYTES - tlen, tail, tlen);
      ok = srv_req(ctx, "POST", "/mcp", "application/json", NULL, big, MCP_LINE_MAX_BYTES, &r1) && r1.status == 200 &&
           strstr(r1.body.data, "\"id\":99") != NULL && strstr(r1.body.data, "\"result\":{}") != NULL;
      big[0] = '{';
      memset(big + 1, ' ', MCP_LINE_MAX_BYTES - tlen);
      memcpy(big + MCP_LINE_MAX_BYTES + 1 - tlen, tail, tlen);
      ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, big, MCP_LINE_MAX_BYTES + 1, &r2) &&
           r2.status == 413;
      ok = ok && srv_raw(ctx, over_tool, sizeof over_tool - 1, &r3) && r3.status == 413;
    }
    free(big);
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    http_reply_free(&r3);
    passed += check_report("serve http", "body max 1048576 vs 1048577", ok);
  }
  /* 6: allow_path = 0 over HTTP (path and pins -> -32602 / 400, 0 stub calls). */
  {
    static const char m_path[] = "{\"jsonrpc\":\"2.0\",\"id\":61,\"method\":\"tools/call\","
                                 "\"params\":{\"name\":\"check\",\"arguments\":"
                                 "{\"path\":\"examples/functions.lang\"}}}";
    static const char m_pins[] = "{\"jsonrpc\":\"2.0\",\"id\":62,\"method\":\"tools/call\","
                                 "\"params\":{\"name\":\"check\",\"arguments\":{\"source\":\"def x : Unit := unit\\n\","
                                 "\"pins\":\"pins/spans.tsv\"}}}";
    static const char d_path[] = "{\"path\":\"examples/functions.lang\"}";
    static const char d_pins[] = "{\"source\":\"def x : Unit := unit\\n\",\"pins\":\"pins/spans.tsv\"}";
    static const char d_fmt[] = "{\"path\":\"test/fmt/lambda.lang\"}";
    static const char want_err[] = "{\"error\":\"Invalid params\"}";
    HttpReply r1;
    HttpReply r2;
    HttpReply r3;
    HttpReply r4;
    HttpReply r5;
    int ok = 1;
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    memset(&r3, 0, sizeof r3);
    memset(&r4, 0, sizeof r4);
    memset(&r5, 0, sizeof r5);
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, m_path, sizeof m_path - 1, &r1) &&
         r1.status == 200 && check_jsonrpc_err(r1.body.data, r1.body.len, "-32602");
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, m_pins, sizeof m_pins - 1, &r2) &&
         r2.status == 200 && check_jsonrpc_err(r2.body.data, r2.body.len, "-32602");
    ok = ok && srv_req(ctx, "POST", "/v1/tools/check", "application/json", NULL, d_path, sizeof d_path - 1, &r3) &&
         r3.status == 400 && strcmp(r3.body.data, want_err) == 0;
    ok = ok && srv_req(ctx, "POST", "/v1/tools/check", "application/json", NULL, d_pins, sizeof d_pins - 1, &r4) &&
         r4.status == 400 && strcmp(r4.body.data, want_err) == 0;
    ok = ok && srv_req(ctx, "POST", "/v1/tools/fmt", "application/json", NULL, d_fmt, sizeof d_fmt - 1, &r5) &&
         r5.status == 400 && strcmp(r5.body.data, want_err) == 0;
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    http_reply_free(&r3);
    http_reply_free(&r4);
    http_reply_free(&r5);
    passed += check_report("serve http", "allow_path 0 over http", ok);
  }
  printf("serve http: %d passed\n", passed);
  return passed;
}

static int run_integration_x402(IntCtx *ctx) {
  static const char ok_check[] = "{\"source\":\"def okPeer : PeerId -> PeerId -> Sum Unit Unit := peerIdEq\\n\","
                                 "\"name\":\"inline.lang\"}";
  static const char bad_check[] = "{\"source\":\"def bad : Type 0 := Instant\\n\",\"name\":\"refused.lang\"}";
  static const char kit_check[] = "{\"source\":\"def wireCap60 : Nat := frameWireCap 60\\n\"}";
  const X402Price *p_check = x402_price("check");
  const X402Price *p_fmt = x402_price("fmt");
  const X402Price *p_list = x402_price("list-base");
  const X402Price *p_drift = x402_price("drift");
  char url[256];
  char hdr[4096];
  int passed = 0;

  /* 1: unpaid /v1/tools/check -> 402 at 50000. */
  {
    HttpReply rep;
    memset(&rep, 0, sizeof rep);
    snprintf(url, sizeof url, "%s/v1/tools/check", ctx->srv_url);
    int ok = srv_req(ctx, "POST", "/v1/tools/check", "application/json", NULL, ok_check, sizeof ok_check - 1, &rep) &&
             check_402_reply(&rep, ctx->net, p_check, url, NULL) &&
             check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    passed += check_report("serve x402", "unpaid check 402", ok);
  }
  /* 2: unpaid $0.01 tool routes -> 402 at 10000. */
  {
    static const struct {
      const char *tool;
      const char *args;
    } cheap[5] = {
      {"fmt", "{\"source\":\"def bare : Unit -> Unit -> Unit := fun x y => x\\n\"}"},
      {"explain", "{\"code\":\"REFUSE_CLOCK\"}"},
      {"list-base", "{}"},
      {"show-law", "{\"law\":\"O1\"}"},
      {"show-span", "{\"span\":\"Score\"}"},
    };
    int ok = 1;
    size_t i;
    for (i = 0; i < 5; i++) {
      HttpReply rep;
      char route[64];
      memset(&rep, 0, sizeof rep);
      snprintf(route, sizeof route, "/v1/tools/%s", cheap[i].tool);
      snprintf(url, sizeof url, "%s%s", ctx->srv_url, route);
      ok = ok && srv_req(ctx, "POST", route, "application/json", NULL, cheap[i].args, strlen(cheap[i].args), &rep) &&
           check_402_reply(&rep, ctx->net, x402_price(cheap[i].tool), url, NULL);
      http_reply_free(&rep);
    }
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    passed += check_report("serve x402", "unpaid 10000 tools 402", ok);
  }
  /* 3: unpaid /mcp tools/call (check 50000 and list-base 10000) -> 402. */
  {
    static const char m1[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                             "\"params\":{\"name\":\"check\",\"arguments\":{\"source\":\"def x : Unit := unit\\n\"}}}";
    static const char m2[] = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\","
                             "\"params\":{\"name\":\"list-base\",\"arguments\":{}}}";
    HttpReply r1;
    HttpReply r2;
    snprintf(url, sizeof url, "%s/mcp", ctx->srv_url);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    int ok = srv_req(ctx, "POST", "/mcp", "application/json", NULL, m1, sizeof m1 - 1, &r1) &&
             check_402_reply(&r1, ctx->net, p_check, url, NULL);
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", NULL, m2, sizeof m2 - 1, &r2) &&
         check_402_reply(&r2, ctx->net, p_list, url, NULL);
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "unpaid mcp tools/call 402", ok);
  }
  /* 4: unpaid drift with RAMPART_TN set -> 402 at 200000 on direct + /mcp. */
  {
    StubProc dsrv;
    char durl[128];
    char want_d[256];
    char want_m[256];
    static const char md[] = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\","
                             "\"params\":{\"name\":\"drift\",\"arguments\":{}}}";
    char *av[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator", ctx->stub_url,
                  "--port", "0", "--network", "base-sepolia", NULL};
    HttpReply r1;
    HttpReply r2;
    int code = -1;
    int ok = start_serve(&dsrv, av, ".", durl, sizeof durl);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    if (ok) {
      snprintf(want_d, sizeof want_d, "%s/v1/tools/drift", durl);
      snprintf(want_m, sizeof want_m, "%s/mcp", durl);
      ok = http_request(&dsrv.url, "POST", "/v1/tools/drift", "application/json", NULL, "{}", 2, &r1) &&
           check_402_reply(&r1, ctx->net, p_drift, want_d, NULL) &&
           http_request(&dsrv.url, "POST", "/mcp", "application/json", NULL, md, sizeof md - 1, &r2) &&
           check_402_reply(&r2, ctx->net, p_drift, want_m, NULL);
      kill(dsrv.pid, SIGTERM);
      ok = ok && wait_stub_exit(&dsrv, IO_TIMEOUT_MS, &code) && code == 0;
      kill_stub(&dsrv);
    }
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "unpaid drift 200000 challenge", ok);
  }
  /* 5: drift with RAMPART_TN unset -> 503 pre-charge, 0 stub calls. */
  {
    static const char md[] = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\","
                             "\"params\":{\"name\":\"drift\",\"arguments\":{}}}";
    HttpReply r1;
    HttpReply r2;
    int ok = encode_payment_hdr(ctx->net, p_drift, "0x1234abcd", NULL, "0xx402_05", hdr, sizeof hdr);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    ok = ok && srv_req(ctx, "POST", "/v1/tools/drift", "application/json", hdr, "{}", 2, &r1) && r1.status == 503;
    ok = ok && srv_req(ctx, "POST", "/mcp", "application/json", hdr, md, sizeof md - 1, &r2) && r2.status == 503;
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "drift unset 503 pre-charge", ok);
  }
  /* 6: malformed PAYMENT-SIGNATURE header -> 402, 0 stub calls. */
  {
    HttpReply r1;
    HttpReply r2;
    char bad_v1[128];
    size_t hlen = 0;
    static const char v1[] = "{\"x402Version\":1,\"accepted\":{},\"payload\":{}}";
    snprintf(url, sizeof url, "%s/v1/tools/list-base", ctx->srv_url);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    int ok = x402_header_encode(v1, sizeof v1 - 1, bad_v1, sizeof bad_v1, &hlen) &&
             srv_req(ctx, "POST", "/v1/tools/list-base", "application/json", "!!!", "{}", 2, &r1) &&
             check_402_reply(&r1, ctx->net, p_list, url, "invalid PAYMENT-SIGNATURE header");
    ok = ok && srv_req(ctx, "POST", "/v1/tools/list-base", "application/json", bad_v1, "{}", 2, &r2) &&
         check_402_reply(&r2, ctx->net, p_list, url, "invalid PAYMENT-SIGNATURE header");
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "malformed signature header", ok);
  }
  /* 7: paid /v1/tools/check (valid source) -> 200 with a large PAYMENT-RESPONSE. */
  {
    HttpReply rep;
    Buf txt = {0};
    int paid_ok = 0;
    int ok;
    memset(&rep, 0, sizeof rep);
    ok = encode_payment_hdr(ctx->net, p_check, "0xlarge", NULL, "0xx402_07", hdr, sizeof hdr) &&
         srv_req(ctx, "POST", "/v1/tools/check", "application/json", hdr, ok_check, sizeof ok_check - 1, &rep);
    paid_ok = ok && rep.hdr_response.len > X402_HEADER_MAX && check_payment_response(&rep, ctx->net, "0xx402_07");
    if (paid_ok) {
      ctx->want_v++;
      ctx->want_s++;
      ctx->want_n++;
      ctx->settled_rows++;
    }
    ok = paid_ok && extract_mcp_result_text(rep.body.data, rep.body.len, 0, NULL, 0, &txt) &&
         strstr(txt.data, "\"typed\":1") != NULL &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    free(txt.data);
    passed += check_report("serve x402", "paid check with large receipt", ok);
  }
  /* 8: paid /v1/tools/check (guest refusal) -> 200 settled, isError true. */
  {
    HttpReply rep;
    Buf txt = {0};
    int paid_ok = 0;
    int ok;
    memset(&rep, 0, sizeof rep);
    ok = encode_payment_hdr(ctx->net, p_check, "0x1234abcd", NULL, "0xx402_08", hdr, sizeof hdr) &&
         srv_req(ctx, "POST", "/v1/tools/check", "application/json", hdr, bad_check, sizeof bad_check - 1, &rep);
    paid_ok = ok && check_payment_response(&rep, ctx->net, "0xx402_08");
    if (paid_ok) {
      ctx->want_v++;
      ctx->want_s++;
      ctx->want_n++;
      ctx->settled_rows++;
    }
    ok = paid_ok && extract_mcp_result_text(rep.body.data, rep.body.len, 0, NULL, 1, &txt) &&
         strstr(txt.data, "REFUSE_CLOCK") != NULL &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    free(txt.data);
    passed += check_report("serve x402", "paid check guest refusal settles", ok);
  }
  /* 9: paid /mcp tools/call with string id -> 200 + PAYMENT-RESPONSE. */
  {
    static const char m9[] = "{\"jsonrpc\":\"2.0\",\"id\":\"x402-id\",\"method\":\"tools/call\","
                             "\"params\":{\"name\":\"list-base\",\"arguments\":{}}}";
    HttpReply rep;
    Buf txt = {0};
    int paid_ok = 0;
    int ok;
    memset(&rep, 0, sizeof rep);
    ok = encode_payment_hdr(ctx->net, p_list, "0x1234abcd", NULL, "0xx402_09", hdr, sizeof hdr) &&
         srv_req(ctx, "POST", "/mcp", "application/json", hdr, m9, sizeof m9 - 1, &rep);
    paid_ok = ok && check_payment_response(&rep, ctx->net, "0xx402_09");
    if (paid_ok) {
      ctx->want_v++;
      ctx->want_s++;
      ctx->want_n++;
      ctx->settled_rows++;
    }
    ok = paid_ok && extract_mcp_result_text(rep.body.data, rep.body.len, 1, "x402-id", 0, &txt) &&
         strstr(txt.data, "1\tScore\tstruct\t") != NULL &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    free(txt.data);
    passed += check_report("serve x402", "paid mcp string id", ok);
  }
  /* 10: invalid signature (0xbad...) -> 402 invalid_signature, 0 settle. */
  {
    HttpReply rep;
    int sent = 0;
    int ok;
    memset(&rep, 0, sizeof rep);
    snprintf(url, sizeof url, "%s/v1/tools/list-base", ctx->srv_url);
    if (encode_payment_hdr(ctx->net, p_list, "0xbad999", NULL, "0xx402_10", hdr, sizeof hdr)) {
      sent = srv_req(ctx, "POST", "/v1/tools/list-base", "application/json", hdr, "{}", 2, &rep);
    }
    if (sent) {
      ctx->want_v++;
    }
    ok = sent && check_402_reply(&rep, ctx->net, p_list, url, "invalid_signature") &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    passed += check_report("serve x402", "invalid signature 402", ok);
  }
  /* 11: underpayment (wrong accepted amount and wrong value) -> 402. */
  {
    HttpReply r1;
    HttpReply r2;
    char hdr2[4096];
    int s1 = 0;
    int s2 = 0;
    int ok;
    snprintf(url, sizeof url, "%s/v1/tools/check", ctx->srv_url);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    if (encode_payment_hdr(ctx->net, p_fmt, "0x1234abcd", "10000", "0xx402_11a", hdr, sizeof hdr)) {
      s1 = srv_req(ctx, "POST", "/v1/tools/check", "application/json", hdr, ok_check, sizeof ok_check - 1, &r1);
    }
    if (s1) {
      ctx->want_v++;
    }
    if (encode_payment_hdr(ctx->net, p_check, "0x1234abcd", "10000", "0xx402_11b", hdr2, sizeof hdr2)) {
      s2 = srv_req(ctx, "POST", "/v1/tools/check", "application/json", hdr2, ok_check, sizeof ok_check - 1, &r2);
    }
    if (s2) {
      ctx->want_v++;
    }
    ok = s1 && check_402_reply(&r1, ctx->net, p_check, url, "insufficient_funds") && s2 &&
         check_402_reply(&r2, ctx->net, p_check, url, "insufficient_funds") &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "underpayment 402", ok);
  }
  /* 12: replay attack (reuse settled nonces on direct + /mcp) -> 402 replay. */
  {
    static const char m12[] = "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\","
                              "\"params\":{\"name\":\"list-base\",\"arguments\":{}}}";
    HttpReply r1;
    HttpReply r2;
    char hdr2[4096];
    char url_m[256];
    int s1 = 0;
    int s2 = 0;
    int ok;
    snprintf(url, sizeof url, "%s/v1/tools/check", ctx->srv_url);
    snprintf(url_m, sizeof url_m, "%s/mcp", ctx->srv_url);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    if (encode_payment_hdr(ctx->net, p_check, "0x1234abcd", NULL, "0xx402_07", hdr, sizeof hdr)) {
      s1 = srv_req(ctx, "POST", "/v1/tools/check", "application/json", hdr, ok_check, sizeof ok_check - 1, &r1);
    }
    if (s1) {
      ctx->want_v++;
    }
    if (encode_payment_hdr(ctx->net, p_list, "0x1234abcd", NULL, "0xx402_09", hdr2, sizeof hdr2)) {
      s2 = srv_req(ctx, "POST", "/mcp", "application/json", hdr2, m12, sizeof m12 - 1, &r2);
    }
    if (s2) {
      ctx->want_v++;
    }
    ok = s1 && check_402_reply(&r1, ctx->net, p_check, url, "replay") && s2 &&
         check_402_reply(&r2, ctx->net, p_list, url_m, "replay") &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    passed += check_report("serve x402", "replay attack 402", ok);
  }
  /* 13: settlement failure (0xfailsettle...) -> 402, result withheld. */
  {
    HttpReply rep;
    int sent = 0;
    int ok;
    memset(&rep, 0, sizeof rep);
    snprintf(url, sizeof url, "%s/v1/tools/list-base", ctx->srv_url);
    if (encode_payment_hdr(ctx->net, p_list, "0xfailsettle1", NULL, "0xx402_13", hdr, sizeof hdr)) {
      sent = srv_req(ctx, "POST", "/v1/tools/list-base", "application/json", hdr, "{}", 2, &rep);
    }
    if (sent) {
      ctx->want_v++;
      ctx->want_s++;
    }
    ok = sent && check_402_reply(&rep, ctx->net, p_list, url, "settlement_failed") &&
         strstr(rep.body.data, "Score") == NULL &&
         check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&rep);
    passed += check_report("serve x402", "settlement failed 402 withheld", ok);
  }
  /* 14: facilitator down -> 502; --kit serve checks kit-only program + exits 0. */
  {
    unsigned closed_port = 0;
    int closed_fd = bind_loopback_ephemeral(0, &closed_port);
    char dead_url[64];
    StubProc down_srv;
    StubProc kit_srv;
    HttpReply r1;
    HttpReply r2;
    Buf kit_txt = {0};
    int code1 = -1;
    int code2 = -1;
    int ok = closed_fd >= 0;
    if (closed_fd >= 0) {
      close(closed_fd);
    }
    snprintf(dead_url, sizeof dead_url, "http://127.0.0.1:%u", closed_port);
    memset(&r1, 0, sizeof r1);
    memset(&r2, 0, sizeof r2);
    {
      char *av1[] = {"build/langc", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator", dead_url,
                     "--port", "0", "--network", "base-sepolia", NULL};
      ok = ok && encode_payment_hdr(ctx->net, p_list, "0x1234abcd", NULL, "0xx402_14a", hdr, sizeof hdr) &&
           start_serve(&down_srv, av1, NULL, NULL, 0);
      if (ok) {
        ok = http_request(&down_srv.url, "POST", "/v1/tools/list-base", "application/json", hdr, "{}", 2, &r1) &&
             r1.status == 502;
        kill(down_srv.pid, SIGTERM);
        ok = ok && wait_stub_exit(&down_srv, IO_TIMEOUT_MS, &code1) && code1 == 0;
        kill_stub(&down_srv);
      }
    }
    {
      char *av2[] = {"build/langc", "--kit", "serve", "--pay-to", (char *)TEST_PAY_TO, "--facilitator",
                     ctx->stub_url, "--port", "0", "--network", "base-sepolia", "--max-requests", "1", NULL};
      int paid_kit = 0;
      if (ok && encode_payment_hdr(ctx->net, p_check, "0x1234abcd", NULL, "0xx402_14b", hdr, sizeof hdr) &&
          start_serve(&kit_srv, av2, NULL, NULL, 0)) {
        int s2 = http_request(&kit_srv.url, "POST", "/v1/tools/check", "application/json", hdr, kit_check,
                              sizeof kit_check - 1, &r2);
        paid_kit = s2 && check_payment_response(&r2, ctx->net, "0xx402_14b");
        if (paid_kit) {
          ctx->want_v++;
          ctx->want_s++;
          ctx->want_n++;
        }
        ok = paid_kit && extract_mcp_result_text(r2.body.data, r2.body.len, 0, NULL, 0, &kit_txt) &&
             strstr(kit_txt.data, "\"typed\":1") != NULL &&
             wait_stub_exit(&kit_srv, IO_TIMEOUT_MS, &code2) && code2 == 0;
        kill_stub(&kit_srv);
      }
      if (!paid_kit) {
        ok = 0;
      }
    }
    ok = ok && check_stats(&ctx->stub.url, ctx->want_v, ctx->want_s, ctx->want_n);
    http_reply_free(&r1);
    http_reply_free(&r2);
    free(kit_txt.data);
    passed += check_report("serve x402", "facilitator down 502 and kit mode", ok);
  }
  printf("serve x402: %d passed\n", passed);
  return passed;
}

static int check_count_log_buf(const char *data, size_t len, unsigned long want_rows, unsigned long want_settled) {
  static const char *const banned[7] = {TEST_PAYER, TEST_PAY_TO, "0x1234", "0xbad",
                                        "0xfailsettle", "0xx402", "0xroute"};
  size_t pos = 0;
  unsigned long rows = 0;
  unsigned long settled = 0;
  int seen_free = 0;
  int seen_chal = 0;
  int seen_vfail = 0;
  int seen_sfail = 0;
  size_t b;
  if (len == 0 || data[len - 1] != '\n') {
    return 0;
  }
  for (b = 0; b < 7; b++) {
    if (strstr(data, banned[b]) != NULL) {
      return 0;
    }
  }
  while (pos < len) {
    const char *nl = memchr(data + pos, '\n', len - pos);
    size_t llen;
    const char *cols[7];
    size_t clens[7];
    size_t c = 0;
    size_t start = pos;
    size_t k;
    char want_seq[32];
    if (nl == NULL) {
      return 0;
    }
    llen = (size_t)(nl - (data + pos));
    for (k = 0; k <= llen; k++) {
      if (k == llen || data[pos + k] == '\t') {
        if (c >= 7) {
          return 0;
        }
        cols[c] = data + start;
        clens[c] = (size_t)((data + pos + k) - (data + start));
        if (clens[c] == 0) {
          return 0;
        }
        c++;
        start = pos + k + 1;
      }
    }
    if (c != 7) {
      return 0;
    }
    rows++;
    snprintf(want_seq, sizeof want_seq, "%lu", rows);
    if (clens[0] != strlen(want_seq) || memcmp(cols[0], want_seq, clens[0]) != 0) {
      return 0;
    }
    if (!((clens[1] == 3 && memcmp(cols[1], "GET", 3) == 0) ||
          (clens[1] == 4 && memcmp(cols[1], "POST", 4) == 0) ||
          (clens[1] == 1 && cols[1][0] == '-'))) {
      return 0;
    }
    if (clens[5] == 7 && memcmp(cols[5], "settled", 7) == 0) {
      int amt_ok = (clens[6] == 5 && memcmp(cols[6], "10000", 5) == 0) ||
                   (clens[6] == 5 && memcmp(cols[6], "50000", 5) == 0) ||
                   (clens[6] == 6 && memcmp(cols[6], "200000", 6) == 0);
      if (!amt_ok) {
        return 0;
      }
      settled++;
    }
    if (!(clens[5] == 7 && memcmp(cols[5], "settled", 7) == 0)) {
      int st_ok = (clens[5] == 4 && memcmp(cols[5], "free", 4) == 0) ||
                  (clens[5] == 9 && memcmp(cols[5], "challenge", 9) == 0) ||
                  (clens[5] == 11 && memcmp(cols[5], "verify_fail", 11) == 0) ||
                  (clens[5] == 11 && memcmp(cols[5], "settle_fail", 11) == 0) ||
                  (clens[5] == 12 && memcmp(cols[5], "upstream_err", 12) == 0);
      if (!st_ok || clens[6] != 1 || cols[6][0] != '0') {
        return 0;
      }
      if (clens[5] == 4) {
        seen_free = 1;
      }
      if (clens[5] == 9) {
        seen_chal = 1;
      }
      if (clens[5] == 11 && cols[5][0] == 'v') {
        seen_vfail = 1;
      }
      if (clens[5] == 11 && cols[5][0] == 's') {
        seen_sfail = 1;
      }
    }
    pos = (size_t)(nl - data) + 1;
  }
  return rows == want_rows && settled == want_settled && seen_free && seen_chal && seen_vfail && seen_sfail;
}

static int check_count_log_file(const char *path, unsigned long want_rows, unsigned long want_settled) {
  FILE *f = fopen(path, "rb");
  Buf b = {0};
  char chunk[4096];
  size_t n;
  int ok = f != NULL;
  while (ok && (n = fread(chunk, 1, sizeof chunk, f)) > 0) {
    ok = buf_add(&b, chunk, n);
  }
  if (f != NULL) {
    ok = ok && !ferror(f);
    fclose(f);
  }
  ok = ok && check_count_log_buf(b.data, b.len, want_rows, want_settled);
  free(b.data);
  return ok;
}

static int run_integration(const char *count_log_path) {
  IntCtx ctx;
  int startup = run_integration_startup();
  int routes = 0;
  int http = 0;
  int x402 = 0;
  int clog = 0;
  int srv_code = -1;
  int stub_code = -1;
  int srv_ok;
  int stub_ok;
  char *av[14];
  int ac = 0;
  memset(&ctx, 0, sizeof ctx);
  ctx.stub.out_fd = -1;
  ctx.srv.out_fd = -1;
  ctx.net = x402_network("base-sepolia");
  if (count_log_path != NULL) {
    (void)unlink(count_log_path);
  }
  if (ctx.net == NULL || !start_stub(&ctx.stub, NULL)) {
    fprintf(stderr, "FAIL: serve integration: start stub\n");
    printf("serve routes: 0 of %d\nserve http: 0 passed\nserve x402: 0 passed\nserve count log: 0 of %d\n",
           ROUTE_CHECKS, CLOG_CHECKS);
    return 1;
  }
  snprintf(ctx.stub_url, sizeof ctx.stub_url, "http://%s:%s", ctx.stub.url.host, ctx.stub.url.port);
  av[ac++] = "build/langc";
  av[ac++] = "serve";
  av[ac++] = "--pay-to";
  av[ac++] = (char *)TEST_PAY_TO;
  av[ac++] = "--facilitator";
  av[ac++] = ctx.stub_url;
  av[ac++] = "--port";
  av[ac++] = "0";
  av[ac++] = "--network";
  av[ac++] = "base-sepolia";
  if (count_log_path != NULL) {
    av[ac++] = "--count-log";
    av[ac++] = (char *)count_log_path;
  }
  av[ac] = NULL;
  if (!start_serve(&ctx.srv, av, NULL, ctx.srv_url, sizeof ctx.srv_url)) {
    kill_stub(&ctx.stub);
    fprintf(stderr, "FAIL: serve integration: start langc serve\n");
    printf("serve routes: 0 of %d\nserve http: 0 passed\nserve x402: 0 passed\nserve count log: 0 of %d\n",
           ROUTE_CHECKS, CLOG_CHECKS);
    return 1;
  }
  routes = run_integration_routes(&ctx);
  http = run_integration_http(&ctx);
  x402 = run_integration_x402(&ctx);
  kill(ctx.srv.pid, SIGTERM);
  srv_ok = wait_stub_exit(&ctx.srv, IO_TIMEOUT_MS, &srv_code) && srv_code == 0;
  kill_stub(&ctx.srv);
  kill(ctx.stub.pid, SIGTERM);
  stub_ok = wait_stub_exit(&ctx.stub, IO_TIMEOUT_MS, &stub_code) && stub_code == 0;
  kill_stub(&ctx.stub);
  if (count_log_path != NULL) {
    clog = check_report("serve count log", "count log file",
                        srv_ok && stub_ok && check_count_log_file(count_log_path, ctx.log_rows, ctx.settled_rows));
  }
  if (count_log_path == NULL) {
    clog = check_report("serve count log", "count log memstream", srv_ok && stub_ok && unit_count_log());
  }
  printf("serve count log: %d of %d\n", clog, CLOG_CHECKS);
  return (startup == STARTUP_CHECKS && routes == ROUTE_CHECKS && http == HTTP_CHECKS && x402 == X402_CHECKS &&
          clog == CLOG_CHECKS)
             ? 0
             : 1;
}

/* ---- Public test-network harness (S19, Q-S19-1 to Q-S19-6 (a)) ---- */

enum {
  TN_REFUSED_NONE = 0,
  TN_REFUSED_VERIFY = 1,
  TN_REFUSED_SETTLE = 2
};

typedef struct {
  const char *pay_to;
  const char *facilitator;
  const char *payment;
} TnInputs;

typedef struct {
  TnInputs in;
  X402Url fac;
  const X402Network *net;
  const X402Price *price;
} TnConfig;

typedef struct {
  int passed;
  int clog_ok;
  int refused_at;
  int leak;
} TnResult;

typedef struct {
  FILE *f;
  Buf *cap;
  int leak;
} TnOut;

static int tn_is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int tn_has_leak_pattern(const char *s) {
  size_t i;
  size_t hex_run = 0;
  for (i = 0; s[i] != '\0'; i++) {
    if (s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
      return 1;
    }
    if (tn_is_hex(s[i])) {
      hex_run++;
      if (hex_run >= 16) {
        return 1;
      }
    } else {
      hex_run = 0;
    }
  }
  return 0;
}

static int tn_ascii_ieq(const char *a, const char *b) {
  size_t i;
  if (a == NULL || b == NULL) {
    return 0;
  }
  for (i = 0; a[i] != '\0' && b[i] != '\0'; i++) {
    char ca = a[i] >= 'A' && a[i] <= 'Z' ? (char)(a[i] - 'A' + 'a') : a[i];
    char cb = b[i] >= 'A' && b[i] <= 'Z' ? (char)(b[i] - 'A' + 'a') : b[i];
    if (ca != cb) {
      return 0;
    }
  }
  return a[i] == '\0' && b[i] == '\0';
}

static int tn_parse_u64(const char *s, uint64_t *out) {
  uint64_t v = 0;
  size_t i;
  if (s == NULL || s[0] == '\0' || (s[0] == '0' && s[1] != '\0')) {
    return 0;
  }
  for (i = 0; s[i] != '\0'; i++) {
    uint64_t d;
    if (s[i] < '0' || s[i] > '9') {
      return 0;
    }
    d = (uint64_t)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10) {
      return 0;
    }
    v = v * 10 + d;
  }
  *out = v;
  return 1;
}

static int tn_hex_bytes_exact(const char *s, size_t bytes) {
  size_t i;
  size_t need = 2 + bytes * 2;
  if (s == NULL || strlen(s) != need || s[0] != '0' || s[1] != 'x') {
    return 0;
  }
  for (i = 2; i < need; i++) {
    if (!tn_is_hex(s[i])) {
      return 0;
    }
  }
  return 1;
}

static int tn_hex_bytes_min(const char *s, size_t min_bytes) {
  size_t len;
  size_t i;
  if (s == NULL || s[0] != '0' || s[1] != 'x') {
    return 0;
  }
  len = strlen(s);
  if (len < 2 + min_bytes * 2 || (len % 2) != 0) {
    return 0;
  }
  for (i = 2; i < len; i++) {
    if (!tn_is_hex(s[i])) {
      return 0;
    }
  }
  return 1;
}

static const char *tn_json_str(const JsonValue *obj, const char *key) {
  const JsonValue *v = json_member(obj, key);
  if (v == NULL || v->kind != JSON_STRING || strlen(v->text) != v->len) {
    return NULL;
  }
  return v->text;
}

static void tn_say(TnOut *o, const char *fmt, ...) {
  char buf[512];
  const char *line = buf;
  size_t len;
  va_list ap;
  int n;
  if (o == NULL) {
    return;
  }
  va_start(ap, fmt);
  n = vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= sizeof buf) {
    buf[sizeof buf - 1] = '\0';
    line = "FAIL: serve testnet: redaction";
    o->leak = 1;
  } else if (tn_has_leak_pattern(buf)) {
    line = "FAIL: serve testnet: redaction";
    o->leak = 1;
  }
  len = strlen(line);
  if (o->f != NULL) {
    fwrite(line, 1, len, o->f);
    fputc('\n', o->f);
  }
  if (o->cap != NULL) {
    (void)buf_add(o->cap, line, len);
    (void)buf_add(o->cap, "\n", 1);
  }
}

static int tn_reason_safe(const char *s) {
  size_t i;
  size_t len;
  if (s == NULL || s[0] == '\0') {
    return 0;
  }
  len = strlen(s);
  if (len > 63) {
    return 0;
  }
  for (i = 0; i < len; i++) {
    char c = s[i];
    int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' ||
             c == ':' || c == '-' || c == ' ';
    if (!ok) {
      return 0;
    }
  }
  return !tn_has_leak_pattern(s);
}

static const char *tn_guard_text(int guard) {
  static const char *const texts[20] = {
    "RAMPART_PAY_TO is necessary",
    "RAMPART_PAY_TO is not an address",
    "RAMPART_FACILITATOR_URL is necessary",
    "RAMPART_FACILITATOR_URL must be an http:// base URL",
    "RAMPART_FACILITATOR_URL must have the host 127.0.0.1",
    "RAMPART_X402_PAYMENT is necessary",
    "RAMPART_X402_PAYMENT is not a PAYMENT-SIGNATURE value",
    "payment: accepted.scheme is not exact",
    "payment: accepted.network is not eip155:84532",
    "payment: accepted.asset is not the base-sepolia USDC contract",
    "payment: accepted.amount is not 10000",
    "payment: accepted.payTo is not RAMPART_PAY_TO",
    "payment: authorization.to is not RAMPART_PAY_TO",
    "payment: authorization.from is not an address",
    "payment: authorization.from is RAMPART_PAY_TO",
    "payment: authorization.value is not 10000",
    "payment: authorization.validAfter is in the future",
    "payment: authorization.validBefore is less than 60 s from now",
    "payment: authorization.nonce is not 32 bytes of hex",
    "payment: payload.signature is not 65 or more bytes of hex",
  };
  if (guard < 1 || guard > 20) {
    return "preflight guard failed";
  }
  return texts[guard - 1];
}

static int tn_preflight(const TnInputs *in, long long now, TnConfig *cfg) {
  static char dec[X402_HEADER_MAX + 1];
  size_t dec_len = 0;
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *accepted;
  const JsonValue *payload;
  const JsonValue *auth;
  const char *s;
  uint64_t u = 0;
  int fail = 0;
  memset(cfg, 0, sizeof *cfg);
  if (in == NULL) {
    return 1;
  }
  cfg->in = *in;
  cfg->net = x402_network(TN_NETWORK);
  cfg->price = x402_price("list-base");
  if (cfg->net == NULL || cfg->price == NULL) {
    return 1;
  }
  if (in->pay_to == NULL || in->pay_to[0] == '\0') {
    return 1;
  }
  if (!x402_address_ok(in->pay_to)) {
    return 2;
  }
  if (in->facilitator == NULL || in->facilitator[0] == '\0') {
    return 3;
  }
  if (!x402_url_parse(in->facilitator, &cfg->fac)) {
    return 4;
  }
  if (strcmp(cfg->fac.host, "127.0.0.1") != 0) {
    return 5;
  }
  if (in->payment == NULL || in->payment[0] == '\0') {
    return 6;
  }
  if (!x402_payment_decode(in->payment, strlen(in->payment), dec, sizeof dec, &dec_len)) {
    return 7;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (!json_parse(&arena, dec, dec_len, &root, &diag) || root.kind != JSON_OBJECT) {
    arena_release(&arena);
    return 7;
  }
  accepted = json_member(&root, "accepted");
  payload = json_member(&root, "payload");
  auth = (payload != NULL && payload->kind == JSON_OBJECT) ? json_member(payload, "authorization") : NULL;
  if (accepted == NULL || accepted->kind != JSON_OBJECT || payload == NULL || payload->kind != JSON_OBJECT ||
      auth == NULL || auth->kind != JSON_OBJECT) {
    arena_release(&arena);
    return 7;
  }
  s = tn_json_str(accepted, "scheme");
  if (s == NULL || strcmp(s, "exact") != 0) {
    fail = 8;
  }
  if (fail == 0) {
    s = tn_json_str(accepted, "network");
    if (s == NULL || strcmp(s, TN_CAIP2) != 0) {
      fail = 9;
    }
  }
  if (fail == 0) {
    s = tn_json_str(accepted, "asset");
    if (s == NULL || !tn_ascii_ieq(s, cfg->net->asset)) {
      fail = 10;
    }
  }
  if (fail == 0) {
    s = tn_json_str(accepted, "amount");
    if (s == NULL || strcmp(s, TN_PRICE) != 0 || !tn_parse_u64(s, &u) || u > TN_SPEND_CAP) {
      fail = 11;
    }
  }
  if (fail == 0) {
    s = tn_json_str(accepted, "payTo");
    if (s == NULL || !tn_ascii_ieq(s, in->pay_to)) {
      fail = 12;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "to");
    if (s == NULL || !tn_ascii_ieq(s, in->pay_to)) {
      fail = 13;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "from");
    if (s == NULL || !x402_address_ok(s)) {
      fail = 14;
    } else if (tn_ascii_ieq(s, in->pay_to)) {
      fail = 15;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "value");
    if (s == NULL || strcmp(s, TN_PRICE) != 0 || !tn_parse_u64(s, &u) || u != TN_SPEND_CAP) {
      fail = 16;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "validAfter");
    if (s == NULL || !tn_parse_u64(s, &u) || now < 0 || u > (uint64_t)now) {
      fail = 17;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "validBefore");
    if (s == NULL || !tn_parse_u64(s, &u) || now < 0 || u < (uint64_t)now + (uint64_t)TN_VALID_MARGIN_S) {
      fail = 18;
    }
  }
  if (fail == 0) {
    s = tn_json_str(auth, "nonce");
    if (!tn_hex_bytes_exact(s, 32)) {
      fail = 19;
    }
  }
  if (fail == 0) {
    s = tn_json_str(payload, "signature");
    if (!tn_hex_bytes_min(s, 65)) {
      fail = 20;
    }
  }
  arena_release(&arena);
  return fail;
}

static int tn_post(const X402Url *srv, const char *pay_sig, HttpReply *rep) {
  Buf req = {0};
  char head[512];
  int n;
  int ok;
  memset(rep, 0, sizeof *rep);
  n = snprintf(head, sizeof head,
               "POST %s HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nConnection: close\r\n",
               TN_TOOL_TARGET, srv->host, srv->port);
  ok = n > 0 && (size_t)n < sizeof head && buf_add(&req, head, (size_t)n);
  if (ok && pay_sig != NULL) {
    ok = buf_add(&req, "PAYMENT-SIGNATURE: ", 19) && buf_add(&req, pay_sig, strlen(pay_sig)) &&
         buf_add(&req, "\r\n", 2);
  }
  ok = ok && buf_add(&req, "Content-Length: 2\r\n\r\n{}", 23);
  ok = ok && http_raw_tcp_ms(srv, req.data, req.len, rep, TN_IO_TIMEOUT_MS);
  free(req.data);
  return ok;
}

static void tn_reply_error(const HttpReply *rep, char *dst, size_t cap) {
  Arena arena;
  Diag diag;
  JsonValue root;
  const char *err;
  if (cap == 0) {
    return;
  }
  dst[0] = '\0';
  if (rep->body.data == NULL || rep->body.len == 0) {
    return;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, rep->body.data, rep->body.len, &root, &diag) && root.kind == JSON_OBJECT) {
    err = tn_json_str(&root, "error");
    if (err != NULL && strlen(err) < cap) {
      strcpy(dst, err);
    }
  }
  arena_release(&arena);
}

static int tn_check_refusal(const HttpReply *rep) {
  Arena arena;
  Diag diag;
  JsonValue root;
  const char *err;
  int ok = 0;
  if (rep->status != 402 || !rep->has_required || rep->hdr_required.len == 0 || rep->has_response) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, rep->body.data, rep->body.len, &root, &diag) && root.kind == JSON_OBJECT) {
    err = tn_json_str(&root, "error");
    ok = json_member(&root, "content") == NULL && err != NULL && err[0] != '\0' &&
         strcmp(err, "payment required") != 0 && strcmp(err, "invalid PAYMENT-SIGNATURE header") != 0;
  }
  arena_release(&arena);
  return ok;
}

static int tn_check_tool_body(const HttpReply *rep) {
  Buf txt = {0};
  int ok = extract_mcp_result_text(rep->body.data, rep->body.len, 0, NULL, 0, &txt) && txt.data != NULL &&
           strstr(txt.data, "1\tScore\tstruct\t") != NULL;
  free(txt.data);
  return ok;
}

static int tn_check_payment_response(const HttpReply *rep, const X402Network *net) {
  static unsigned char dec[X402_REPLY_MAX];
  size_t dec_len = 0;
  Arena arena;
  Diag diag;
  JsonValue root;
  const JsonValue *suc;
  const JsonValue *payer;
  const char *tx;
  const char *net_s;
  int ok = 0;
  if (rep->status != 200 || !rep->has_response || rep->hdr_response.len == 0 || rep->has_required) {
    return 0;
  }
  if (!b64_decode(rep->hdr_response.data, rep->hdr_response.len, dec, sizeof dec, &dec_len)) {
    return 0;
  }
  arena_init(&arena, SERVE_ARENA_BYTES);
  diag_init(&diag);
  if (json_parse(&arena, (const char *)dec, dec_len, &root, &diag) && root.kind == JSON_OBJECT) {
    suc = json_member(&root, "success");
    tx = tn_json_str(&root, "transaction");
    net_s = tn_json_str(&root, "network");
    payer = json_member(&root, "payer");
    ok = suc != NULL && suc->kind == JSON_TRUE && tn_hex_bytes_exact(tx, 32) && net_s != NULL &&
         strcmp(net_s, net->caip2) == 0 &&
         (payer == NULL || x402_address_ok(tn_json_str(&root, "payer")));
  }
  arena_release(&arena);
  return ok;
}

static int tn_col_eq(const char *p, size_t n, const char *want) {
  size_t wlen = strlen(want);
  return n == wlen && memcmp(p, want, n) == 0;
}

static int tn_parse_u64_n(const char *s, size_t n, uint64_t *out) {
  char tmp[32];
  if (n == 0 || n >= sizeof tmp) {
    return 0;
  }
  memcpy(tmp, s, n);
  tmp[n] = '\0';
  return tn_parse_u64(tmp, out);
}

static int tn_buf_has_leak(const char *data, size_t len) {
  size_t i;
  size_t hex_run = 0;
  for (i = 0; i < len; i++) {
    if (data[i] == '0' && i + 1 < len && (data[i + 1] == 'x' || data[i + 1] == 'X')) {
      return 1;
    }
    if (tn_is_hex(data[i])) {
      hex_run++;
      if (hex_run >= 16) {
        return 1;
      }
    } else {
      hex_run = 0;
    }
  }
  return 0;
}

static int tn_check_count_log_buf(const char *data, size_t len, int *refused_at) {
  size_t pos = 0;
  unsigned long rows = 0;
  uint64_t sum = 0;
  int got_refused = TN_REFUSED_NONE;
  if (refused_at != NULL) {
    *refused_at = TN_REFUSED_NONE;
  }
  if (data == NULL || len == 0 || memchr(data, '\0', len) != NULL || tn_buf_has_leak(data, len)) {
    return 0;
  }
  while (pos < len) {
    const char *nl = memchr(data + pos, '\n', len - pos);
    size_t llen;
    const char *cols[7];
    size_t clens[7];
    size_t c = 0;
    size_t start = pos;
    size_t k;
    char want_seq[8];
    uint64_t amt = 0;
    if (nl == NULL) {
      return 0;
    }
    llen = (size_t)(nl - (data + pos));
    for (k = 0; k <= llen; k++) {
      if (k == llen || data[pos + k] == '\t') {
        if (c >= 7) {
          return 0;
        }
        cols[c] = data + start;
        clens[c] = (size_t)((data + pos + k) - (data + start));
        if (clens[c] == 0) {
          return 0;
        }
        c++;
        start = pos + k + 1;
      }
    }
    if (c != 7) {
      return 0;
    }
    rows++;
    if (rows > 4) {
      return 0;
    }
    snprintf(want_seq, sizeof want_seq, "%lu", rows);
    if (!tn_col_eq(cols[0], clens[0], want_seq) || !tn_col_eq(cols[1], clens[1], "POST") ||
        !tn_col_eq(cols[2], clens[2], TN_TOOL_TARGET) || !tn_col_eq(cols[3], clens[3], "list-base")) {
      return 0;
    }
    if (!tn_parse_u64_n(cols[6], clens[6], &amt) || amt > UINT64_MAX - sum) {
      return 0;
    }
    sum += amt;
    if (rows == 1) {
      if (!tn_col_eq(cols[4], clens[4], "402") || !tn_col_eq(cols[5], clens[5], "challenge") || amt != 0) {
        return 0;
      }
    } else if (rows == 2) {
      if (!tn_col_eq(cols[4], clens[4], "402") || !tn_col_eq(cols[5], clens[5], "verify_fail") || amt != 0) {
        return 0;
      }
    } else if (rows == 3) {
      if (!tn_col_eq(cols[4], clens[4], "200") || !tn_col_eq(cols[5], clens[5], "settled") || amt == 0) {
        return 0;
      }
    } else {
      if (!tn_col_eq(cols[4], clens[4], "402") || amt != 0) {
        return 0;
      }
      if (tn_col_eq(cols[5], clens[5], "verify_fail")) {
        got_refused = TN_REFUSED_VERIFY;
      } else if (tn_col_eq(cols[5], clens[5], "settle_fail")) {
        got_refused = TN_REFUSED_SETTLE;
      } else {
        return 0;
      }
    }
    pos = (size_t)(nl - data) + 1;
  }
  if (rows != 4 || got_refused == TN_REFUSED_NONE || sum != TN_SPEND_CAP) {
    return 0;
  }
  if (refused_at != NULL) {
    *refused_at = got_refused;
  }
  return 1;
}

static int tn_read_file_buf(const char *path, Buf *out) {
  FILE *f = fopen(path, "rb");
  char chunk[4096];
  size_t n;
  int ok = f != NULL;
  memset(out, 0, sizeof *out);
  while (ok && (n = fread(chunk, 1, sizeof chunk, f)) > 0) {
    ok = buf_add(out, chunk, n);
  }
  if (f != NULL) {
    ok = ok && !ferror(f);
    fclose(f);
  }
  return ok;
}

static int tn_check_count_log_file(const char *path, int *refused_at) {
  Buf b;
  int ok = tn_read_file_buf(path, &b) && tn_check_count_log_buf(b.data, b.len, refused_at);
  free(b.data);
  return ok;
}

static int tn_count_log_states(const char *path, char *dst, size_t cap, int *rows_out) {
  Buf b;
  size_t pos = 0;
  size_t out_len = 0;
  int rows = 0;
  int ok;
  if (rows_out != NULL) {
    *rows_out = 0;
  }
  if (cap == 0) {
    return 0;
  }
  dst[0] = '\0';
  ok = tn_read_file_buf(path, &b);
  while (ok && pos < b.len) {
    const char *nl = memchr(b.data + pos, '\n', b.len - pos);
    size_t llen;
    const char *cols[7];
    size_t clens[7];
    size_t c = 0;
    size_t start = pos;
    size_t k;
    const char *tok = "?";
    size_t tlen;
    if (nl == NULL) {
      ok = 0;
      break;
    }
    llen = (size_t)(nl - (b.data + pos));
    for (k = 0; k <= llen; k++) {
      if (k == llen || b.data[pos + k] == '\t') {
        if (c >= 7) {
          ok = 0;
          break;
        }
        cols[c] = b.data + start;
        clens[c] = (size_t)((b.data + pos + k) - (b.data + start));
        c++;
        start = pos + k + 1;
      }
    }
    if (!ok || c != 7) {
      ok = 0;
      break;
    }
    if (tn_col_eq(cols[5], clens[5], "free")) {
      tok = "free";
    } else if (tn_col_eq(cols[5], clens[5], "challenge")) {
      tok = "challenge";
    } else if (tn_col_eq(cols[5], clens[5], "verify_fail")) {
      tok = "verify_fail";
    } else if (tn_col_eq(cols[5], clens[5], "settle_fail")) {
      tok = "settle_fail";
    } else if (tn_col_eq(cols[5], clens[5], "settled")) {
      tok = "settled";
    } else if (tn_col_eq(cols[5], clens[5], "upstream_err")) {
      tok = "upstream_err";
    }
    tlen = strlen(tok);
    if ((rows > 0 ? 1 : 0) + tlen + 1 > cap - out_len) {
      ok = 0;
      break;
    }
    if (rows > 0) {
      dst[out_len++] = ',';
    }
    memcpy(dst + out_len, tok, tlen);
    out_len += tlen;
    dst[out_len] = '\0';
    rows++;
    pos = (size_t)(nl - b.data) + 1;
  }
  free(b.data);
  if (rows_out != NULL) {
    *rows_out = rows;
  }
  return ok && rows > 0;
}

static void tn_fail_check(TnOut *out, TnOut *err, int num, const char *name, const HttpReply *rep) {
  char reason[128];
  tn_say(out, "serve testnet check %d %s: FAIL", num, name);
  reason[0] = '\0';
  if (rep != NULL) {
    tn_reply_error(rep, reason, sizeof reason);
  }
  if (tn_reason_safe(reason)) {
    tn_say(err, "FAIL: serve testnet: %s reason=%s", name, reason);
  } else {
    tn_say(err, "FAIL: serve testnet: %s", name);
  }
}

static int tn_run(const TnConfig *cfg, const char *count_log, long long now, TnOut *out, TnOut *err, TnResult *res) {
  StubProc srv;
  char srv_url[128];
  char want_url[256];
  char *av[16];
  int ac = 0;
  int stopped = 0;
  int srv_code = -1;
  int srv_ok = 0;
  memset(res, 0, sizeof *res);
  memset(&srv, 0, sizeof srv);
  srv.out_fd = -1;
  (void)unlink(count_log);
  av[ac++] = "build/langc";
  av[ac++] = "serve";
  av[ac++] = "--pay-to";
  av[ac++] = (char *)cfg->in.pay_to;
  av[ac++] = "--facilitator";
  av[ac++] = (char *)cfg->in.facilitator;
  av[ac++] = "--port";
  av[ac++] = "0";
  av[ac++] = "--network";
  av[ac++] = TN_NETWORK;
  av[ac++] = "--count-log";
  av[ac++] = (char *)count_log;
  av[ac++] = "--max-requests";
  av[ac++] = "4";
  av[ac] = NULL;
  if (!start_serve(&srv, av, NULL, srv_url, sizeof srv_url)) {
    tn_say(err, "FAIL: serve testnet: start langc serve");
    tn_say(out, "serve testnet check 1 unpaid 402: not run");
    tn_say(out, "serve testnet check 2 verify refusal: not run");
    tn_say(out, "serve testnet check 3 paid call: not run");
    tn_say(out, "serve testnet check 4 replay refusal: not run");
    tn_say(out, "serve testnet count log: 0 of 1");
    tn_say(out, "serve testnet: 0 of %d", TESTNET_CHECKS);
    res->leak = out->leak || err->leak;
    return 0;
  }
  snprintf(want_url, sizeof want_url, "%s%s", srv_url, TN_TOOL_TARGET);
  /* C1: unpaid 402 */
  {
    HttpReply rep;
    uint64_t amt = 0;
    int sent = tn_post(&srv.url, NULL, &rep);
    int ok = sent && tn_parse_u64(cfg->price->amount, &amt) && amt <= TN_SPEND_CAP &&
             strcmp(cfg->price->amount, TN_PRICE) == 0 &&
             check_402_reply_to(&rep, cfg->net, cfg->price, want_url, NULL, cfg->in.pay_to);
    if (ok) {
      res->passed++;
      tn_say(out, "serve testnet check 1 unpaid 402: ok");
    } else {
      stopped = 1;
      tn_fail_check(out, err, 1, "unpaid 402", sent ? &rep : NULL);
    }
    http_reply_free(&rep);
  }
  /* C2: verify refusal */
  if (stopped) {
    tn_say(out, "serve testnet check 2 verify refusal: not run");
  } else {
    char reqs[1024];
    char pay_json[2048];
    char c2_hdr[4096];
    char seed[64];
    char c2_nonce[67];
    char vb_str[32];
    size_t rlen = 0;
    size_t hlen = 0;
    HttpReply rep;
    int built;
    int sent = 0;
    int ok = 0;
    memset(&rep, 0, sizeof rep);
    snprintf(seed, sizeof seed, "rampart-s19-c2-%lld-%ld", now, (long)getpid());
    hex_sha256_str(seed, c2_nonce);
    snprintf(vb_str, sizeof vb_str, "%lld", now + 600);
    built = x402_requirements_json(cfg->net, cfg->in.pay_to, cfg->price, reqs, sizeof reqs, &rlen) &&
            make_payment_for(pay_json, sizeof pay_json, reqs, TN_BOGUS_SIG, TN_BOGUS_PAYER, cfg->in.pay_to, TN_PRICE,
                             vb_str, c2_nonce) &&
            x402_header_encode(pay_json, strlen(pay_json), c2_hdr, sizeof c2_hdr, &hlen);
    if (built) {
      sent = tn_post(&srv.url, c2_hdr, &rep);
      ok = sent && tn_check_refusal(&rep);
    }
    if (ok) {
      res->passed++;
      tn_say(out, "serve testnet check 2 verify refusal: ok");
    } else {
      stopped = 1;
      tn_fail_check(out, err, 2, "verify refusal", sent ? &rep : NULL);
    }
    http_reply_free(&rep);
  }
  /* C3: paid call */
  if (stopped) {
    tn_say(out, "serve testnet check 3 paid call: not run");
  } else {
    HttpReply rep;
    int sent = tn_post(&srv.url, cfg->in.payment, &rep);
    int ok = sent && tn_check_payment_response(&rep, cfg->net) && tn_check_tool_body(&rep);
    if (ok) {
      res->passed++;
      tn_say(out, "serve testnet check 3 paid call: ok tx_format=ok amount=%s", TN_PRICE);
    } else {
      stopped = 1;
      tn_fail_check(out, err, 3, "paid call", sent ? &rep : NULL);
    }
    http_reply_free(&rep);
  }
  /* C4: replay refusal */
  if (stopped) {
    tn_say(out, "serve testnet check 4 replay refusal: not run");
  } else {
    HttpReply rep;
    int sent = tn_post(&srv.url, cfg->in.payment, &rep);
    int ok = sent && tn_check_refusal(&rep);
    if (!ok) {
      stopped = 1;
      tn_fail_check(out, err, 4, "replay refusal", sent ? &rep : NULL);
    }
    http_reply_free(&rep);
  }
  if (!stopped) {
    int refused_at = TN_REFUSED_NONE;
    int clog_ok;
    const char *at_s;
    srv_ok = wait_stub_exit(&srv, IO_TIMEOUT_MS, &srv_code) && srv_code == 0;
    kill_stub(&srv);
    clog_ok = tn_check_count_log_file(count_log, &refused_at);
    res->refused_at = refused_at;
    res->clog_ok = srv_ok && clog_ok;
    res->passed++;
    at_s = refused_at == TN_REFUSED_SETTLE ? "settle" : (refused_at == TN_REFUSED_VERIFY ? "verify" : "unknown");
    tn_say(out, "serve testnet check 4 replay refusal: ok refused_at=%s", at_s);
    if (!srv_ok) {
      tn_say(err, "FAIL: serve testnet: server did not exit 0");
    } else if (!clog_ok) {
      tn_say(err, "FAIL: serve testnet: count log");
    }
    tn_say(out, "serve testnet count log: %d of 1", res->clog_ok ? 1 : 0);
    tn_say(out, "serve testnet: %d of %d", res->passed, TESTNET_CHECKS);
  } else {
    char states[256];
    int st_rows = 0;
    kill(srv.pid, SIGTERM);
    (void)wait_stub_exit(&srv, TN_IO_TIMEOUT_MS, &srv_code);
    kill_stub(&srv);
    if (tn_count_log_states(count_log, states, sizeof states, &st_rows)) {
      tn_say(out, "serve testnet: count log states: %s", states);
    }
    res->clog_ok = 0;
    tn_say(out, "serve testnet count log: 0 of 1");
    tn_say(out, "serve testnet: %d of %d", res->passed, TESTNET_CHECKS);
  }
  res->leak = out->leak || err->leak;
  return res->passed == TESTNET_CHECKS && res->clog_ok && !res->leak;
}

static const char TN_GOOD_SIG[] =
    "0x1111111111111111111111111111111111111111111111111111111111111111"
    "2222222222222222222222222222222222222222222222222222222222222222"
    "1b";

static int tn_make_b64_payment(char *hdr, size_t hdr_cap, const char *scheme, const char *network, const char *asset,
                               const char *acc_amt, const char *acc_pay_to, const char *auth_from, const char *auth_to,
                               const char *auth_val, const char *valid_after, const char *valid_before,
                               const char *nonce, const char *sig) {
  char json[4096];
  int n;
  size_t hlen = 0;
  n = snprintf(json, sizeof json,
               "{\"x402Version\":2,\"accepted\":{\"scheme\":\"%s\",\"network\":\"%s\",\"amount\":\"%s\","
               "\"asset\":\"%s\",\"payTo\":\"%s\",\"maxTimeoutSeconds\":60,"
               "\"extra\":{\"name\":\"USDC\",\"version\":\"2\"}},"
               "\"payload\":{\"signature\":\"%s\",\"authorization\":{\"from\":\"%s\",\"to\":\"%s\","
               "\"value\":\"%s\",\"validAfter\":\"%s\",\"validBefore\":\"%s\",\"nonce\":\"%s\"}}}",
               scheme, network, acc_amt, asset, acc_pay_to, sig, auth_from, auth_to, auth_val, valid_after,
               valid_before, nonce);
  if (n <= 0 || (size_t)n >= sizeof json) {
    return 0;
  }
  return x402_header_encode(json, (size_t)n, hdr, hdr_cap, &hlen);
}

static int tn_make_402_reply(const X402Network *net, const char *pay_to, const X402Price *price, const char *url,
                             HttpReply *rep) {
  char body[4096];
  char hdr[8192];
  size_t blen = 0;
  size_t hlen = 0;
  memset(rep, 0, sizeof *rep);
  rep->status = 402;
  if (!x402_required_json(net, pay_to, price, url, NULL, body, sizeof body, &blen) ||
      !x402_header_encode(body, blen, hdr, sizeof hdr, &hlen) || !buf_add(&rep->body, body, blen) ||
      !store_hdr(&rep->hdr_required, &rep->has_required, hdr, hlen) ||
      !store_hdr(&rep->hdr_cache, &rep->has_cache, "no-store", 8)) {
    http_reply_free(rep);
    return 0;
  }
  return 1;
}

static int tn_make_receipt_reply(const char *receipt_json, HttpReply *rep) {
  char hdr[4096];
  size_t hlen = 0;
  memset(rep, 0, sizeof *rep);
  rep->status = 200;
  if (!x402_header_encode(receipt_json, strlen(receipt_json), hdr, sizeof hdr, &hlen) ||
      !store_hdr(&rep->hdr_response, &rep->has_response, hdr, hlen)) {
    http_reply_free(rep);
    return 0;
  }
  return 1;
}

static int tn_run_guards(long long now) {
  static const char other_addr[] = "0x3333333333333333333333333333333333333333";
  static const char fac_ok[] = "http://127.0.0.1:8080/facilitator";
  static const char want_url[] = "http://127.0.0.1:8080/v1/tools/list-base";
  static const char tx64[] = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  static const char tx65[] = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  static const char tx63[] = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  static const char log_good[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
  static const char log_settle_fail[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tsettle_fail\t0\n";
  static const char log_3rows[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n";
  static const char log_over[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t50000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
  static const char log_r4_settled_402[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tsettled\t0\n";
  static const char log_r4_settled_200[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n";
  static const char log_leak[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
      "3\tPOST\t/v1/tools/list-base\t0x1111111111111111111111111111111111111111\t200\tsettled\t10000\n"
      "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
  const X402Network *net_sep = x402_network(TN_NETWORK);
  const X402Network *net_main = x402_network("base");
  const X402Price *p_list = x402_price("list-base");
  const X402Price *p_check = x402_price("check");
  char good_hdr[4096];
  char bad_hdr[4096];
  char nonce[67];
  char vb_ok[32];
  char va_fut[32];
  char vb_short[32];
  TnConfig cfg;
  TnInputs in;
  int passed = 0;
  if (net_sep == NULL || net_main == NULL || p_list == NULL || p_check == NULL) {
    return 0;
  }
  hex_sha256_str("rampart-s19-guard-nonce", nonce);
  snprintf(vb_ok, sizeof vb_ok, "%lld", now + 600);
  snprintf(va_fut, sizeof va_fut, "%lld", now + 10);
  snprintf(vb_short, sizeof vb_short, "%lld", now + TN_VALID_MARGIN_S - 1);
  if (!tn_make_b64_payment(good_hdr, sizeof good_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                           TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG)) {
    return 0;
  }
  /* 1: baseline good inputs pass */
  in.pay_to = TEST_PAY_TO;
  in.facilitator = fac_ok;
  in.payment = good_hdr;
  passed += check_report("serve testnet guards", "baseline", tn_preflight(&in, now, &cfg) == 0);
  /* 2..21: preflight guards P1 to P20 */
  {
    TnInputs t = in;
    t.pay_to = NULL;
    passed += check_report("serve testnet guards", "P1 pay_to absent", tn_preflight(&t, now, &cfg) == 1);
  }
  {
    TnInputs t = in;
    t.pay_to = "not-an-address";
    passed += check_report("serve testnet guards", "P2 pay_to bad", tn_preflight(&t, now, &cfg) == 2);
  }
  {
    TnInputs t = in;
    t.facilitator = NULL;
    passed += check_report("serve testnet guards", "P3 facilitator absent", tn_preflight(&t, now, &cfg) == 3);
  }
  {
    TnInputs t = in;
    t.facilitator = "https://127.0.0.1:8080/facilitator";
    passed += check_report("serve testnet guards", "P4 facilitator scheme", tn_preflight(&t, now, &cfg) == 4);
  }
  {
    TnInputs t = in;
    t.facilitator = "http://example.com/facilitator";
    passed += check_report("serve testnet guards", "P5 facilitator host", tn_preflight(&t, now, &cfg) == 5);
  }
  {
    TnInputs t = in;
    t.payment = NULL;
    passed += check_report("serve testnet guards", "P6 payment absent", tn_preflight(&t, now, &cfg) == 6);
  }
  {
    TnInputs t = in;
    char no_auth_hdr[512];
    size_t hlen = 0;
    int ok;
    t.payment = "not-base64!";
    ok = tn_preflight(&t, now, &cfg) == 7;
    if (ok && x402_header_encode("{\"x402Version\":2,\"accepted\":{},\"payload\":{}}", 44, no_auth_hdr,
                                 sizeof no_auth_hdr, &hlen)) {
      t.payment = no_auth_hdr;
      ok = tn_preflight(&t, now, &cfg) == 7;
    } else {
      ok = 0;
    }
    passed += check_report("serve testnet guards", "P7 payment decode", ok);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "upto", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P8 scheme", ok && tn_preflight(&t, now, &cfg) == 8);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", net_main->caip2, net_sep->asset, TN_PRICE,
                                 TEST_PAY_TO, TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P9 network", ok && tn_preflight(&t, now, &cfg) == 9);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_main->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P10 asset", ok && tn_preflight(&t, now, &cfg) == 10);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, "50000", TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P11 accepted amount", ok && tn_preflight(&t, now, &cfg) == 11);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, other_addr,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P12 accepted payTo", ok && tn_preflight(&t, now, &cfg) == 12);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, other_addr, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P13 auth to", ok && tn_preflight(&t, now, &cfg) == 13);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 "0x1234", TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P14 auth from", ok && tn_preflight(&t, now, &cfg) == 14);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAY_TO, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P15 auth from eq payTo", ok && tn_preflight(&t, now, &cfg) == 15);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, "10001", "0", vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P16 auth value", ok && tn_preflight(&t, now, &cfg) == 16);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, va_fut, vb_ok, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P17 validAfter", ok && tn_preflight(&t, now, &cfg) == 17);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_short, nonce, TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P18 validBefore", ok && tn_preflight(&t, now, &cfg) == 18);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, "0x1234", TN_GOOD_SIG);
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P19 nonce", ok && tn_preflight(&t, now, &cfg) == 19);
  }
  {
    TnInputs t = in;
    int ok = tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net_sep->asset, TN_PRICE, TEST_PAY_TO,
                                 TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_ok, nonce, "0x1234");
    t.payment = bad_hdr;
    passed += check_report("serve testnet guards", "P20 signature", ok && tn_preflight(&t, now, &cfg) == 20);
  }
  /* 22..27: 6 reply cases */
  {
    HttpReply rep_ok;
    HttpReply rep_bad;
    int ok;
    memset(&rep_ok, 0, sizeof rep_ok);
    memset(&rep_bad, 0, sizeof rep_bad);
    ok = tn_make_402_reply(net_sep, TEST_PAY_TO, p_list, want_url, &rep_ok) &&
         check_402_reply_to(&rep_ok, net_sep, p_list, want_url, NULL, TEST_PAY_TO) &&
         tn_make_402_reply(net_main, TEST_PAY_TO, p_list, want_url, &rep_bad) &&
         !check_402_reply_to(&rep_bad, net_sep, p_list, want_url, NULL, TEST_PAY_TO);
    http_reply_free(&rep_ok);
    http_reply_free(&rep_bad);
    passed += check_report("serve testnet guards", "402 wrong network", ok);
  }
  {
    HttpReply rep_bad;
    int ok;
    memset(&rep_bad, 0, sizeof rep_bad);
    ok = tn_make_402_reply(net_sep, TEST_PAY_TO, p_check, want_url, &rep_bad) &&
         !check_402_reply_to(&rep_bad, net_sep, p_list, want_url, NULL, TEST_PAY_TO);
    http_reply_free(&rep_bad);
    passed += check_report("serve testnet guards", "402 wrong amount", ok);
  }
  {
    HttpReply rep_bad;
    int ok;
    memset(&rep_bad, 0, sizeof rep_bad);
    ok = tn_make_402_reply(net_sep, other_addr, p_list, want_url, &rep_bad) &&
         !check_402_reply_to(&rep_bad, net_sep, p_list, want_url, NULL, TEST_PAY_TO);
    http_reply_free(&rep_bad);
    passed += check_report("serve testnet guards", "402 wrong payTo", ok);
  }
  {
    char j_ok[512];
    char j_bad[512];
    HttpReply r_ok;
    HttpReply r_bad;
    int ok;
    memset(&r_ok, 0, sizeof r_ok);
    memset(&r_bad, 0, sizeof r_bad);
    snprintf(j_ok, sizeof j_ok, "{\"success\":true,\"transaction\":\"%s\",\"network\":\"%s\",\"payer\":\"%s\"}", tx64,
             TN_CAIP2, TEST_PAYER);
    snprintf(j_bad, sizeof j_bad, "{\"success\":false,\"transaction\":\"%s\",\"network\":\"%s\",\"payer\":\"%s\"}",
             tx64, TN_CAIP2, TEST_PAYER);
    ok = tn_make_receipt_reply(j_ok, &r_ok) && tn_check_payment_response(&r_ok, net_sep) &&
         tn_make_receipt_reply(j_bad, &r_bad) && !tn_check_payment_response(&r_bad, net_sep);
    http_reply_free(&r_ok);
    http_reply_free(&r_bad);
    passed += check_report("serve testnet guards", "receipt success false", ok);
  }
  {
    char j_bad[512];
    HttpReply r_bad;
    int ok;
    memset(&r_bad, 0, sizeof r_bad);
    snprintf(j_bad, sizeof j_bad, "{\"success\":true,\"transaction\":\"%s\",\"network\":\"%s\",\"payer\":\"%s\"}", tx64,
             net_main->caip2, TEST_PAYER);
    ok = tn_make_receipt_reply(j_bad, &r_bad) && !tn_check_payment_response(&r_bad, net_sep);
    http_reply_free(&r_bad);
    passed += check_report("serve testnet guards", "receipt wrong network", ok);
  }
  {
    char j65[512];
    char j63[512];
    HttpReply r65;
    HttpReply r63;
    int ok;
    memset(&r65, 0, sizeof r65);
    memset(&r63, 0, sizeof r63);
    snprintf(j65, sizeof j65, "{\"success\":true,\"transaction\":\"%s\",\"network\":\"%s\",\"payer\":\"%s\"}", tx65,
             TN_CAIP2, TEST_PAYER);
    snprintf(j63, sizeof j63, "{\"success\":true,\"transaction\":\"%s\",\"network\":\"%s\",\"payer\":\"%s\"}", tx63,
             TN_CAIP2, TEST_PAYER);
    ok = tn_make_receipt_reply(j65, &r65) && !tn_check_payment_response(&r65, net_sep) &&
         tn_make_receipt_reply(j63, &r63) && !tn_check_payment_response(&r63, net_sep);
    http_reply_free(&r65);
    http_reply_free(&r63);
    passed += check_report("serve testnet guards", "receipt tx length", ok);
  }
  /* 28..33: 6 count log cases */
  {
    int ra = TN_REFUSED_NONE;
    passed += check_report("serve testnet guards", "log 3 rows",
                           !tn_check_count_log_buf(log_3rows, sizeof log_3rows - 1, &ra));
  }
  {
    int ra = TN_REFUSED_NONE;
    passed += check_report("serve testnet guards", "log amount 50000",
                           !tn_check_count_log_buf(log_over, sizeof log_over - 1, &ra));
  }
  {
    int ra = TN_REFUSED_NONE;
    int ok = !tn_check_count_log_buf(log_r4_settled_402, sizeof log_r4_settled_402 - 1, &ra) &&
             !tn_check_count_log_buf(log_r4_settled_200, sizeof log_r4_settled_200 - 1, &ra);
    passed += check_report("serve testnet guards", "log row 4 settled", ok);
  }
  {
    int ra = TN_REFUSED_NONE;
    passed += check_report("serve testnet guards", "log hex leak",
                           !tn_check_count_log_buf(log_leak, sizeof log_leak - 1, &ra));
  }
  {
    int ra = TN_REFUSED_NONE;
    int ok = tn_check_count_log_buf(log_settle_fail, sizeof log_settle_fail - 1, &ra) && ra == TN_REFUSED_SETTLE;
    passed += check_report("serve testnet guards", "log row 4 settle_fail", ok);
  }
  {
    int ra = TN_REFUSED_NONE;
    int ok = tn_check_count_log_buf(log_good, sizeof log_good - 1, &ra) && ra == TN_REFUSED_VERIFY;
    passed += check_report("serve testnet guards", "log good", ok);
  }
  /* 34..35: 2 output cases */
  {
    Buf cap1 = {0};
    Buf cap2 = {0};
    TnOut o1;
    TnOut o2;
    int ok;
    memset(&o1, 0, sizeof o1);
    memset(&o2, 0, sizeof o2);
    o1.cap = &cap1;
    o2.cap = &cap2;
    tn_say(&o1, "addr %s", TEST_PAY_TO);
    tn_say(&o2, "hex 0123456789abcdef");
    ok = o1.leak == 1 && cap1.data != NULL && strcmp(cap1.data, "FAIL: serve testnet: redaction\n") == 0 &&
         o2.leak == 1 && cap2.data != NULL && strcmp(cap2.data, "FAIL: serve testnet: redaction\n") == 0;
    free(cap1.data);
    free(cap2.data);
    passed += check_report("serve testnet guards", "tn_say redaction", ok);
  }
  {
    int ok = tn_reason_safe("invalid_exact_evm_payload_signature") == 1 &&
             tn_reason_safe("0123456789abcdef0123456789abcdef01234567") == 0;
    passed += check_report("serve testnet guards", "tn_reason_safe", ok);
  }
  return passed;
}

static int tn_check_stop_log_file(const char *path) {
  static const char want[] =
      "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
      "2\tPOST\t/v1/tools/list-base\tlist-base\t502\tupstream_err\t0\n";
  Buf b;
  int ok = tn_read_file_buf(path, &b) && b.len == sizeof want - 1 && memcmp(b.data, want, b.len) == 0 &&
           !tn_buf_has_leak(b.data, b.len);
  free(b.data);
  return ok;
}

static int tn_buf_clean(const Buf *b, const char *pay_hdr, const char *stub_tx, const char *fac_url) {
  const char *s = (b != NULL && b->data != NULL) ? b->data : "";
  if (strstr(s, "0x") != NULL || strstr(s, "0X") != NULL) {
    return 0;
  }
  if (strstr(s, TEST_PAY_TO) != NULL || strstr(s, TEST_PAYER) != NULL) {
    return 0;
  }
  if (pay_hdr != NULL && pay_hdr[0] != '\0' && strstr(s, pay_hdr) != NULL) {
    return 0;
  }
  if (stub_tx != NULL && stub_tx[0] != '\0' && strstr(s, stub_tx) != NULL) {
    return 0;
  }
  if (fac_url != NULL && fac_url[0] != '\0' && strstr(s, fac_url) != NULL) {
    return 0;
  }
  return 1;
}

static int run_testnet(const char *count_log) {
  TnInputs in;
  TnConfig cfg;
  TnOut out;
  TnOut err;
  TnResult res;
  int guard;
  long long now = (long long)time(NULL);
  memset(&out, 0, sizeof out);
  memset(&err, 0, sizeof err);
  out.f = stdout;
  err.f = stderr;
  in.pay_to = getenv("RAMPART_PAY_TO");
  in.facilitator = getenv("RAMPART_FACILITATOR_URL");
  in.payment = getenv("RAMPART_X402_PAYMENT");
  guard = tn_preflight(&in, now, &cfg);
  if (guard != 0) {
    tn_say(&err, "FAIL: serve testnet: %s", tn_guard_text(guard));
    tn_say(&out, "serve testnet: 0 of %d", TESTNET_CHECKS);
    return 1;
  }
  return tn_run(&cfg, count_log, now, &out, &err, &res) ? 0 : 1;
}

static int run_testnet_selftest(const char *count_log) {
  static const char want_live[] =
      "serve testnet check 1 unpaid 402: ok\n"
      "serve testnet check 2 verify refusal: ok\n"
      "serve testnet check 3 paid call: ok tx_format=ok amount=10000\n"
      "serve testnet check 4 replay refusal: ok refused_at=verify\n"
      "serve testnet count log: 1 of 1\n"
      "serve testnet: 4 of 4\n";
  const X402Network *net = x402_network(TN_NETWORK);
  const X402Price *price = x402_price("list-base");
  StubProc stub;
  char stub_url[128];
  char dead_url[128];
  char reqs[1024];
  char pay_json[2048];
  char pay_hdr[4096];
  char st_nonce[67];
  char stub_tx[67];
  char vb_str[32];
  size_t rlen = 0;
  size_t hlen = 0;
  long long now = (long long)time(NULL);
  Buf cap_out1 = {0};
  Buf cap_err1 = {0};
  Buf cap_out2 = {0};
  Buf cap_err2 = {0};
  TnOut out1;
  TnOut err1;
  TnOut out2;
  TnOut err2;
  TnResult res1;
  TnResult res2;
  int self_n = 0;
  int stats_ok = 0;
  int clog_ok = 0;
  int stop_ok = 0;
  int guards = 0;
  int redact_ok = 0;
  memset(&stub, 0, sizeof stub);
  stub.out_fd = -1;
  memset(&out1, 0, sizeof out1);
  memset(&err1, 0, sizeof err1);
  memset(&out2, 0, sizeof out2);
  memset(&err2, 0, sizeof err2);
  memset(&res1, 0, sizeof res1);
  memset(&res2, 0, sizeof res2);
  out1.cap = &cap_out1;
  err1.cap = &cap_err1;
  out2.cap = &cap_out2;
  err2.cap = &cap_err2;
  stub_url[0] = '\0';
  dead_url[0] = '\0';
  pay_hdr[0] = '\0';
  stub_tx[0] = '\0';
  hex_sha256_str("rampart-s19-selftest-nonce-1", st_nonce);
  hex_sha256_str(st_nonce, stub_tx);
  snprintf(vb_str, sizeof vb_str, "%lld", now + 600);
  if (net != NULL && price != NULL &&
      x402_requirements_json(net, TEST_PAY_TO, price, reqs, sizeof reqs, &rlen) &&
      make_payment_for(pay_json, sizeof pay_json, reqs, TN_GOOD_SIG, TEST_PAYER, TEST_PAY_TO, TN_PRICE, vb_str,
                       st_nonce) &&
      x402_header_encode(pay_json, strlen(pay_json), pay_hdr, sizeof pay_hdr, &hlen) && start_stub(&stub, NULL)) {
    TnInputs in1;
    TnConfig cfg1;
    int pre;
    int run_ok = 0;
    int stub_code = -1;
    int stub_exit_ok;
    snprintf(stub_url, sizeof stub_url, "http://%s:%s", stub.url.host, stub.url.port);
    in1.pay_to = TEST_PAY_TO;
    in1.facilitator = stub_url;
    in1.payment = pay_hdr;
    pre = tn_preflight(&in1, now, &cfg1);
    if (pre == 0) {
      run_ok = tn_run(&cfg1, count_log, now, &out1, &err1, &res1);
      if (run_ok && cap_out1.data != NULL && strcmp(cap_out1.data, want_live) == 0 && cap_err1.len == 0 &&
          !res1.leak) {
        self_n = TESTNET_CHECKS;
      } else {
        self_n = res1.passed < TESTNET_CHECKS ? res1.passed : TESTNET_CHECKS - 1;
      }
      clog_ok = res1.clog_ok;
    }
    stats_ok = check_stats(&stub.url, 3, 1, 1);
    kill(stub.pid, SIGTERM);
    stub_exit_ok = wait_stub_exit(&stub, IO_TIMEOUT_MS, &stub_code) && stub_code == 0;
    kill_stub(&stub);
    stats_ok = stats_ok && stub_exit_ok;
  }
  /* Stop rule: facilitator on a closed loopback port stops after C2. */
  if (pay_hdr[0] != '\0') {
    unsigned closed_port = 0;
    int closed_fd = bind_loopback_ephemeral(0, &closed_port);
    size_t slen = strlen(count_log) + 6;
    char *stop_log = malloc(slen);
    if (closed_fd >= 0) {
      close(closed_fd);
    }
    if (closed_fd >= 0 && stop_log != NULL) {
      TnInputs in2;
      TnConfig cfg2;
      int run2;
      snprintf(stop_log, slen, "%s.stop", count_log);
      snprintf(dead_url, sizeof dead_url, "http://127.0.0.1:%u", closed_port);
      in2.pay_to = TEST_PAY_TO;
      in2.facilitator = dead_url;
      in2.payment = pay_hdr;
      if (tn_preflight(&in2, now, &cfg2) == 0) {
        run2 = tn_run(&cfg2, stop_log, now, &out2, &err2, &res2);
        stop_ok = !run2 && res2.passed == 1 && !res2.clog_ok && !res2.leak && cap_out2.data != NULL &&
                  strstr(cap_out2.data, "serve testnet check 1 unpaid 402: ok\n") != NULL &&
                  strstr(cap_out2.data, "serve testnet check 2 verify refusal: FAIL\n") != NULL &&
                  strstr(cap_out2.data, "serve testnet check 3 paid call: not run\n") != NULL &&
                  strstr(cap_out2.data, "serve testnet check 4 replay refusal: not run\n") != NULL &&
                  strstr(cap_out2.data, "serve testnet: count log states: challenge,upstream_err\n") != NULL &&
                  tn_check_stop_log_file(stop_log);
      }
      (void)unlink(stop_log);
    }
    free(stop_log);
  }
  guards = tn_run_guards(now);
  redact_ok = !res1.leak && !res2.leak && tn_buf_clean(&cap_out1, pay_hdr, stub_tx, stub_url) &&
              tn_buf_clean(&cap_err1, pay_hdr, stub_tx, stub_url) &&
              tn_buf_clean(&cap_out2, pay_hdr, stub_tx, dead_url) &&
              tn_buf_clean(&cap_err2, pay_hdr, stub_tx, dead_url);
  free(cap_out1.data);
  free(cap_err1.data);
  free(cap_out2.data);
  free(cap_err2.data);
  printf("serve testnet selftest: %d of %d\n", self_n, TESTNET_CHECKS);
  printf("serve testnet stub stats: %d of 1\n", stats_ok ? 1 : 0);
  printf("serve testnet count log: %d of 1\n", clog_ok ? 1 : 0);
  printf("serve testnet stop rule: %d of 1\n", stop_ok ? 1 : 0);
  printf("serve testnet guards: %d of %d\n", guards, TN_GUARD_CHECKS);
  printf("serve testnet redaction: %d of 1\n", redact_ok ? 1 : 0);
  return (self_n == TESTNET_CHECKS && stats_ok && clog_ok && stop_ok && guards == TN_GUARD_CHECKS && redact_ok) ? 0 : 1;
}

static int run_negative(const char *kind) {
  const X402Network *net = x402_network("base-sepolia");
  const X402Price *p_check = x402_price("check");
  if (strcmp(kind, "bad-402") == 0) {
    ServeConfig cfg;
    HttpReply rep;
    memset(&rep, 0, sizeof rep);
    init_unit_cfg(&cfg);
    if (!sp_post_json(&cfg, "/v1/tools/check", NULL, "{\"source\":\"def x : Unit := unit\\n\"}", &rep) ||
        !check_402_reply(&rep, net, p_check, "http://127.0.0.1:8080/v1/tools/check", NULL)) {
      http_reply_free(&rep);
      fprintf(stderr, "FAIL: serve negative bad-402: baseline unexpectedly failed\n");
      return 2;
    }
    rep.hdr_required.data[0] = rep.hdr_required.data[0] == 'A' ? 'B' : 'A';
    if (!check_402_reply(&rep, net, p_check, "http://127.0.0.1:8080/v1/tools/check", NULL)) {
      http_reply_free(&rep);
      fprintf(stderr, "FAIL: serve negative bad-402: PAYMENT-REQUIRED mismatch detected\n");
      return 1;
    }
    http_reply_free(&rep);
    fprintf(stderr, "FAIL: serve negative bad-402: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "bad-replay") == 0) {
    static const char url[] = "http://127.0.0.1:8080/v1/tools/check";
    char body[4096];
    char hdr[8192];
    size_t blen = 0;
    size_t hlen = 0;
    HttpReply good_rep;
    HttpReply wrong_reason;
    HttpReply settled_rep;
    int caught_wrong = 0;
    int caught_200 = 0;
    memset(&good_rep, 0, sizeof good_rep);
    memset(&wrong_reason, 0, sizeof wrong_reason);
    memset(&settled_rep, 0, sizeof settled_rep);
    good_rep.status = 402;
    if (!x402_required_json(net, TEST_PAY_TO, p_check, url, "replay", body, sizeof body, &blen) ||
        !x402_header_encode(body, blen, hdr, sizeof hdr, &hlen) || !buf_add(&good_rep.body, body, blen) ||
        !store_hdr(&good_rep.hdr_required, &good_rep.has_required, hdr, hlen) ||
        !store_hdr(&good_rep.hdr_cache, &good_rep.has_cache, "no-store", 8) ||
        !check_402_reply(&good_rep, net, p_check, url, "replay")) {
      http_reply_free(&good_rep);
      fprintf(stderr, "FAIL: serve negative bad-replay: baseline unexpectedly failed\n");
      return 2;
    }
    http_reply_free(&good_rep);
    wrong_reason.status = 402;
    if (!x402_required_json(net, TEST_PAY_TO, p_check, url, NULL, body, sizeof body, &blen) ||
        !x402_header_encode(body, blen, hdr, sizeof hdr, &hlen) || !buf_add(&wrong_reason.body, body, blen) ||
        !store_hdr(&wrong_reason.hdr_required, &wrong_reason.has_required, hdr, hlen) ||
        !store_hdr(&wrong_reason.hdr_cache, &wrong_reason.has_cache, "no-store", 8)) {
      http_reply_free(&wrong_reason);
      fprintf(stderr, "FAIL: serve negative bad-replay: setup failed\n");
      return 2;
    }
    caught_wrong = !check_402_reply(&wrong_reason, net, p_check, url, "replay");
    http_reply_free(&wrong_reason);
    {
      static const char settle_json[] = "{\"success\":true,\"transaction\":\"0x00\",\"network\":\"eip155:84532\","
                                        "\"payer\":\"0x2222222222222222222222222222222222222222\"}";
      settled_rep.status = 200;
      (void)x402_header_encode(settle_json, sizeof settle_json - 1, hdr, sizeof hdr, &hlen);
      (void)store_hdr(&settled_rep.hdr_response, &settled_rep.has_response, hdr, hlen);
      (void)buf_add(&settled_rep.body, "{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"isError\":false}", 57);
      caught_200 = !check_402_reply(&settled_rep, net, p_check, url, "replay");
      http_reply_free(&settled_rep);
    }
    if (caught_wrong && caught_200) {
      fprintf(stderr, "FAIL: serve negative bad-replay: replay accepted instead of 402\n");
      return 1;
    }
    fprintf(stderr, "FAIL: serve negative bad-replay: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "bad-path") == 0) {
    static const char req[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\","
                              "\"params\":{\"name\":\"check\",\"arguments\":{\"path\":\"examples/functions.lang\"}}}";
    Buf line = {0};
    int calls = 0;
    if (!run_mcp_one_line(req, sizeof req - 1, 0, &calls, &line) ||
        !check_mcp_path_blocked(line.data, line.len, calls)) {
      free(line.data);
      fprintf(stderr, "FAIL: serve negative bad-path: baseline unexpectedly failed\n");
      return 2;
    }
    if (!run_mcp_one_line(req, sizeof req - 1, 1, &calls, &line)) {
      free(line.data);
      fprintf(stderr, "FAIL: serve negative bad-path: probe failed\n");
      return 2;
    }
    if (!check_mcp_path_blocked(line.data, line.len, calls)) {
      free(line.data);
      fprintf(stderr, "FAIL: serve negative bad-path: allow_path regression detected\n");
      return 1;
    }
    free(line.data);
    fprintf(stderr, "FAIL: serve negative bad-path: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "testnet-mainnet") == 0) {
    const X402Network *net_main = x402_network("base");
    char good_hdr[4096];
    char bad_hdr[4096];
    char nonce[67];
    char vb_str[32];
    long long now = (long long)time(NULL);
    TnInputs in;
    TnConfig cfg;
    hex_sha256_str("rampart-s19-neg-mainnet", nonce);
    snprintf(vb_str, sizeof vb_str, "%lld", now + 600);
    in.pay_to = TEST_PAY_TO;
    in.facilitator = "http://127.0.0.1:8080/facilitator";
    in.payment = good_hdr;
    if (net == NULL || net_main == NULL ||
        !tn_make_b64_payment(good_hdr, sizeof good_hdr, "exact", TN_CAIP2, net->asset, TN_PRICE, TEST_PAY_TO,
                             TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_str, nonce, TN_GOOD_SIG) ||
        tn_preflight(&in, now, &cfg) != 0) {
      fprintf(stderr, "FAIL: serve negative testnet-mainnet: baseline unexpectedly failed\n");
      return 2;
    }
    if (!tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", net_main->caip2, net->asset, TN_PRICE, TEST_PAY_TO,
                             TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_str, nonce, TN_GOOD_SIG)) {
      fprintf(stderr, "FAIL: serve negative testnet-mainnet: setup failed\n");
      return 2;
    }
    in.payment = bad_hdr;
    if (tn_preflight(&in, now, &cfg) == 9) {
      fprintf(stderr, "FAIL: serve negative testnet-mainnet: mainnet network detected\n");
      return 1;
    }
    fprintf(stderr, "FAIL: serve negative testnet-mainnet: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "testnet-overcap") == 0) {
    char good_hdr[4096];
    char bad_hdr[4096];
    char nonce[67];
    char vb_str[32];
    long long now = (long long)time(NULL);
    TnInputs in;
    TnConfig cfg;
    hex_sha256_str("rampart-s19-neg-overcap", nonce);
    snprintf(vb_str, sizeof vb_str, "%lld", now + 600);
    in.pay_to = TEST_PAY_TO;
    in.facilitator = "http://127.0.0.1:8080/facilitator";
    in.payment = good_hdr;
    if (net == NULL ||
        !tn_make_b64_payment(good_hdr, sizeof good_hdr, "exact", TN_CAIP2, net->asset, TN_PRICE, TEST_PAY_TO,
                             TEST_PAYER, TEST_PAY_TO, TN_PRICE, "0", vb_str, nonce, TN_GOOD_SIG) ||
        tn_preflight(&in, now, &cfg) != 0) {
      fprintf(stderr, "FAIL: serve negative testnet-overcap: baseline unexpectedly failed\n");
      return 2;
    }
    if (!tn_make_b64_payment(bad_hdr, sizeof bad_hdr, "exact", TN_CAIP2, net->asset, TN_PRICE, TEST_PAY_TO, TEST_PAYER,
                             TEST_PAY_TO, "10001", "0", vb_str, nonce, TN_GOOD_SIG)) {
      fprintf(stderr, "FAIL: serve negative testnet-overcap: setup failed\n");
      return 2;
    }
    in.payment = bad_hdr;
    if (tn_preflight(&in, now, &cfg) == 16) {
      fprintf(stderr, "FAIL: serve negative testnet-overcap: spend over the cap detected\n");
      return 1;
    }
    fprintf(stderr, "FAIL: serve negative testnet-overcap: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "testnet-replay") == 0) {
    static const char good_log[] =
        "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
        "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
        "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
        "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
    static const char bad_log_402[] =
        "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
        "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
        "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
        "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tsettled\t0\n";
    static const char bad_log_200[] =
        "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
        "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
        "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
        "4\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n";
    int ra = TN_REFUSED_NONE;
    if (!tn_check_count_log_buf(good_log, sizeof good_log - 1, &ra)) {
      fprintf(stderr, "FAIL: serve negative testnet-replay: baseline unexpectedly failed\n");
      return 2;
    }
    if (!tn_check_count_log_buf(bad_log_402, sizeof bad_log_402 - 1, &ra) &&
        !tn_check_count_log_buf(bad_log_200, sizeof bad_log_200 - 1, &ra)) {
      fprintf(stderr, "FAIL: serve negative testnet-replay: replay accepted instead of 402\n");
      return 1;
    }
    fprintf(stderr, "FAIL: serve negative testnet-replay: defect was not caught\n");
    return 0;
  }
  if (strcmp(kind, "testnet-leak") == 0) {
    static const char good_log[] =
        "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
        "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
        "3\tPOST\t/v1/tools/list-base\tlist-base\t200\tsettled\t10000\n"
        "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
    static const char bad_log[] =
        "1\tPOST\t/v1/tools/list-base\tlist-base\t402\tchallenge\t0\n"
        "2\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n"
        "3\tPOST\t/v1/tools/list-base\t0x1111111111111111111111111111111111111111\t200\tsettled\t10000\n"
        "4\tPOST\t/v1/tools/list-base\tlist-base\t402\tverify_fail\t0\n";
    int ra = TN_REFUSED_NONE;
    if (!tn_check_count_log_buf(good_log, sizeof good_log - 1, &ra)) {
      fprintf(stderr, "FAIL: serve negative testnet-leak: baseline unexpectedly failed\n");
      return 2;
    }
    if (!tn_check_count_log_buf(bad_log, sizeof bad_log - 1, &ra)) {
      fprintf(stderr, "FAIL: serve negative testnet-leak: address in the count log detected\n");
      return 1;
    }
    fprintf(stderr, "FAIL: serve negative testnet-leak: defect was not caught\n");
    return 0;
  }
  fprintf(stderr, "FAIL: serve: unknown negative kind: %s\n", kind);
  return 2;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && strcmp(argv[1], "--unit") == 0) {
    return run_unit();
  }
  if (argc == 2 && strcmp(argv[1], "--stub") == 0) {
    return run_stub();
  }
  if (argc == 2 && strcmp(argv[1], "--integration") == 0) {
    return run_integration(NULL);
  }
  if (argc == 4 && strcmp(argv[1], "--integration") == 0 && strcmp(argv[2], "--count-log") == 0) {
    return run_integration(argv[3]);
  }
  if (argc == 3 && strcmp(argv[1], "--negative") == 0) {
    return run_negative(argv[2]);
  }
  if (argc == 4 && strcmp(argv[1], "--testnet") == 0 && strcmp(argv[2], "--count-log") == 0) {
    return run_testnet(argv[3]);
  }
  if (argc == 4 && strcmp(argv[1], "--testnet-selftest") == 0 && strcmp(argv[2], "--count-log") == 0) {
    return run_testnet_selftest(argv[3]);
  }
  fprintf(stderr,
          "FAIL: serve: usage: servetool --unit|--stub|--integration [--count-log PATH]|--negative KIND|"
          "--testnet --count-log PATH|--testnet-selftest --count-log PATH\n");
  return 2;
}
