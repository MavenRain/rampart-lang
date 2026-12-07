/* mcptool: the MCP rows and the MCP unit checks of test/gate.sh (S16,
 * Q-S16-1 to Q-S16-6 (a), docs/MCP.md).
 *
 * `mcptool DIR/NAME.in ...` runs each row. `build/langc mcp` (`build/langc
 * --kit mcp` when NAME starts with kit-) reads NAME.in on stdin, with
 * RAMPART_TN removed from its environment. Its stdout must equal
 * DIR/NAME.out byte for byte, its stderr must be empty and it must exit 0.
 * mcptool prints a FAIL: line on stderr for each bad row, then `mcp rows: N
 * passed`. It exits 0 when there is a row and each row passes, else 1.
 *
 * `mcptool --unit` runs 3 checks and prints `mcp unit: N passed`: a closed
 * stdout pipe, allow_path 0 on mcp_serve in this process, and a line that
 * is 1 byte too long. It exits 0 when N is 3, else 1.
 *
 * The tool starts the server with pipe, fork and execv. It moves the bytes
 * of the 3 pipes with poll, thus a large request or a large reply cannot
 * stop it. It uses no shell and no temporary file. Run it from the repo
 * root.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "mcp.h"

/* The longest time that one poll call waits for the server. */
#define POLL_WAIT_MS 120000
#define UNIT_CHECKS 3

/* A byte buffer that grows. */
typedef struct {
  char *data;
  size_t len;
  size_t cap;
} Buf;

/* buf_add appends n bytes of p to b. It returns 0 when memory is full. */
static int buf_add(Buf *b, const char *p, size_t n) {
  size_t need = b->len + n;
  size_t cap = need >= b->cap ? need * 2 + 64 : b->cap;
  char *d = cap != b->cap ? realloc(b->data, cap) : b->data;
  if (d == NULL) {
    return 0;
  }
  b->data = d;
  b->cap = cap;
  memcpy(d + b->len, p, n);
  b->len = need;
  return 1;
}

/* buf_is returns 1 when b holds exactly the n bytes of want. */
static int buf_is(const Buf *b, const char *want, size_t n) {
  return b->len == n && (n == 0 || memcmp(b->data, want, n) == 0);
}

/* read_file appends the bytes of the file at path to b. */
static int read_file(const char *path, Buf *b) {
  char chunk[4096];
  size_t n = 0;
  int ok = 1;
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    return 0;
  }
  while (ok && (n = fread(chunk, 1, sizeof chunk, f)) > 0) {
    ok = buf_add(b, chunk, n);
  }
  ok = ok && !ferror(f);
  fclose(f);
  return ok;
}

/* close_end closes one pipe end and removes it from the poll set. */
static void close_end(struct pollfd *p) {
  close(p->fd);
  p->fd = -1;
}

/* feed writes the next bytes of in to the server stdin when poll reports
 * the pipe. It closes the pipe after the last byte, and also when the
 * server closed its end. */
static void feed(struct pollfd *p, const char *in, size_t len, size_t *off) {
  ssize_t n;
  if (p->fd < 0 || p->revents == 0) {
    return;
  }
  n = write(p->fd, in + *off, len - *off);
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
    return;
  }
  *off += n > 0 ? (size_t)n : 0;
  if (n < 0 || *off == len) {
    close_end(p);
  }
}

/* drain appends the bytes that the server wrote on one pipe to b. It
 * closes the pipe at its end. It returns 0 on a read error or when memory
 * is full. */
static int drain(struct pollfd *p, Buf *b) {
  char chunk[65536];
  ssize_t n;
  if (p->fd < 0 || p->revents == 0) {
    return 1;
  }
  n = read(p->fd, chunk, sizeof chunk);
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
    return 1;
  }
  if (n <= 0) {
    close_end(p);
    return n == 0;
  }
  return buf_add(b, chunk, (size_t)n);
}

/* step moves the bytes that one poll call reported. */
static int step(struct pollfd *p, const char *in, size_t len, size_t *off, Buf *out, Buf *err) {
  feed(&p[0], in, len, off);
  return drain(&p[1], out) && drain(&p[2], err);
}

/* pump feeds in to win and collects rout and rerr until the 3 pipes are
 * closed. No pipe blocks, thus the server cannot stop on a full pipe. A
 * negative rout is a pipe that the caller closed. It returns 0 on an
 * error or when the server writes nothing for POLL_WAIT_MS. */
static int pump(int win, int rout, int rerr, const char *in, size_t len, Buf *out, Buf *err) {
  struct pollfd p[3];
  size_t off = 0;
  int ok = 1;
  int i;
  p[0].fd = win;
  p[0].events = POLLOUT;
  p[1].fd = rout;
  p[1].events = POLLIN;
  p[2].fd = rerr;
  p[2].events = POLLIN;
  for (i = 0; i < 3; i++) {
    p[i].revents = 0;
    ok = ok && (p[i].fd < 0 || fcntl(p[i].fd, F_SETFL, O_NONBLOCK) == 0);
  }
  if (len == 0) {
    close_end(&p[0]);
  }
  while (ok && (p[0].fd >= 0 || p[1].fd >= 0 || p[2].fd >= 0)) {
    int n = poll(p, 3, POLL_WAIT_MS);
    int again = n < 0 && errno == EINTR;
    ok = (n > 0 || again) && (n <= 0 || step(p, in, len, &off, out, err));
  }
  for (i = 0; i < 3; i++) {
    close(p[i].fd);
  }
  return ok;
}

/* child_exec makes the 3 pipes the stdio of this child process and runs
 * the server. SIGPIPE gets its default action again, thus the server must
 * ignore it itself. It does not return. */
static void child_exec(int kit, int *pin, int *pout, int *perr) {
  char *guest[] = {"build/langc", "mcp", NULL};
  char *kitv[] = {"build/langc", "--kit", "mcp", NULL};
  int ok = dup2(pin[0], 0) == 0 && dup2(pout[1], 1) == 1 && dup2(perr[1], 2) == 2;
  close(pin[0]);
  close(pin[1]);
  close(pout[0]);
  close(pout[1]);
  close(perr[0]);
  close(perr[1]);
  signal(SIGPIPE, SIG_DFL);
  unsetenv("RAMPART_TN");
  if (ok) {
    execv("build/langc", kit ? kitv : guest);
  }
  _exit(127);
}

/* run_server runs `build/langc [--kit] mcp` on the len bytes of in. It
 * collects the stdout and the stderr of the server and gives its wait
 * status. With drop_out 1 it closes the read end of the server stdout
 * before the first write. It returns 0 when the server cannot run. */
static int run_server(int kit, int drop_out, const char *in, size_t len, Buf *out, Buf *err, int *status) {
  int pin[2];
  int pout[2];
  int perr[2];
  pid_t pid;
  pid_t r;
  int ok;
  if (pipe(pin) != 0 || pipe(pout) != 0 || pipe(perr) != 0) {
    return 0;
  }
  fflush(NULL);
  pid = fork();
  if (pid < 0) {
    return 0;
  }
  if (pid == 0) {
    child_exec(kit, pin, pout, perr);
  }
  close(pin[0]);
  close(pout[1]);
  close(perr[1]);
  if (drop_out) {
    close(pout[0]);
  }
  ok = pump(pin[1], drop_out ? -1 : pout[0], perr[0], in, len, out, err);
  if (!ok) {
    kill(pid, SIGKILL);
  }
  do {
    r = waitpid(pid, status, 0);
  } while (r < 0 && errno == EINTR);
  return ok && r == pid;
}

/* run_row runs the row of the request file in_path and returns 1 when it
 * passes. */
static int run_row(const char *in_path) {
  char want_path[1024];
  Buf in = {0};
  Buf want = {0};
  Buf out = {0};
  Buf err = {0};
  size_t len = strlen(in_path);
  const char *slash = strrchr(in_path, '/');
  const char *base = slash == NULL ? in_path : slash + 1;
  int kit = strncmp(base, "kit-", 4) == 0;
  int status = 0;
  const char *why = NULL;
  if (len < 4 || strcmp(in_path + len - 3, ".in") != 0 || len + 2 > sizeof want_path) {
    fprintf(stderr, "FAIL: mcp %s: the name does not end in .in, or it is too long\n", in_path);
    return 0;
  }
  memcpy(want_path, in_path, len - 3);
  memcpy(want_path + len - 3, ".out", 5);
  if (!read_file(in_path, &in)) {
    why = "cannot read the .in file";
  }
  if (why == NULL && !read_file(want_path, &want)) {
    why = "cannot read the .out file";
  }
  if (why == NULL && !run_server(kit, 0, in.data, in.len, &out, &err, &status)) {
    why = "cannot run build/langc mcp";
  }
  if (why == NULL && (!WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
    why = "langc mcp did not exit 0";
  }
  if (why == NULL && err.len != 0) {
    why = "the stderr is not empty";
  }
  if (why == NULL && !buf_is(&out, want.data, want.len)) {
    why = "the stdout is not the .out file";
  }
  if (why != NULL) {
    fprintf(stderr, "FAIL: mcp %s: %s\n", in_path, why);
  }
  free(in.data);
  free(want.data);
  free(out.data);
  free(err.data);
  return why == NULL;
}

#define PING(ID) "{\"jsonrpc\":\"2.0\",\"id\":" ID ",\"method\":\"ping\"}\n"
#define CALL(ID, TOOL, ARGS) \
  "{\"jsonrpc\":\"2.0\",\"id\":" ID ",\"method\":\"tools/call\",\"params\":{\"name\":\"" TOOL "\",\"arguments\":{" ARGS "}}}\n"
#define BAD_PARAMS(ID) "{\"jsonrpc\":\"2.0\",\"id\":" ID ",\"error\":{\"code\":-32602,\"message\":\"Invalid params\"}}\n"
#define STUB_REPLY(ID) \
  "{\"jsonrpc\":\"2.0\",\"id\":" ID ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"stub source\"}],\"isError\":false}}\n"
#define SOURCE_ARG "\"source\":\"def a : Unit := tt\""

/* Unit check 1: the client closes the stdout pipe of the server. The
 * server must exit 2 with one IO line on stderr, not stop on SIGPIPE. */
static int unit_broken_pipe(void) {
  static const char ping[] = PING("1");
  static const char want[] = "langc: IO: mcp: cannot write the JSON line\n";
  Buf out = {0};
  Buf err = {0};
  int status = 0;
  int ok = run_server(0, 1, ping, sizeof ping - 1, &out, &err, &status);
  ok = ok && WIFEXITED(status) && WEXITSTATUS(status) == 2 && buf_is(&err, want, sizeof want - 1);
  free(out.data);
  free(err.data);
  return ok;
}

static int stub_calls;

/* stub_tool is the tool callback of unit check 2. It counts its calls and
 * writes which program argument it got. */
static int stub_tool(McpTool tool, const McpArgs *args, FILE *out, FILE *err) {
  (void)tool;
  (void)err;
  stub_calls++;
  fputs(args->source != NULL ? "stub source" : "stub path", out);
  return 0;
}

/* Unit check 2: with allow_path 0, mcp_serve gives -32602 for path and for
 * pins and does not call the callback. It calls the callback for source. */
static int unit_no_path(void) {
  static char in[] = CALL("1", "check", "\"path\":\"test/json/ok.lang\"")
    CALL("2", "check", SOURCE_ARG ",\"pins\":\"pins/spans.tsv\"")
    CALL("3", "fmt", "\"path\":\"test/json/ok.lang\"")
    CALL("4", "check", SOURCE_ARG)
    CALL("5", "fmt", SOURCE_ARG);
  static const char want[] = BAD_PARAMS("1") BAD_PARAMS("2") BAD_PARAMS("3") STUB_REPLY("4") STUB_REPLY("5");
  McpConfig cfg = {0};
  char *got = NULL;
  size_t got_len = 0;
  FILE *fin = fmemopen(in, sizeof in - 1, "r");
  FILE *fout = open_memstream(&got, &got_len);
  int rc = -1;
  int ok;
  stub_calls = 0;
  if (fin != NULL && fout != NULL) {
    rc = mcp_serve(fin, fout, &cfg, stub_tool);
  }
  if (fin != NULL) {
    fclose(fin);
  }
  if (fout != NULL) {
    fclose(fout);
  }
  ok = rc == 0 && stub_calls == 2 && got_len == sizeof want - 1 && memcmp(got, want, got_len) == 0;
  if (!ok && got != NULL) {
    fprintf(stderr, "allow_path 0: rc %d, %d calls, the replies are:\n%s", rc, stub_calls, got);
  }
  free(got);
  return ok;
}

/* Unit check 3: accept a maximum-length CRLF line, reject an overlong
 * line containing valid JSON, and answer the ping on the next line. */
static int unit_long_line(void) {
  static const char at_limit[] = PING("97");
  static const char over_limit[] = PING("98");
  static const char ping[] = PING("99");
  static const char want[] = "{\"jsonrpc\":\"2.0\",\"id\":97,\"result\":{}}\n"
                             "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}\n"
                             "{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n";
  size_t second_line = MCP_LINE_MAX_BYTES + 2;
  size_t third_line = second_line + MCP_LINE_MAX_BYTES + 2;
  size_t len = third_line + sizeof ping - 1;
  char *in = malloc(len);
  Buf out = {0};
  Buf err = {0};
  int status = 0;
  int ok;
  if (in == NULL) {
    return 0;
  }
  memset(in, ' ', third_line);
  memcpy(in, at_limit, sizeof at_limit - 2);
  memcpy(in + MCP_LINE_MAX_BYTES, "\r\n", 2);
  memcpy(in + second_line, over_limit, sizeof over_limit - 2);
  in[third_line - 1] = '\n';
  memcpy(in + third_line, ping, sizeof ping - 1);
  ok = run_server(0, 0, in, len, &out, &err, &status);
  ok = ok && WIFEXITED(status) && WEXITSTATUS(status) == 0 && err.len == 0 && buf_is(&out, want, sizeof want - 1);
  free(in);
  free(out.data);
  free(err.data);
  return ok;
}

/* unit_check prints a FAIL: line for a unit check that did not pass. */
static int unit_check(const char *name, int ok) {
  if (!ok) {
    fprintf(stderr, "FAIL: mcp unit: %s\n", name);
  }
  return ok;
}

static int run_unit(void) {
  int passed = unit_check("closed stdout pipe", unit_broken_pipe());
  passed += unit_check("allow_path 0", unit_no_path());
  passed += unit_check("long line", unit_long_line());
  printf("mcp unit: %d passed\n", passed);
  return passed == UNIT_CHECKS ? 0 : 1;
}

int main(int argc, char **argv) {
  int passed = 0;
  int i;
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && strcmp(argv[1], "--unit") == 0) {
    return run_unit();
  }
  for (i = 1; i < argc; i++) {
    passed += run_row(argv[i]);
  }
  if (argc < 2) {
    fprintf(stderr, "FAIL: mcp: no rows\n");
  }
  printf("mcp rows: %d passed\n", passed);
  return argc > 1 && passed == argc - 1 ? 0 : 1;
}
