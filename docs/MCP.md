# MCP server

This file pins the Model Context Protocol (MCP) version and the JSON-RPC
subset of `langc mcp` (S16). The server is in `src/mcp.c`. It calls no
function of `src/main.c`: `src/main.c` gives it the verbs as a callback
and a config. The rulings are Q-S16-0 to Q-S16-6 (`docs/PLAN.md`).

## Usage

```sh
build/langc mcp
build/langc --kit mcp
```

`langc mcp` is an MCP server on stdin and stdout. Without `--kit`, each
tool that reads a program runs in the guest mode. With `--kit`, it runs
in the kit mode, as `langc --kit VERB`. One more argument or an unknown
flag gives the usage text on stderr and exit 2.

Four CLI verbs give the same text as the catalog tools:

| Verb | Output | Exit code |
|---|---|---|
| `langc explain CODE` | one line for a refusal code | 0, or 1 for an unknown code |
| `langc base` | the 54 base-span rows | 0 |
| `langc law ID` | one line for one of the 17 laws | 0, or 1 for an unknown id |
| `langc span NAME` | one line for a base span, by name or by row number `1` to `54` | 0, or 1 for an unknown span |

Each verb gives exit 2 for a usage error.

## Framing

- The server reads one JSON-RPC 2.0 message on each line of stdin until
  EOF, and writes each reply on one line of stdout. A `\r` before the
  newline is not part of the message. An empty line gets no reply.
- The longest line is 1048576 bytes (1 MiB, `MCP_LINE_MAX_BYTES` in
  `src/mcp.h`), without the newline. A longer line gives -32700 with id
  null. The server drops the rest of that line and reads on.
- A line that is not JSON gives -32700 with id null. A duplicate key, a
  lone surrogate, invalid UTF-8, more than 64 levels or text after the
  value is not JSON.
- An id is absent, a string or an integer. A message that is not a valid
  request gives -32600, with its id when the id is valid, else null. A
  batch (an array) is not a valid request.
- A notification (a valid request without an id) gets no reply, also
  when its method is not known.
- Each reply has the member order `jsonrpc`, `id`, then `result` or
  `error`. The replies are not JCS.

## Protocol version

`initialize` always gives the protocol revision `2025-11-25`
(`MCP_PROTOCOL_VERSION` in `src/mcp.h`), only the capability `tools`, and
the server info `{"name":"rampart-lang","version":"S16"}`. The request
must have a `protocolVersion` string in its params, else it gives
-32602. The server does not compare that string with its own revision.

## Methods

| Method | Result |
|---|---|
| `initialize` | the revision, the capabilities and the server info |
| `ping` | `{}` |
| `tools/list` | the 7 tools, each with its `name`, `description` and `inputSchema` |
| `tools/call` | the tool result (Tools) |

Each other method with an id gives -32601. Thus
`notifications/initialized` with an id gives -32601. The server keeps no
session: it does not need `initialize` before another method.

## Tools

| Tool | Arguments (`inputSchema`) | The CLI verb |
|---|---|---|
| `check` | `path` or `source`; optional `name`, `pins` | `langc check --json [--pins PINS] PATH` |
| `fmt` | `path` or `source`; optional `name`, `check` (boolean) | `langc fmt [--check] PATH` |
| `explain` | `code` | `langc explain CODE` |
| `list-base` | none | `langc base` |
| `show-law` | `law` | `langc law ID` |
| `show-span` | `span` | `langc span NAME` |
| `drift` | optional `sha` | `langc pins` against the checkout in `RAMPART_TN` |

Each argument is a string, except `check` of `fmt`. A string must not
contain a NUL byte; such a string gives -32602.

- `check` and `fmt` take exactly one of `path` (a file) and `source`
  (the program text). Both or neither gives -32602. A relative path
  starts at the working directory of the server. `name` is the file name
  that diagnostics show for `source`; the default is `<mcp>`.
- `check` gives the exact `langc check --json` line: a JCS object
  (RFC 8785) with `schema_version` 1, `diagnostics`, `progress` and
  `properties`. With `pins`, it also verifies the cited spans against
  that pin file, as `langc check --pins`.
- `fmt` gives the canonical text. It never writes a file. With `check`
  true, a canonical program gives an empty text, and a different program
  gives `NAME:LINE: not canonical` with `isError` true.
- `explain` gives one line `CODE: MEANING (SECTION) | hint: HINT` for
  each of the 22 `REFUSE_` codes of `src` (`src/front/codes.c`).
- `list-base` gives 54 lines, one for each base span of `docs/PLAN.md`
  section 13 (`src/front/plantab.c`). The fields have a tab between
  them: `INDEX`, `NAME`, `KIND`, `PATH:START-END`, `EXAMPLES`, `NOTE`.
- `show-law` gives one line `ID [BUCKET] CLASS: STATEMENT` for one of
  the 17 laws (`O1`, `D1` to `D3`, `P1`, `A1`, `A2`, `E1` to `E3`, `S1`,
  `H1`, `C1`, `C2`, `X1` to `X3`). The bucket is `DISCHARGED`,
  `ASSUMED`, `AT TARGET` or `EXTERNAL`.
- `show-span` takes an exact row name or a row number `1` to `54`. It
  gives one line with a tab between the fields: `NAME`, `KIND`,
  `PATH:START-END`, `PIN`, `SHA256`, `EXAMPLES`, `NOTE`. The pin commit
  and the SHA-256 come from `pins/spans.tsv`. They are `UNAVAILABLE`
  when that file is absent.
- `drift` reads the checkout path from the environment variable
  `RAMPART_TN` only; a client cannot give a path. With `RAMPART_TN`
  unset or empty it starts no process and gives
  `pins: SKIPPED (no RAMPART_TN)` with `isError` true. Without `sha` it
  verifies each span at the pin. With `sha` (4 to 40 lower-case hex
  characters, else -32602) it reports the drift to that commit. It never
  writes `pins/spans.tsv`.

A tool result is

```json
{"content":[{"type":"text","text":"STDOUT"},{"type":"text","text":"STDERR"}],"isError":false}
```

The first item is the stdout of the CLI verb. The second item is its
stderr, and it is there only when the stderr is not empty. Invalid UTF-8
bytes in either stream become U+FFFD. `isError` is `true` when the exit
code of the verb is not 0. Thus a refused program, an unknown code, an
unknown law or an unknown span is a tool result with `isError` true, not
a JSON-RPC error.

## Errors

The `message` of each error is the JSON-RPC text.

| Code | Message | Cause |
|---|---|---|
| -32700 | `Parse error` | The line is not JSON, or it is longer than 1 MiB. The id is null. |
| -32600 | `Invalid Request` | The message is not an object, has no `jsonrpc` `2.0`, has no string `method`, has an id that is not a string or an integer (a fraction, an exponent, `null`, an object or an array), or has `params` that are not an object or an array. |
| -32601 | `Method not found` | A request with an id whose method is not one of the 4 methods. |
| -32602 | `Invalid params` | `initialize` has no `protocolVersion` string, or a `tools/call` has no `params`, no string `name`, `arguments` that are not an object, an unknown tool, a missing argument, an argument of the wrong type, a string with a NUL byte, both or neither of `path` and `source`, `path` or `pins` when the config does not allow paths, or a bad `sha`. |
| -32603 | `Internal error` | The server cannot capture the output of the tool (`open_memstream` or `fclose`). No test row gets this code. |

## Exit codes and pipes

- At EOF the server exits 0, also after error replies.
- It exits 2 for a usage error, when stdin cannot be read, when the line
  buffer cannot be allocated, or when stdout cannot be written.
- `langc mcp` ignores `SIGPIPE`. When the client closes the stdout pipe,
  the server stops reading, writes
  `langc: IO: mcp: cannot write the JSON line` on stderr and exits 2. It
  does not stop on signal 13.

## Limits, state and security

- The server keeps no state between messages. Each request line gets a
  fresh parse arena of at most 64 MiB (`MCP_PARSE_ARENA_BYTES`). Each
  `check` or `fmt` call gets a fresh arena of at most 2 GiB
  (`MCP_TOOL_ARENA_BYTES`), below the 4 GiB limit of the gate.
- The server gives tools only: no `resources`, no `prompts`, no
  cancellation and no progress notices.
- `src/mcp.c` uses no network, no shell and no child process. The tools
  `check`, `fmt`, `explain`, `list-base`, `show-law` and `show-span` run
  in the server process. Only `drift` with `RAMPART_TN` set starts
  `git`, directly with `fork` and `execvp` (`src/pins.c`), with a fixed
  argument list.
- `McpConfig.allow_path` is 1 for `langc mcp` on stdio. The HTTP server
  of S17 (`langc serve`) sets it to 0: then `check` and `fmt` take
  `source` only, and `path` or `pins` gives -32602. Thus an HTTP client
  cannot make the server read a file.

## Handoff to rampartd

`langc mcp` is part of `build/langc` only. It does not link or run
`src/rampartd/*`. The two programs share data through a file: an agent
calls `check`, saves the JSON line, and gives it to
`rampartd replay --properties FILE --json` with a T1 Wasm trace. The
`properties` member of that line is the T2 property list of the report
(S12 and S15).

## The test rows

`test/mcp/` has 12 rows: `check-path`, `check-pins`, `check-source`,
`drift-offline`, `errors`, `explain`, `fmt`, `kit-check`, `lifecycle`,
`list-base`, `show-law` and `show-span`. Each `X.in` is a list of
messages that starts with `initialize` and `notifications/initialized`,
and `X.out` has the exact bytes of the replies. `build/mcptool`
(`test/mcptool.c`) runs `langc mcp` on each row (`langc --kit mcp` when
`X` starts with `kit-`) with `RAMPART_TN` removed. The stdout must give
the bytes of `X.out`, the stderr must be empty and the exit status must
be 0. `build/mcptool --unit` runs 3 more checks: a closed stdout pipe,
`allow_path` 0 on `mcp_serve` in the test process, and a line of 1048577
bytes before a `ping`. The tool starts the server with `pipe`, `fork`
and `execv` and uses no shell and no temporary file.

The gate rows are `mcp rows: 12 passed`, `mcp unit: 3 passed`,
`mcp negatives: 3 of 3` (a changed `.out`, a missing `.out` and no rows
each give exit 1), `mcp tools: 7 of 7`, `mcp long line: 1 of 1`,
`explain codes: 22 of 22`, `base spans: 54 of 54` and `laws: 17 of 17`
(the mcp block of `test/gate.sh`).
