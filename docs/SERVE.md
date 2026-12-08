# HTTP server and x402

This file pins the HTTP/1.1 subset, the routes, the x402 v2 payment flow
and the count log of `langc serve` (S17). The server is in `src/serve.c`,
the x402 wire layer is in `src/x402.c` and the Base64 code is in
`src/b64.c`. `src/serve.c` calls no function of `src/main.c`:
`src/main.c` gives it the tool callback of `langc mcp`. The rulings are
Q-S17-0 to Q-S17-6 (`docs/PLAN.md`).

## Usage

```sh
build/langc serve --pay-to ADDR --facilitator URL [OPTIONS]
build/langc --kit serve --pay-to ADDR --facilitator URL [OPTIONS]
```

Without `--kit`, each tool that reads a program runs in the guest mode.
With `--kit`, it runs in the kit mode, as `langc --kit VERB`. Each option
is a flag and its value.

| Flag | Environment | Default | Value |
|---|---|---|---|
| `--pay-to` | `RAMPART_PAY_TO` | none | the address that gets the payment: `0x` and 40 hex digits |
| `--facilitator` | `RAMPART_FACILITATOR_URL` | none | the base URL of the facilitator: `http://host[:port][/path]` |
| `--bind` | none | `127.0.0.1` | an IPv4 address |
| `--port` | none | `8080` | `0` to `65535`; with `0` the system selects the port |
| `--network` | none | `base` | `base`, `eip155:8453`, `base-sepolia` or `eip155:84532` |
| `--public-url` | none | `http://<bind>:<port>` | the base of `resource.url` in a 402 reply |
| `--count-log` | none | off | the path of the count log |
| `--max-requests` | none | `0` | exit 0 after this many replies; `0` is no limit; at most `999999999` |

- A flag has priority over its environment variable. There is no default
  pay-to address and no default facilitator.
- The facilitator URL must not have user info, a query, a fragment or an
  IPv6 literal. An `https://` URL is an error (Facilitator client).
- `--public-url` starts with `http://` or `https://`, has a host, has at
  most 512 bytes and has only letters, digits and `-._~/:`. An explicit
  port is decimal and ranges from 1 to 65535. The server removes each
  `/` at its end.
- The tool `drift` reads the checkout path from `RAMPART_TN` (Routes).

When the socket listens, the server writes one line on stdout:

```text
listening http://<bind>:<port>
```

The port in that line is the port in use, also for `--port 0`.

| Event | Exit code |
|---|---|
| `SIGTERM` or `SIGINT` | 0 |
| The end of `--max-requests` | 0 |
| An unknown flag, a flag given 2 times, a flag with no value or a bad value | 2 |
| No pay-to address or no facilitator | 2 |
| The server cannot listen on the address | 2 |
| The count log cannot be opened or closed | 2 |

An error at the start gives one line `langc: serve: CAUSE` on stderr.
The server installs the `SIGTERM` and `SIGINT` handlers before it writes
the `listening` line. It completes the current request before it stops.
The server ignores `SIGPIPE`: a client that closes its connection does
not stop the server.

## Routes

| Method and route | Payment | Function |
|---|---|---|
| `GET /health` | free | `{"status":"ok","version":"S17"}` |
| `POST /mcp` | free, but `tools/call` has the price of its tool | one JSON-RPC message of `langc mcp` (`docs/MCP.md`) |
| `POST /v1/tools/check` | $0.05 (`50000`) | the body is the `arguments` object of the tool `check` |
| `POST /v1/tools/fmt` | $0.01 (`10000`) | as above, for `fmt` |
| `POST /v1/tools/explain` | $0.01 (`10000`) | as above, for `explain` |
| `POST /v1/tools/list-base` | $0.01 (`10000`) | as above, for `list-base` |
| `POST /v1/tools/show-law` | $0.01 (`10000`) | as above, for `show-law` |
| `POST /v1/tools/show-span` | $0.01 (`10000`) | as above, for `show-span` |
| `POST /v1/tools/drift` | $0.20 (`200000`) | as above, for `drift` |

A price is in USD and, in parentheses, in atomic units of USDC (6
decimals). The table is in `src/x402.c`.

- `POST /mcp` takes one JSON-RPC message. `initialize`, `ping`,
  `tools/list`, each notification and each error reply are free. A
  message with a reply gives 200 with the reply line of `langc mcp` as
  the body. A notification gives 202 with no body, also a `tools/call`
  with no id: the tool does not run. A `tools/call` with an id and valid
  arguments goes to the payment flow.
- A tool route makes the `tools/call` message of its tool from the body.
  The body must be one JSON object, else the reply is 400. Invalid
  arguments give 400 with `{"error":"Invalid params"}` and no payment
  step. A paid call gives 200 with the tool result object of
  `docs/MCP.md` as the body: `{"content":[...],"isError":false}`.
- `McpConfig.allow_path` is 0. Thus `check` and `fmt` take `source`
  only, and `path` or `pins` gives `Invalid params`: -32602 in a 200
  reply on `/mcp`, 400 on a tool route. A client cannot make the server
  read a file that it names. `src/mcp.h` and `src/mcp.c` are the files
  of S16 with no change.
- `src/serve.c` has no copy of the argument rules of `src/mcp.c`. It
  runs each message 2 times. The first pass uses a callback that runs no
  tool: `src/mcp.c` calls it only for a valid `tools/call` with an id.
  The second pass runs the tool, after the facilitator verifies the
  payment.
- `drift` with `RAMPART_TN` unset or empty gives 503 before the payment
  flow: no 402, no facilitator call and no charge. With `RAMPART_TN`
  set, `drift` has the price $0.20.
- `show-span` reads `pins/spans.tsv` in the working directory of the
  server. `check` gives the `langc check --json` line. `build/langc`
  does not link or run `src/rampartd/*`.

## HTTP subset

The server handles one connection at a time. It reads one request,
writes one reply and closes the connection. Each reply has
`Content-Length` and `Connection: close`. A reply with a body has
`Content-Type: application/json`. An error reply has the body
`{"error":"TEXT"}`.

The time limit is 10000 ms to read the request (the head and the body)
and 10000 ms to write the reply. A connection that sends no complete
request in that time, or that closes before it sends a byte, gets no
reply.

The request line is `METHOD SP TARGET SP HTTP/1.0` or `HTTP/1.1`. The
server makes these checks in this sequence:

| Status | Cause |
|---|---|
| 414 | The request line is longer than 2048 bytes. |
| 431 | The head is larger than 16384 bytes, or it has more than 64 header lines. |
| 400 | The request line or a header line is bad (below). |
| 505 | The version is not `HTTP/1.0` or `HTTP/1.1`. A version with a space or a control byte gives 400. |
| 501 | The request has a `Transfer-Encoding` header. |
| 404 | The target is not a route. The comparison is exact: a `/` at the end gives 404. |
| 405 | The method is not the method of the route. The reply has `Allow: GET` or `Allow: POST`. |
| 411 | A `POST` has no `Content-Length`. |
| 415 | The `Content-Type` of a `POST` is not `application/json` (a parameter after `;` is permitted). |
| 413 | The body is larger than 1048576 bytes on `/mcp`, or larger than 1048320 bytes on a tool route. |
| 400 | The connection ends before the end of the body. |
| 400 | The body is empty, has a NUL byte, or has only spaces, tabs, CR and LF. |
| 500 | On a tool route, the MCP layer has an internal error (the code `-32603`). |

A request line is bad when the method is not 1 to 15 upper-case letters,
or when the target does not start with `/`, has a control byte, has `?`
or has `..`. A header line is bad when it has no `:`, when its name is
not a token (thus a continuation line is bad), when its value has a
control byte other than a tab, when `Content-Length` is not decimal
digits, or when it is a second `Content-Length` or a second
`PAYMENT-SIGNATURE`.

- The limit of a tool route is 256 bytes less than the limit of `/mcp`,
  so that the `tools/call` message of the route stays in the line limit
  of `src/mcp.h`.
- When the server replies before it reads the full request, it closes
  its send side, then reads and drops at most 4 MiB of the request for
  at most 2 s. Thus the client gets the reply and not a connection
  reset. The server also does this for a request that is not a `GET` and
  has no `Content-Length`, because such a request can have a body.
- The body can have many lines. The server changes it to one line before
  `src/mcp.c` reads it: each CR and LF out of a JSON string becomes a
  space. A CR or LF in a JSON string becomes the byte 0x01, which the
  JSON reader refuses: -32700 on `/mcp`, 400 on a tool route.

## x402 payment flow

The server uses x402 v2 (`x402Version` 2) with the scheme `exact`. The
client gives the payment in the request header `PAYMENT-SIGNATURE`: the
Base64 text of a `PaymentPayload` JSON object. Base64 is RFC 4648 with
the standard alphabet and `=` padding (`src/b64.h`).

The sequence for one paid call is:

1. Pre-flight. The message must be a valid tool call (Routes). `drift`
   must have `RAMPART_TN`.
2. No `PAYMENT-SIGNATURE` header: 402.
3. The header is not Base64, or is not a JSON object with the integer
   `x402Version` 2, an object `accepted` and an object `payload`: 402
   with the error `invalid PAYMENT-SIGNATURE header`. The server does
   not call the facilitator. A header that makes the head larger than
   16384 bytes gives 431 before this step (HTTP subset).
4. `POST <facilitator>/verify`. A refusal gives 402 with the reason of
   the facilitator as the error.
5. The server runs the tool.
6. `POST <facilitator>/settle`. A refusal gives 402 with the reason of
   the facilitator. The client does not get the tool result.
7. 200 with the tool result and the header `PAYMENT-RESPONSE`: the
   Base64 text of the settle reply of the facilitator.

A 402 reply has `Cache-Control: no-store`, the header `PAYMENT-REQUIRED`
and a JSON body. The header is the Base64 text of the bytes of the body:

```json
{"x402Version":2,"error":"payment required","resource":{"url":"URL","description":"rampart-lang check tool","mimeType":"application/json"},"accepts":[{"scheme":"exact","network":"eip155:8453","amount":"50000","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","payTo":"ADDR","maxTimeoutSeconds":60,"extra":{"name":"USD Coin","version":"2"}}]}
```

`resource.url` is the public URL and the route, for example
`http://127.0.0.1:8080/v1/tools/check`. The item of `accepts` is the
`PaymentRequirements` object of the route.

| `--network` | CAIP-2 | USDC asset | `extra.name` |
|---|---|---|---|
| `base` | `eip155:8453` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `USD Coin` |
| `base-sepolia` | `eip155:84532` | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `USDC` |

Rules of the flow:

- The server sends its own `PaymentRequirements` to the facilitator, not
  the `accepted` object of the client. Thus the facilitator compares the
  payment with the price of the route.
- The server keeps no payment state. The facilitator refuses a payment
  that was used before.
- The server does not settle when the tool did not run to its end (500)
  or when the second pass gives a JSON-RPC error.
- The server settles when the tool ran and refused the program: a tool
  result with `isError` true is a paid result.
- When `/settle` fails after the tool ran, the client gets 402 or 502
  and no result. After a 502 the client cannot know if the facilitator
  settled the payment.
- `PAYMENT-RESPONSE` carries the complete Base64-encoded settlement
  body. Its value can occupy up to 87384 bytes under the 65536-byte
  facilitator reply limit.

## Facilitator client

The client is plain HTTP/1.1 on a TCP socket (`src/x402.c`). It uses
libc and POSIX only. For a facilitator with `https://`, run a local TLS
proxy and give its `http://` address to `--facilitator`.

Each call is one connection:

```text
POST <base>/verify HTTP/1.1          (or <base>/settle)
Host: <host>:<port>
Content-Type: application/json
Accept: application/json
Content-Length: N
Connection: close

{"x402Version":2,"paymentPayload":PAYLOAD,"paymentRequirements":REQUIREMENTS}
```

`PAYLOAD` is the decoded JSON text of `PAYMENT-SIGNATURE`.

- One time limit of 30000 ms (`X402_CALL_TIMEOUT_MS`) is for the full
  call: the connect, the write and the read together.
- The reply must have the status 200 and a JSON object as its body. The
  head and the body together have at most 65536 bytes. A reply with
  `Transfer-Encoding` is an error immediately.
- `/verify`: `isValid` true is a paid call. `isValid` false is a
  refusal. Its reason is the string `invalidReason`.
- `/settle`: `success` true with a string `transaction` is a paid call.
  `success` false is a refusal. Its reason is the string `errorReason`.
- A refusal with no reason, or with an empty reason, has the error
  `payment refused`.
- The reason of a refusal goes into the `error` of the 402 body. The
  server keeps at most 63 bytes of it and changes each byte that is not
  a letter, a digit or one of `_.:-` and space to `_`.
- Each other result gives 502 with the error
  `the facilitator did not verify the payment` or
  `the facilitator did not settle the payment`. The causes are: memory,
  resolve, connect, timeout, io, too_large, http, http_status, bad_json
  and contract (`src/x402.h`).

## Count log

With `--count-log PATH` the server adds one line to the file at `PATH`
for each reply, and flushes the file after each line. Without the flag
there is no log. The server sends no data to another host for its
counts. A line has 7 fields with a tab between them:

```text
<seq>	<method>	<route>	<tool>	<http_status>	<x402_state>	<amount>
```

| Field | Value |
|---|---|
| `seq` | the count of the replies of this server process, from 1 |
| `method` | `GET`, `POST`, or `-` for a different method or a bad head |
| `route` | a route of the table, or `-` |
| `tool` | a tool name, or `-` |
| `http_status` | the status of the reply |
| `x402_state` | a state of the table below |
| `amount` | the price in atomic units for `settled`, else `0` |

| State | Reply |
|---|---|
| `free` | each reply with no payment step: a free route, an error before the flow, 503 for `drift`, or a tool that did not run to its end |
| `challenge` | 402 for a call with no `PAYMENT-SIGNATURE` |
| `verify_fail` | 402 for a header that does not decode, or a `/verify` refusal |
| `settle_fail` | 402 for a `/settle` refusal |
| `settled` | 200 with `PAYMENT-RESPONSE` |
| `upstream_err` | 502: the facilitator gave no valid reply |

Each text field is a constant of `src/serve.c`. The log has no address,
no payer, no header value, no body byte and no time. A connection that
gets no reply gets no line.

## Limits and security

- The default address is the loopback address `127.0.0.1`. The server
  has no TLS. For a public host, put a TLS reverse proxy before the
  server and give the public address to `--public-url`.
- The server handles one connection at a time. A slow client can hold it
  for the time limits of one request. The reverse proxy must set the
  limits for clients.
- `src/serve.c`, `src/x402.c` and `src/b64.c` use libc and POSIX only:
  no TLS library, no HTTP library and no shell.
- The memory limits of `docs/MCP.md` apply to each message. The server
  keeps no state between requests, except the count of the log lines.
- An HTTP client cannot give a file path to a tool (`allow_path` 0), and
  cannot give the checkout path of `drift`.

## The test rows

`build/servetool` (`test/servetool.c`) and the loopback facilitator
`build/x402stub` (`test/x402stub.c`) test the server. They use `fork`
and `execv`, the loopback address and a port that the system selects.
They use no shell, no temporary directory and no host other than
`127.0.0.1`.

| Command | Checks |
|---|---|
| `build/servetool --unit` | 6 checks in the test process: Base64, the JSON line change, the HTTP reader, the x402 wire text, `allow_path` 0 and the count log line |
| `build/servetool --stub` | 10 checks of `build/x402stub` through the client of `src/x402.c` |
| `build/servetool --integration [--count-log PATH]` | `build/langc serve` with `build/x402stub`: the 5 rows below |
| `build/servetool --negative KIND` | exit 1 for `bad-402`, `bad-replay` and `bad-path` |
| `build/servetool --testnet-selftest --count-log PATH` | the 4 checks of the public test-network row with `build/x402stub` as the facilitator: the 6 offline `serve testnet` rows below. It reads no environment variable |
| `build/servetool --testnet --count-log PATH` | the public test-network row (the last section). It is not a part of `make check` |
| `build/servetool --negative KIND` (S19 kinds) | exit 1 for `testnet-mainnet`, `testnet-overcap`, `testnet-replay` and `testnet-leak` |

The gate rows are `serve unit: 6 passed`, `serve startup: 5 of 5`,
`serve routes: 7 of 7`, `serve http: 6 passed`, `serve x402: 14 passed`,
`serve count log: 1 of 1` and `serve negatives: 3 of 3` (the serve block
of `test/gate.sh`). The S19 gate rows are
`serve testnet selftest: 4 of 4`, `serve testnet stub stats: 1 of 1`,
`serve testnet count log: 1 of 1`, `serve testnet stop rule: 1 of 1`,
`serve testnet guards: 35 of 35`, `serve testnet redaction: 1 of 1`,
`serve testnet absent input: 1 of 1` and
`serve testnet negatives: 4 of 4`. The gate makes no call to a public
network: the self-test uses `build/x402stub` as the facilitator, and the
gate starts the live mode only with the 3 inputs unset, where the tool
must stop before the first request.

## The public test-network row

`make check-testnet` runs
`build/servetool --testnet --count-log build/testnet-count.tsv`. It is
the only test command that sends requests to a public facilitator and a
public test network (`base-sepolia`). It is not a part of `make check`.
It needs the network, a local TLS proxy and 3 inputs from the
environment. The repository has no default for these inputs.

| Variable | Rule |
|---|---|
| `RAMPART_PAY_TO` | Necessary. The address that receives the payment. `langc serve` gets it as `--pay-to` |
| `RAMPART_FACILITATOR_URL` | Necessary. An `http://` base URL with the host `127.0.0.1`: the address of the local TLS proxy. `langc serve` gets it as `--facilitator` |
| `RAMPART_X402_PAYMENT` | Necessary. One pre-signed `PAYMENT-SIGNATURE` value (see `The payment value`) |

Before the first request, the tool does 20 checks of the 3 inputs. If
one check fails, the tool sends 0 requests, prints
`FAIL: serve testnet: TEXT` and `serve testnet: 0 of 4`, and exits with
the code 1. The checks refuse a payment that has a network other than
`eip155:84532`, a different asset, an amount that is not `10000`, a
different receiver, a payer that is the receiver, or less than 60 s of
validity. No check prints a value.

### The 4 checks

The tool starts `build/langc serve` with `--network base-sepolia`,
`--port 0` and `--max-requests 4`. Then it sends 4 requests to
`POST /v1/tools/list-base` with the body `{}`.

| Check | Request | Pass condition | Spend |
|---|---|---|---|
| 1 `unpaid 402` | No `PAYMENT-SIGNATURE` header | HTTP 402 with one `accepts` item: `exact`, `eip155:84532`, the amount `10000`, the test USDC asset and the `payTo` of `RAMPART_PAY_TO` | 0 |
| 2 `verify refusal` | A payment with a correct format and a signature of a different signer | HTTP 402 with a refusal text that only the `/verify` call of the facilitator can give. This shows that the proxy, TLS and the `/verify` wire text are correct | 0 |
| 3 `paid call` | The payment of `RAMPART_X402_PAYMENT` | HTTP 200 with the tool output and a `PAYMENT-RESPONSE` receipt: `success` true, the network `eip155:84532` and a transaction of 32 bytes | `10000` |
| 4 `replay refusal` | The same payment again | HTTP 402 and no tool output | 0 |

The spend cap for one run is `10000` atomic units of the test USDC
(0.01 USDC). The first check that fails stops the sequence, and each
later check prints `not run`. The tool sends check 3 only after checks 1
and 2 pass, thus an incorrect proxy, an incorrect key or an absent
network has a cost of 0. The tool sends each check one time only.

The count log must have exactly 4 rows, one for each request, with the
states `challenge`, `verify_fail`, `settled`, and `verify_fail` or
`settle_fail`. The amounts must be 0, 0, `10000` and 0.

### The local TLS proxy

`src/x402.c` uses plain `http://` only, thus a proxy on the loopback
address must make the HTTPS call to the facilitator. The proxy is not a
part of the repository. It must obey these rules:

1. It listens on `127.0.0.1` only, uses plain HTTP/1.1, and handles one
   request at a time.
2. It sends only the `POST` requests for the `/verify` path and the
   `/settle` path of the base URL to the facilitator, with the same
   path. All other requests get 404 and no upstream call.
3. It uses TLS 1.2 or later. It checks the certificate and the host
   name of the facilitator against the system trust store.
4. The upstream request has the `Host` of the facilitator,
   `Content-Type: application/json`, `Accept: application/json`,
   `Accept-Encoding: identity`, `Content-Length`, `Connection: close`
   and the body bytes with no change.
5. If the facilitator needs an authentication header, the proxy adds
   it. The proxy gets the header from its own environment and does not
   write the value to a disk, a log or the terminal.
6. The reply to `langc serve` has the upstream status code with no
   change, `Content-Type: application/json`, `Content-Length`,
   `Connection: close` and the full body. It has no `Transfer-Encoding`
   header: the proxy removes the chunked encoding. The body limit is
   60000 bytes, and a larger body gives 502.
7. The proxy follows no redirect: a 3xx reply gives 502. The time limit
   for one upstream call is 25 s (504). This is less than the 30000 ms
   limit of `src/x402.c`.
8. The proxy log has one line for each request: the method, the path,
   the upstream status, the number of body bytes and the time. It has
   no header value and no body byte.

### The payment value

`RAMPART_X402_PAYMENT` is the RFC 4648 Base64 text (with `=` padding,
1 line) of this JSON text:

```text
{"x402Version":2,"accepted":A,"payload":{"signature":"SIG","authorization":{"from":"PAYER","to":"PAY_TO","value":"10000","validAfter":"0","validBefore":"T1","nonce":"NONCE"}}}
```

- `A` is the `accepts[0]` object of the 402 reply (check 1), byte for
  byte.
- `SIG` is the EIP-712 signature of
  `TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)`
  with the domain `name` `USDC`, `version` `2`, `chainId` 84532 and the
  `base-sepolia` asset of the table in `x402 payment flow` as
  `verifyingContract`.
- `T1` is the sign time plus 600 (decimal seconds). `NONCE` is `0x` and
  64 random hex digits. `PAYER` has `10000` atomic units or more of the
  test USDC and is not `PAY_TO`.
- Sign with a keystore tool. Do not put a key on a command line, in a
  file of the repository or in a log.
- One payment is for one run. A run that fails after the tool sent
  check 3 needs a new payment.

### Output and exit codes

On a full pass, the standard output has these 6 rows and the standard
error is empty:

```text
serve testnet check 1 unpaid 402: ok
serve testnet check 2 verify refusal: ok
serve testnet check 3 paid call: ok tx_format=ok amount=10000
serve testnet check 4 replay refusal: ok refused_at=verify
serve testnet count log: 1 of 1
serve testnet: 4 of 4
```

`refused_at` is `verify` or `settle`: a facilitator can refuse a used
nonce at `/verify` or at `/settle`. A check that fails prints
`serve testnet check N NAME: FAIL` on the standard output and
`FAIL: serve testnet: NAME` on the standard error.

The tool prints pass and fail rows only. It prints no key, no
`PAYMENT-SIGNATURE` value, no payer, no `payTo` address, no
`PAYMENT-RESPONSE` value, no transaction hash, no request body, no
reply body and no facilitator URL. It examines the transaction in
memory and prints `tx_format=ok`. If an output line can contain an
address or a hash (for example, it has the substring `0x`), the tool
prints `FAIL: serve testnet: redaction` in its place and the run fails.
The count log has no address (`Count log`).

| Exit code | Condition |
|---|---|
| 0 | `serve testnet: 4 of 4` and `serve testnet count log: 1 of 1` |
| 1 | An input check, a live check, the count log check or the redaction check failed |
| 2 | Usage error |

### The recorded run

No live run is recorded. S19 closed on 2026-12-08 with the offline rows
only (Q-S19-7 (a)): `make check` does the 4 checks against
`build/x402stub` (`serve testnet selftest: 4 of 4`). No live run on
`base-sepolia` is planned: slice S19b is withdrawn (Q-S19b-1 (a),
`docs/PLAN.md`, section 14). An operator can do the run with the
operator's own inputs: the subsections above give the proxy, the
payment value, the output and the exit codes.
