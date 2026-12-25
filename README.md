# rampart-lang

rampart-lang is a Cubical TT language that proves attack properties of the
telcoin-network p2p layer at a pinned commit: OOM, DoS, privilege
escalation, arbitrage, eclipse, ban evasion and stale records. Its base is
a minimal span of structs, impls and free fns from 3 telcoin-network
paths at commit `6167184c0`: 54 pinned spans (39 in network-libp2p, 9 in
primary and 6 in worker). Each base name cites a file and a line range,
and a gate row hashes each cited span. The checker refuses any program
that can have a runtime error. The compiler emits a total Wasm module with
0 imports. The language comes from lang-template with the tcc-wasm host.
The license is MIT OR Apache-2.0.

Status: S22 DONE (close). Done: the kernel
(15 type formers: 14 DONE, 1 PARTIAL), the total Wasm writer, the 54
span pins, the 17 laws (10 DISCHARGED,
2 ASSUMED, 2 AT TARGET, 3 EXTERNAL), the T1 Wasm ABI and the `rampartd`
T2 JSON replay, the `langc mcp` server, the `langc serve` x402 v2 server,
the discovery and funding metadata, the offline token baseline
(`OI-38`), the offline `make demo` (`docs/DEMO.md`), 5 candidate
milestones (`docs/MILESTONES.md`), and the R2 minimality gate (53 of 54
rows pass; `OI-39`, `OI-40`). The plan is `docs/PLAN.md` (closed) and
the status is `docs/STATUS.md`.

## What an agent gets

- Compact proofs. The 5 worked examples G1 to G5 take 916 estimated
  tokens (3659 bytes) in rampart-lang. The same 5 programs take 4825
  estimated tokens (19289 bytes, 5.27x) in Python and 6408 estimated
  tokens (25624 bytes, 7.00x) in Rust, and 10 of 10 outputs were equal
  on 2026-12-08. These numbers are an offline estimate, `ceil(bytes / 4)`,
  and not a tokenizer count. The API route `make tokens` was not run
  (`OI-38`). See `docs/TOKEN-BASELINE.md`.
- Diagnostics that a machine can read. `langc check --json` writes one
  RFC 8785 JCS line with one of 22 `REFUSE_*` codes, a fix hint, progress
  counts and the pin status of each cited span.
- One canonical syntax. `langc fmt` gives one canonical form for each
  program.
- Local and paid agent interfaces. `langc mcp` serves 7 authoring tools on
  stdio JSON-RPC 2.0 (MCP `2025-11-25`). `langc serve` gives 9 HTTP routes
  behind x402 v2 ($0.01 to $0.20 USDC on Base).
- Total trace replay. `build/langc --kit build domain/t1.lang` emits a
  Wasm 1.0 module with 0 imports (47 exported functions, 35 MVP opcodes,
  23 bounded list carriers). `rampartd` replays a trace on it.

## When to reach for rampart-lang

| Use rampart-lang when | Use something else when |
|---|---|
| You state an attack property of the telcoin-network p2p layer (network-libp2p, primary and worker `src/network`) at a pinned SHA. | The property is about consensus safety of the Bullshark DAG outside the network modules. |
| The property is a resource bound: memory, work per attacker byte, reserved slots or permits. | The bug is in the EVM or in execution. |
| The property is about roles: no low-role peer changes high-role state. | The network is another libp2p network. The base is specific to telcoin-network. |
| The property is a no-gain rule: no attacker cycle gains score, permits or slots. | You need crypto soundness. Signatures and hashes are assumptions here. |
| You must know when an upstream change makes a proof stale (span hashes). | You need a working exploit. There is no Rust PoC target. |

## Demo

```sh
make demo
```

`make demo` is offline. It runs these commands and writes only below
`build/demo/`:

```sh
build/langc --kit build domain/t1.lang -o build/demo/t1.wasm
build/rampartd replay build/demo/t1.wasm test/traces/demo.trace
build/rampartd replay --json build/demo/t1.wasm test/traces/demo.trace
```

The trace `test/traces/demo.trace` is one run with an inbound flood, a
sync flood, a score cycle and a ban evasion try. The replay gives 42
steps, 43 calls, 62 asserts and 0 overflows. It shows laws D2 (committee
reserve), O1 (bounded memory), A1 (no score gain) and E2 (ban evasion).
The T2 JSON report has no dedicated measure field for A1 or E2 (`OI-37`).
`docs/DEMO.md` gives the walkthrough, the expected output and the
disclosures.

## Tools

| Tool | Function |
|---|---|
| `langc check --json` | Checks a program. Gives one JCS line with a `REFUSE_*` code, a fix hint, progress counts and pin status. |
| `langc fmt` | Prints the canonical form. `--check` only compares. |
| `langc explain` | Explains one of the 22 `REFUSE_*` codes. |
| `langc base` | Lists the 54 base names with their cited spans. |
| `langc law` | Shows one of the 17 laws. |
| `langc span` | Shows the pinned span of one base name. |
| `langc pins verify`, `langc pins bump`, `langc pins gate` | Finds span drift against a telcoin-network checkout (`RAMPART_TN`). |
| `langc mcp` | The stdio MCP server with 7 tools (`docs/MCP.md`). |
| `langc serve` | The HTTP/1.1 server with 9 routes and x402 v2 payment (`docs/SERVE.md`). |
| `rampartd replay` | Replays a trace on a T1 Wasm module. `--json` gives the T2 report (`docs/DEMO.md`). |

## Files

| Path | What |
|---|---|
| `design/DESIGN.md` | Sources, threat model, model shape, attack classes, laws, span pins, the request. |
| `docs/PLAN.md` | Readings, route, base table, slices, rulings, open items. |
| `AGENTS.md` | Notes for coding agents. |
| `SPEC.md` | The specification. |
| `formers/FORMERS.md` | The type formers. `formers/tcc-wasm.md` gives their status on the tcc-wasm host. |
| `probe/CAPABILITY.md` | The host probe. |
| `docs/STATUS.md`, `docs/VALIDATION.md` | The status and the gate results. |
| `docs/host/README.md` | How to build and test the host kit. |
| `src/`, `test/` | The language and the kit. |
| `docs/MCP.md` | The `langc mcp` protocol and its 7 tools. |
| `docs/SERVE.md` | The `langc serve` routes, the x402 v2 flow, the prices and the count log. |
| `docs/T1-ABI.md` | The frozen T1 Wasm ABI: 47 entries and 23 carriers. |
| `docs/TOKEN-BASELINE.md` | The offline token estimate for G1 to G5 against Python and Rust. |
| `skills/rampart-lang/SKILL.md` | The agent skill: routing table, modes and the 5 worked examples. |
| `llms.txt` | The link index for agents. |
| `server.json` | The MCP Registry manifest (version `0.1.0`). |
| `openapi.yaml` | The OpenAPI `3.1.0` contract of `langc serve`. |
| `funding.json` | The funding manifest (`v1.1.1`). |
| `domain/` | The domain carriers, ops and laws (`domain.lang`) and the T1 entries (`t1.lang`). |
| `pins/spans.tsv` | The 54 cited spans and their SHA-256 hashes. |
| `examples/skill/` | The 5 worked examples G1 to G5. |
| `docs/DEMO.md` | The offline demo: commands, trace walkthrough, claim map, disclosures. |
| `docs/MILESTONES.md` | The candidate milestones. |
| `docs/R2-MINIMALITY.md` | The minimality table of the 54 base spans, checked by `build/mintool`. |

## Build and test

- `make build` builds the 14 binaries with TinyCC.
- `make check` runs the offline gate.
- `make demo` runs the offline demo.
- `make check-baseline` compares the outputs of the Python baseline
  programs with the `langc` outputs. It is offline and it needs `python3`.
  The Rust baseline files are fixed text: counted, but not compiled.

`make check-testnet` and `make tokens` are not a part of `make check`.
They need the network and inputs or keys from the USER.

## Funding

- GitHub Sponsors: `.github/FUNDING.yml` and `funding.json` (`v1.1.1`).
- Paid HTTP endpoints with x402 v2: `docs/SERVE.md`.
- Candidate milestones: `docs/MILESTONES.md`. They are candidates only;
  the USER runs any campaign.

## License

MIT OR Apache-2.0. See `LICENSE-MIT` and `LICENSE-APACHE`.
