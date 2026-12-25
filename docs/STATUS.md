# rampart-lang status

Date: 2026-12-09. The build implements the slices S0 to S22 of
`docs/PLAN.md` section 14 (the slice S19b is withdrawn). The slice S22
(close) is DONE: the plan is closed. Each count
in this file comes from an offline gate row or from the cited file.
`llms.txt` does not link this file: `test/metatool.c` keeps
`docs/STATUS.md` in `LLMS_DRAFTS`.

## Implemented

- Pin: each base type and each base operation cites a `path:start-end`
  span of telcoin-network at `6167184c0`. The base has 54 spans: 39 in
  `network-libp2p`, 9 in `primary`, 6 in `worker`. `pins/spans.tsv` holds
  the hash of each span.
- Type formers: 15 (`formers/tcc-wasm.md`: 14 DONE, 1 PARTIAL).
- Wasm writer: total, Wasm 1.0, 0 imports, 47 exported functions, 35 MVP
  opcodes, 23 bounded list carriers.
- Laws: 17 (10 DISCHARGED, 2 ASSUMED, 2 AT TARGET, 3 EXTERNAL).
- Refusals: 22 `REFUSE_*` codes.
- Targets: the T1 Wasm ABI, and the T2 JSON report that `rampartd` writes
  when it replays a trace.
- Demo: `make demo` is offline. `docs/DEMO.md` gives the story and the
  claim map. The demo trace has 42 steps, 43 calls, 62 asserts and 0
  overflows.
- MCP: `langc mcp` (protocol `2025-11-25`, 7 tools).
- HTTP: `langc serve` (9 routes, x402 v2, `$0.01` to `$0.20` USDC on Base
  for each call).
- Discovery and funding metadata: `server.json` (`0.1.0`), `openapi.yaml`
  (`3.1.0`), `funding.json` (`v1.1.1`), `llms.txt` (13 links).
- Token baseline: `docs/TOKEN-BASELINE.md` is an offline estimate
  (`ceil(bytes / 4)`, not a tokenizer count). The 5 `.lang` files have an
  estimate of 916, the 5 Python files 4825 (5.27x), the 5 Rust files 6408
  (7.00x). `make check-baseline` checks that the 5 Python programs give
  the same output as `build/langc eval`. The 5 Rust files are fixed text:
  counted, but not compiled. On 2026-12-08, 10 of 10 outputs were equal.
- R2 minimality: `docs/R2-MINIMALITY.md` gives 1 row for each of the 54
  base spans. `build/mintool` checks the rules (i) to (iv) of Q-S0-3 (a):
  53 of 54 rows pass, and row 31 has a recorded waiver (OI-39).

## Remaining work

No plan work remains in the repository (S0 to S22 DONE, S19b
withdrawn). Outward publishing and operations, for example the public
flip of the repo, each deploy and each registry submission, belong to
the USER (`docs/PLAN.md` sections 1.1 and 9).

`docs/MILESTONES.md` lists 5 candidate milestones (M1 to M5). They are
candidates only; the USER runs any campaign.

## Known limits

Each item is an open item of `docs/PLAN.md` section 15.

- OI-36: `"findings":[]` is always empty in the T2 report, because no T1
  entry in `domain/t1.lang` models a Rust panic site as an `Outcome`
  branch.
- OI-37: the T2 report has no dedicated measure field for law A1 (no net
  score gain) or for law E2 (new-peer budget for a returning peer). The
  existing measures and the 62 passed trace assertions are the evidence.
- OI-38: `make tokens` (the live API count) is not run, because no API
  key is available. The token numbers are the offline estimate.
- OI-39: row 31 (`gossipsub_config`) of the base has no witness and no
  own step. It stays pinned with a waiver (Q-S21-9 (a)).
- OI-40: the symbol map in `src/pinmap.c` does not give each model symbol
  of the rows 38, 43 and 54. `test/mintool.c` adds a checked supplement
  table for these 3 rows (Q-S21-10 (a), Q-S21-11 (a)).

## Internal boundaries

- `src/`: the compiler `langc` and the host `rampartd`. S21 and S22 do
  not change `src/`. `src/pinmap.c` maps model symbols to base rows.
- `domain/domain.lang`: the model of the base. `domain/t1.lang`: the T1
  entries.
- `pins/spans.tsv`: the span hashes. The pin check is SKIPPED when
  `RAMPART_TN` is not set, thus `make check` sends 0 network requests.
- `test/gate.sh` and `test/review.sh`: the gate rows and the review
  regressions. `test/*.c`: the C99 test tools (for example `mintool`,
  `metatool`, `tokcount`).
- `test/law/*.lang`, `test/eval/*.lang`, `examples/skill/*.lang` and
  `domain/t1.lang`: the corpus in which each minimality witness must be.
