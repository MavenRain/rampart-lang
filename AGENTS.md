# rampart-lang notes for agents

Status: S22 DONE (close). The TinyCC compiler `build/langc` and the
Wasm runner `build/rampartd` are built. The base is pinned to
telcoin-network commit `6167184c0`: 54 base spans and 17 laws.

## When to use it

Use it to state and prove attack properties of the telcoin-network p2p
layer at a pinned SHA. The table in `README.md` says when to use something
else. `skills/rampart-lang/SKILL.md` gives the routing table, the guest
mode and the kit mode, and the 5 verified examples G1 to G5.

## Build and test

- `make build` builds the 14 binaries (`build/mintool` is one of them).
- `make check` is the offline gate. Run it serially when you keep the log.
- `make demo` is the offline demo (`docs/DEMO.md`).
- `make check-baseline` is the offline equal-output check for the Python
  baseline programs. The Rust baseline files are fixed text: do not
  change, compile or run them.
- Do not run `make check-testnet` or `make tokens` unless the USER
  supplies the credentials and the inputs and asks for the run.
- Tests are in C (host) and in rampart-lang (guest). Do not add a Node,
  Python or shell test harness.

## Rules for changes

- `design/DESIGN.md` section 11 is verbatim. Do not edit it.
- Each base name cites `path:start-end` in telcoin-network at `6167184c0`
  (`pins/spans.tsv`). `build/mintool` checks the rows of
  `docs/R2-MINIMALITY.md`. Do not add a base name without a citation.
- Read telcoin-network only at the pin, for example with
  `git show 6167184c0:<path>`. Do not copy Rust source into this repo.
- A question that is not ruled stays open in `docs/PLAN.md` section 1.2.
- Do not put a wallet address, a facilitator URL, a signed payment
  payload or an API key in the repo (`OI-5`).
- Use pure ASCII. Do not use em dashes or en dashes.

## Tools for agents

- `build/langc check --json [--pins pins/spans.tsv] FILE`: one of 22
  `REFUSE_*` codes, a fix hint, progress counts and pin status.
- `build/langc fmt [--check] FILE`: the canonical printer.
- `build/langc explain CODE`, `build/langc base`, `build/langc law ID`,
  `build/langc span NAME`: catalog queries (22 codes, 54 spans, 17 laws).
- `build/langc pins verify`, `build/langc pins bump`,
  `build/langc pins gate`: span drift against `RAMPART_TN`.
- `build/langc mcp`: the stdio MCP server (protocol `2025-11-25`, 7 tools,
  1 MiB maximum line, `docs/MCP.md`).
- `build/langc serve`: the HTTP/1.1 x402 v2 server (9 routes, $0.01 to
  $0.20 USDC on Base, no file path arguments, `docs/SERVE.md`).
- `build/rampartd replay [--json] [--properties FILE] WASM TRACE`: the
  stateless T1 Wasm replay and the T2 JCS report (`docs/DEMO.md`).
- `skills/rampart-lang/SKILL.md`: the agent skill with G1 to G5.

## Funding and discovery

- Funding: `.github/FUNDING.yml` and `funding.json` (`v1.1.1`).
- Discovery: `llms.txt`, `server.json`
  (`io.github.MavenRain/rampart-lang`) and `openapi.yaml` (`3.1.0`).
- Candidate milestones: `docs/MILESTONES.md`. They are candidates only;
  the USER runs any campaign.
