# rampart-lang plan

rampart-lang is a Cubical TT language for one job: to prove attack
properties of the telcoin-network p2p layer at a pinned commit. The classes
are OOM, DoS, privilege escalation, arbitrage, eclipse, ban evasion and
stale records. The base is a minimal span of structs, impls, free fns and
constants from three paths of telcoin-network at `6167184c0`. Each base
name cites `path:start-end`, and a gate row hashes each cited span. A model
is a Mealy step over a codata event trace. A host (`rampartd`) replays a
trace through the compiled module and reports verdicts. No program can have
a runtime error.

The design is `design/DESIGN.md`: the sources, the threat model, the model
shape, the attack classes, the laws, the numbers, the span pins, the four C
programs and the request, verbatim. This file gives the readings of the
request, the route, the slices and the open questions. "design sec N" is
section N of `design/DESIGN.md`. A reading that is not ruled stays a
recommendation.

Status: S6 DONE (2026-11-14): the base. `domain/domain.lang` keeps the
kernel part (line 3 of the file gives its extent) and adds the carriers `PeerId`, `IpAddr`,
`Multiaddr` and `BlsPublicKey`, 13 cited constants, the `Params` record and
`paramsAt` (section 1.6). The 40 spans of section 13 are CONFIRMED.
Now: S7 DONE (2026-11-29): peers: score, penalty, bans, the peer table;
laws A1, E1, E2, P1 (section 6). The S7 gate passes (section 10, S7 gate
counts). Next: S8 (section 14).

## 1. Rulings and questions

### 1.1 Rulings

| Date | Ruling | Source |
|---|---|---|
| 2026-11-12 | Name: rampart-lang. Repo MavenRain/rampart-lang, private at creation. The USER makes it public. Not chosen: siege-lang, bulwark-lang. | USER, S0 |
| 2026-11-12 | T1 (primary): a Wasm module and a TinyCC C host `rampartd`, from the lang-template `hosts/tcc-wasm` kit (HEAD 5265a2a). One total Wasm module. `rampartd` replays recorded or generated peer, gossip and request traces and reports verdicts. Differential tests under node and wasmtime. | USER, S0 |
| 2026-11-12 | Extra target: T2 JSON report. For each property: the verdict, the resource bound, the law counts and the cited Rust `path:start-end` spans. | USER, S0 |
| 2026-11-12 | Not chosen: native C through TinyCC (a new host kit), Rust test export as primary, Lean 4 export as primary, Rust PoC or regression export, Lean 4 theorem export, SMT-LIB 2 export. | USER, S0 |
| 2026-11-12 | Fidelity: pinned reading and span hashes. Each base type and op cites `path:start-end` at telcoin-network `6167184c0`. A gate row hashes the cited spans. When an upstream bump changes a span, the gate fails until someone reads the span again. Constants are copied with their citations. Not chosen: tool-extracted constants, no drift check. | USER, S0 |
| 2026-11-12 | x402 route: `langc serve`, an HTTP server in C that tcc builds. It links libcurl for the facilitator verify and settle calls and runs behind a TLS proxy. Same tools as `langc mcp`, plus MCP streamable HTTP at `/mcp`. The repo ships `server.json`, `openapi.yaml`, `llms.txt` and `funding.json`. Stated as the default in the question; the USER did not change it. | USER, S0 |
| 2026-11-12 | Host: TinyCC. `langc`, `langc mcp`, `langc serve` and `rampartd` are C99 that TinyCC builds. | USER, S0 |
| 2026-11-12 | Each deploy, each registry submission, each AgentFund campaign and the payTo wallet are USER steps. The repo holds no wallet address that Claude made up. | USER, S0 |
| 2026-11-12 | Q-S0-1 (a): A failed check is a value of a sum type (`Verdict`, `Admit`, `Outcome`). A Rust panic site in a cited span is an explicit `Outcome` branch. A trace that reaches it is a FINDING in the T2 report, not a trap (pontoon 9ab466c:39). | USER, S1 |
| 2026-11-12 | Q-S0-2 (a): The event trace is codata (`Stream Event`, the dual of the cell monad). Each modeled impl is a Mealy step `S -> Event -> S x Out`. The state is in a state cell monad. No other former. | USER, S1 |
| 2026-11-12 | Q-S0-3 (a): The four-part rule of design sec 8: (i) inside the three paths, (ii) cites `path:start-end`, (iii) one example uses it, (iv) no admitted op is a composition of other admitted ops. A minimality table and a gate row in S21. "Minimal" is relative to the example corpus. It is not a theorem. | USER, S1 |
| 2026-11-12 | Q-S0-4 (a): Opaque carriers with no op except the decidable equality that the span uses. Each cites its first use in the three paths. | USER, S1 |
| 2026-11-12 | Q-S0-5 (a): The Swarm, tokio and the transport are the environment. Each async fn is atomic steps between the cited await points. A race below that grain is EXTERNAL (law X2). A bounded channel is a bounded queue value with a cited capacity. | USER, S1 |
| 2026-11-12 | Q-S0-6 (a): It controls the event order, the bytes of up to `f` peers within the frame cap, and any number of fresh PeerIds under the span's admission rules. It cannot forge a signature or break a hash. `n` and `f < n/3` are in `Params`. | USER, S1 |
| 2026-11-12 | Q-S0-7 (a): Logical time is the trace index. Each Rust `Duration` or `Instant` is a count of `Tick` events from a cited constant. No wall clock. | USER, S1 |
| 2026-11-12 | Q-S0-8 (a): Each law is an inductive invariant over the Mealy step. Its proof is a core term that the kernel checks. Evaluation decides closed goals. A later slice (S11) adds a linear integer arithmetic procedure that emits a core certificate, which the kernel checks again. No trusted oracle. The USER saw the FOR USER ATTENTION note in the question. | USER, S1 |
| 2026-11-12 | Q-S0-9 (a): Integers only. `u64` and `usize` are bounded naturals. Each `saturating_*` and `checked_*` op maps to one total op (gavel 86c2f30). The `f64` of `peers/score.rs` is a fixed-point integer at a cited scale, rounded against the property under proof. The gap to IEEE `f64` is EXTERNAL (law X1). | USER, S1 |
| 2026-11-12 | Q-S0-10 (a): The memory measure stays at or below a cap that depends only on `Params`, for each trace. | USER, S1 |
| 2026-11-12 | Q-S0-11 (b): The same, and liveness (an honest request is served within `k` steps) in v1. "The same" is the text of (a) up to "committee peers". Law X4 leaves EXTERNAL; section 1.3 gives its form (law D3). Edits: PLAN sections 1.3, 6, 12, 14 (S8), 15 (OI-13); design secs 2.2, 4, 10. | USER, S1 |
| 2026-11-12 | Q-S0-12 (a): The role lattice comes from the span (for example `unknown < known < committee < trusted < self`). Non-interference on the high projection. | USER, S1 |
| 2026-11-12 | Q-S0-13 (a): Resource arbitrage (no positive cycle in a scored resource) and information arbitrage (a bound on the gossip lead for a batch or a certificate). The USER saw the FOR USER ATTENTION note in the question. | USER, S1 |
| 2026-11-12 | Q-S0-14 (a): Eclipse, ban evasion, stale or replayed records. | USER, S1 |
| 2026-11-12 | Q-S0-15 (a): The draft table of section 13 is the starting list for S6. S6 confirms each span. | USER, S1 |
| 2026-11-12 | Q-S0-16 (a): One row per name with the sha256 of the exact line range. `langc pins verify` prints SAME or CHANGED. The gate row prints `pins: SKIPPED (no RAMPART_TN)` when it cannot run. `langc pins bump NEWSHA` finds each item again by name. | USER, S1 |
| 2026-11-12 | Q-S0-17 (a): One schema, with a version. It is also the property section of `check --json`. | USER, S1 |
| 2026-11-12 | Q-S0-18 (a): A line-based text format in `test/traces/`, one event per line, that `rampartd` reads. | USER, S1 |
| 2026-11-12 | Q-S0-19 (a): The draft in `README.md`. | USER, S1 |
| 2026-11-12 | Q-S0-20 (a): pontoon-lang a82331d: the Cubical TT kernel and the total Wasm writer, a port of barter-lang df78228 and a8f0f52 (pontoon 9ab466c:64). | USER, S1 |
| 2026-11-12 | Q-S0-21 (a): Its own C99 Wasm interpreter; node and wasmtime are oracles in the gate (pontoon 9ab466c:65). | USER, S1 |
| 2026-11-12 | Q-S0-22 (a): S3 changes it: R0 makes a trap a failure on each target (pontoon 9ab466c:80; barter a8f0f52). | USER, S1 |
| 2026-11-12 | Q-S0-23 (a): The four buckets; `laws_discharged` counts DISCHARGED rows only (pontoon 9ab466c:78). | USER, S1 |
| 2026-11-12 | Q-S0-24 (a): The ten codes of section 7. | USER, S1 |
| 2026-11-12 | Q-S0-25 (a): JSON POST routes for the tools and MCP streamable HTTP at `/mcp`, each behind x402 (pontoon 9ab466c:67). | USER, S1 |
| 2026-11-12 | Q-S0-26 (a): Four: check a property (with its T2 report), explain a refusal, list the base span with citations, report span drift against a newer telcoin-network SHA. | USER, S1 |
| 2026-11-12 | Q-S0-27 (a): Tiered: $0.01 for fmt, explain, list-base, show-law and show-span; $0.05 for a property check with its T2 report; $0.20 for a drift report (pontoon 9ab466c:68 shape). | USER, S1 |
| 2026-11-12 | Q-S0-28 (a): USDC on Base mainnet; base-sepolia in tests (pontoon 9ab466c:69). | USER, S1 |
| 2026-11-12 | Q-S0-29 (a): A `packages` entry and a `remotes` entry, name `io.github.MavenRain/rampart-lang` (pontoon 9ab466c:70). | USER, S1 |
| 2026-11-12 | Q-S0-30 (a): OpenAPI 3.1; each route lists its 402 response with the x402 body schema and the price (pontoon 9ab466c:71). | USER, S1 |
| 2026-11-12 | Q-S0-31 (a): `.github/FUNDING.yml`, `funding.json`, `llms.txt`; no `.well-known/ai-donate.json` (pontoon 9ab466c:72). | USER, S1 |
| 2026-11-12 | Q-S0-32 (a): `langc serve` writes a local count log; nothing leaves the host (pontoon 9ab466c:73). | USER, S1 |
| 2026-11-12 | Q-S0-33 (a): This plan lists candidate milestones only; the USER runs any campaign (pontoon 9ab466c:74). | USER, S1 |
| 2026-11-12 | Q-S0-34 (a): The README gets the section "What an agent gets" in ROI terms (pontoon 9ab466c:75). | USER, S1 |
| 2026-11-12 | Q-S0-35 (a): A local C stub facilitator and a public test-network row in the gate; the gate fails when the network or a test input is absent (pontoon 9ab466c:76). | USER, S1 |
| 2026-11-12 | Q-S0-36 (a): count_tokens on programs with equal outputs (pontoon 9ab466c:77). | USER, S1 |
| 2026-11-12 | Q-S1-1 (a): X4 becomes law D3 in DISCHARGED: in each trace that meets the premise of Q-S1-2, an admitted request from an honest peer (scope Q-S1-3) gets its response or an explicit refusal Outcome within k step events; k depends only on Params. Kernel-checked inductive invariant, S11 LIA certificate. Counts: DISCHARGED 9 to 10, EXTERNAL 4 to 3. Law D3 names the bound `t`. Edits: PLAN sections 1.3, 6, 12, 14 (S8), 15 (OI-13); design secs 2.2, 4, 10. | USER, S1 |
| 2026-11-12 | Q-S1-2 (b): Same window premise inside the D3 statement, but no ASSUMED row: the scheduler gap joins law X3 (transport and runtime internals, EXTERNAL). ASSUMED stays 2. The window premise (from (a)): in each window of `w` events (`w` in `Params`), the environment delivers a step to each ready handler; the adversary keeps all other order control. | USER, S1 |
| 2026-11-12 | Q-S1-3 (a): Only requests from honest committee peers, which have reserved capacity under law D2. Unknown and known non-committee peers have no liveness claim in v1. | USER, S1 |
| 2026-11-12 | Q-S4-1 (a): The state cell monad is Kleisli defs in `domain/domain.lang`: `St S A := S -> Prod S A` and the Mealy step `Mealy S E O := S -> E -> Prod S O`. The kernel does not change. | USER, S4 |
| 2026-11-13 | Q-S5-1 (a): `langc pins bump NEWSHA --tn DIR [--spans FILE]` hashes each span at NEWSHA. For each row that changed, it finds the declaration again by name in the file at NEWSHA and keeps the old line count. It prints one row for each name with FOUND, AMBIGUOUS (all lines) or MISSING. It does not change `pins/spans.tsv`. A human or an agent confirms each new span. | USER, S5 |
| 2026-11-13 | Q-S5-2 (a): With `RAMPART_TN` unset or empty, the gate row prints `pins: SKIPPED (no RAMPART_TN)` and passes. With `RAMPART_TN` set to a checkout that does not have the pin object, the row prints `FAIL pins: RAMPART_TN has no 6167184c0` and the gate fails. | USER, S5 |
| 2026-11-13 | Q-S5-3 (a): `langc pins hash --tn DIR [--spans FILE]` reads rows of 4 or 5 columns and prints each row with the sha256 of its span at the pin. `pins/spans.tsv` comes from this command, not from a hand edit. | USER, S5 |

The seed is `bin/new-lang.sh rampart-lang tcc-wasm` from lang-template
5265a2a. The kit gives the parser, the checker, the evaluator, the lowering
and the Wasm writer. No kit emits a C trace host, a JSON report, a span pin
checker, an MCP server or an HTTP server, so these are new code.

Carried default, not ruled for rampart-lang: proofs are guest-language
terms only (quorum-lang ruling, 2026-10-25). Lean export is not a target.

### 1.2 Questions for the USER (S0)

S1 ruled each item on 2026-11-12. Section 1.1 has one row per
ruling.

Option (a) is the recommendation. Where a pontoon-lang S1 ruling answers
the same question, option (a) is that ruling, cited as `pontoon
9ab466c:<line>` (pontoon-lang `docs/PLAN.md` at 9ab466c), unless the item
says why not. Two items are FOR USER ATTENTION: Q-S0-8 and Q-S0-13.

Readings of the request:

- Q-S0-1 R0 failures (section 2, design sec 5). (a) A failed check is a
  value of a sum type (`Verdict`, `Admit`, `Outcome`). A Rust panic site in
  a cited span is an explicit `Outcome` branch. A trace that reaches it is
  a FINDING in the T2 report, not a trap (pontoon 9ab466c:39). (b) Leave
  panic sites out of the model, and refuse a span that has one.
  RULED: (a).
- Q-S0-2 R1 formers (section 3, design sec 3). (a) The event trace is
  codata (`Stream Event`, the dual of the cell monad). Each modeled impl is
  a Mealy step `S -> Event -> S x Out`. The state is in a state cell monad.
  No other former. (b) A list trace (finite traces only) and no codata.
  RULED: (a).
- Q-S0-3 R2 minimal span (section 4, design sec 8). (a) The four-part rule
  of design sec 8: (i) inside the three paths, (ii) cites `path:start-end`,
  (iii) one example uses it, (iv) no admitted op is a composition of other
  admitted ops. A minimality table and a gate row in S21. "Minimal" is
  relative to the example corpus. It is not a theorem. (b) The one-way
  rule only: (i) to (iii).
  RULED: (a).
- Q-S0-4 Foreign types (design sec 8). (a) Opaque carriers with no op
  except the decidable equality that the span uses. Each cites its first
  use in the three paths. (b) Refused: refuse each item whose signature
  names a foreign type. Nearly every handler takes a `PeerId`. (c) Admit
  foreign types with their own ops. This breaks "only".
  RULED: (a).
- Q-S0-5 Async and the Swarm (design sec 2.1). (a) The Swarm, tokio and the
  transport are the environment. Each async fn is atomic steps between the
  cited await points. A race below that grain is EXTERNAL (law X2). A
  bounded channel is a bounded queue value with a cited capacity. (b)
  Refused in v1: model interleavings inside a step.
  RULED: (a).
- Q-S0-6 Adversary (design sec 2.2). (a) It controls the event order, the
  bytes of up to `f` peers within the frame cap, and any number of fresh
  PeerIds under the span's admission rules. It cannot forge a signature or
  break a hash. `n` and `f < n/3` are in `Params`. (b) A variant that the
  USER names.
  RULED: (a).
- Q-S0-7 Time (section 5). (a) Logical time is the trace index. Each Rust
  `Duration` or `Instant` is a count of `Tick` events from a cited
  constant. No wall clock. (b) A clock value in each event.
  RULED: (a).
- Q-S0-8 Law discharge. FOR USER ATTENTION. A property over all traces
  needs induction. (a) Each law is an inductive invariant over the Mealy
  step. Its proof is a core term that the kernel checks. Evaluation decides
  closed goals. A later slice (S11) adds a linear integer arithmetic
  procedure that emits a core certificate, which the kernel checks again.
  No trusted oracle. (b) A trusted Presburger oracle in C. Its laws go to
  ASSUMED. (c) Refused as the main mode: bounded checking to depth `k`. It
  stays as a counterexample search that feeds T2.
  RULED: (a).
- Q-S0-9 Numbers (design sec 6.2). (a) Integers only. `u64` and `usize`
  are bounded naturals. Each `saturating_*` and `checked_*` op maps to one
  total op (gavel 86c2f30). The `f64` of `peers/score.rs` is a fixed-point
  integer at a cited scale, rounded against the property under proof. The
  gap to IEEE `f64` is EXTERNAL (law X1). (b) Refused: exact rationals (no
  static size bound). (c) Refused: model `f64` (R0 and exactness).
  RULED: (a).

The attack classes (design sec 4):

- Q-S0-10 OOM (law O1). (a) The memory measure stays at or below a cap
  that depends only on `Params`, for each trace. (b) A cap per structure
  only, with no total.
  RULED: (a).
- Q-S0-11 DoS (laws D1, D2). (a) Amplification `work <= a * attacker bytes
  + b`, per peer and in total, and reserved capacity for committee peers.
  Liveness is not in v1 (law X4, EXTERNAL). (b) The same, and liveness (an
  honest request is served within `k` steps) in v1.
  RULED: (b). Section 1.3 gives the form of the liveness law.
- Q-S0-12 Privilege escalation (law P1). (a) The role lattice comes from
  the span (for example `unknown < known < committee < trusted < self`).
  Non-interference on the high projection. (b) A lattice that the USER
  names.
  RULED: (a).
- Q-S0-13 Arbitrage (laws A1, A2). FOR USER ATTENTION: the least settled
  class. (a) Resource arbitrage (no positive cycle in a scored resource)
  and information arbitrage (a bound on the gossip lead for a batch or a
  certificate). (b) Resource arbitrage only in v1. (c) A reading that the
  USER names.
  RULED: (a).
- Q-S0-14 Similar attacks, v1 set (laws E1, E2, E3). (a) Eclipse, ban
  evasion, stale or replayed records. (b) The four named classes only.
  RULED: (a).

The base and its pins:

- Q-S0-15 Base draft (section 13). (a) The draft table of section 13 is
  the starting list for S6. S6 confirms each span. (b) A smaller list that
  the USER names.
  RULED: (a).
- Q-S0-16 Span pins (design sec 7). (a) One row per name with the sha256
  of the exact line range. `langc pins verify` prints SAME or CHANGED. The
  gate row prints `pins: SKIPPED (no RAMPART_TN)` when it cannot run.
  `langc pins bump NEWSHA` finds each item again by name. (b) Hash whole
  files. Any upstream edit then fails the gate.
  RULED: (a).
- Q-S0-17 T2 report (design sec 7). (a) One schema, with a version. It is
  also the property section of `check --json`. (b) Two schemas.
  RULED: (a).
- Q-S0-18 Trace format (S14). (a) A line-based text format in
  `test/traces/`, one event per line, that `rampartd` reads. (b) JSON
  lines.
  RULED: (a).
- Q-S0-19 When-to table (README draft). (a) The draft in `README.md`. (b)
  A narrower scope that the USER names.
  RULED: (a).

The route:

- Q-S0-20 Kernel source (section 8.1). (a) pontoon-lang a82331d: the
  Cubical TT kernel and the total Wasm writer, a port of barter-lang
  df78228 and a8f0f52 (pontoon 9ab466c:64). (b) barter-lang a8f0f52
  directly.
  RULED: (a).
- Q-S0-21 `rampartd` (section 8.3). (a) Its own C99 Wasm interpreter; node
  and wasmtime are oracles in the gate (pontoon 9ab466c:65). (b) Link a
  Wasm runtime library.
  RULED: (a).
- Q-S0-22 The kit row "a trap is equal to a trap" (section 2). (a) S3
  changes it: R0 makes a trap a failure on each target (pontoon
  9ab466c:80; barter a8f0f52). (b) Keep the row until S13 (T1).
  RULED: (a).
- Q-S0-23 Law buckets (section 6). (a) The four buckets; `laws_discharged`
  counts DISCHARGED rows only (pontoon 9ab466c:78). (b) Three buckets.
  RULED: (a).
- Q-S0-24 Refusal codes (section 7). (a) The ten codes of section 7. (b)
  One generic code with a text.
  RULED: (a).

Agent adoption and x402 (section 9; option (a) ports pontoon 9ab466c):

- Q-S0-25 `langc serve` routes. (a) JSON POST routes for the tools and MCP
  streamable HTTP at `/mcp`, each behind x402 (pontoon 9ab466c:67). (b)
  `/mcp` only.
  RULED: (a).
- Q-S0-26 Paid tools. (a) Four: check a property (with its T2 report),
  explain a refusal, list the base span with citations, report span drift
  against a newer telcoin-network SHA. (b) The first three only. The drift
  tool needs a telcoin-network checkout on the server (OI-7).
  RULED: (a).
- Q-S0-27 Prices. (a) Tiered: $0.01 for fmt, explain, list-base,
  show-law and show-span; $0.05 for a property check with its T2 report;
  $0.20 for a drift report (pontoon 9ab466c:68 shape). (b) $0.01 flat.
  RULED: (a).
- Q-S0-28 Payment network. (a) USDC on Base mainnet; base-sepolia in tests
  (pontoon 9ab466c:69). (b) A network that the USER names.
  RULED: (a).
- Q-S0-29 `server.json`. (a) A `packages` entry and a `remotes` entry,
  name `io.github.MavenRain/rampart-lang` (pontoon 9ab466c:70). (b)
  `packages` only.
  RULED: (a).
- Q-S0-30 `openapi.yaml`. (a) OpenAPI 3.1; each route lists its 402
  response with the x402 body schema and the price (pontoon 9ab466c:71).
  (b) OpenAPI 3.0.
  RULED: (a).
- Q-S0-31 Funding files. (a) `.github/FUNDING.yml`, `funding.json`,
  `llms.txt`; no `.well-known/ai-donate.json` (pontoon 9ab466c:72). (b)
  Also `.well-known/ai-donate.json`.
  RULED: (a).
- Q-S0-32 Measurement. (a) `langc serve` writes a local count log; nothing
  leaves the host (pontoon 9ab466c:73). (b) No count log.
  RULED: (a).
- Q-S0-33 AgentFund. (a) This plan lists candidate milestones only; the
  USER runs any campaign (pontoon 9ab466c:74). (b) No milestones.
  RULED: (a).
- Q-S0-34 Agent framing. (a) The README gets the section "What an agent
  gets" in ROI terms (pontoon 9ab466c:75). (b) No such section.
  RULED: (a).
- Q-S0-35 x402 test network. (a) A local C stub facilitator and a public
  test-network row in the gate; the gate fails when the network or a test
  input is absent (pontoon 9ab466c:76). (b) The local stub only.
  RULED: (a).
- Q-S0-36 Token comparison. (a) count_tokens on programs with equal
  outputs (pontoon 9ab466c:77). (b) A word count.
  RULED: (a).

### 1.3 Questions for the USER (S1)

Q-S0-11 (b) puts liveness in v1. These items give the form of the
liveness law. The bound `k` of Q-S0-11 (b) is `t` in law D3, because
law D2 uses `k`.

- Q-S1-1 Liveness form and bucket (raised by Q-S0-11 (b); law X4 leaves
  EXTERNAL). A bounded response is a safety property over finite prefixes,
  so the Q-S0-8 (a) induction can prove it. (a) X4 becomes law D3 in
  DISCHARGED: in each trace that meets the premise of Q-S1-2, an admitted
  request from an honest peer (scope Q-S1-3) gets its response or an
  explicit refusal `Outcome` within `t` step events; `t` depends only on
  `Params`. (b) The same statement AT TARGET: `rampartd` replays the trace
  corpus and checks the bound, with no proof.
  RULED: (a).
- Q-S1-2 Fairness premise. Under Q-S0-6 (a) the adversary controls the event
  order, so a schedule that never runs the handler breaks any liveness law.
  (a) D3 holds for traces where, in each window of `w` events (`w` in
  `Params`), the environment delivers a step to each ready handler; the
  adversary keeps all other order control. That the tokio runtime meets this
  premise is a stated law F1 in ASSUMED. (b) The same window premise inside
  the D3 statement, but no ASSUMED row: the scheduler gap joins law X3
  (EXTERNAL).
  RULED: (b).
- Q-S1-3 Scope of "honest request". The adversary can make any number of
  fresh PeerIds (Q-S0-6 (a)), so it can fill capacity that unknown peers
  share. (a) Only requests from honest committee peers, which have reserved
  capacity under law D2. (b) Requests from each honest peer, unknown peers
  too; the checker will likely find a counterexample.
  RULED: (a).

### 1.4 Questions for the USER (S4)

- Q-S4-1 The state cell monad (section 3, design sec 3). A state monad
  `S -> S x A` has a field of type `S` and a function field, so as a family
  it fails the cell criterion. (a) Kleisli defs in `domain/domain.lang`:
  `St`, `stPure`, `stBind`, `stGet`, `stPut`, the three monad laws, the
  step `Mealy`, its run over a `Stream` and the invariant principle
  `mealyInv`. No kernel change. (b) An algebraic family with get and put
  path constructors. The cell criterion changes in the kernel. (c) A
  checker step rule on the `state` record.
  RULED: (a).

### 1.5 Questions for the USER (S5)

- Q-S5-1 The search rule of `langc pins bump`. Q-S0-16 (a) says "finds
  each item again by name". (a) `langc pins bump NEWSHA --tn DIR [--spans
  FILE]` hashes each span at NEWSHA. For each row that changed, it finds
  the declaration by name in the file at NEWSHA (`struct`, `enum`,
  `const`, `static`, `fn`; for `T::m`, `fn m` in an `impl` block that
  names `T`) and keeps the old line count. It prints one row for each name
  with FOUND, AMBIGUOUS (all lines) or MISSING. It does not change
  `pins/spans.tsv`.
  RULED: (a).
- Q-S5-2 The gate row when `RAMPART_TN` is set but the checkout does not
  have the pin object. (a) The row prints `FAIL pins: RAMPART_TN has no
  6167184c0` and the gate fails. `RAMPART_TN` unset or empty gives
  `pins: SKIPPED (no RAMPART_TN)` and passes.
  RULED: (a).
- Q-S5-3 How `langc` writes `pins/spans.tsv`. (a) `langc pins hash --tn
  DIR [--spans FILE]` reads rows of 4 or 5 columns and prints each row with
  the sha256 of its span at the pin. The 40 rows of section 13 go in as 4
  columns.
  RULED: (a).

### 1.6 Questions for the USER (S6)

- Q-S6-1 How `Params` carries the config-fed durations (OI-12). (a) One
  `Nat` tick-count field for each config value. A law holds for each value
  (with a premise `> 0` where the law needs it). Each field cites its
  config line: `ScoreConfig::banned_before_decay_secs`
  (`crates/config/src/network.rs:964`, default `30 * 60` at line 991) and
  `PeerConfig::excess_peers_reconnection_timeout` (line 872, default 600 s
  at line 902). Design sec 8 rule (i) gets a narrow exception for a config
  field that an admitted span reads. No new pin row: the pins stay 40.
  RULED: (a).
- Q-S6-2 The kernel prelude in `domain/domain.lang` (OI-15). (a) Keep each
  kernel def as a marked kernel part, and append the rampart base after it.
  The cites of `formers/tcc-wasm.md` stay valid, and no gate row changes.
  RULED: (a).
- Q-S6-3 `REFUSE_FORMER` (OI-19). (a) The section 7 row becomes
  `REFUSE_DATA`, the code that the checker gives today. Ten codes stay. The
  checker and the gate do not change.
  RULED: (a).
- Q-S6-4 The S6 base. (a) One `Params` record with the cited constants of
  section 13 and the config-fed fields (`n`, `f`, `w` and `t` wait for S8,
  OI-13). The S6 carriers are only those that the S7 laws use: `PeerId`,
  `IpAddr`, `Multiaddr`, `BlsPublicKey`. Later slices add theirs. A Rust
  `Duration` or `Instant` is a tick count (`Nat`, Q-S0-7), not a carrier.
  RULED: (a).
- Q-S6-5 The length of one `Tick` (section 5). No ruling gave it. (a) One
  second. (b) One millisecond. (c) No fixed length: `Params` has a field
  `ticksPerSecond` (with a premise `> 0`), and a duration of `s` seconds
  is `s` times that field, so a law holds for each rate.
  RULED: (c).

### 1.7 Questions for the USER (S7)

- R-S7-1 A reading, not a question: no ruling. The score config values
  are config-fed fields of a second record `ScoreParams` (the Q-S6-1 (a)
  pattern). `Params` and its eval rows do not change. The premises are
  only min <= max, `halflifeTicksOf > 0` and `scoreScaleOf > 0`. The
  config check does not order the thresholds, so a law that needs an
  order states it.
- Q-S7-1 The decay model. The Rust decay is a real exponential, and
  integers cannot give it. (a) Whole half-life bounds. (b) Tight linear
  bounds. (c) Per-tick factor fields. (d) An abstract contraction.
  RULED: (a). The field `halflifeTicksOf` (config `network.rs:962`,
  default 300 s) gives `q = d / halflifeTicksOf`. The slow side halves
  `q` times and rounds up. The fast side halves `q + 1` times and rounds
  down. Each law names its side.
- Q-S7-2 The fixed-point scale of the score (OI-8). (a) The scale is a
  field with the premise `> 0`. Not picked: a fixed scale of 1,000,000,
  of 2^32 or of 1000.
  RULED: (a). The field is `scoreScaleOf` of `ScoreParams`. Each law
  holds for each scale. The eval rows use 1,000,000.
- Q-S7-3 The temp-ban cache cap and law E2. (a) The cap is in the model
  as pinned, E2 is over the table ban, and a second lemma gives the
  temp-ban life. Not picked: E2 with a premise on the temp-ban count; no
  cap in the model.
  RULED: (a). Past the cap, a new key removes the oldest entry and emits
  `Unbanned`. E2 covers the status `Banned`, the IP count and the score
  lockout. The life lemma: an entry stays until its expiry, a forgive
  (row 8) or a cap eviction by newer inserts.
- Q-S7-4 The slots that law E1 counts. (a) The privileged reserve stays
  free (rows 16 to 19), plus the count bounds of rows 12 to 14, with the
  public slots as a stated limit. Not picked: the reserve only; a premise
  on the attacker count.
  RULED: (a). Public connections <= total - floor(total * 50 / 128), and
  <= 2 for each public peer. The limit drop (row 12) and the prune (row
  13) never remove a privileged peer. The discovery set <= 2 * target.
  The public slots are not protected (a stated limit).
- Q-S7-5 How law P1 states "state above r". Options: four clauses (the
  recommended option); (b) one non-interference law; both.
  RULED: (b). Two traces that differ only in the events of peers at role
  <= r give the same high projection. Roles are trusted input of the
  trace. REPLACED by Q-S7-16: session 28 found the (b) form false in the
  model (shared fields C1 to C8).
- Q-S7-6 The random tie order of the prune. (a) The prune event carries
  the tie order. Not picked: a fixed order; the event names the pruned
  set.
  RULED: (a). The order is a list of `PeerId`. The step ignores unknown
  ids, and missing peers follow in table order, so the step is total.
  Each law holds for each order.
- Q-S7-7 The form of the u4 laws. Options: full proofs in S7; a statement
  and closed instances, with the general proof owed to S11 (the
  recommended option); instances only; S11 first.
  RULED: full proofs in S7. Q-S7-10 later set the form.
- Q-S7-8 The close status step (`on_connection_closed` with no remaining
  connection, `on_dial_failure`) has `toDisconnectedKey` in the model but
  no input. Add the input in u3 or in u4?
  RULED: u3, as part d: a new last `NetInput` constructor with its
  `netStep` case, its rows and its close run, before u4.
- Q-S7-9 The model queue has no `PeerConnected` and no `PeerDisconnected`
  event. This is important if a law bounds the queue growth for each
  input.
  RULED: add the two events to the model queue in S7 (u3 part e, with its
  rows and close run, before u4).
- Q-S7-10 The form of the u4 laws after the probe. The probe found each
  of the four laws BLOCKED as a full proof in the kernel as it is.
  Options: the premise form; a Flag elim in the kernel with Nat premises;
  instances only in S7; a Flag elim and a Nat procedure in the kernel.
  RULED: the premise form. No kernel change and no axiom. Each law is a
  full proof term, and its type names the premises that it uses (a Flag
  case-split rule, the Nat order facts). Each Nat premise has closed
  instances. S11 discharges the premises.
- Q-S7-11 `register_disconnected` does two table prunes
  (`all_peers.rs:1046-1047`: `prune_disconnected_peers` and
  `prune_banned_peers`, oldest first). Options: add the prunes; keep them
  out of scope with a line in the law text; decide later.
  RULED: add the prunes (u3 part f, before law E2): two new limits in
  `SlotLimits`, the two prunes, the `Unbanned` events, rows and a close
  run.
- Q-S7-12 `on_dial_failure` also calls `register_disconnected`, with two
  guards and no `PeerDisconnected` event. Options: keep it out with one
  line; add an input `inDialFailed`; decide later.
  RULED: keep it out with one line. No new input. Each law text says
  that the dial failure path is not an input of the model.
- Q-S7-13 The exempt records of the two prunes. Options: from `Roles`; no
  exempt record; a new Flag field of `Peer`; decide later.
  RULED: from `Roles`: exempt = `retentionProtectedOf (rolePolicy k r)`,
  true only for the Operator and Validator bases. No new `Peer` field,
  and `registerDisconnected` gets `Roles`. Stated limit: in the model, an
  `Unidentified` record of a validator key is exempt; in the Rust it is
  not.
- Q-S7-14 The tick form of the expiry law (u4 part 2c). Options: the
  small form (the recommended option); the small form with the order
  invariant; drop part 2c.
  RULED: with the order invariant: the small form plus a sorted-cache
  spec def and two new Nat premises (`natLe` is transitive; `natAddSat`
  keeps the order), so a law can say that each due entry of a sorted
  cache leaves. S11 must discharge six premises, not four.
- Q-S7-15 No law says that a cache operation keeps `tempBanSorted`.
  Proposal: u4 part 2d.
  RULED: build part 2d.
- Q-S7-16 The form of law P1, after session 28 found the Q-S7-5 (b) form
  false in the model. Options: the step form; a trace form with a new
  projection (one more design session first); no P1 law in S7.
  RULED: the step form: one law over `netStep`, no trace. The peer-table
  record of a key with retention protection (Operator or Validator)
  stays the same after each input that is not keyed by that key and is
  not `inCommittee`. The shared channels C1 to C8 of the P1 design are
  stated limits of P1 (section 6).
- Q-S7-17 Laws A1 and E1 at the S7 close. Session 62 found no law def
  for A1 or E1 (only a comment names E1). Options: build E1 and A1 in
  S7; E1 in S7 and A1 in S8; both in a later slice.
  RULED: build E1 and A1 in S7, in the premise form (Q-S7-10).
- Q-S7-18 The rounding side for each law (OI-8). Options: state the
  side rule now and close OI-8 when the laws name their side; state it
  and close OI-8 now; keep OI-8 open to S11.
  RULED: the first option. The side rule: for A1 and E2 the attacker
  score is as high as it can be, so a negative score uses the fast side
  and a positive score uses the slow side. For E1, attacker peers use
  the A1 side and honest peers use the opposite side. P1 has no decay
  term.
- Q-S7-19 The file for the A1 and E1 laws. Options: a new file
  test/law/guard.lang; domain.lang, like E2; append to
  test/law/retain.lang.
  RULED (s63): the new file test/law/guard.lang. It is self-contained,
  like test/law/retain.lang (Q-S7-15): it has copies of the STEP
  shapes that it needs. test/gate.sh gets one more check block, and
  its text becomes `law files: 2 checked`.
- Q-S7-20 The level of the A1 and E1 laws. Options: def level in S7
  and the netStep lift as an S11 stated obligation; def level and the
  lift both in S7; the lift only.
  RULED (s63): the first option. Each def that moves a count or a
  score keeps the bound. The netStep lift is a stated obligation of
  S11.
- Q-S7-21 The A1d forget path: a penalized key disconnects, newer
  records push its old record out (pruneDisconnected), and the key
  comes back with a fresh score. Options: probe the path first, and if
  it is real, A1 takes the hypothesis "the key keeps its record" and
  the path is a stated limit; a bounded-gain law; stop and draft an
  upstream issue.
  RULED (s63): the first option. The probe uses a scratch copy.
- Q-S7-22 The penalty ban of an admitted-only privileged peer (gap G2:
  policyAppliesFlag does not read the admission). Options: a stated
  limit, because the penalty input is local and trusted, like Roles;
  an E1 clause that needs a policy change.
  RULED (s63): the first option, the stated limit C9. No model change.

## 2. The reading of R0: no runtime error

R0 says that langc accepts no program that can lead to a runtime error.
The reading ports permit-lang, barter-lang and pontoon-lang: every function
is total, and every failure in the domain is a value (Q-S0-1).

- A rejected frame, a full queue, an exhausted permit, a banned peer, a
  stale record, a score under a threshold and a decode error are values of
  `Verdict`, `Admit` or `Outcome`. None is a trap.
- A Rust panic site in a cited span is an `Outcome` branch. The T2 report
  lists a reached branch as a FINDING.
- Arithmetic is total (Q-S0-9). No `f64`. The kernel words of `Wide` (a
  number below 2^128 in two 64-bit limbs) are total: `wideMul` of two
  `Nat` values always fits, and `wideAdd` and `wideNarrow` give `none` past
  their range. A Rust `checked_mul` is `wideNarrow (wideMul a b)`. The Nat
  words `natSub`, `natDiv` and `natMod` and the `Wide` words are kit words.
  A guest program does not name them.
- Host input that does not decode is a `reject`, never a trap (permit-lang
  `test/notraptool.c` precedent).
- The gate has no row "a trap is equal to a trap". A `trap` line on either
  side of the differential is a failure (S3, Q-S0-22 (a), OI-4).

## 3. The reading of R1

R1 admits only cell monads and their duals, as Cubical TT represents them
(Q-S0-2).

- `Stream Event` is codata, the cofree side, the dual of the cell monad
  (leaf-lang precedent).
- A model is a Mealy step `S -> Event -> S x Out`. The state is in a state
  cell monad.
- `Verdict`, `Admit` and `Outcome` are sums, not formers.
- A program that declares a family, a cofamily or a law def gives
  `REFUSE_DATA`. Only `domain/domain.lang` declares formers (Q-S6-3).

## 4. The base signature (R2)

R2 admits only a minimal span of structs, impls and free fns from the three
paths (Q-S0-3). Foreign types are opaque carriers (Q-S0-4). Section 13
gives the draft. A name outside the pin table gives `REFUSE_BASE`. With
Q-S0-3 (a), a gate row in S21 fails on a name with no use in the example
corpus, and on an op that is a composition of other admitted ops.

## 5. Time

Progress is the trace index (Q-S0-7). A duration is a count of `Tick`
events from a cited constant. One `Tick` has no fixed length (Q-S6-5):
`Params` has a field `ticksPerSecond`, and a duration of `s` seconds is
`s` times that field. There is no wall clock; a program that names
one gives `REFUSE_CLOCK`.

## 6. Laws and obligations

The laws are design sec 4. Buckets (Q-S0-23):

| Bucket | Laws | Count |
|---|---|---|
| DISCHARGED (the checker proves it) | O1, D1, D2, D3, P1, A1, A2, E1, E2, E3 | 10 |
| ASSUMED (a crypto assumption, stated) | S1 (signature unforgeability), H1 (hash collision resistance) | 2 |
| AT TARGET (the target shows it; differential tests) | C1 (the Wasm module agrees with `langc eval` on the trace corpus), C2 (the T2 report agrees with `check --json`) | 2 |
| EXTERNAL (outside langc) | X1 (the gap from fixed point to IEEE `f64`), X2 (races below the await grain), X3 (the transport, the libp2p internals and the runtime scheduler, also that the scheduler meets the window premise of law D3) | 3 |

Q-S0-13 (a) keeps law A2 and Q-S0-14 (a) keeps laws E1 to E3 in v1.
Q-S0-11 (b) puts liveness in v1: law X4 is now law D3 in DISCHARGED, a
bounded response (section 1.3, design sec 4). There is no law X4.

S7 law P1 (rulings 15 and 16). The P1 laws are in `test/law/retain.lang`,
not in `domain/domain.lang` (ruling 15). One line of `test/gate.sh`
checks this file (`law files: 1 checked`). langc does not put
`test/eval/step.lang` in front, so the closed instances use copies of 5
defs of that file: `stepPeer`, `stepTable`, `stepState`, `prPeer` and
`tbPeer`. P1 has the step form (Q-S7-16, ruling 16): one law for each
input over `netStep`, and `retainStepShape`. Each law says: the
peer-table record of a key j with retention protection (Operator or
Validator) stays the same after an input that is not keyed by j and is
not `inCommittee`. `netKeyTest` decides if an input is keyed by j.
`retainStepShape` gives the `netStep` form with the per-input laws as
premises. P1 has no trace law: ruling 14 dropped the composite law
`retainLawStepFrom`.

S7 law P1, stated limits (Q-S7-16). All keys share some fields, so a
low event can change the result of a later event of a high key. P1
states only the peer-table record of a protected key. These shared
channels C1 to C8 are outside P1:
- C1 The temp-ban cap. `tempBanInsert` of a new key at the cap drops
  the head entry of any key (`tempBanTrim`) and queues `evUnbanned` for
  it. A low `inPenalty`, `inConnected` (a limit drop) or `inClosed` can
  lift the temp ban of a high key (the pinned cap of Q-S7-3).
- C2 The ban count for each IP. `bannedByIpOf` is one counter for each
  IP, and `peerBanned` of each key reads it. Low bans at an IP can make
  a Validator key at that IP banned: `registerConnection` does not
  change its record, and `netConnHook` checks the ban before the
  privilege (`hookBanned`). No eval row runs this case.
- C3 The prune counters. Low events change `apDisconnectedOf` and
  `bannedTotalOf`. An `inClosed` of any key then prunes records over
  the full table. Exempt records (Operator, Validator) stay. Bootstrap
  records and records with no role can go.
- C4, C5 The connection count and the public share. All keys share
  them. Privileged keys are not dropped, not pruned and skip the share.
- C6 The budget counts. `budgetAcquire` has no role check. Low acquires
  can fill the process, address, prefix and source counts of each key.
- C7 The public pool. All keys share `poolPublicFreeOf`. A committee
  key with a reserve of 0 uses it. `poolRelease` does not check that a
  permit was held.
- C8 The discovery exchange. `inExchange` has no sender. It can replace
  the address list of each key in the discovery set. All keys share the
  cap.

S7 laws A1 and E1, stated limits (Q-S7-17, Q-S7-21, Q-S7-22). These
limits C9 to C12 continue the list:
- C9 The penalty ban of an admitted-only privileged peer (gap G2,
  Q-S7-22). `policyAppliesFlag` does not read the admission, so a
  penalty can ban such a peer. The penalty input is local and trusted,
  like Roles. No model change.
- C10 The A1d forget path (Q-S7-21). The s71 probe found the path
  real: a penalized key disconnects, newer records push its old record
  out (`pruneDisconnected`), and the key comes back with `scoreNew`
  (key 6: `sgnMinus 40` goes to `sgnPlus 0`, `histProtocol` goes to
  `histLoadOnly`). A1d takes the hypothesis
  `Path (Option Peer) (tableGet k t) (some v)`: the key keeps its
  record. Checked examples: `guardForgetBeforeAt`, `guardForgetAfterAt`.
- C11 The committee reset (A1e). `scoreResetToMax` sets the score of a
  committee peer. The committee list is trusted input, like Roles. No
  A1e law.
- C12 The settled record and the table write (A1c). The A1c laws take
  the hypothesis that the record is settled (the aggregate score
  equals the telcoin score) and the hypothesis that the minimum score
  is at most the telcoin score. `scoreUpdateAt` keeps the record when
  `lastUpdated` is past the tick, so S7 has no law that each step
  keeps a record settled. The ban keep (`peerLawPenaltyBannedKey`)
  takes the table write of the penalty step as a hypothesis.

S7 laws A1 and E1 (Q-S7-17, Q-S7-19, Q-S7-20): the file
`test/law/guard.lang`, premise form (Q-S7-10), def level. It has 131
defs: 38 laws, 12 lemmas, 15 premises, 2 premise member defs and 64
closed instances. Each law is a full proof term.
- A1a penalty: `scoreLawPenaltyLe`.
- A1b decay: `scoreLawDecayPlusLow`, `scoreLawDecayPlusHigh`,
  `scoreLawDecayMinusLow`, `scoreLawDecayMinusHigh`; the named side
  (Q-S7-18): `scoreLawDecayPlusLowSlow`, `scoreLawDecayPlusHighSlow`,
  `scoreLawDecayMinusLowFast`, `scoreLawDecayMinusHighFast`.
- E2 named side (Q-S7-18): `scoreLawLockoutSlow`, `scoreLawLockoutFast`,
  `scoreLawLockoutRepSlow`, `scoreLawLockoutRepFast`.
- A1c prune key and `peerBanned` reader: `pruneLawKeyLe`,
  `peerPenaltyRoutable`, `scoreLawPenaltySettled`,
  `scoreLawPenaltyAggLe`, `peerLawPenaltyAggLe`,
  `pruneLawPenaltyKeyLe`, `scoreRepBannedIs`, `peerLawBannedLe`,
  `peerLawBannedKey`, `peerPenaltyIps`, `peerLawPenaltyBannedKey` (C12).
- A1d kept record: `tablePeerOrKept`, `scoreLawKeptRecord` (C10).
- A1e committee reset: no law (C11).
- E1a public share: `shareLawReserveLen`, `shareLawReserveCap`,
  `shareLawReleaseLen`, `shareLawReleaseCap`, `shareLawCapAt`.
- E1b per-peer cap: `shareLawReserveBy`, `shareLawReleaseBy`.
- E1c discovery set: `discoveryLawExchangeCap`.
- E1d privileged peers: `shareLawPrivConn`, `shareLawPrivLimit`,
  `pruneLawCandidateNotPriv`.
- E1e Disconnected counter: `disconnectedLawPrune`. The counter is at
  most `maxDisconnectedOf`, or each Disconnected record that stays is
  exempt. The law does not take the hypothesis that the counter equals
  the count of Disconnected records.
- Lemmas: `sgnClampLe`, `scoreAddLe`, `sgnAt`, `scoreUpdateLift`,
  `decayMagLe`, `shareReserveLift`, `heldDropLenLe`, `heldDropByLe`,
  `discoveryPutLen`, `exchangeFillStepLen`, `pruneKeyCore`,
  `sgnLeSelf`.
- Stated premises (S11 discharges them): `NatHalveUpLe`,
  `NatHalveDownLe`, `FoldNatLe`, `NatLeSelf`, `NatLeZero`, `SgnLeSub`,
  `SgnLeTrans`, `SgnLeTotal`, `NatLtSuccLe`, `NatLeAddOne`,
  `PeerIdSamePath`, `NatAddSubLe`, `FoldFillLe`, `NatSubSwapLe`,
  `PruneKeptPicked`, and the Flag case-split rule `FlagElim`. Member
  defs of the premises: `guardTableHas` (domain.lang has no Flag
  member def for `PeerTable`) and `guardInstantNone`.
- Closed instances: the `guard*` defs from the `guardHalveUpAt` def to
  the end of the file.

S11 obligation (Q-S7-20): the netStep lift of the def-level A1 and E1
laws. Each law becomes a netStep law: the bound before the step gives
the bound after it. The lift needs frame laws for each field:
`netShareOf` changes only under `inConnHook` and `inConnFree`, and
`netDiscoveryOf` changes only under `inExchange`. The Disconnected
counter can change under `inPenalty`, `inConnected`, `inCommittee`
and `inClosed`; each of these inputs needs its own preservation case.

## 7. Refusals

Ten codes (Q-S0-24). `langc check --json` gives each with a fix hint.

| Code | Cause |
|---|---|
| `REFUSE_PARTIAL` | A function that is not total. |
| `REFUSE_DATA` | A program declares a family, a cofamily or a law def; only `domain/domain.lang` declares formers (rule R1, Q-S6-3). |
| `REFUSE_BASE` | A base name outside the pin table. |
| `REFUSE_FOREIGN` | An op on an opaque carrier other than its equality. |
| `REFUSE_PIN` | A base name whose pin row is CHANGED or absent. |
| `REFUSE_CLOCK` | A wall clock. |
| `REFUSE_FLOAT` | A floating-point type or literal. |
| `REFUSE_BOUND` | An arithmetic bound obligation that is not discharged. |
| `REFUSE_LAW` | A stated DISCHARGED law that the checker cannot prove. |
| `REFUSE_FORGE` | An adversary event that forges a signature or breaks a hash. |

## 8. Route

### 8.1 Kernel

S2 (DONE) ports the Cubical TT kernel and the total Wasm writer
(Q-S0-20). The total Nat arithmetic of gavel-lang 86c2f30 comes with that
port. S3 (DONE) ports pontoon-lang 8b9111e: the kernel type `Wide`, its
kit words `wideMul`, `wideOf`, `wideAdd`, `wideLe`, `wideEq` and
`wideNarrow`, the IR op `MUL_HI` (a `Wide` lowers as a 2-word heap block)
and the trap row (Q-S0-9 (a), Q-S0-22 (a)). The fixed-point scale of
`peers/score.rs` is domain work (OI-8, S7).

### 8.2 The two targets

- T1: one Wasm module (the kit writer) for the Mealy steps, run by
  `rampartd` on a trace (Q-S0-21, Q-S0-18).
- T2: a JSON report (Q-S0-17).

### 8.3 Four C programs

`langc`, `langc mcp`, `langc serve` and `rampartd`, as design sec 9. Keep
them separate: `langc mcp` and `langc serve` are for agents that WRITE
rampart-lang; `rampartd` runs a compiled module. `langc pins` is a
subcommand of `langc`.

### 8.4 The x402 route

`langc serve` gives the `langc mcp` tools over HTTP (Q-S0-25) at the
prices of Q-S0-27 on the network of Q-S0-28. A request with no payment gets
a 402 response with the price. `langc serve` calls the facilitator verify
and settle routes through libcurl. The facilitator URL and the payTo
address are USER inputs; `langc serve` does not start without them (OI-5).
The x402 shape follows mandate-lang `docs/VALIDATION.md` "The x402 route
(S8)". Field names are checked against the x402 text in S17 (OI-1).

### 8.5 The demo

A trace where a Sybil set floods inbound connections and sync requests,
and one banned peer comes back under a fresh PeerId. `rampartd` replays it.
The T2 report shows that committee peers keep their slots (D2), the memory
measure stays under its cap (O1), a score cycle gives no gain (A1), and the
returning peer gets only the budget of a new peer (E2).

## 9. Agent adoption

Each item of the pasted block (design sec 11.2) maps to a slice. USER marks
an outward step that the USER does.

| Pasted item | Where |
|---|---|
| One canonical form per operation, `langc fmt` | S12 |
| `langc check --json`, fix hints, progress counts (parsed, typed, laws discharged) | S12 |
| `SKILL.md` with 3 to 5 graded examples | S16 |
| An MCP server in TinyCC (`langc mcp`) | S16 |
| `AGENTS.md` and a README table on when to use the language | S0 DRAFT, S21 final |
| Token-count comparison against Python and Rust | S20 (Q-S0-36) |
| MCP server entry in the public registries | S18 `server.json` (Q-S0-29); submission USER |
| An OpenAPI description | S18 `openapi.yaml` (Q-S0-30) |
| The price in the 402 response | S17 (Q-S0-27) |
| Sec 1: MCP tools and x402 endpoints, price $0.01 to $0.20 | S16, S17 (Q-S0-26) |
| Sec 1: Agent Skills | S16 |
| Sec 2: FUNDING.yml, funding.json, llms.txt, ai-donate.json | S18 (Q-S0-31) |
| Sec 2: AGENTS.md or Skills in the repo | S16, S21 |
| Sec 3: AgentFund milestones | S21 candidates (Q-S0-33); campaign USER |
| Sec 3: human channels (GitHub Sponsors) | Sponsor flag at the seed; channels USER |
| Sec 4: frame the value in agent terms | S21 (Q-S0-34) |
| Start 1: funding metadata | S18 |
| Start 2: one capability as MCP tool or x402 endpoint | S16, S17 |
| Start 3: a short Skill | S16 |
| Start 4: list the tool in discovery surfaces | S18 files; listing USER |
| Start 5: measure agent traffic and payments | S17 count log (Q-S0-32); reading USER |

USER steps: each deploy of `langc serve`, the TLS proxy, each registry
submission, the payTo wallet, the facilitator account, any AgentFund
campaign, and the public flip of the repo.

## 10. Tests

The dev-language rule (USER ruling 2026-10-09) holds. Unit and integration
tests are in C (host) and in rampart-lang (guest). The x402 test uses a C
client against a local `langc serve` and a stub facilitator in C
(Q-S0-35). The trace corpus is in `test/traces/` (S14). No new node, Python
or shell harness. The kit's node differential stays. `make check` is the
gate; logs that are kept come from a serial run.

S2 gate counts (serial run, kernel port). Each count grows; no count
drops. Examples 30 (S1: 10). Parse refusals 17 (9). Check refusals 158
(19). Evals 79 (32). IR files 30 (10). Valid Wasm modules 33 (13).
Differential cases 998 (813), 0 mismatches. New rows: IR lowerings 2,
no-trap modules 4, no-trap bad rows 7, spine evals 10, and the path
regressions of `build/pathtool`. The kit row `pick 2 4 9` now gives 4:
the writer sets a `Flag` argument of 2 or more to 1 (`flag_norm` in
`src/wasm.c`).

S3 gate counts (serial run, clean build, `Wide` and the trap row). Check
refusals 163 (S2: 158): five `Wide` rows in `test/check/`. Kit-only
refusals 11 (10): `kit-type-wide.lang`. Evals 91 (79): twelve `Wide`
rows. IR lowerings 3 (2): `test/ir/wide.lang`. Valid Wasm modules 34
(33) and differential cases 1898 (998): `test/ir/wide.lang` joins the
differential, 0 mismatches. The other counts do not change. The kit row
"a trap is equal to a trap" is gone: a `trap` line on either side of the
differential is a failure, and the run has none (Q-S0-22 (a)).

S4 gate counts (serial run, clean build, the state cell monad and the
Mealy step). Examples 31 (S3: 30): `examples/mealy.lang`. Check refusals
165 (163): `mealy-wrong.lang` (`TYPE_MISMATCH`) and `stream-self.lang`
(`REFUSE_REC`). Evals 100 (91): nine `mealy` rows. IR files 31 (30) and
valid Wasm modules 35 (34): `examples/mealy.lang`. Differential cases
1898, 0 mismatches: `examples/mealy.lang` has no entry, so it adds no
case. The other counts do not change. The kernel does not change
(Q-S4-1 (a)).

S5 gate counts (serial run, clean build, span pins, `RAMPART_TN` unset).
New rows: `build/pintool` (`pin tests: 32 passed`) and `pins: SKIPPED (no
RAMPART_TN)`. The other counts do not change. With `RAMPART_TN` set to a
checkout that has the pin object, the pins row gives `pins: 40 SAME, 0
CHANGED`. The kept log has the SKIPPED line, so it does not need a
telcoin-network checkout.

S6 gate counts (serial run, clean build, the base, `RAMPART_TN` unset).
Evals 130 (S5: 100): thirty `test/eval/base` rows. They are the 13 cited
constants by name, seven `paramsAt` rows (five `Params` fields) at the
rates 1 and 1000, two `none` rows past the `Nat` range and eight carrier
equality rows. The other counts do not change. No check row and no C code change.
With `RAMPART_TN` set, the pins row gives `pins: 40 SAME, 0 CHANGED`.

S7 gate counts (serial run, clean build, the peers, `RAMPART_TN` unset).
Check refusals 222 (S6: 165): 57 new rows in `test/check/expect.txt`,
with the two law fixtures `retain-key-committee-wrong.lang` and
`retain-record-closed-wrong.lang`. Evals 1625 (130): 1495 new rows in
`test/eval/expect.txt`. New row: `law files: 2 checked`
(`test/law/retain.lang`, the P1 laws of section 6). The other counts do
not change. One run takes about 7 minutes (415 s). With `RAMPART_TN` set,
the pins row gives `pins: 40 SAME, 0 CHANGED`.

## 11. Port sources

| Source | What |
|---|---|
| pontoon-lang ac4369e, 9ab466c, a82331d | The S0 shape, the S1 rulings, the kernel and total Wasm writer port. |
| barter-lang a5ae739, df78228, a8f0f52 | The S1 rulings, the kernel, the R0 trap row. |
| gavel-lang 86c2f30 | Total arithmetic. |
| permit-lang | The R0 no-trap reading, `REFUSE_PARTIAL`, `test/notraptool.c`, `langc mcp`, `check --json`, `SKILL.md`, the token comparison. |
| mandate-lang | The x402 shape (`docs/VALIDATION.md` "The x402 route (S8)"). |
| leaf-lang | Codata `Stream`, sealed codata, coinduction. |
| quotient-lang | The trace-monoid reading of a history. |

Overlap check (2026-11-12). No sibling models the telcoin-network p2p
layer. Six siblings name Telcoin Network for another reason:

- lend-lang: names Telcoin Network as an EVM deploy chain (`README.md:10`).
- intent-lang: names it as an EVM deploy chain (`README.md:9`).
- orbit-lang: names it as an EVM deploy chain (`README.md:9`).
- glue-lang: names it as an EVM L1 for a shielded-transfer circuit
  (`design/DESIGN.md:202`).
- lien-lang: names it as an EVM deploy chain (`design/DESIGN.md:73`).
- tranche-lang: names it as an EVM deploy chain (`design/DESIGN.md:277`).

## 12. Examples (S0 corpus draft)

| Id | Example | Laws |
|---|---|---|
| E1 | `oom-bound`: queues, caches, pending maps, peer tables and kad records stay under a `Params` cap | O1 |
| E2 | `dos-amplify`: honest work is at most `a * attacker bytes + b` | D1 |
| E3 | `reserved-slots`: committee peers keep `k` slots or permits under a flood | D2, D3 |
| E4 | `privesc-role`: no event at role `r` changes state above `r` | P1 |
| E5 | `arbitrage-cycle`: no attacker cycle gains score, permits, slots or retention priority | A1, DONE in S7 (`test/law/guard.lang`) |
| E6 | `gossip-lead`: a bound on the lead to a batch or a certificate | A2 |
| E7 | `eclipse`: the attacker cannot fill all peer slots | E1, DONE in S7 (`test/law/guard.lang`) |
| E8 | `ban-evasion`: a fresh PeerId after a ban gets the budget of a new peer | E2 |
| E9 | `stale-record`: a stale or replayed record is a `reject` | E3 |

## 13. Base draft (R2, Q-S0-15)

CONFIRMED in S6 (OI-10): each of the 40 spans is the declaration line to
its closing line at the pin, so no row changed. Each row cites
telcoin-network at `6167184c0`. S5 wrote the hash of each span to
`pins/spans.tsv`. "Minimal" is relative to the examples of section 12.

| # | Name | Kind | path:start-end | Examples | Note |
|---|---|---|---|---|---|
| 1 | `Score` | struct | crates/network-libp2p/src/peers/score.rs:18-33 | E4, E5 | `f64` fields (lines 25, 29); fixed point per Q-S0-9 |
| 2 | `Score::apply_penalty` | method | crates/network-libp2p/src/peers/score.rs:69-83 | E5, E8 | penalty grades lower the score |
| 3 | `Score::update_at` | method | crates/network-libp2p/src/peers/score.rs:105-114 | E5, E8 | decay over time; ban lockout |
| 4 | `PenaltyHistory::permits_forgiveness` | method | crates/network-libp2p/src/peers/penalty.rs:98-100 | E5 | forgiveness depends on the penalty history |
| 5 | `PeerPolicy::grant` | method | crates/network-libp2p/src/peers/policy.rs:95-117 | E4 | role grants scoring exemptions |
| 6 | `PeerPolicy::applies` | method | crates/network-libp2p/src/peers/policy.rs:140-143 | E4, E5 | whether a penalty counts |
| 7 | `AllPeers::process_penalty` | method | crates/network-libp2p/src/peers/all_peers.rs:311-354 | E5, E8 | policy-filtered penalty to ban or disconnect |
| 8 | `PeerManager::forgive_temporarily_banned` | method | crates/network-libp2p/src/peers/manager.rs:1823-1831 | E4, E8 | committee members leave the temp-ban cache |
| 9 | `BannedPeers::ip_banned` | method | crates/network-libp2p/src/peers/banned.rs:126-128 | E8 | IP ban by banned-peer count |
| 10 | `BANNED_PEERS_PER_IP_THRESHOLD` | const | crates/network-libp2p/src/peers/banned.rs:21-21 | E8 | 1 |
| 11 | `BannedPeerCache::insert` | method | crates/network-libp2p/src/peers/cache.rs:137-170 | E1, E8 | capped at `max_len` |
| 12 | `PeerManager::peer_limit_reached` | method | crates/network-libp2p/src/peers/manager.rs:1301-1310 | E7 | dial and listen peer limits |
| 13 | `PeerManager::prune_connected_peers` | method | crates/network-libp2p/src/peers/manager.rs:1504-1535 | E5, E7 | prune above the target peer count |
| 14 | `PeerManager::process_peer_exchange` | method | crates/network-libp2p/src/peers/manager.rs:1555-1593 | E1, E7 | discovery set cap |
| 15 | `MAX_PEER_EXCHANGE_ENTRIES` | const | crates/network-libp2p/src/peers/types.rs:155-155 | E1, E7 | 128 |
| 16 | `PublicConnectionShare::reserve` | method | crates/network-libp2p/src/peers/public_share.rs:75-91 | E3, E7 | public share and per-peer ceiling |
| 17 | `MAX_ESTABLISHED_CONNECTIONS` | const | crates/network-libp2p/src/consensus.rs:255-255 | E3, E7 | 128 |
| 18 | `PRIVILEGED_ESTABLISHED_CONNECTION_RESERVE` | const | crates/network-libp2p/src/consensus.rs:267-267 | E3 | 50 |
| 19 | `MAX_ESTABLISHED_CONNECTIONS_PER_PUBLIC_PEER` | const | crates/network-libp2p/src/consensus.rs:276-276 | E3, E7 | 2 |
| 20 | `ReservedPool::try_acquire` | method | crates/network-libp2p/src/sync/admission.rs:119-126 | E3, E4 | committee reserve, then the public pool |
| 21 | `HoldBudget::try_lease` | method | crates/network-libp2p/src/sync/admission.rs:284-292 | E2, E5 | leaky budget per key |
| 22 | `ClassPermits::try_acquire` | method | crates/network-libp2p/src/serve_permits.rs:174-198 | E2, E3 | class semaphore and a per-peer cap |
| 23 | `MAX_PERMITS_PER_PEER` | const | crates/network-libp2p/src/serve_permits.rs:64-64 | E2, E3 | 2 |
| 24 | `admit_and_serve_sync_stream` | fn | crates/consensus/primary/src/network/mod.rs:1144-1237 | E2, E3 | read bound, serve pools, stall charge |
| 25 | `MAX_CONCURRENT_EPOCH_STREAMS` | const | crates/consensus/primary/src/network/mod.rs:78-78 | E2, E3 | 5 |
| 26 | `COMMITTEE_RESERVED_SYNC_STREAMS` | const | crates/consensus/primary/src/network/mod.rs:89-89 | E3 | 1 |
| 27 | `MAX_BATCH_DIGESTS_PER_REQUEST` | const | crates/consensus/worker/src/network/mod.rs:91-91 | E2 | 500 |
| 28 | `decode_message` | fn | crates/network-libp2p/src/codec.rs:32-101 | E1, E2 | size caps before and after decompression |
| 29 | `read_frame` | fn | crates/network-libp2p/src/sync/frame.rs:223-234 | E2 | frame size bound |
| 30 | `MAX_SYNC_REQUEST_FRAME_SIZE` | const | crates/consensus/primary/src/network/mod.rs:322-322 | E1, E2 | 4 MiB |
| 31 | `gossipsub_config` | fn | crates/network-libp2p/src/gossip_config.rs:212-238 | E2, E6 | heartbeat, validation, size caps |
| 32 | `GOSSIP_MAX_TRANSMIT_SIZE` | const | crates/network-libp2p/src/gossip_config.rs:79-79 | E2, E6 | frame bound plus read chunk |
| 33 | `RequestHandler::process_gossip` (worker) | method | crates/consensus/worker/src/network/handler.rs:218-290 | E2, E6 | topic and epoch check, prefetch |
| 34 | `ConsensusNetwork::verify_gossip` | method | crates/network-libp2p/src/consensus.rs:2741-2766 | E4, E6 | size cap, publishers per topic |
| 35 | `Budget::acquire` | method | crates/network-libp2p/src/source_admission/core.rs:162-198 | E7, E8 | process, peer, address and prefix caps |
| 36 | `KadStore::put_with_timestamp` | method | crates/network-libp2p/src/kad.rs:598-661 | E1, E9 | retention gate, value and record caps |
| 37 | `KAD_MAX_STORED_RECORDS` | const | crates/network-libp2p/src/peers/manager.rs:128-128 | E1 | 1024 |
| 38 | `RecordTimestamp::supersedes` | method | crates/network-libp2p/src/freshness.rs:57-76 | E9 | newer signed record wins; future skew clamp |
| 39 | `FUTURE_SKEW` | const | crates/network-libp2p/src/freshness.rs:13-13 | E9 | 300 s |
| 40 | `RecordExchange::allow_request` | method | crates/network-libp2p/src/record_exchange.rs:59-63 | E1, E9 | pending and interval caps |

Coverage notes. E6 has the fewest rows (4). The gossip heartbeat is an
inline literal at `gossip_config.rs:215`, and no mesh constant is inside
the three paths (OI-11). The ban duration and the excess-peer
reconnection timeout come from config, not from constants in the three
paths (OI-12, Q-S6-1). `Params` carries each as a tick-count field that
cites its config line: `ScoreConfig::banned_before_decay_secs`
(`crates/config/src/network.rs:964`) and
`PeerConfig::excess_peers_reconnection_timeout` (line 872). The longest
span is 94 lines (row 24).

## 14. Slices

| Slice | Work | State |
|---|---|---|
| S0 | Seed from the kit, design, this plan, README and AGENTS drafts | DONE |
| S1 | The USER rules section 1.2 | DONE |
| S2 | Port the kernel and the total Wasm writer (Q-S0-20) | DONE |
| S3 | Total arithmetic, bounded naturals, fixed point; the trap row (Q-S0-9, Q-S0-22) | DONE |
| S4 | R1 formers: `Stream` codata, the state cell monad, the Mealy step (Q-S0-2, Q-S4-1) | DONE |
| S5 | Span pins: `pins/spans.tsv`, `langc pins verify`, `langc pins bump`, the gate row (Q-S0-16) | DONE |
| S6 | Base carriers, `Params` and cited constants; confirm the section 13 spans (Q-S0-4, Q-S0-15) | DONE |
| S7 | Peers: score, penalty, bans, the peer table; laws A1, E1, E2, P1 | DONE |
| S8 | Admission and permits: admission, source admission, serve permits, service class, sync admission; laws D1, D2, D3 | |
| S9 | Records: kad, freshness, record exchange, retention; law E3, O1 (records) | |
| S10 | Primary and worker network handlers and codecs; laws O1 (queues), D1 (codecs), A2 | |
| S11 | Law discharge: trace induction, linear integer arithmetic with certificates (Q-S0-8); the netStep lift of the S7 laws A1 and E1 (Q-S7-20) | |
| S12 | Refusal codes, `check --json`, `langc fmt` | |
| S13 | T1 lowering to one Wasm module | |
| S14 | `rampartd`: interpreter, trace replay, `test/traces/` (Q-S0-18, Q-S0-21) | |
| S15 | T2 JSON report (Q-S0-17) | |
| S16 | `langc mcp` and `SKILL.md` | |
| S17 | `langc serve` and x402 with the C stub facilitator | |
| S18 | `server.json`, `openapi.yaml`, `llms.txt`, `funding.json`, `.github/FUNDING.yml` | |
| S19 | The public test-network row (if Q-S0-35 (a)) | |
| S20 | Token comparison against Python and Rust | |
| S21 | README and AGENTS final, the demo, candidate milestones, the R2 minimality gate row | |
| S22 | Close | |

## 15. Open items

- OI-1 The field names of the x402 402 body and of the facilitator routes.
  Check them against the x402 text in S17. Do not guess.
- OI-2 The `server.json` schema of the MCP Registry. Check it in S18.
- OI-3 The `funding.json` schema. Check it in S18.
- OI-4 CLOSED (S3). The kit row "a trap is equal to a trap" is gone. By
  Q-S0-22 (a), a `trap` line on either side of the differential is a
  failure.
- OI-5 The facilitator URL and the payTo address are USER inputs. No
  default address in the repo.
- OI-6 `doc-check.pl` was not run at S0 (pontoon S0 precedent).
- OI-7 `langc pins verify` and the drift tool need `git` and a
  telcoin-network checkout that has the pin object. A deploy of the drift
  tool is a USER step. S5: `langc pins hash`, `verify` and `bump` take
  `--tn DIR`. The gate row reads `RAMPART_TN` (Q-S5-2 (a)).
- OI-8 The fixed-point scale for `peers/score.rs`. S7 makes the scale
  the field `scoreScaleOf` of `ScoreParams` (Q-S7-2 (a)), with the
  premise `scoreScaleOf > 0`. Each law holds for each scale. Only the
  decay rounds: the penalties and the default thresholds are whole
  numbers. Q-S7-1 (a) gives two sides: the slow side rounds up, the fast
  side rounds down. Q-S7-18 gives the side for each law. CLOSED (S7):
  each law names its side. Each A1, E1 and E2 law that takes a
  `DecaySide` holds for each side. The named-side laws give the side
  of Q-S7-18. A1b: `scoreLawDecayPlusLowSlow` and
  `scoreLawDecayPlusHighSlow` (a positive score, slow side),
  `scoreLawDecayMinusLowFast` and `scoreLawDecayMinusHighFast` (a
  negative score, fast side). E2: the two laws over `scoreUpdateAt`
  (`scoreLawLockout`, `scoreLawLockoutRep`) take the side as an
  argument, and `scoreLawLockoutSlow`, `scoreLawLockoutFast`,
  `scoreLawLockoutRepSlow` and `scoreLawLockoutRepFast` name each
  side. E1: no E1 def reads a `DecaySide`, so each E1 law holds for
  attacker and honest peers on each side. P1 has no decay term.
- OI-9 The role lattice of law P1. S7 reads it from the span. If the span
  gives no total order, it is a question for S7.
- OI-10 CLOSED (S6). Each of the 40 spans of section 13 is CONFIRMED at
  the pin, so `pins/spans.tsv` does not change. Rule (iv) of Q-S0-3 is
  checked in S21.
- OI-11 The gossip lead of law A2 depends on the gossipsub mesh
  parameters in the span. If they are not inside the three paths, A2 is a
  question for S10.
- OI-12 CLOSED (S6, Q-S6-1 (a)). Ban durations and the excess-peer
  reconnection timeout come from config. `Params` has one `Nat` tick-count
  field for each, and each field cites its config line.
- OI-13 The window `w` and the response bound `t` of law D3 (section 1.3).
  S8 reads them from the cited capacities (reserved slots, queue capacities,
  permits) and puts them in `Params`. If the span gives no bound, it is a
  question for S8.
- OI-14 The kernel family `Word` is `SwapWord` in the ported kernel. The
  name `Word` is free for the domain words.
- OI-15 CLOSED (S6, Q-S6-2 (a)). Kept: each def has a gate row.
  Line 3 of `domain/domain.lang` marks the kernel part, and the base is
  after that part.
- OI-16 Some ported comments keep the slice tags of the source repos
  (for example S3, S3c and S5 in `domain/README.md`, `examples/` and
  `test/pathtool.c`). These tags name slices of the source repos, not
  slices of this plan. Ported text names no plan item of another repo.
- OI-17 Six defects inherited from the pontoon kernel port. pontoon-lang
  a82331d has the same text. S2 fixes them in this repo. A later port of
  the pontoon kernel must fix them again.
  1. `langc abi` accepted `--text` and set a JSON flag that no code read,
     so the two forms gave the same output. Now `abi` takes only the
     program and prints the name of each entry, one for each line.
  2. In `formers/tcc-wasm.md`, rows F12, F13 and F15 cited wrong lines of
     `domain/domain.lang`. The cites now give the correct lines.
  3. `src/front/ast.h` had two blank lines before the first `typedef`.
  4. In `src/front/check.h`, the `check_program` comment was above the
     `CheckMode` typedef. The typedef is now first, and the comment names
     MODE.
  5. `test/gate.sh` counted the time hint row before the check, so the
     count was always 1. The gate now prints `time hint: 1 checked` only
     when the check passes. The log of a passing gate does not change.
  6. `test/pathtool.c` wrote the `transport` def and the `Trunc1` family
     two times. Each is now one string-literal macro.
- OI-18 Four style defects inherited from the pontoon S3 port. pontoon-lang
  8b9111e has the same text. S3 fixes them in this repo. The behavior does
  not change, and the gate log is equal.
  1. In `src/wasm.c`, `half` wrote the shift of `shr32` again. `shr32` is
     now above `half`, and `half` calls it.
  2. `src/front/check.c` had two blank lines where the `guest` declaration
     was before.
  3. In `src/front/check.c`, `rule_pair` did the guest refusal of a `Wide`
     pair after it found the two field types. The refusal is now first.
  4. In `src/ir.h`, one comment line was longer than the other lines.

- OI-19 CLOSED (S6, Q-S6-3 (a)). `REFUSE_FORMER` had no checker code. The
  section 7 row and design sec 3 now give `REFUSE_DATA`, the code that the
  checker gives to a guest family, cofamily or law def (rule R1).
- OI-20 The USER S3 commit 38c7cc1 fixes `Wide` under `hcomp` in
  `src/front/eval.c` (`data_field_type`: both limbs are `Nat`) and adds
  two regressions to `test/fronttool.c`. pontoon-lang 8b9111e does not
  have the fix. This repo does not change pontoon-lang.
- OI-21 `langc pins bump` keeps the old line count (Q-S5-1 (a)). If a
  declaration grows or shrinks at the new pin, the FOUND row has the old
  count, so its end can be wrong. The human or the agent who confirms the
  row sets the end.
- OI-22 The finder of `langc pins bump` reads lines, not Rust syntax. It
  finds `struct N`, `enum N`, `const N`, `static N` and `fn N` outside
  each `impl` block, and for `T::m` it finds `fn m` inside an `impl` block
  whose `impl` line names `T` as a word. An `impl` block opens at an
  `impl` line that has no `}` and closes at a `}` line with the same
  indent or less. Indents are spaces. It skips `//` lines. It does not see
  a declaration that a macro makes, a `/* */` comment, or a `T` that is
  not on the `impl` line. A name with a space (row 33
  `RequestHandler::process_gossip (worker)`) is found by the part before
  the space. At the pin, the finder gives FOUND for all 40 rows, each at
  its start line.
- OI-23 `test/check/domain-name.lang` (one def `total : Nat := 1`) has no
  row in `test/check/expect.txt`. A later slice gives it a row or deletes
  it.
- OI-24 The O1 rows 11, 14 and 15 (peer tables and caches) belong to S9 or
  S10. S9 decides.
- OI-25 The rows 24 to 26 (`crates/consensus/primary/src/network/mod.rs`)
  belong to S8 or S10. S8 decides.
- OI-26 The S8 parts "admission" and "service class" and the S9 part
  "retention" have no section 13 row, but design sec 1 lists `admission/`
  and `retention.rs`. S8 and S9 add the rows (a pin bump) or give the
  reason that they do not.
- OI-27 Row 32 is the sum of two constants: `GOSSIP_FRAME_BOUND` (16387)
  and `GOSSIP_READ_CHUNK` (8192). S10 decides if `GOSSIP_READ_CHUNK` gets
  its own row.
- OI-28 The gossip heartbeat of law A2 is an inline literal, and the span
  has no mesh constant (OI-11). S10.
- OI-29 Design sec 4 gives one example program for each class, but E3
  serves both D2 and D3. S8 decides.
- OI-30 The S7 laws use rows of the S8 and S10 themes (16, 17, 19, 20,
  21, 34, 35). S7 states which slice owns each of these rows.
- OI-31 For S8: `HoldBudget` (row 21) works in nanoseconds. Its `leak` fn
  (`crates/network-libp2p/src/sync/admission.rs:257-259`) divides whole
  nanoseconds. The law of row 21 needs a premise on `ticksPerSecond` that
  makes each of its durations a whole count of ticks.
- OI-32 For S7: no section 13 span names `Multiaddr`. Its cite is
  `crates/network-libp2p/src/peers/all_peers.rs:250`, the first use after
  the import in the file of row 7. S7 confirms that E1 and E2 need
  `Multiaddr`, or removes it (R2).
- OI-33 For S9: `futureSkewSecs` (row 39, a `TimestampSec` skew) stays in
  seconds. `paramsAt` does not scale it by `ticksPerSecond`. The S9
  freshness law states the link between this skew and a tick count.
