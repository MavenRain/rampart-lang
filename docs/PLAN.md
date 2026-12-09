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
S7 DONE (2026-11-29): peers: score, penalty, bans, the peer table; laws
A1, E1, E2, P1 (section 6).
S8 DONE (2026-12-01): admission and permits for rows 20 to 26, 29,
30 and 35: the hold budget, the frame read, the class permits and the
sync stream serve; the `Params` fields `n`, `f`, `w`; laws D1, D2, D3
(section 6, `test/law/admit.lang`).
S9 DONE (2026-12-02): records for rows 11, 14, 15 and 36 to 43:
the kad store, the freshness check, the record exchange, the retention
gate, the temp-ban cache and the peer exchange; the record
`RecordLimits`; the new section 13 rows 41 to 43 (the pins have 43
rows); laws E3 and O1 (records) (section 6, `test/law/record.lang`).
The S9 gate passes (section 10, S9 gate counts).
S10 DONE (2026-12-02): the primary and worker network handlers
and codecs for rows 16, 17, 19, 28, 33, 34 and 44 to 54: the command
channel, the epoch votes cache, the certificate tally, the rejected
batch cache, the gossip prefetch pool, the decode ledger, the encode
cap and the gossip verdicts; the record `NetLimits`; the new section
13 rows 44 to 54 (the pins have 54 rows); laws O1 (queues), D1
(codecs) and A2 (section 6, `test/law/net.lang`). The S10 gate passes
(section 10, S10 gate counts).
S11a DONE (2026-12-03): trace laws with no kernel change (229
defs across `domain/domain.lang` and the four law files
`test/law/record.lang`, `test/law/net.lang`, `test/law/admit.lang`
and `test/law/guard.lang`, no `src/` change; section 6, "S11a trace
laws"). The S11a gate passes (section 10, S11a gate counts).
S11b DONE (2026-12-04): premise discharge (10 law-only kernel
base rules R1 to R10, kernel `Flag` eliminator, `src/lia.c` and
`langc lia` with 24 goldens in `test/lia/`, appended `-- S11` block
of 64 defs in `domain/domain.lang`, 5 law files rewired with 895
proved binders dropped and 12 residue premises in OI-35, OI-9 and
OI-32 closed). The S11b gate passes (section 10, S11b gate counts).
S12 DONE (2026-12-04): refusal codes (`src/front/codes.{h,c}`
matching all 22 `REFUSE_` codes in `src/`, all 10 section 7 codes with
concrete fix hints, `REFUSE_TIME` migrated to `REFUSE_CLOCK`,
`REFUSE_PIN` via `--pins FILE` in `src/pinmap.{h,c}`), `langc check
--json` (RFC 8785 JCS via `src/{jsonin,jcs,jsonout,report}.{h,c}`,
`schema_version: 1`, progress counts, S15 T2 `properties` section, 26
goldens and 4 fix rows in `test/json/`), and `langc fmt`
(`src/front/fmt.{h,c}`, `--check`, `fronttool dump`/`fix`, 9 `.canon`
goldens and witnesses in `test/fmt/`, 338 repo files idempotent and AST
round-trip verified). The S12 gate passes (section 10, S12 gate counts).
S13 DONE (2026-12-05): T1 lowering to one total, zero-import,
no-trap Wasm module (`domain/t1.lang`, 47 exported Mealy-step entries
covering S7 to S10 and all five section 8.5 demo scenarios plus
`"memory"`, 216,496 bytes, 1261 pages, deterministic and `--runtime`
byte-identical), stateless host-form linear-memory ABI frozen in
`docs/T1-ABI.md` (`src/ir.h`, `src/front/{core.h,eval.c,check.h,lower.c}`,
`src/wasm.c`, zero edits to `domain/domain.lang` `6f470ac7`), static
`SECTION_IMPORT` rejection in `test/notraptool.c` (`test/notrap/bad/import.wat`),
5 IR unit fixtures (`test/ir/{elim,hostlist,prunewalk,foldbound,memhost}.lang`),
and 60-row triple differential (`langc eval` == `node` == `wasmtime`,
0 mismatches, 0 traps, law C1) plus 6 bound/tag overflow checks via
`test/run-wasm.mjs` and `test/ir/{t1-rows.txt,t1-overflow.txt,t1-eval.lang}`.
The S13 gate passes (section 10, S13 gate counts).
Now: S14 DONE (2026-12-06): standalone C99 Wasm interpreter and stateful
trace replay host (`src/rampartd/{wasm_interp,abi,replay,main}.{h,c}`,
exact 35-opcode subset of `src/wasmop.h`, `WASM_VSTACK_CAP = 65535`,
`wasm_module_check_notrap` divisor-guard verifier, 47-entry / 23-list
T1 host marshaler, `RampartReplayReport` handoff struct for S15 T2 JSON),
self-contained C unit and replay test tool (`test/rampartdtool.c`, 249
checks), 12-trace corpus (`test/traces/*.trace` and `expect.txt`, 342
steps covering all 47 T1 entries, section 8.5 demo, all 10 law
mechanisms, and 12 non-trapping status-1 overflow steps), and
`test/gate.sh` 4-way parity (`eval == node == wasmtime == rampartd` on
60 `t1-rows.txt` rows, 6 `t1-overflow.txt` rows, and 1898 scalar rows,
`rampartd check` parity on 4 `notrap` and 8 `notrap/bad` modules, and
12 trace replays). Zero edits to `domain/domain.lang`, `domain/t1.lang`,
`docs/T1-ABI.md`, `src/wasm.c`, and `src/wasmop.h`. The S14 gate passes
(section 10, S14 gate counts).
S18 DONE: the discovery and funding metadata (`server.json`,
`openapi.yaml`, `llms.txt`, `funding.json`, `.github/FUNDING.yml`)
and the C99 verifier `test/metatool.c` with 6 `meta` rows in
`test/gate.sh`. The S18 gate passes (section 10, S18 gate counts).
S19 DONE: the public test-network row. `make check-testnet` does 4
live checks on `base-sepolia` through a local TLS proxy
(`docs/SERVE.md`), and `test/gate.sh` has 8 offline `serve testnet`
rows. The S19 gate passes (section 10, S19 gate counts). The live run
is not done and is not planned: slice S19b is withdrawn
(Q-S19b-1 (a), section 14).
S20 DONE: token comparison against Python and Rust (`test/baseline/`,
`test/tokcount.c`, `docs/TOKEN-BASELINE.md`, `make check-baseline`,
fail-closed `make tokens`, and 2 offline token rows in `make check`).
The offline estimate gives Python 5.27x and Rust 7.00x over the 5
`examples/skill/*.lang` files; the API route `make tokens` is not run
in S20 (OI-38). The S20 gate passes (section 10, S20 gate counts).
S21 DONE: the final `README.md` and `AGENTS.md`, the offline
`make demo` (`docs/DEMO.md`), 5 candidate milestones
(`docs/MILESTONES.md`), and the R2 minimality gate row
(`test/mintool.c`, `docs/R2-MINIMALITY.md`). 53 of 54 rows pass; row
31 is waived (OI-39), and rows 38, 43, and 54 are supplemented
(OI-40). `make check` gives 73 result lines, and 8 of 8 mutants are
KILLED. The S21 gate passes (section 10, S21 gate counts).
S22 DONE: the close, records only (Q-S22-0 to Q-S22-6 (a)). S22
changes `docs/PLAN.md`, `docs/STATUS.md`, `docs/VALIDATION.md`,
`README.md`, and `AGENTS.md` only. The S21 gate counts and the S21
8-mutant run carry to S22, and the offline close verifier passes
(section 10, S22 close verification). OI-36 to OI-40 stay open as
documented limits of the closed plan (section 15).
Plan closed: S0 to S22 DONE, S19b WITHDRAWN.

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
| 2026-11-29 | Q-S8-1 (a): S8 owns the rows 24 to 26 (`admit_and_serve_sync_stream` and its two constants). S8 makes a thin model of row 24 (read bound, serve pools, stall charge) for the laws D2 and D3. Row 26 is the committee reserve of law D2. | USER, S8 |
| 2026-11-29 | Q-S8-2 (a): No new row. The part "admission" is the rows 20, 21 and 35. The part "service class" is the class key of row 22. Q-S8-2 (section 1.8) gives the reason. The build reads the source at the pin first. If it finds a separate service class type with its own limit, the build stops and there is a new question. | USER, S8 |
| 2026-11-29 | Q-S8-3 (a): S8 owns the rows 20, 21 and 35 and uses the S7 defs (`ReservedPool`, `budgetAcquire`) with no change. OI-30 stays open only for the rows 16, 17, 19 and 34 (S10). | USER, S8 |
| 2026-11-29 | Q-S8-4 (a): The unit of work in law D1 is the serve unit: one unit for each granted permit (row 22), each lease (row 21) and each served frame. The attacker bytes are the request frame bytes (rows 29 and 30). `a` and `b` are defs of the cited constants. | USER, S8 |
| 2026-11-29 | Q-S8-5 (a): In S8, law D3 has the def-level premise form of the laws A1 and E1 (Q-S7-10). Each def proves its part of the bound for one step. The window premise is a law premise. S11 gets an obligation for the trace law (as Q-S7-20). | USER, S8 |
| 2026-11-29 | Q-S8-6 (a): `n`, `f` and `w` are fields of `Params`. The laws state the premises `3 * f + 1 <= n` and `w > 0`. `t` is a def over `w` and the cited capacities (reserved slots, queue capacities, permits). Law D3 proves the bound for this `t`. | USER, S8 |
| 2026-11-29 | Q-S8-7 (a): The law of row 21 has a premise: each budget duration of `HoldBudget` is a whole count of ticks at `ticksPerSecond`. | USER, S8 |
| 2026-11-29 | Q-S8-8 (a): E3 `reserved-slots` serves law D2 only. S8 adds a new example program for law D3 (bounded response). | USER, S8 |
| 2026-11-29 | Q-S8-9 (a): The S8 laws go into a new file `test/law/admit.lang` that has no copies of step.lang defs (as `guard.lang`). The gate loop becomes `for law in retain guard admit`. | USER, S8 |
| 2026-11-29 | Q-S8-10 (a): Law D2 covers each pool whose span has a committee reserve: row 20, row 26 (by Q-S8-1 (a)), and row 22 if its class semaphore has a reserve. | USER, S8 |
| 2026-11-30 | Q-S8-11 (a): `ClassPermits` has the class key (`ServiceClass`, 6 values) and the capacity as carrier fields, as the Rust struct does. Each law holds for each capacity and takes the premise capacity > 0. No `ServeBudget` model, no `Params` field, no new row or pin. | USER, S8 |
| 2026-11-30 | Q-S8-12 (a): `SyncClass` (3 values) is a key type. The serve pool of each class is one `ReservedPool` from rows 25 and 26. The class `HoldBudget` is an argument of the model; the values with no pin are closed test values. No new row, pin or `Params` field. | USER, S8 |
| 2026-11-30 | Q-S8-13 (a): the stall charge has two thin parts: the hold charge with the row 21 defs (the held time, cut at the class bound) and the count of Mild reports of one stream (0, 1 or 2). No link to the S7 score defs in this unit. | USER, S8 |
| 2026-11-30 | Q-S8-14 (a): the opening set is in the model as carrier values: the opening pool is a second `ReservedPool` value and the two slot caps are `Nat` arguments, with the Rust values as closed test values. No new row or pin. | USER, S8 |
| 2026-11-30 | Q-S8-15 (a): law D1 has the ledger form: `AmpLedger` is the count of one peer (work, bytes), D1 is a flag on the ledger, a step law keeps it for each step, and a join law gives the total of two ledgers. No new row, pin or `Params` field. | USER, S8 |
| 2026-11-30 | Q-S8-16 (b): D1 has the scaled exact form `8 * work <= 3 * bytes + 8 * b`: the constants are `frameHeadBytes` (8) and the unit cap of one request (3). For S8 this is the shape `work <= a * bytes + b` of Q-S0-11 with `a` = 3 / 8, times 8. | USER, S8 |
| 2026-11-30 | Q-S8-17 (a): D1 has two clauses. The byte clause counts the units of each request whose frame arrived. A lease with no frame has the clock clause: the charge laws of row 21 bound it, not the bytes. No new law on the count of leases. | USER, S8 |
| 2026-11-30 | Q-S8-18 (a): the work of D1 is the three ruled units: a lease (row 21), a permit (row 22) and a served frame (row 29), 3 for each request at most. A sync grant has no unit of its own. Row 35 gets a note only. Capacity 0 needs no premise. | USER, S8 |
| 2026-12-01 | Q-S8-19 (a): law D2 has the generic pool form: D2 holds for each `ReservedPool` s and each committee key, with `k` = `poolPerKeyOf s`, any reserve list and the premise "the key has free reserve" (`reserveFree (poolPerKeyOf s) key (poolReservesOf s)` is not 0). Row 26 is closed instances at `syncServePool p` (`k` = `committeeStreamsOf p`). No new row, pin or `Params` field; the S7 defs do not change. | USER, S8 |
| 2026-12-01 | Q-S8-20 (b): law D2 has the fold form. A public step (grant or refuse) keeps the reserve list (law 1). A committee step with free reserve gets a reserve permit and lowers the free reserve of that key only, by 1 (law 2). After a public step the committee step still gets its reserve permit (law 3, the join). After each count of public steps the reserve list is the same (the fold law). | USER, S8 |
| 2026-12-01 | Q-S8-21 (a): the opening pool gets closed instances of the generic law of D2, with no new def. The release of a reserve permit (`poolRelease`) has eval rows only; a later law is an open item. | USER, S8 |
| 2026-12-01 | Q-S8-22 (a): `t` has the served-frame form: `t p = w * (fixed path steps + batchDigestsOf p)`. The fixed path steps are the opening, the request read and the serve admit (3). Each served frame adds one handler step, and row 27 caps the frames of one request. The row 26 reserve comes in through the D2 free-reserve premise. "Queue capacities" have no S8 def, so `t` cites none. `t` is a count def; there is no new step def in DOM. | USER, S8 |
| 2026-12-01 | Q-S8-23 (a): law D3 takes a gap function `g : Nat -> Nat` (the count of events between handler step `i` and step `i + 1`) with the premise "each `g i <= w`", and `StepWindowPositive p`. The law proves that the sum of the gaps over the path steps is at most `t p` (a new premise def; an induction with `natAddSat` and `natMulSat`). | USER, S8 |
| 2026-12-01 | Q-S8-24 (a): a new section 12 row E10 `bounded-response` for law D3 cites `test/law/admit.lang` and its eval rows (as E5 and E7). There is no `examples/*.lang` file for D3, so only the `evals` and law gate lines can change. | USER, S8 |
| 2026-12-01 | Q-S8-25 (a): law D3 states `StepWindowPositive p` and the D2 free-reserve premise of the committee key (the honest committee scope). `CommitteeBound p` goes to the S11 trace law. An explicit refusal is `syncDenyBusy`, `syncDenyAtCapacity` or a `SyncOutcome` other than `syncCompleted`. | USER, S8 |
| 2026-12-01 | Q-S8-26 (a): a new family at the end of `domain/domain.lang`, `GapSteps` (`gapNil`, and `gapCons` with the fields `gapStepOf` and `gapTailOf`), with the defs `gapCount` and `gapSum` (rule R1: only `domain/domain.lang` can declare a family). `g : Nat -> Nat` and the premise "each `g i <= w`" stay as ruled (Q-S8-23 (a)). | USER, S8 |
| 2026-12-01 | Q-S9-1 (a): S9 owns the O1 rows 11, 14 and 15; the S7 defs (the temp-ban cache and the peer exchange step) are the carriers, and S9 adds an O1 cap law for each def for one step, with no new carrier. | USER, S9 |
| 2026-12-01 | Q-S9-2 (a): no new section 13 row for "retention"; it is the retention gate that row 36 calls, as Q-S8-2 (a), and S9 asks again before a pin bump if a law needs text that is not in row 36. | USER, S9 |
| 2026-12-01 | Q-S9-3 (a): the freshness defs use record time in seconds and `futureSkewSecs` stays in seconds; the local clock gives seconds as `natDiv tick (ticksPerSecondOf p)` with the premise `ticksPerSecondOf p > 0`; the E3 law states this link; no `Params` change. | USER, S9 |
| 2026-12-01 | Q-S9-4 (a): a new law file `test/law/record.lang` with no `step.lang` copies; the gate loop becomes `for law in retain guard admit record`. | USER, S9 |
| 2026-12-01 | Q-S9-5 (a): laws E3 and O1 (records) use the def-level premise form; E3: a put of a record that does not supersede the stored record is a reject and the store does not change; O1: after one put the store has at most `kadRecordsOf p` records, and after one request the pending map has at most its cap; the trace law is owed by S11. | USER, S9 |
| 2026-12-01 | Q-S9-6 (a): a new record `RecordLimits` with a field for each cap that has no constant row (value size, pending, request interval), as `SlotLimits`; each law holds for each value; the closed instances use the source defaults with path and line cites; no pin bump. | USER, S9 |
| 2026-12-01 | Q-S9-7 (a): a new section 13 row for `record_freshness` (consensus.rs:3459-3484), with a pin bump; the E3 step def is the freshness check in front of the put: a record that does not supersede the cached record is a reject, and the store does not change. | USER, S9 |
| 2026-12-01 | Q-S9-8 (a): new section 13 rows for kad.rs:460-462 and retention.rs:198-208, with a pin bump; the O1 (records) cap is an argument of the put step (the retention cap at the time of the put), not `kadRecordsOf p`; `kadRecordsOf p` stays the cap with no retention; the law has the own key and the replacement as named premises (U4 takes the exact bound form from the quoted source); this changes the O1 (records) cap of Q-S9-5 (a). | USER, S9 |
| 2026-12-02 | Q-S9-9 (a): E3 states the reject rule for a record with a different value; for an Identical value (the same value) the stored stamp does not change (`kadKeepStamp` keeps it). | USER, S9 |
| 2026-12-02 | Q-S10-1 (a): S10 adds one cap law for one step for each bounded queue or cache in the primary and worker handlers: the command channel (consensus.rs:989, `channel(100)`), the epoch votes (primary mod.rs:142, 1024; handler.rs:322-333), the certificate tally (mod.rs:132, :149; handler.rs:469-520), the rejected batch cache (worker handler.rs:57-58, 1024) and the prefetch pool (worker mod.rs:114, 8; handler.rs:123-134). Each carrier is a bounded queue value with a cited capacity (Q-S0-5 (a)). The S7 `EventQueue` does not change. | USER, S10 |
| 2026-12-02 | Q-S10-2 (a): add about 10 new section 13 rows with a pin bump at the same pin 6167184c0: `encode_message` (codec.rs:113-155), the primary `process_gossip` (handler.rs:340-634), `record_epoch_vote`, the named constant caps of Q-S10-1 (not the literal 100, see Q-S10-7) and `GOSSIP_READ_CHUNK` (gossip_config.rs:52), closing OI-27; U1 reads each span at the pin before the bump. | USER, S10 |
| 2026-12-02 | Q-S10-3 (a): D1 (codecs) is a new decode ledger that does not change the S8 defs; it uses S8 `FrameHead` and the three checks of `decode_message` (codec.rs:52, :63 and :95, row 28), with flag `frameHeadBytes * work <= limit * bytes` per frame and a join over frames, plus a cap law for encode (codec.rs:135). | USER, S10 |
| 2026-12-02 | Q-S10-4 (a): A2 takes a delivery premise `g` and bounds the lead by `g` plus the handler steps of the TN checks; S10 adds a one-step law that the gossip verdict does not read the peer that sent the message if U1 confirms it (otherwise S10 asks again); the trace law goes to S11. | USER, S10 |
| 2026-12-02 | Q-S10-5 (a): a new law file `test/law/net.lang` with no `step.lang` copies; the gate loop at `test/gate.sh:108` becomes `for law in retain guard admit record net`. | USER, S10 |
| 2026-12-02 | Q-S10-6 (a): def-level premise form (Q-S7-10, Q-S8-5 (a), Q-S9-5 (a)): each def proves its part of the bound for one step; S10 adds the trace laws of O1 (queues), D1 (codecs) and A2 to the S11 row of section 14. | USER, S10 |
| 2026-12-02 | Q-S10-7 (a): a new `NetLimits` record, as `RecordLimits` (Q-S9-6 (a)), holding `max_rpc_message_size` (config/src/network.rs:572, default 1 MiB at :691) and the literal 100 of the command channel; no `Params` change and no pin bump. | USER, S10 |
| 2026-12-02 | Q-S10-8 (a): one slice; S10 owns the open rows 16, 17, 19 and 34, uses the S7 defs with no change and closes OI-30. | USER, S10 |
| 2026-12-03 | Q-S11-1 (a): two sub-slices, trace laws first. S11a adds the trace laws with no kernel change; the premises stay arguments. S11b adds the kernel base rules and the LIA procedure and replaces the premise arguments with proofs. | USER, S11 |
| 2026-12-03 | Q-S11-2 (a): a trace law uses the existing `mealyAfter` and `mealyInv` over `Size` and `Stream E` (domain.lang:116-141), with one Mealy adapter for each carrier and no kernel change. | USER, S11 |
| 2026-12-03 | Q-S11-3 (a): each carrier that is not in `NetState` (KadStore, RecordExchange, TempBans, CmdQueue, EpochVotes, CertTallies, RejectedBatches, PrefetchPool, DecodeLedger, AmpLedger) gets one adapter and one trace law over its own step; `netStep` keeps its five fields. | USER, S11 |
| 2026-12-03 | Q-S11-4 (a): A1 gets a `netStep` law for each of the 13 inputs (the retain.lang pattern) and a trace invariant `minScoreOf c <= telcoinScoreOf` for each record where the def-level law keeps it; E3 gets a relation law (if no event of the first n events is a superseding put for key k, the record at k does not change); D3 gets `boundLawResponse` over the gap list of the n steps of one sync (a def `traceGaps`), with the premise `CommitteeBound p` (Q-S8-25 (a)); A2 gets the same shape as D3 for `gossipLawPathLead`. | USER, S11 |
| 2026-12-03 | Q-S11-5 (a): S11b adds a fixed kernel base of at most 10 law-only arithmetic rules (natLe reflexive, 0 is the bottom, natLe transitive and total; natAdd overflow split and monotone; natSub characterization; natDiv by the literal 2; natEq reflection). Each rule is a builtin constant whose type is the rule, with no reduction. The LIA procedure is not trusted: it emits a core term from these rules and the Flag eliminator, and `langc --kit check` checks the term again. A review row checks each rule against eval.c, and closed-instance rows check it at 0, 1, natTop - 1 and natTop. | USER, S11 |
| 2026-12-03 | Q-S11-6 (a): S11b extends the kernel `elim` to Flag (a dependent eliminator that reduces on flagYes and flagNo) and `FlagElim` becomes a def; natEq reflection is one base rule of Q-S11-5 (a); WideLeEqRight follows from one Wide exactness rule or stays a premise; PeerIdSamePath stays a premise unless PeerId is a Nat newtype (S11b checks this). | USER, S11 |
| 2026-12-03 | Q-S11-7 (a): the NLA premises (NatMulSatComm, NatMulSatMonoRight, NatMulSatSplit, NatMulSatMerge, NatMulSatStep, WideMulMonoLeft) and the STRUCT premises (FoldNatLe, FoldFillLe, PruneKeptPicked) stay stated premises in S11; section 6 names them as the residue, their closed instances stay, and a new open item records them. The PARAM premises stay premises (Q-S7-10). | USER, S11 |
| 2026-12-03 | Q-S11-8 (a): the LIA procedure is a C module outside the kernel, `src/lia.c`, with a `langc lia` subcommand (input: a premise def name and its file; output: a core proof term in guest syntax). The proved lemmas go in one appended `-- S11` block at the end of `domain/domain.lang`, and the 17 Rec* and Net* copies in the law files go. A gate row runs `langc lia` again and compares its output with the committed proofs, and `langc --kit check` checks them again. | USER, S11 |
| 2026-12-03 | Q-S11-9 (a): the S11 close checks the S7 rows of OI-9 and OI-32 and marks each CLOSED with its S7 cite, or states what stays open. | USER, S11 |
| 2026-12-03 | Q-S11-10 (b): the narrow checker fix of (a) ran with its stop rule and did not get the 22-def U6a check of `test/law/guard.lang` to `ok` at a peak RSS of 4 GiB or less, so (b) is in force and `src/` does not change. No law has one `elim` over the 13 `NetInput` constructors and no law uses `netMealy`; each input gets its own `netStep` law. The E1 trace scope is a share-scoped Mealy adapter `shareNetMealy` over `inConnHook`, `inConnFree` and `inConnected`, with the trace laws `shareLawScopedTraceCap`, `shareLawScopedTraceLen` and `shareLawScopedTraceBy`. `discoveryLawTraceCap` and `scoreLawTraceFloor` are dropped (OI-34). | USER, S11 |
| 2026-12-03 | Q-S11-11 (a): the 5 law files stay (`test/gate.sh:108` does not change) and `src/` does not change. In `test/law/guard.lang` the `inPenalty` case goes to `AllPeers`-level `processPenalty` laws (`guardFloorProcessPenalty`, `a1LawProcessPenaltySelf`, `a1LawProcessPenaltyTelcoin`, `a1LawProcessPenaltyOther`) and to lifts over an abstract `StepOut` of `reportApply` and the local id (`guardFloorReportAt`, `a1ReportAtSelf`, `a1ReportAtTelcoin`, `a1ReportAtOther`). The 12 other `NetInput` constructors keep concrete `netStep` floor and A1 laws. | USER, S11 |
| 2026-12-03 | UN-1 to UN-6 (a), the S11a build notes: UN-1 `StreamAll`, `mealyInvAllFrom` and `mealyInvAll` go in the `-- S11a` block of `domain/domain.lang`; UN-2 the domain def is `DomNatZeroLe`, so `test/law/admit.lang` stays append-only, and S11b replaces `DomNatZeroLe`, `NatZeroLe`, `NetNatZeroLe` and `NatLeZero` with one proved lemma; UN-3 two PARAM premises `ScoreMinLeMax` and `ScoreMinLeDefault` in `test/law/guard.lang`; UN-4 `disconnectedLawPrune` lifts to `disconnectedLawNetClosed` over `inClosed`, and `inPenalty` and `inCommittee` are `apDisconnectedUp` paths with no prune; UN-5 `boundLawTraceResponse` carries `CommitteeBound p` and does not read it; UN-6 `tempBanMealy` has one step, `tempBanInsert`. | USER, S11 |
| 2026-12-04 | Q-S12-1 (a): Migrate `REFUSE_TIME` to `REFUSE_CLOCK` across `src/front/check.c`, the 6 `time-*.lang` rows of `test/check/expect.txt`, `test/fronttool.c` and `test/gate.sh`; replace the stale `OpPos` hint with Rampart's `Tick`/`Params.ticksPerSecondOf` rule (section 5); expand wall-clock words to include `Instant`, `SystemTime`, `Duration`, `wallClock`, `unixTime`, `utc` and `date`. | USER, S12 |
| 2026-12-04 | Q-S12-2 (a): Keep all 12 `REFUSE_KIT` rows and 11 `NAME_UNKNOWN` rows unchanged; emit `REFUSE_BASE` in `check.c` before `NAME_UNKNOWN` for curated out-of-span telcoin-network/Rust/libp2p base-candidate names outside `pins/spans.tsv`, and map `REFUSE_KIT` to `refusal_code: "REFUSE_BASE"` in `check --json`. | USER, S12 |
| 2026-12-04 | Q-S12-3 (a): In guest mode (`CHECK_GUEST`, `ORIGIN_PROGRAM`), refuse raw key projections, raw constructors, `elim` and `fold` on the 5 opaque carriers (`PeerId`, `IpAddr`, `Multiaddr`, `BlsPublicKey`, `Digest`) with `REFUSE_FOREIGN`; keep domain equalities and `--kit` mode allowed. | USER, S12 |
| 2026-12-04 | Q-S12-4 (a): Keep `langc pins` (`src/pins.c`) output/exit unchanged and add optional `--pins FILE` to `langc check` and `langc check --json` (`src/pinmap.{h,c}`), refusing referenced base symbols whose pin row is `CHANGED` or absent with `REFUSE_PIN`; offline runs without `--pins` spawn no git process and report `"UNCHECKED"`. | USER, S12 |
| 2026-12-04 | Q-S12-5 (a): Trigger `REFUSE_FLOAT` in both `src/front/lexer.c` (decimal float literals) and `src/front/check.c` (float type names `f32`, `f64`, `Float`, `Float32`, `Float64`, `Double`, `float`, `double`); trigger `REFUSE_FORGE` in `check.c` on reserved forgery/collision names (`forge`, `forgeSig`, `forgeSignature`, `fakeSig`, `signAs`, `breakHash`, `collideHash`, `hashCollision`, `blsForge`, `digestCollide`). | USER, S12 |
| 2026-12-04 | Q-S12-6 (a): Keep all existing `PATH_END`/`TYPE_MISMATCH` rows in `test/check/expect.txt` and law-only `REFUSE_LAW` (`check.c`) unchanged; add direct placeholders (`unprovedBound`/`assumeBound` -> `REFUSE_BOUND`, `sorry`/`admit`/`admitLaw` -> `REFUSE_LAW`), and in `check --json` emit both `code` and `refusal_code` (classifying failed `Path Flag (natLe|wideLe|sgnLe ...) flagYes` proofs as `REFUSE_BOUND` and other failed `Path` defs as `REFUSE_LAW`). | USER, S12 |
| 2026-12-04 | Q-S12-7 (a): `langc [--kit] check --json [--pins FILE] PROG` outputs one RFC 8785 JCS line (`src/{jsonin,jcs,jsonout,report}.{h,c}`) with `schema_version: 1`, `diagnostics` (`code`, `refusal_code`, `def`, `span`, `message`, `hint`, `fix`), `progress` (`parsed`, `typed`, `laws_discharged`, `laws_total`), and S15 T2 `properties` (`schema_version`, `law_counts`, `cited_spans`, `properties`). | USER, S12 |
| 2026-12-04 | Q-S12-8 (a): Port `langc [--kit] fmt PROG [--check]` (`src/front/fmt.{h,c}`) adapted to rampart-lang's AST without rewriting `domain/domain.lang`, `examples/` or `test/law/` in place (preserving the 24 `lia_extract_def` goldens); gate verifies idempotence, `--check`, and `fronttool dump` AST round-trip across all accepted repo `.lang` files plus `langc check` round-trip on `examples/*.lang` and `test/law/retain.lang`. | USER, S12 |
| 2026-12-05 | Q-S13-1 (a): Build one `domain/t1.lang` via `langc --kit build` exporting per-subsystem T1 entries covering all S7, S8, S9 and S10 Mealy steps (47 entries covering all 10 law mechanisms and all 5 section 8.5 demo scenarios). | USER, S13 |
| 2026-12-05 | Q-S13-2 (a): Stateless host-form linear-memory ABI: out-words `0..31` at bytes `0..255`, input lists at byte `256+`, output lists immediately after input lists in identical `[count, elem_0..elem_{B-1}]` wire format, bump heap reset to `heap_base` per call, return `i64` status `0` (ok) or `1` (bound/tag exceeded), zero Wasm imports; old-form scalar entries stay unchanged. | USER, S13 |
| 2026-12-05 | Q-S13-3 (a): Dual-tier exact pinned `LIST_BOUNDS` for all 23 recursive domain cons-lists (`KadStore`/`EpochVotes`/`RejectedBatches` = 1024; `TempBans`/`CmdQueue` = 100; `Held`/`PeerTable`/`Discovery`/`Exchange`/`KeyCounts`/`IpCounts`/`PeerIds`/`Roles`/`EventQueue` = 128; `Reserves`/`BlsKeys`/`CertTallies`/`RecordKeys`/`Attempts`/`GapSteps` = 64; `IpList` = 16; `PrefetchPool`/`Addrs` = 8). | USER, S13 |
| 2026-12-05 | Q-S13-4 (a): Keep `domain/domain.lang` unchanged (`6f470ac7`, 5128 lines); add host-form-only lowering in `src/front/lower.c` for tail-applied Pi-motive `elim` (`family_elim_app` for `pruneWalk`) and bounded host-form `OP_FOLD_NAT` (`FOLD_NAT_HOST_MAX = 256` for `processPeerExchange`), keeping all 7 existing old-form IR refusals unchanged. | USER, S13 |
| 2026-12-05 | Q-S13-5 (a): Extend `test/run-wasm.mjs` (no new harness file) with host-form linear-memory I/O (`at:B:W,...`, `out:N`, `mem:B:N`) and `--wasmtime`; run the S13 triple differential (`langc --kit eval` == `node` == `wasmtime`, law C1, 0 traps, 0 mismatches); extend `test/notraptool.c` to reject `SECTION_IMPORT` (`test/notrap/bad/import.wat`). | USER, S13 |
| 2026-12-05 | Q-S13-6 (a): Add `IR_STMT_CALL` + `IrProgram.helpers` (`HELPER_DEFS` sealed only during `lower_program` on host-form modules, with scratch-heap reclamation on scalar/flag helpers); keep `langc abi` printing one entry name per line; print host-form byte offsets in `langc ir`; freeze the wire ABI in `docs/T1-ABI.md`. | USER, S13 |
| 2026-12-05 | Q-S14-0 (a): Accept the committed S13 tree `3005dee` (`docs/T1-ABI.md` `52fb9067`, `domain/t1.lang` `cbb22fe9`, `src/front/lower.c` `f90b50d3`, `t1.wasm` unchanged `6365f6ac`) and gate `lower.c` in S14 U5 full serial `make check`. | USER, S14 |
| 2026-12-05 | Q-S14-1 (a): `rampartd` takes an explicit positional `MODULE.wasm` with 3 subcommands (`check`, `call [--limit N] [--stats] MODULE.wasm ENTRY [ARGS...] \| -`, `replay [--verbose] [--limit N] MODULE.wasm TRACE`); no embedded `.wasm` blob. | USER, S14 |
| 2026-12-05 | Q-S14-2 (a): One unified stateful line-based text trace format in `test/traces/` covering all 47 frozen `t1.lang` entries in one `RampartState`, with 12 corpus traces (`demo.trace`, 10 law traces, `overflow-notrap.trace`) verified against `test/traces/expect.txt`; status `1` overflow never traps, leaves state untouched, records `overflow`, and fails (exit 1) unless `allow_overflow` is set. | USER, S14 |
| 2026-12-05 | Q-S14-3 (a): S14 `rampartd replay` emits deterministic text output (one summary line by default, per-step lines with `--verbose`) while `src/rampartd/replay.h` exposes `RampartReplayReport` for S15 T2 JSON emission via `src/report.{h,c}` (schema version 1, RFC 8785 JCS). | USER, S14 |
| 2026-12-05 | Q-S14-4 (a): Exact 35-opcode subset from `src/wasmop.h` (rejecting `0x85` `i64.xor` and `0x86` `i64.shl`), unconditional `SECTION_IMPORT` refusal, fixed memory (`flags=0x01`, `min == max <= 16384` pages), `WASM_VSTACK_CAP = 65535`, and separate `wasm_module_check_notrap` divisor-guard verification enforced in `check` and `replay`. | USER, S14 |
| 2026-12-05 | Q-S14-5 (a): Add `build/rampartdtool` (`test/rampartdtool.c` + `RAMPARTD_LIB`) checked by `make check-clang` and run in `make check`, and extend `test/gate.sh` with 4-way parity (`langc eval == node == wasmtime == rampartd`) on 60 `t1-rows.txt` rows, 6 `t1-overflow.txt` rows, and 1898 scalar rows, `rampartd check` on 4 `notrap` + 8 `notrap/bad` modules, and `rampartd replay` on all 12 `test/traces/*.trace` files. | USER, S14 |
| 2026-12-06 | Q-S15-0 (a): Accept the committed S14 tree `34dc202` / `c8f334db` (which adds the 5-file USER review delta for T1 ABI i64 signature and named memory export binding checks, 255 C checks) as the S15 base. | USER, S15 |
| 2026-12-06 | Q-S15-1 (a): `rampartd replay --json` owns T2 JSON output; `rampartd` links `JSONLIB` (`src/front/base.c`, `src/jsonin.c`, `src/jcs.c`, `src/jsonout.c`) and `src/rampartd/t2report.{h,c}`, sharing `RAMPART_SCHEMA_VERSION` via `src/schema.h`; `langc` gets no new verb and `src/report.c` does not change. Under Q-S14-3 (a), `src/report.{h,c}` stays the property-section writer and `src/rampartd/t2report.{h,c}` is the trace-report writer, sharing `src/jsonout.c` and `src/schema.h`. | USER, S15 |
| 2026-12-06 | Q-S15-2 (a): `--properties FILE` (only with `--json`) embeds the `properties` member of a `langc check --json` line unchanged via `jcs_write`; omitting the flag emits `"properties":null`; property `trace` and `resource_bound` slots stay `null` and replay changes no property verdict. | USER, S15 |
| 2026-12-06 | Q-S15-3 (a): Top-level T2 JSON keys are `findings`, `measures`, `properties`, `resource_bound`, `schema_version`, `trace` in RFC 8785 JCS order, with C field subkeys and `trace.status` `"OK"` or `"FAIL"`. | USER, S15 |
| 2026-12-06 | Q-S15-4 (a): Host counts are JSON numbers (above `2^53-1` fails `out_line` with `INTERNAL` and rc 2); guest and trace words are decimal strings (`out_word`); `score_min_seen` is a signed decimal string. | USER, S15 |
| 2026-12-06 | Q-S15-5 (a): With `--json`, `REPLAY_OK` exits 0 and `REPLAY_FAIL` exits 1 with one JCS line on stdout and empty stderr; `REPLAY_ERROR`, usage, IO, OOM, and bad `--properties` exit 2 with empty stdout and `rampartd: MESSAGE` on stderr. | USER, S15 |
| 2026-12-06 | Q-S15-6 (a): `--verbose` with `--json` populates `trace.records` as an array of 7-field step objects; without `--verbose` it is `null`. | USER, S15 |
| 2026-12-06 | Q-S15-7 (a): `resource_bound.<k>.cap` is the `ABI_CAP_*` storage cap for all 19 bounded tables; `src/rampartd/replay.{h,c}` do not change. | USER, S15 |
| 2026-12-06 | Q-S15-8 (a): Include `"findings":[]` in the S15 T2 schema (always empty in S15 because no T1 entry models a panic-site `Outcome` branch), recorded as open item OI-36. | USER, S15 |
| 2026-12-06 | Q-S15-9 (a): Demo evidence for A1 and E2 uses existing measures (`score_min_seen`, `ban_evasion_blocks`, `banned_total`) and passed trace asserts (62), with the measure limits recorded as open item OI-37. | USER, S15 |
| 2026-12-06 | Q-S15-10 (a): Add `test/traces/demo-fail.trace` with row 13 in `test/traces/expect.txt` (exercising the text FAIL path) and a `demo-fail.json` T2 golden row (rc 1). | USER, S15 |
| 2026-12-06 | Q-S16-0 (a): Accept the committed S15 tree `acff22c` / `8fc1cd8b` (which adds the USER edit of `src/rampartd/main.c`, `36ea4daf`, 511 lines, made after the S15 gate: one-line replay usage errors with `--json`, and `SIGPIPE` ignored in JSON mode) as the S16 base. | USER, S16 |
| 2026-12-06 | Q-S16-1 (a): Expose 7 MCP tools (`check`, `fmt`, `explain`, `list-base`, `show-law`, `show-span`, `drift`) and the shared CLI verbs `explain`, `base`, `law`, and `span`. Tools 1 to 6 run in process. `drift` reads `RAMPART_TN` only and accepts no client path: when the variable is unset or empty, it starts no process and returns `pins: SKIPPED (no RAMPART_TN)` with `isError: true`; when the variable is set, it starts `git` through `pipe` + `fork` + `execvp` with no shell in `src/pins.c`, which replaces `popen` there. | USER, S16 |
| 2026-12-06 | Q-S16-2 (a): `check` and `fmt` accept `path` or `source`, not both (optional `name` with `source`; optional `pins` path on `check`). `McpConfig.allow_path` is `1` for local stdio `langc mcp` and will be `0` for HTTP `langc serve` in S17, so S17 can use `src/mcp.c` unchanged with no file system access. | USER, S16 |
| 2026-12-06 | Q-S16-3 (a): Pin `MCP_PROTOCOL_VERSION` to `"2025-11-25"`; dispatch each message with no session state; use a fixed member order on JSON-RPC envelopes (JCS only in the text payload of `check`); `serverInfo` is `{"name":"rampart-lang","version":"S16"}`; `MCP_LINE_MAX_BYTES` is 1 MiB; the parse arena for one line is 64 MiB and each tool call gets a new 2 GiB arena; `SIGPIPE` is ignored, and a closed stdout pipe gives exit 2 with `langc: IO: mcp: cannot write the JSON line` on stderr. | USER, S16 |
| 2026-12-06 | Q-S16-4 (a): `explain`, `list-base`, `show-law`, and `show-span` give plain text lines from `src/front/codes.c` (all 22 `REFUSE_*` rows) and the new `src/front/plantab.{h,c}` (all 54 base rows of section 13, checked against `PIN_ROWS[54]` and `pins/spans.tsv`, and all 17 laws in 4 buckets: 10 DISCHARGED, 2 ASSUMED, 2 AT TARGET, 3 EXTERNAL); `show-span` accepts an exact row name or a 1-based index `1` to `54` and includes the pin commit and SHA-256 from `pins/spans.tsv` (`UNAVAILABLE` if the file is absent). | USER, S16 |
| 2026-12-06 | Q-S16-5 (a): Put the Agent Skill at `skills/rampart-lang/SKILL.md` and the 5 graded examples (`g1-policy.lang` to `g5-freshness.lang`, with `kit.txt`) in `examples/skill/`; verify the quoted code, the command output, and the exit codes with the C99 tool `test/skilltool.c` (`pipe` + `fork` + `execv`, no `popen`, no `system`, no `/tmp`) and 3 negative fixtures in `test/skill/`. | USER, S16 |
| 2026-12-06 | Q-S16-6 (a): Add `docs/MCP.md` and the C99 tool `test/mcptool.c` (`pipe` + `fork` + `execv`, no `system()`, no `/tmp` paths) with 12 golden rows in `test/mcp/` and 3 unit tests; `AGENTS.md` and `README.md` do not change before S21 (section 14). | USER, S16 |
| 2026-12-07 | Q-S17-0 (a): Accept the committed S16 tree `00bf47ea` (`dda747b`, parent `acff22c`) as the S17 base. | USER, S17 |
| 2026-12-07 | Q-S17-1 (a): Pin x402 v2 (`x402Version: 2`, scheme `exact`) from `coinbase/x402`: send `PAYMENT-REQUIRED` (Base64 JSON) and the same `PaymentRequired` JSON body on HTTP 402; accept `PAYMENT-SIGNATURE` on requests; send `PAYMENT-RESPONSE` on paid 200 replies; use CAIP-2 network names (`eip155:8453` for `base`, `eip155:84532` for `base-sepolia`), USDC asset addresses (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` mainnet, `0x036CbD53842c5426634e7929541eC2318f3dCF7e` testnet), and facilitator `POST /verify` (`isValid`, `invalidReason`, `payer`) and `POST /settle` (`success`, `errorReason`, `transaction`, `network`, `payer`). Closes OI-1. | USER, S17 |
| 2026-12-07 | Q-S17-2 (a): Build the facilitator HTTP/1.1 client in C99 with libc and POSIX 200809L TCP sockets (`src/x402.{h,c}`, `http://` only; remote HTTPS facilitators run behind a local TLS egress proxy). Keep zero external dependencies in `Makefile` and `build/langc`. | USER, S17 |
| 2026-12-07 | Q-S17-3 (a): Keep `src/mcp.h` and `src/mcp.c` byte-unchanged (`McpConfig.allow_path = 0`, Q-S16-2 (a)). Expose `GET /health` (free), `POST /mcp` (`initialize`, `ping`, `tools/list`, and notifications free; `tools/call` gated at the Q-S0-27 (a) tool prices), and 7 direct routes `POST /v1/tools/{check,fmt,explain,list-base,show-law,show-span,drift}` (`check` wraps `langc check --json` without linking `src/rampartd/*`). Keep `serverInfo.version` `"S16"` and `tools/list` inside `src/mcp.c` unchanged. | USER, S17 |
| 2026-12-07 | Q-S17-4 (a): Refuse `drift` on `/v1/tools/drift` and `/mcp` `tools/call` with HTTP 503 before x402 verify or settle when `RAMPART_TN` is unset or empty, so callers pay nothing on an unconfigured server. When `RAMPART_TN` is set, gate `drift` at $0.20 (`200000`) and run `pins_drift_to` (read-only `git` via `fork` + `execvp`, no client path). Allow `show-span` to read server-local `pins/spans.tsv` (`UNAVAILABLE` if absent). Allow `build/langc [--kit] serve` (default `CHECK_GUEST`, matching `langc mcp`). | USER, S17 |
| 2026-12-07 | Q-S17-5 (a): Add an optional `--count-log PATH` flag (default off; nothing leaves the host, Q-S0-32 (a)). Append one 7-column ASCII TSV line per handled reply: `<seq>\t<method>\t<route>\t<tool>\t<http_status>\t<x402_state>\t<amount>` with no payer address and no PII. | USER, S17 |
| 2026-12-07 | Q-S17-6 (a): Run paid calls in the sequence pre-flight check, `/verify`, tool run, `/settle`, then HTTP 200 with `PAYMENT-RESPONSE` (no charge on invalid params, unconfigured `drift`, or internal 500; settle on completed tool runs including valid guest refusals). Keep S17 `make check` 100% offline with loopback `build/x402stub` and `build/servetool`; keep the public `base-sepolia` test-network gate row in S19 (Q-S0-35 (a)). | USER, S17 |
| 2026-12-07 | Q-S18-0 (a): Accept the committed S17 tree `99478fe3` (`392952f`) as the S18 base. | USER, S18 |
| 2026-12-07 | Q-S18-1 (a): Write `server.json` against the MCP Registry schema `2025-12-11` (`server.schema.json`) with the name `io.github.MavenRain/rampart-lang`, `repository`, and `websiteUrl`, and with no `packages` and no `remotes`. Closes OI-2. | USER, S18 |
| 2026-12-07 | Q-S18-2 (a): Write `openapi.yaml` as OpenAPI 3.1.0 in JSON text (valid YAML 1.2) with no `x-*` keys, the 9 `langc serve` routes (`GET /health`, `POST /mcp`, and the 7 `POST /v1/tools/*` routes), the exact price of each tier, and no hardcoded `payTo`. | USER, S18 |
| 2026-12-07 | Q-S18-3 (a): Write `funding.json` `v1.1.1` with the entity `MavenRain`, an empty `email`, the `github-sponsors` channel only, 5 official FLOSS tags, and zero crypto addresses. Closes OI-3. | USER, S18 |
| 2026-12-07 | Q-S18-4 (a): Write `.github/FUNDING.yml` as `github: [MavenRain]`. Add no `ai-donate.json`. | USER, S18 |
| 2026-12-07 | Q-S18-5 (a): Write `llms.txt` v2.1 with repository-relative links, 3 H2 sections, and links to finished files only (no S0 drafts). | USER, S18 |
| 2026-12-07 | Q-S18-6 (a): Add the C99 tool `test/metatool.c` (`build/metatool`), its `Makefile` wiring, and 6 `meta` rows in `test/gate.sh`. Keep the offline schema cross-check outside the repository. | USER, S18 |
| 2026-12-07 | Q-S19-0 (a): Accept the committed S18 tree `4078298e` (`a14f8ef`) as the S19 base. | USER, S19 |
| 2026-12-07 | Q-S19-1 (a): Keep `make check` 100% offline. Add the fail-closed target `make check-testnet` for the public test-network row. | USER, S19 |
| 2026-12-07 | Q-S19-2 (a): Keep `src/x402.c` on plain `http://`. The USER runs a local buffering TLS proxy outside the repository, and the proxy adds the facilitator authentication header. | USER, S19 |
| 2026-12-07 | Q-S19-3 (a): The USER gives a pre-signed `PAYMENT-SIGNATURE` value in an environment variable. No key in the repository or in a log. | USER, S19 |
| 2026-12-07 | Q-S19-4 (a): Do 4 live checks on `POST /v1/tools/list-base` with a spend cap of `10000` atomic units of test USDC and the network `eip155:84532` only. | USER, S19 |
| 2026-12-07 | Q-S19-5 (a): Print pass/fail rows only. Keep the count log free of personal data. Print no key, signature, payer, `payTo`, raw receipt, or transaction hash. Put the network guard and the cap guard in code. | USER, S19 |
| 2026-12-07 | Q-S19-6 (a): Keep the 8 frozen files and all S16 and S17 C sources byte-equal. Edit only `test/`, `Makefile`, `test/gate.sh`, `docs/SERVE.md`, and `docs/PLAN.md`. A wire mismatch in `src/` stops the slice for a USER ruling. | USER, S19 |
| 2026-12-08 | Q-S19-7 (a): Close S19 without the live run. The documents say that the row is built and tested offline and that no live run is recorded. The live run is the later slice S19b. | USER, S19 |
| 2026-12-08 | Q-S19b-1 (a): Withdraw slice S19b. The project does no live run of the public test-network row and records none. The row stays built and tested offline. An operator can run `make check-testnet` with the operator's own inputs (`docs/SERVE.md`). | USER, S19b |
| 2026-12-08 | Q-S20-0: CLOSED, no tree delta on S20 base `417d39f7` (STEP 0). | USER, S20 |
| 2026-12-08 | Q-S20-1 (a): Compare G1 to G5 (`examples/skill/g1-policy.lang` to `g5-freshness.lang`), each in rampart-lang, Python, and Rust (15 files); each Python and Rust producer prints the eval rows of its G (11 rows in all) in `SKILL.md` order, byte-equal to `build/langc eval` (`--kit` for G3 to G5); count of a rampart-lang program is the `.lang` file only. | USER, S20 |
| 2026-12-08 | Q-S20-2 (a): Use the cairn end state: `docs/TOKEN-BASELINE.md` gives the offline estimate `ceil(bytes / 4)` labeled "estimate" (a byte ratio, not a tokenizer count); `make check` checks it offline; the API route `make tokens` (`count_tokens`) is in `Makefile`, fails closed without a key, and is NOT run in S20 (OI-38); replaces the report part of `Q-S0-36 (a)`. | USER, S20 |
| 2026-12-08 | Q-S20-3 (a): The API route selects the model with the newest `created_at` in the `GET /v1/models` reply on the run date; the report records the identifier and date (cairn `Q-S15-2 (a)`). | USER, S20 |
| 2026-12-08 | Q-S20-4 (a): Put the Python and Rust baselines in R: `test/baseline/g1-policy.py` to `g5-freshness.py` (stdlib only) and 1 crate `test/baseline/rust/` (`src/bin/g1.rs` to `g5.rs`, std only, no dependencies, `Cargo.lock`), plus `.gitignore` line `test/baseline/rust/target/`; plain idiomatic programs passing the Rust hooks; comparison subjects with C count tool `test/tokcount.c`, so the 10-09 rule does not apply. | USER, S20 |
| 2026-12-08 | Q-S20-5 (a): Add separate fail-closed target `make check-baseline` (builds crate with `cargo build -j 2`, runs the 10 producers, compares against `langc eval`, prints `token outputs: 10 of 10`, fails when `python3` or `cargo` is absent, needs no key or network); `make tokens` runs it first; `make check` stays 100% offline with zero external dependencies. | USER, S20 |
| 2026-12-08 | Q-S20-6 (a): Use the cairn report shape: `docs/TOKEN-BASELINE.md` with task, files, method, date, tool versions, and marker block printed by `test/tokcount.c` (15 file rows, 10 pair ratio lines, 2 sum ratio lines; API run adds model identifier); `make check` gets 2 rows: `token report hashes: 15 of 15` (`build/tokcount --check`) and `token estimate: passed` (`cmp` against `build/tokcount --estimate`), linking R's `src/sha256.c`. | USER, S20 |
| 2026-12-08 | Q-S20-7 (a): New files: `test/baseline/**`, `test/tokcount.c`, `docs/TOKEN-BASELINE.md`. Changed files: `Makefile`, `test/gate.sh` (only if design puts a row there; not needed), `test/review.sh` (producer case and bad-hash row), `.gitignore` (1 line), `docs/PLAN.md`. All other files stay byte-equal (`README.md`, `AGENTS.md`, `skills/rampart-lang/SKILL.md`, `examples/skill/*`, all of `src/`). | USER, S20 |
| 2026-12-08 | Q-S21-0: CLOSED, no ruling necessary (`HEAD` `4b6d8c3`, tree `d4451c57`, equal to the staged tree of S20). | USER, S21 |
| 2026-12-08 | Q-S21-1 (a): Full final README. No DRAFT marker; status "S20 DONE"; a section "What an agent gets" in ROI terms (the token numbers labeled as an offline estimate); the final when-to-use table; a demo section; a tools section; the 12 missing Files rows; a funding section. | USER, S21 |
| 2026-12-08 | Q-S21-2 (a): Final `AGENTS.md` and a link from `llms.txt`. Remove `AGENTS.md` from `LLMS_DRAFTS` in `test/metatool.c`, add 1 link line in the section "Reference and Funding" of `llms.txt`, update the metatool unit tests and goldens. `llms.txt` and `test/metatool.c` are open for this change only. | USER, S21 |
| 2026-12-08 | Q-S21-3 (a): An offline `make demo` target (builds `build/langc` and `build/rampartd`, builds `domain/t1.lang` to `build/demo/t1.wasm`, replays `test/traces/demo.trace` as text and as `--json`), a new `docs/DEMO.md` (the story of section 8.5, the claim map D2, O1, A1, E2 to T2 fields, the OI-37 disclosure), and a README section with the 2 commands. No new trace and no new golden. | USER, S21 |
| 2026-12-08 | Q-S21-4 (a): A new `docs/MILESTONES.md` linked from the README, with the sentence "candidates only; the USER runs any campaign" and 5 candidates, each with a deliverable and an acceptance command: M1 live API token counts (OI-38); M2 panic-site `Outcome` branches and T2 `findings` (OI-36); M3 dedicated A1 and E2 measure fields (OI-37); M4 a pin bump with a span drift report; M5 a live x402 test-network run (the withdrawn S19b). | USER, S21 |
| 2026-12-08 | Q-S21-5 (a): Rule (iii) = a declared witness, checked by the tool. The table gives 1 witness `file:def` for each of the 54 rows in the corpus `test/law/*.lang` + `test/eval/*.lang` + `examples/skill/*.lang` + `domain/t1.lang`. The tool checks that the def exists and that the row symbol (`src/pinmap.c`) is reachable from it through def bodies of `domain/domain.lang`. No new example file. | USER, S21 |
| 2026-12-08 | Q-S21-6 (a): Rule (iv) = the own-step rule. An op FAILS when each def body of its model symbols has only applications of other admitted-op symbols, variables, and carrier constructors or projections (no branch, no arithmetic, no literal, no constant-row symbol). No row leaves `pins/spans.tsv` without a ruling. | USER, S21 |
| 2026-12-08 | Q-S21-7 (a): A new `docs/R2-MINIMALITY.md` (54 rows: number, name, kind, path flag, span, witness, own step) with a pointer from sections 4 and 13, and a new C99 tool `test/mintool.c` (`build/mintool`; links `src/pinmap.c`; unit tests in C; 1 row in `test/gate.sh`). Section 13 and `src/front/plantab.c` do not change. | USER, S21 |
| 2026-12-08 | Q-S21-8 (a): S21 may change `README.md`, `AGENTS.md`, `docs/PLAN.md`, `docs/STATUS.md`, `docs/VALIDATION.md`, `Makefile`, `test/gate.sh`, `test/review.sh`, and the new files `docs/DEMO.md`, `docs/MILESTONES.md`, `docs/R2-MINIMALITY.md`, `test/mintool.c`; `llms.txt` and `test/metatool.c` only for the change of Q-S21-2 (a). Each other file is frozen. | USER, S21 |
| 2026-12-08 | Q-S21-9 (a): Keep row 31 (`gossipsub_config`, `crates/network-libp2p/src/gossip_config.rs:212-238`) pinned with a recorded waiver (OI-39) in `docs/R2-MINIMALITY.md` and `test/mintool.c` (`r2 minimality: 53 of 54 (1 waived: OI-39)`). Only row 31 may have a waiver; the other 53 rows must pass. `pins/spans.tsv`, `src/*`, `domain/*`, `test/mcp/*`, `docs/MCP.md` and `skills/rampart-lang/SKILL.md` stay frozen. | USER, S21 |
| 2026-12-08 | Q-S21-10 (a): Keep `src/pinmap.{h,c}` and `test/t2/*` frozen. `test/mintool.c` links `src/pinmap.c`, queries `pinmap_collect_program` for all rows, and adds a narrow checked supplement map only for the drifted rows (row 38, row 54, and row 43 per Q-S21-11 (a)). It checks that each supplemented symbol exists in `domain/domain.lang`. The `src/pinmap.c` drift is OI-40. | USER, S21 |
| 2026-12-08 | Q-S21-11 (a): Map `RecordRetention`, `retainAll`, `retainOwners`, `retainKeysOf`, `retainCapOf` and `recordKeysHas` to row 43 (`RecordRetention::retains`, `crates/network-libp2p/src/retention.rs:198-208`) in the supplement map of `test/mintool.c`, and exclude the `PeerPolicy` field `retentionProtectedOf` (row 5) from row 43. Row 43 passes rule (iii) (`test/law/record.lang:kadLawAcceptCap`) and rule (iv) (`recordKeysHas`). | USER, S21 |
| 2026-12-09 | Q-S22-0 (a): Records-only close. S22 changes only `docs/PLAN.md`, `docs/STATUS.md`, `docs/VALIDATION.md`, `README.md` and `AGENTS.md`. The 122 S21-frozen files, all C sources, the `.lang` files, `Makefile`, `test/*`, `docs/DEMO.md`, `docs/R2-MINIMALITY.md`, `docs/MILESTONES.md`, `llms.txt` and `SPEC.md` stay byte-equal to `eb0166e`. S22 does not fix OI-39 or OI-40. | USER, S22 |
| 2026-12-09 | Q-S22-1 (a): Reuse the S21 full serial `make check` (73 result lines, `W/s21/check.log` `63d824c3`) and the S21 8-mutant run (8 of 8 KILLED, `W/s21/u5-mutants.log` `e99e3a18`), because S22 makes 0 edits to code, `Makefile`, `test/*` and the frozen files. An offline close verifier runs instead: `sh test/review.sh`, `build/metatool --check`, `build/mintool --check docs/R2-MINIMALITY.md`, `build/tokcount --check docs/TOKEN-BASELINE.md`, a pure-ASCII check with 0 em dashes and 0 en dashes, a kept-hash audit against `eb0166e`, and 0 processes left in R. | USER, S22 |
| 2026-12-09 | Q-S22-2 (a): OI-36 to OI-40 and the 14 earlier standing notes stay open in section 15 as documented limits of the closed plan. `docs/STATUS.md` keeps them under "Known limits". `docs/MILESTONES.md` does not change (5 candidates, M1 to M5). | USER, S22 |
| 2026-12-09 | Q-S22-3 (a): `server.json` (`0.1.0`) and `src/mcp.c` (`S16`) stay frozen, and there is no `VERSION` file. The optional tag `v0.1.0` and the push are USER steps after the USER commit. Claude does not commit, tag or push. | USER, S22 |
| 2026-12-09 | Q-S22-4 (a): The public flip of the repo and each outward step of section 9 are a post-close USER checklist outside the repo. `docs/STATUS.md` gets 1 note: no plan work remains, and outward publishing and operations belong to the USER. Claude sends 0 network requests. | USER, S22 |
| 2026-12-09 | Q-S22-5 (a): Update the 5 close documents: `docs/PLAN.md` (lead, section 1.1, section 10, section 14), `docs/STATUS.md`, `docs/VALIDATION.md`, and the status lines of `README.md` and `AGENTS.md` (`Status: S22 DONE (close).`). Each phrase that `test/review.sh` checks stays. `SPEC.md` stays an unlinked S0 draft. | USER, S22 |
| 2026-12-09 | Q-S22-6 (a): `llms.txt` (13 links) and `LLMS_DRAFTS` in `test/metatool.c` do not change. The `LLMS_DRAFTS` notes in `docs/STATUS.md` and `docs/VALIDATION.md` stay. | USER, S22 |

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

### 1.8 Questions for the USER (S8)

- Q-S8-1 The owner of the rows 24 to 26 (OI-25,
  `admit_and_serve_sync_stream` and its two constants). (a) S8 owns
  them. S8 writes a thin model of row 24 (the read bound, the serve
  pools, the stall charge) for laws D2 and D3. Row 26 is the committee
  reserve of D2. (b) S10 owns them. S8 uses only the constants of rows
  25 and 26 from `Params`. Recommended: (a).
  RULED: (a).
- Q-S8-2 The parts "admission" and "service class" (OI-26). They have no
  section 13 row. (a) No new row. PLAN maps "admission" to the rows 20,
  21 and 35 and "service class" to the class key of row 22, and gives
  this as the reason (OI-26 permits a reason). The S8 build first reads
  the source at the pin. If the source has a separate service class type
  with its own limit, the build stops and asks a new question. (b) A pin
  bump: S8 adds rows for `admission/` and the service class type. The
  pins change from 40 SAME. Recommended: (a).
  RULED: (a).
- Q-S8-3 The owner of the rows 20, 21 and 35 (OI-30). S7 already models
  the rows 20 (`ReservedPool`) and 35 (`budgetAcquire`). (a) S8 owns the
  three rows and uses the S7 defs with no change. The S7 laws keep their
  use. OI-30 stays open only for the rows 16, 17, 19 and 34 (S10). (b) S8
  owns the three rows and can change the S7 defs. Each change runs the
  S7 laws again in the gate. Recommended: (a).
  RULED: (a).
- Q-S8-4 The unit of work in law D1 (`work <= a * attacker bytes + b`).
  (a) Serve units: one unit for each granted permit (row 22), lease (row
  21) or served frame. The attacker bytes are the request frame bytes
  (rows 29 and 30). `a` and `b` are defs of the cited constants. (b)
  Response bytes. This needs a bound on the size of each response, and
  that bound can need new rows (a pin bump). (c) Both. Recommended: (a).
  RULED: (a).
- Q-S8-5 The S8 form of law D3 (bounded response). (a) The def-level
  premise form, as for A1 and E1 (Q-S7-10): each def proves its part of
  the bound for one step, and the window premise is a premise of the law.
  S8 adds an S11 obligation for the trace law, as Q-S7-20 did for the
  netStep lift. (b) The full trace law in S8. This needs a step relation
  over traces now, and the closed instances can go above the fuel limit.
  Recommended: (a).
  RULED: (a).
- Q-S8-6 The config-fed fields `n`, `f`, `w` and `t` (Q-S6-4, OI-13). (a)
  `n`, `f` and `w` are fields of `Params`. A law that uses them states the
  premises `3 * f + 1 <= n` and `w > 0`. `t` is a def: an expression of
  `w` and the cited capacities (reserved slots, queue capacities,
  permits). Law D3 proves the bound for this `t`. (b) All four are fields.
  Law D3 has the premise that `t` is large enough. (c) `w` and `t` are
  fixed defs of the cited constants, with no config field. Recommended:
  (a).
  RULED: (a).
- Q-S8-7 The nanosecond leak of `HoldBudget` (row 21, OI-31). The `leak`
  fn divides whole nanoseconds. (a) A premise in the law of row 21: each
  duration of the budget is a whole count of ticks at `ticksPerSecond`.
  (b) One tick is one nanosecond for row 21 only. (c) A stated limit C13:
  the model rounds to ticks, and PLAN gives the gap. Recommended: (a).
  RULED: (a).
- Q-S8-8 The example programs of D2 and D3 (OI-29). E3 `reserved-slots`
  serves both laws now. (a) E3 serves D2 only. S8 adds a new example
  program for D3 (a bounded response). (b) E3 serves both laws, with one
  program. Recommended: (a).
  RULED: (a).
- Q-S8-9 The law file and the gate. (a) A new file `test/law/admit.lang`
  with no step.lang copies (as `guard.lang`). The gate loop becomes `for
  law in retain guard admit`. (b) The S8 laws go into `guard.lang`.
  Recommended: (a).
  RULED: (a).
- Q-S8-10 The pools in the scope of law D2. (a) Each pool whose span has
  a committee reserve: row 20, row 26 (if Q-S8-1 (a)), and row 22 if its
  class semaphore has a reserve. (b) Row 20 only. Recommended: (a).
  RULED: (a).
- Q-S8-11 The class key of row 22 is the type `ServiceClass` (6
  values), and each class has a capacity from config (`ServeBudget`).
  Q-S8-2 (a) said: stop at a separate service class type. (a) Carrier
  fields: the class key and the capacity are fields of `ClassPermits`;
  each law holds for each capacity and takes the premise capacity > 0;
  no `ServeBudget` model, no `Params` field, no new row or pin. (b)
  New rows and pins for the class type and the budget. (c) Five
  `Params` fields. (d) The per-peer cap only. Recommended: (a).
  RULED: (a).
- Q-S8-12 The class type of rows 24 to 26 is `SyncClass` (3 values).
  Each value has a pool and a hold budget of its own, and the budget
  values have no pin. Q-S8-2 (a) said: stop at a separate service class
  type. (a) Carrier form: `SyncClass` is a key; one `ReservedPool` from
  rows 25 and 26; the class `HoldBudget` is an argument; the values
  with no pin are closed test values; no new row, pin or `Params`
  field. (b) New rows and pins. (c) The pool only. Recommended: (a).
  RULED: (a).
- Q-S8-13 The stall charge of row 24. (a) Two thin parts: the hold
  charge with the row 21 defs (the held time, cut at the class bound)
  and the count of Mild reports of one stream (0, 1 or 2) as a `Nat`;
  no link to the S7 score defs in this unit. (b) The hold charge only.
  (c) The penalty through the S7 score defs. Recommended: (a).
  RULED: (a).
- Q-S8-14 The opening set (slot cap, lease, opening pool) is taken
  before the span of row 24 and has no row. (a) It is in the model as
  carrier values: the opening pool is a second `ReservedPool` value and
  the two slot caps are `Nat` arguments, with the Rust values as closed
  test values; no new row or pin. (b) The span of row 24 only. (c) New
  rows and pins. Recommended: (a).
  RULED: (a).
- Q-S8-15 The form of law D1. No ruling names the count of work over
  many requests or the total. (a) The ledger form: `AmpLedger` is the
  count of one peer (work, bytes), D1 is a flag on the ledger, a step
  law keeps it, and a join law gives the total of two ledgers; no new
  row, pin or `Params` field. (b) Laws on one step only. (c) A fold
  over a list of requests. Recommended: (a).
  RULED: (a).
- Q-S8-16 The defs of `a` and `b` and the byte measure. No cited
  constant is a rate of units for each byte. (a) `a` = 1 and `b` =
  `classPeerCap p`, with two more laws for the tight facts. (b) The
  scaled exact form `8 * work <= 3 * bytes + 8 * b`: the constants
  are `frameHeadBytes` (8) and the unit cap of one request (3); the
  shape of Q-S0-11 changes. (c) A count of frames, not bytes.
  Recommended: (a).
  RULED: (b).
- Q-S8-17 A lease with no bytes. A public key gets an opening lease
  before the server reads the request frame, so the count of leases
  grows with the clock and not with the bytes (N81). (a) Two
  clauses: the byte clause counts the units of each request whose
  frame arrived, and the charge laws of row 21 bound a lease with no
  frame; no new law on the count of leases. (b) A clock term in D1.
  (c) The bytes of a stream open as attacker bytes (a new row and
  pin). Recommended: (a).
  RULED: (a).
- Q-S8-18 The parts of D1. (a) The three ruled units: a lease (row
  21), a permit (row 22) and a served frame (row 29), at most 3 for
  each request; a sync grant has no unit of its own, row 35 gets a
  note only, and capacity 0 needs no premise. (b) The sync grant is
  a 4th unit. (c) The sync grant and row 35 are units 4 and 5.
  Recommended: (a).
  RULED: (a).
- Q-S8-19 The pool form of law D2. No ruling names `k`, the flood,
  the start state or the keep form. (a) The generic pool form: D2
  holds for each `ReservedPool` and each committee key, with `k` =
  `poolPerKeyOf s`, any reserve list and the premise "the key has
  free reserve"; row 26 is closed instances at `syncServePool p`;
  no new row, pin or `Params` field. (b) Row 26 only, at the empty
  reserve list (the form of the U5 law
  `syncLawCommitteeUnderFlood`). Recommended: (a).
  RULED: (a).
- Q-S8-20 The keep form of law D2. (a) Step laws: a public step keeps
  the reserve list, a committee step with free reserve gets a
  reserve permit and lowers the free reserve of that key only, and a
  join law. (b) The step laws of (a) and a fold law: after each count
  of public steps the reserve list is the same. Recommended: (a).
  RULED: (b).
- Q-S8-21 The opening pool and the release. (a) The opening pool gets
  closed instances of the generic law, with no new def; the release
  of a reserve permit (`poolRelease`) has eval rows only, and an open
  item records a later law. (b) A law for the release in S8 too.
  Recommended: (a).
  RULED: (a).
- Q-S8-22 The form of `t` (OI-13). (a) The served-frame form:
  `t p = w * (fixed path steps + batchDigestsOf p)`: the opening,
  the request read and the serve admit, plus one handler step for
  each served frame (row 27 caps the frames of one request); the
  row 26 reserve comes in through the D2 free-reserve premise; `t`
  cites no queue capacity; no new step def in DOM. (b) A fixed path:
  `t p` is `w` times the fixed path steps, with no frame term.
  Recommended: (a).
  RULED: (a).
- Q-S8-23 The window premise of law D3. (a) A gap function
  `g : Nat -> Nat` (the events between handler step `i` and step
  `i + 1`) with the premise "each `g i <= w`", plus
  `StepWindowPositive p`; the law proves that the sum of the gaps
  over the path steps is at most `t p`. (b) One fixed gap of `w`
  events for each step, with no gap function. Recommended: (a).
  RULED: (a).
- Q-S8-24 The example program of law D3 (Q-S8-8 (a)). (a) A new
  section 12 row E10 `bounded-response` that cites
  `test/law/admit.lang` and its eval rows (as E5 and E7); no
  `examples/*.lang` file. (b) A new `examples/*.lang` program for
  E10, with its own gate line. Recommended: (a).
  RULED: (a).
- Q-S8-25 The scope of law D3 in S8. (a) D3 states
  `StepWindowPositive p` and the D2 free-reserve premise of the
  committee key (the honest committee scope); `CommitteeBound p`
  goes to the S11 trace law; an explicit refusal is
  `syncDenyBusy`, `syncDenyAtCapacity` or a `SyncOutcome` other than
  `syncCompleted`. (b) D3 also states `CommitteeBound p` in S8.
  Recommended: (a).
  RULED: (a).
- Q-S8-26 The list of path steps. Rule R1: only
  `domain/domain.lang` can declare a family, so the list family of
  the probe cannot be in `test/law/admit.lang`. (a) A new family
  `GapSteps` at the end of `domain/domain.lang`, with `gapCount` and
  `gapSum`; `g` and the premise "each `g i <= w`" stay as ruled.
  (b) No new family: the sum law for closed step counts only.
  Recommended: (a).
  RULED: (a).

### 1.9 Questions for the USER (S9)

- Q-S9-1 The owner and form of the O1 rows 11, 14 and 15 (OI-24). (a) S9
  owns them. The S7 defs are the carriers: the temp-ban cache (row 11,
  `tempBanInsert`, `tempBanTrim`, `tempBanCap`) and the peer exchange
  step (rows 14 and 15). S9 adds an O1 cap law for each def for one
  step: the cache length after an insert is at most `tempBanCap cap`,
  and the exchange entries are at most the `Params` cap of row 15. No
  new carrier. (b) S10 owns them, with the O1 queue laws.
  Recommended: (a).
  RULED: (a).
- Q-S9-2 The S9 part "retention" (OI-26). (a) No new section 13 row:
  "retention" is the retention gate that row 36 calls
  (`KadStore::put_with_timestamp`), as S8 did for "admission"
  (Q-S8-2 (a)). The U1 survey reads `retention.rs`; if an S9 law needs
  text that is not in row 36, S9 asks again before a pin bump.
  (b) Add a row for `retention.rs` now (a pin bump, 41 rows).
  Recommended: (a).
  RULED: (a).
- Q-S9-3 The link between the future skew and a tick count (OI-33).
  (a) The freshness defs use record time in seconds (`TimestampSec`, as
  the source), and `futureSkewSecs` stays in seconds. The local clock
  gives the time in seconds as `natDiv tick (ticksPerSecondOf p)`, with
  the premise `ticksPerSecondOf p > 0`. The E3 law states this link. No
  `Params` change. (b) Add a `Params` field for the skew in ticks
  (`wideMul` in `paramsAt`). Each S6 to S8 eval row and closed instance
  that builds `Params` changes.
  Recommended: (a).
  RULED: (a).
- Q-S9-4 The file of the S9 laws. (a) A new file `test/law/record.lang`,
  as Q-S8-9 (a): the gate loop becomes
  `for law in retain guard admit record`, and the file has no
  `step.lang` copies. (b) Add the S9 laws to `test/law/admit.lang`.
  Recommended: (a).
  RULED: (a).
- Q-S9-5 The form of law E3 (stale record) and law O1 (records).
  (a) The def-level premise form (Q-S7-10, Q-S8-5 (a)). E3: for one
  put, a record that does not supersede the stored record (the rule of
  `RecordTimestamp::supersedes`, with the future skew clamp) is a
  reject, and the stored record does not change. O1 (records): after
  one put, the store has at most `kadRecordsOf p` records; after one
  request, the pending map of the record exchange has at most its cap.
  The trace law is owed by S11, as Q-S8-25 (a). (b) A trace law in S9
  (induction over a list of steps).
  Recommended: (a).
  RULED: (a).
- Q-S9-6 The caps of rows 36 and 40 that have no constant row: the
  value size cap of the kad store, and the pending cap and the request
  interval of the record exchange. (a) A new record `RecordLimits` with
  a field for each cap, as `SlotLimits` (S7). Each law holds for each
  value. The closed instances use the source defaults, cited by path
  and line in a comment, as the config cites of S7. No pin bump.
  (b) Add a section 13 row for each constant (a pin bump) and a
  `Params` field for each.
  Recommended: (a).
  RULED: (a).
- Q-S9-7 The source text of law E3 (U1 survey, S9 s2). The row 36
  put (`KadStore::put_with_timestamp`, kad.rs:598-661) does not
  call `supersedes`. The stale check is `record_freshness`
  (consensus.rs:3459-3484; the call `incoming.supersedes(cached,
  observed)` is at :3476), and no section 13 row covers it. By
  Q-S9-2 (a), S9 asks before a pin bump. (a) A new section 13 row
  for `record_freshness` (consensus.rs:3459-3484), with a pin
  bump. The E3 step def is the freshness check in front of the
  put: a record that does not supersede the cached record is a
  reject, and the store does not change. (b) No pin bump. E3 is a
  law of the `supersedes` def (row 38) only: a record that does
  not supersede gives `flagNo`. The link from the check to the put
  goes to the S11 trace law. (c) E3 moves to S10 or S11; S9 keeps
  only the O1 laws.
  Recommended: (a).
  RULED: (a).
- Q-S9-8 The cap of law O1 (records) (U1 survey, S9 s2). Row 36
  does not read `KAD_MAX_STORED_RECORDS` (row 37). The gate is
  `self.retains(&r.key)` (kad.rs:603, then kad.rs:460-462 and
  retention.rs:198-202). The cap is `retention.max_records()
  .saturating_add(self.startup_unretained)` (kad.rs:625-627;
  `max_records` at retention.rs:206-208 is the sum of the required,
  tracked and connection counts), or
  1024 with no retention. A put of the own key and a replacement
  of a readable row skip the cap. Row 36 covers these checks. The
  retention helper definitions are outside row 36.
  (a) New section 13 rows for kad.rs:460-462 and
  retention.rs:198-208, with a pin bump. The O1 (records) cap is
  an argument of the put step (the retention cap at the time of
  the put), not `kadRecordsOf p`; `kadRecordsOf p` stays the cap
  with no retention. The law has the own key and the replacement
  as named premises (U4 takes the exact bound form from the quoted
  source). (b) No pin bump: the cap is an argument of the put
  step, cited in a comment, and the gate is a premise. (c) Keep
  `kadRecordsOf p` (1024) as Q-S9-5 (a), and state O1 (records)
  only for the case with no retention.
  Recommended: (a).
  RULED: (a).
- Q-S9-9 The value test of law E3 (U2 design, S9). `record_freshness`
  compares the values (consensus.rs:3474) before it calls
  `supersedes` (:3476). A record with the same value is Identical,
  and the callers put it, whatever its stamp. So the Q-S9-7 text "a
  record that does not supersede the cached record is a reject"
  holds only for a different value. (a) E3 states the reject rule
  for a different value. For an Identical value, the stored stamp
  does not change (`kadKeepStamp` keeps it). (b) Keep the Q-S9-7
  text and add the premise "the value differs".
  RULED: (a).

### 1.10 Questions for the USER (S10)

- Q-S10-1 The scope and carriers of O1 (queues). (a) S10 adds one cap
  law for one step for each bounded queue or cache in the primary and
  worker handlers: the command channel (consensus.rs:989,
  `channel(100)`), the epoch votes (primary mod.rs:142, 1024;
  handler.rs:322-333), the certificate tally (mod.rs:132, :149;
  handler.rs:469-520), the rejected batch cache (worker
  handler.rs:57-58, 1024) and the prefetch pool (worker mod.rs:114,
  8; handler.rs:123-134). Each carrier is a bounded queue value with
  a cited capacity (Q-S0-5 (a)). The S7 `EventQueue` does not change.
  (b) The command channel only. (c) As (a), and also a cap law for
  the S7 `EventQueue` (an S7 change).
  Recommended: (a).
  RULED: (a).
- Q-S10-2 New section 13 rows (OI-27). (a) Add about 10 rows with a
  pin bump at the same pin 6167184c0: `encode_message`
  (codec.rs:113-155), the primary `process_gossip`
  (handler.rs:340-634; row 33 covers only the worker one),
  `record_epoch_vote`, the named constant caps of Q-S10-1 (not the
  literal 100, see Q-S10-7) and `GOSSIP_READ_CHUNK`
  (gossip_config.rs:52), which closes OI-27. The U1 survey reads each
  span at the pin before the bump. (b) No pin bump: the caps are cited
  arguments, as Q-S8-12 and Q-S8-14. (c) Rows for the two function
  spans only.
  Recommended: (a).
  RULED: (a).
- Q-S10-3 The meaning of "D1 (codecs)". S8 closed D1 as a ledger of
  serve units (lease, permit, served frame), and no PLAN text defines
  a codec part. (a) A new decode ledger that does not change the S8
  defs. It uses the S8 `FrameHead` and the three checks of
  `decode_message` (codec.rs:52, :63 and :95, row 28). The flag is
  `frameHeadBytes * work <= limit * bytes` for each frame, with a join
  over the frames. S10 also adds a cap law for encode (codec.rs:135).
  (b) A fourth unit kind in `AmpLedger` (this changes Q-S8-16 and
  Q-S8-18). (c) The frame caps of the sync codec only, with no
  ledger.
  Recommended: (a).
  RULED: (a).
- Q-S10-4 The content and form of A2 (OI-11, OI-28). The mesh fan-out
  is outside the model (X3), as the scheduler gap of D3. (a) A2 takes
  a delivery premise `g`. It bounds the lead by `g` plus the handler
  steps of the TN checks. S10 adds a one-step law that the gossip
  verdict does not read the peer that sent the message, if the U1
  survey finds that the verdict does not read it (if it does, S10
  asks again). The trace law goes to S11. (b) Move A2 to EXTERNAL
  (the DISCHARGED count goes from 10 to 9). (c) As (a), and put the
  heartbeat and mesh defaults in a limits record.
  Recommended: (a).
  RULED: (a).
- Q-S10-5 The file of the S10 laws. (a) A new file `test/law/net.lang`,
  as Q-S8-9 (a) and Q-S9-4 (a): the gate loop at test/gate.sh:108
  becomes `for law in retain guard admit record net`, and the file has
  no `step.lang` copies. (b) Three files, one for each law. (c) Add
  the S10 laws to `test/law/admit.lang`.
  Recommended: (a).
  RULED: (a).
- Q-S10-6 The premise form and the S11 obligation. (a) The def-level
  premise form (Q-S7-10, Q-S8-5 (a), Q-S9-5 (a)): each def proves its
  part of the bound for one step. S10 adds the trace laws of
  O1 (queues), D1 (codecs) and A2 to the S11 row of section 14 (the
  row does not name them now). (b) S10 states and proves the trace
  laws.
  Recommended: (a).
  RULED: (a).
- Q-S10-7 The caps with no constant row. (a) A new `NetLimits` record,
  as `RecordLimits` (Q-S9-6 (a)): `max_rpc_message_size`
  (config/src/network.rs:572, default 1 MiB at :691) and the literal
  100 of the command channel. No `Params` change and no pin bump.
  (b) New `Params` fields (each eval row and closed instance that
  builds `Params` changes).
  Recommended: (a).
  RULED: (a).
- Q-S10-8 The split of S10 and the open rows 16, 17, 19 and 34
  (OI-30). (a) One slice. S10 owns these rows, uses the S7 defs with
  no change and closes OI-30. (b) Two slices: S10a (codec and worker)
  and S10b (primary and A2). (c) Leave the rows for S11.
  Recommended: (a).
  RULED: (a).

### 1.11 Questions for the USER (S11)

- Q-S11-1 The split and order of S11. (a) Two sub-slices, trace laws
  first. S11a adds the trace laws with no kernel change; the premises
  stay arguments. S11b adds the kernel base and the LIA procedure and
  replaces the premise arguments with proofs. (b) Two sub-slices,
  kernel and LIA first (the order of the section 14 row). (c) One
  slice.
  Recommended: (a).
  RULED: (a).
- Q-S11-2 The trace form. (a) The existing `mealyAfter` and `mealyInv`
  over `Size` and `Stream E` (domain.lang:116-141), with one adapter
  for each carrier. No kernel change. For an invariant, a stream
  prefix of length n is the same as a finite list. (b) A dependent
  List eliminator in the kernel (extend `elim` to List,
  check.c:952-1001) and a fold of the step over `List E`. (c) A new
  domain family `Trace E` (a snoc list with a dependent elim) and a
  fold over it.
  Recommended: (a).
  RULED: (a).
- Q-S11-3 The carriers that are not in `NetState` (KadStore,
  RecordExchange, TempBans, CmdQueue, EpochVotes, CertTallies,
  RejectedBatches, PrefetchPool, DecodeLedger, AmpLedger). (a) One
  adapter and one trace law for each carrier over its own step.
  `netStep` keeps its five fields. (b) Add the S9 and S10 carriers to
  `NetState` and lift all laws through `netStep` (a large domain
  change). (c) Trace laws for `NetState` only; this does not meet
  Q-S9-5 (a) and Q-S10-6 (a).
  Recommended: (a).
  RULED: (a).
- Q-S11-4 The laws that are not step laws of one predicate (A1, E3,
  D3, A2). (a) A1: a `netStep` law for each of the 13 inputs (the
  retain.lang pattern), and a trace invariant `minScoreOf c <=
  telcoinScoreOf` for each record where the def-level law keeps it.
  E3: a relation law; if no event of the first n events is a
  superseding put for key k, the record at k after n events is the
  record at k before. D3: `boundLawResponse` over the gap list of the
  n steps of one sync (a def `traceGaps`), with the premise
  `CommitteeBound p` (Q-S8-25 (a)). A2: the same shape as D3 for
  `gossipLawPathLead`. (b) Trace invariants only. (c) Rule each law in
  the S11a U1 design.
  Recommended: (a).
  RULED: (a).
- Q-S11-5 The LIA certificate and the kernel check boundary. (a) A
  fixed kernel base of at most 10 law-only arithmetic rules: natLe
  reflexive and 0 is the bottom; natLe transitive and total; natAdd
  overflow split; natAdd monotone; natSub characterization; natDiv by
  the literal 2; natEq reflection. Each rule is a builtin constant
  whose type is the rule, with no reduction. The LIA procedure is not
  trusted: it emits a core term built from these rules and the Flag
  eliminator, and `langc --kit check` checks the term again. A review
  row checks each rule against eval.c, and closed-instance rows check
  it at 0, 1, natTop - 1 and natTop. (b) No kernel change: the same
  base is a stated premise bundle `NatBase` in domain.lang. (c) A
  certificate checker in the kernel (a new Op `liaCheck`, 400 to 800
  lines of C in the trusted base).
  Recommended: (a).
  RULED: (a).
- Q-S11-6 The FLAG and PATH premises. (a) Extend the kernel `elim` to
  Flag (a dependent eliminator that reduces on flagYes and flagNo;
  total); `FlagElim` becomes a def. natEq reflection (`Path Flag
  (natEq a b) flagYes -> Path Nat a b`) is one base rule of Q-S11-5
  (a). WideLeEqRight follows from one Wide exactness rule or stays a
  premise. PeerIdSamePath stays a premise unless PeerId is a Nat
  newtype (S11b checks this). (b) Both stay premises.
  Recommended: (a).
  RULED: (a).
- Q-S11-7 The residue: NLA and STRUCT. NLA (6): NatMulSatComm,
  NatMulSatMonoRight, NatMulSatSplit, NatMulSatMerge, NatMulSatStep,
  WideMulMonoLeft. STRUCT (3): FoldNatLe, FoldFillLe,
  PruneKeptPicked. (a) They stay stated premises in S11. Section 6
  names them as the residue, their closed instances stay, and a new
  open item records them. (b) Add base rules for natMulSat and a
  law-only dependent Nat eliminator for the folds. (c) Restate the
  folds over `Size` (a domain change). In each option the PARAM
  premises (23) stay premises (Q-S7-10).
  Recommended: (a).
  RULED: (a).
- Q-S11-8 The LIA procedure and the place of the proofs. (a) A C
  module outside the kernel, `src/lia.c`, with a `langc lia`
  subcommand. Input: a premise def name and its file. Output: a core
  proof term in guest syntax. The proved lemmas go in one appended
  `-- S11` block at the end of `domain/domain.lang`; the 17 Rec* and
  Net* copies in the law files go. A gate row runs `langc lia` again
  and compares its output with the committed proofs, and `langc --kit
  check` checks them again. (b) Proofs written by hand, with no
  procedure (this does not meet Q-S0-8 (a)). (c) A new prelude file
  `test/law/arith.lang` in front of each law file (a front change).
  Recommended: (a).
  RULED: (a).
- Q-S11-9 OI-9 and OI-32 (S7 items with no CLOSED mark). (a) The S11
  close checks the S7 rows and marks each CLOSED with its S7 cite, or
  states what stays open. (b) Leave them.
  Recommended: (a).
  RULED: (a).
- Q-S11-10 The U6a check of `test/law/guard.lang` ran out of memory on
  a law with one `elim` over the 13 `NetInput` constructors. (a) A
  narrow checker fix with a stop rule: if a memoized law-only scan alone
  does not get the 22-def U6a check to `ok` at a peak RSS of 4 GiB or
  less, stop and use (b). (b) No `src/` edit: one `netStep` law for
  each input, and a share-scoped Mealy adapter for the E1 trace scope.
  Recommended: (a).
  RULED: (a) with its stop rule; the stop rule fired in S11 s8, so (b).
- Q-S11-11 The `inPenalty` case of the A1 floor and A1 laws on
  `netStep`. (a) Keep the 5 law files and `src/`; in
  `test/law/guard.lang`, factor `inPenalty` to `AllPeers`-level
  `processPenalty` laws and to lifts over an abstract `StepOut`; keep
  concrete `netStep` laws for the 12 other inputs.
  RULED: (a).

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
S21 adds this row (Q-S21-5 (a) to Q-S21-7 (a)): `docs/R2-MINIMALITY.md`
holds the minimality table (1 row for each of the 54 base spans), and
`build/mintool` (`test/mintool.c`) checks the rules (i) to (iv) for each
row in `test/gate.sh`. Result: `r2 minimality: 53 of 54 (1 waived:
OI-39)`. OI-39 and OI-40 (section 15) give the limits.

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
`test/law/guard.lang`, premise form (Q-S7-10), def level. It had 131
defs before S11a: 38 laws, 12 lemmas, 15 premises, 2 premise member defs
and 64 closed instances. Each law is a full proof term.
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
- Closed instances: the `guard*` defs from `guardHalveUpAt` through
  `guardPenaltyBannedUse` (the end of the S7 block).

S11 obligation (Q-S7-20): the netStep lift of the def-level A1 and E1
laws. Each law becomes a netStep law: the bound before the step gives
the bound after it. The lift needs frame laws for each field:
`netShareOf` changes only under `inConnHook` and `inConnFree`, and
`netDiscoveryOf` changes only under `inExchange`. The Disconnected
counter can change under `inPenalty`, `inConnected`, `inCommittee`
and `inClosed`; each of these inputs needs its own preservation case.
S11a did this lift with one `netStep` law for each input and with no
`elim` over the 13 inputs (rulings Q-S11-10 (b), Q-S11-11 (a)). The
paragraph "S11a trace laws" at the end of this section names the defs.

S8 U2, the hold budget (row 21, `HoldBudget`; Q-S8-3, Q-S8-4, Q-S8-7,
Q-S8-9): `test/law/admit.lang`, premise form (Q-S7-10), def level. The
model is the ledger entry of one key (`HoldUse`), in ticks. The file
has 23 defs: 7 premises, 4 laws, 2 closed values and 10 closed
instances. Each law is a full proof term.
- Premises of the file: `NatSubAddLe`, `NatAddSatMonoRight`,
  `NatSubAntiRight`, `NatSubMonoLeft`, `HoldLeakMono`,
  `WideMulMonoLeft`, `WideLeEqRight`. Each is a fact of the Nat, Wide
  or `holdLeak` defs. The laws also take the domain premises
  `NatLeTrans` and `NatAddSatMono`.
- `holdLawGrantRoom`: `HoldPositive b` and a grant at the tick `t`
  (`holdLeaseFlag b u t` is `flagYes`) give
  `natLe (natAddSat (holdLeft b u t) (hbHoldOf b)) (hbBudgetOf b)`.
  One full hold is in the budget.
- `holdLawLeftMono`: `natLe t t2` gives
  `natLe (holdLeft b u t2) (holdLeft b u t)`. The charge does not
  grow with time.
- `holdLawDropInBudget` (the step lemma of row 21): `HoldPositive b`,
  a grant at the tick `since`, `natLe since t` and
  `natLe (natSub t since) (hbHoldOf b)` give
  `natLe (huUsedOf (holdDrop b u since t)) (hbBudgetOf b)`. The
  entry `u` is the same at the grant and at the drop: the key has one
  lease at a time.
- `holdLawDropInBudgetNanos` (the law of row 21, Q-S8-7 (a)): the
  premises are those of the step lemma and `WholeTicks p hn
  (hbHoldOf b)`, `WholeTicks p gn (hbBudgetOf b)`, `WholeTicks p wn
  (hbWindowOf b)`. The charge after the drop is at most the source
  budget of `gn` nanoseconds: `wideLe (wideMul c nanosPerSecond)
  (wideMul gn (ticksPerSecondOf p))`, where `c` is
  `huUsedOf (holdDrop b u since t)`. The proof uses the budget
  premise. The hold premise and the window premise give the scope.
Limits of U2. The tick leak is the floor of the nanosecond leak, so
the model charge is not less than the source charge. A law on the
count of grants (D1) needs a slack term or a tick of 1 nanosecond. A
key that takes c leases before a drop can get a charge of
budget + (c - 1) * hold; the permit rows give c.

S8 U3, the frame read (rows 29 and 30; Q-S8-4, Q-S8-9):
`test/law/admit.lang`, premise form, def level. Row 29 gives the work
to `decode_message` (crates/network-libp2p/src/codec.rs:32-101). The
model is the head of one frame (`FrameHead`: the raw length and the
body length), the two checks (`frameRawFlag`, `frameBodyFlag`) and the
body cap `frameBodyCap n` = 32 + n + n / 6 (`max_compress_len` of the
snap crate; 0 past the largest u32). U3 adds 13 defs to the file: 1
premise, 3 laws and 9 closed instances.
- Premise of U3: `FrameBodyCapMono` (`natLe a b` and `FrameInRange b`
  give `natLe (frameBodyCap a) (frameBodyCap b)`). Each law also has
  the premise `FrameInRange limit`: the limit is in the snap range. The
  laws take the domain premises `NatLeTrans` and `NatAddSatMono` and
  the file premise `NatAddSatMonoRight`.
- `frameLawBodyCap`: a head that passes the two checks has
  `natLe (frameBodyOf h) (frameBodyCap limit)`.
- `frameLawWireCap` (the step lemma of row 29): a head that passes the
  two checks has `natLe (frameWireBytes h) (frameWireCap limit)`. One
  frame is at most 8 + `frameBodyCap limit` wire bytes.
- `frameLawHeldCap`: the two buffers of one read hold at most
  `frameHeldCap limit` bytes (`frameBodyCap limit` + limit).
At the limit of row 30 (4194304) the body cap is 4893386, the wire cap
is 4893394 and the held cap is 9087690 (closed instances).
Limits of U3. The model has no decoder: the decode result is an input
of `frameServeUnits`. The laws are on a head that passes the two
checks; `frameReadBytes` and `frameServeUnits` have eval rows and
closed instances only. The stall of a body that does not come and the
count of reads at one time are in the rows 24 to 26. The body cap
formula is that of snap 1.1.1 and has no pin.

S8 unit U4 (rows 22 and 23, ruling Q-S8-11 (a)): the serve permits of
one service class. The carrier `ClassPermits` has the class key (a
`ServiceClass` value: vote, epoch record, certificate sync, batch,
gossip, other) and the capacity. The capacity is config: the default
is 0, and a class with capacity 0 has no limit and no count for each
peer. The state `ClassUse` is the view of one peer: the permits out
of the class pool and the permits of that peer. `classGrantFlag` is
the check of row 22: in a class with a limit, the peer has fewer
than `permitsPerPeerOf` permits (row 23, the value 2) and the pool
has a free permit. `classAcquire` is the step, `classRelease` gives
one permit back, and a grant is one serve unit (`classServeUnits`).

The laws are in `test/law/admit.lang` (Q-S8-9). `classLawPeerCap` is
the step lemma: after a grant the count of the peer is at most the
per-peer cap. `classLawOtherPeer`: a grant to a different peer does
not change the count of the peer. `classLawPoolCap`: after a grant
the permits out are at most the capacity. `classLawRoom`: if the
permits out are at most `bound` and `bound + 1` is at most the
capacity, the pool check passes. `classLawFirst`: a class with a
limit and no permit out passes the pool check. The class cap laws
take the premise `ClassEnforcing` (capacity > 0). Each law has a
premise for each check that passes; `classAcquire` and
`classRelease` have eval rows and closed instances only (as U3).

Row 22 has one semaphore for each class and no committee reserve: a
committee peer has the same per-peer cap. Law D2 does not cover row
22 (Q-S8-10 (a)).

S8 unit U5 (rows 24 to 26, rulings Q-S8-12 (a), Q-S8-13 (a),
Q-S8-14 (a)): the sync stream serve. `SyncClass` (epoch pack, missing
certificates, consensus output) is the key of a request. Each class
has one pool, `syncServePool`: the public share of row 25 and the
reserve of row 26 for each committee key. The opening pool, the two
slot caps, the read bounds and each hold budget have no pin: they are
arguments of the model, and the test files give the Rust values.
`syncAdmitPublic` is the step of a public key: a slot, then a lease
(row 21), then a permit of the public share (row 20). A slot or lease
refusal is Deny(Busy), and a pool refusal is Deny(AtCapacity).
`syncAdmitCommittee` is the step of a committee key: a permit only,
from its reserve first. `syncOpeningAdmit` and `syncServeAdmit` select
by tier; the opening slot cap holds for each tier. A grant is one
serve unit (`syncServeUnits`). `syncReadPhaseCap` is the bound of the
read phase: the room of the opening pool times the frame cap of row
30. `syncServeDrop` is the lease drop of a public serve with the cut
at the class bound, and `syncMildCount` is the count of Mild reports
of one stream. `syncChargeCap` is the most charge of one key when
more than one lease can be live.

The laws are in `test/law/admit.lang` (Q-S8-9). The step lemma has two
parts. Part 1: a public key does not get a permit of the committee
reserve. `syncLawPublicPath`: the acquire of a public key is
`poolTakePublic` for each key and each pool. `syncLawPublicSplit`:
that step is one of two results. `syncLawGrantNotReserve`,
`syncLawGrantKeepsReserves`, `syncLawRefuseNotReserve` and
`syncLawRefuseKeepsPool`: each result has a permit that is not a
reserve permit and does not change the reserve list.
`syncLawCommitteeUnderFlood`: a committee key with a reserve that is
not in use gets a reserve permit for each count of free public
permits. `syncLawCommitteeServe`: the serve step of that key is a
grant for each slot count, budget and ledger entry. Part 2: a stall
has a charge. `syncLawStallBooks` and `syncLawStallTick`: the drop at
the cut books the full class bound at the bound tick.
`syncLawCommitteeNoMild`: a committee key gets no Mild report. The
Mild count of a stall is 1 or 2 (two closed instances, one for each
value of the late flag). The steps with a check on a variable flag
have eval rows and closed instances only (as U3 and U4).

Law D2 covers the pool of rows 25 and 26 (Q-S8-10 (a)). The link from
the Mild count to the score defs of S7 is not in this unit
(Q-S8-13 (a)).

S8 unit U6 (law D1; rows 21, 22, 23, 29, 30; rulings Q-S8-4 (a),
Q-S8-15 (a), Q-S8-16 (b), Q-S8-17 (a), Q-S8-18 (a)): amplification.
`AmpLedger` is the count of one peer: the work (serve units) and the
attacker bytes (request frame bytes). `ampStep` adds the units and
the bytes of one request, and `ampJoin` gives the total of two
ledgers. Law D1 is the flag `ampFlag b l`:
`frameHeadBytes * work <= frameHeadBytes * b + ampUnitCap * bytes`.
`frameHeadBytes` is 8: a request frame has a head of 8 bytes.
`ampUnitCap` is 3: one request gets a lease of row 21, a permit of
row 22 and a served frame of row 29 at most. This is the shape
`work <= a * bytes + b` of Q-S0-11 with `a` = 3 / 8, times 8
(ruling Q-S8-16 (b)). `ampBase p` is `classPeerCap p` (row 23): the
`b` of one peer, the units that a peer can hold at the start of the
count.

Premises of D1. The step premise is `ampStepFlag w n`:
`frameHeadBytes * w <= ampUnitCap * n` for a step with `w` units and
`n` bytes. The file premises are facts of saturating arithmetic with
no proof in the kit: `NatLeTrans`, `NatAddSatMono`,
`NatAddSatMonoRight`, `NatAddSatLeLeft`, `NatMulSatMonoRight`,
`NatMulSatSplit`, `AmpBoundStep` and `AmpBoundJoin`.

Laws of D1 (in `test/law/admit.lang`):
- `ampLawStep`: if `ampFlag b l` holds and the step premise holds
  for `w` and `n`, then `ampFlag b (ampStep l w n)` holds.
- `ampLawRequest`: `w <= ampUnitCap` and `frameHeadBytes <= n` give
  the step premise.
- `ampLawUnitCap`: three units of 1 at most give
  `ampRequestUnits <= ampUnitCap`.
- `frameLawWireHead`: `frameHeadBytes <= frameWireBytes h`.
- `ampLawServe`: D1 for one peer. If `ampFlag b l` holds, then it
  holds after one request with three units of 1 at most and the
  bytes `frameWireBytes h`.
- `ampLawStart`: a ledger with `w <= b` units has `ampFlag b`.
- `ampLawJoin`: D1 in total. `ampFlag b l` and `ampFlag b2 m` give
  `ampFlag (b + b2) (ampJoin l m)`: the total of the peers has the
  sum of the `b` values.

Limits of D1. (1) The byte clause counts a request only if its frame
head arrived. A lease with no frame is not in the ledger: an opening
lease comes before the read of the request frame, and the charge
laws of row 21 (`holdLawGrantRoom`, `holdLawDropInBudget`) bound it
with the clock (ruling Q-S8-17 (a)). There is no law on the count of
leases. (2) No law says that a unit def (`holdLeaseUnits`,
`classServeUnits`, `frameServeUnits`) is 1 at most for each
argument: `flagIf` is stuck on a variable flag. The premises of
`ampLawUnitCap` have this fact, and closed instances check it.
(3) The arithmetic stops at `natTop`: if the right side is `natTop`,
the flag holds for each count of work. (4) A sync grant (rows 20,
24) has no unit of its own. Row 35 (`budgetAcquire`) is not a part
of D1: its bound is the S7 law (ruling Q-S8-18 (a)). (5) A class
pool with capacity 0 grants each request. The byte clause holds,
because one request has 3 units at most. (6) The ledger is a count.
No law links a ledger to the sequence of the model steps of one
peer.

Law D2 (rows 20 and 26; rulings Q-S8-10 (a), Q-S8-19 (a),
Q-S8-20 (b), Q-S8-21 (a)): reserved capacity. A public flood does
not take the committee reserve. `ReservedPool` is the pool of rows
20 and 26: the free public permits, the reserve `k` of each
committee key (`poolPerKeyOf s`) and the reserve list.
`poolKeyFree s key` is the free reserve of a key. The premise "the
key has free reserve" is `natEq (poolKeyFree s key) 0` = `flagNo`.
The laws hold for each pool `s` and each key, with any reserve list.
Law 1 (`poolLawPublicKeeps`, `poolLawPublicView`): a public step,
grant or refuse, keeps the reserve list and the free reserve of each
key.
Law 2 (`poolLawCommitteeReserve`, `poolLawCommitteePublicSame`,
`poolLawCommitteeCount`, `poolLawCommitteeOther`): a committee step
with free reserve gets a reserve permit, keeps the public share and
lowers the free reserve of that key only, by 1. The list lemmas are
`poolLawSetFree` and `poolLawSetOther`.
The fold law (`poolLawPublicRunKeeps`, `poolLawPublicRunView`):
after a run of public requests of each length (`poolPublicRun`, a
list of keys of the family `BlsKeys`), the reserve list and the
free reserve of each key are the same.
Law 3, the join (`poolLawPublicThenCommittee`,
`poolLawPublicRunThenCommittee`): after a public step, and after a
run of public requests of each length, the committee step still
gets its reserve permit.
Row 26 is closed instances at `syncServePool admitParams`
(`poolSeesServeFlood`, `poolSeesServeCount`,
`poolSeesServeOther`). The opening pool `reservedPoolOf 8 1 rsvNil`
gets closed instances of the same laws, with no new def
(`poolSeesOpeningFlood`, ruling Q-S8-21 (a)). Row 22
(`ClassPermits`) has no reserve, so D2 does not cover it (ruling
Q-S8-10 (a)). The release of a reserve permit (`poolRelease`) has
eval rows only; a later law is an open item. Law premises:
`FlagElim`, `NatEqSelf`, `NatEqChain`.

Law D3 (rows 24, 26 and 27; rulings Q-S1-1 (a), Q-S1-2 (b),
Q-S8-5 (a), Q-S8-6 (a), Q-S8-22 (a) to Q-S8-26 (a)): bounded
response. An admitted request of an honest committee peer ends
within `t` events. The path of one served request has
`syncPathSteps p` handler steps: the opening, the request read and
the serve admit (`syncFixedSteps`, 3), plus one step for each
served frame (`batchDigestsOf p`; row 27 caps the frames of one
request). `t` is the def `syncResponseBound p`: `w` times
`syncPathSteps p`, saturating, with `w` = `stepWindowOf p`. The
steps of a path are a list of the family `GapSteps`; a gap function
`g : Nat -> Nat` gives the count of events between step `i` and
step `i + 1`. The window premise is a law premise: `GapsWithin w g`
(each `g i` is at most `w`).
The sum law (`boundLawGapSum`): the sum of the gaps of a step list
(`gapSum`) is at most `w` times the count of its steps
(`gapCount`).
Part 1 (`boundLawResponse`): a path of at most `syncPathSteps p`
steps, with each gap at most `w`, ends within
`syncResponseBound p` events.
Part 2 (`boundLawCommitteeGrant`): after a run of public requests
of each length, the committee request gets its reserve permit at
`syncServePool p` (the D2 join), so the serve admit gives no
explicit refusal.
The scope (ruling Q-S8-25 (a)): each part states
`StepWindowPositive p` and the D2 free-reserve premise of the
committee key at `syncServePool p`. The proof of part 1 does not
use these two premises: part 1 follows from the window premise and
the premise on the path length only. An explicit refusal is
`syncDenyBusy`, `syncDenyAtCapacity` or a `SyncOutcome` other than
`syncCompleted`. `CommitteeBound p` is a premise of the S11a trace law
`boundLawTraceResponse`; the law carries it and does not read it in the
proof term (rulings Q-S8-5 (a), UN-5 (a)). The closed instances
(`boundSees*`) use `boundParams`, which is `admitParams` with
`w` = 2. Law premises: `NatLeTrans`, `NatAddSatMono`,
`NatAddSatMonoRight`, `NatMulSatMonoRight`, `FlagElim`. File
premises: `NatZeroLe`, `NatMulSatStep`.

Law E3 (rows 38, 39 and 41; rulings Q-S9-3 (a), Q-S9-5 (a),
Q-S9-7 (a), Q-S9-9 (a)): stale record. A record with a different
value that does not supersede the stored record of its key is a
reject, and the store does not change. `KadStore` is the store of
row 36: a list of `KadEntry` values. An entry has a `KadRecord` (key,
value, bytes) and a `RecordStamp` (the signed and the effective time,
in seconds). `stampSupersedes` is the rule of row 38: an equal signed
time never supersedes. `stampAdmit` clamps the effective time at
`stampCeiling`, the observed time plus `futureSkewSecsOf p` (row 39,
300 s). `recordFreshness` is the check of row 41
(`record_freshness`). It compares the values first
(`freshIdentical`), then it calls `stampSupersedes` (`freshNewer` or
`freshOlder`). `kadAccept` is the check in front of the put `kadPut`:
`freshOlder` gives the verdict `kadOlder` and the same store.
`recordObserved p t` is the local clock in seconds at tick `t`
(ruling Q-S9-3 (a)).

Laws of E3 (in `test/law/record.lang`, Part 1, 18 laws):
- `recordLawObservedDiv`: with a `NonZero` witness `d` of
  `ticksPerSecondOf p`, `recordObserved p t` is `natDiv t d`.
- `stampLawAdmitCeiling` (row 39): admission clamps the effective
  time at `stampCeiling`. `stampLawEqualNo`, `stampLawReplayNo`,
  `stampLawUnclampedNorm`, `stampLawSelfNotClamped` and
  `stampLawUnclampedOlderNo` (row 38): an equal or replayed stamp
  never supersedes, and an older stamp does not supersede an
  unclamped cached stamp (`rsSignedOf cached <= stampCeiling p obs`).
- `recordLawFreshOlder` and `recordLawFreshIdentical`: the answers
  of `recordFreshness`.
- `recordLawAcceptOlderPut`, `recordLawAcceptStaleVerdict` and
  `recordLawAcceptStaleStore`: E3 for one put.
  `recordLawAcceptOlderPut` bridges `freshOlder` to `kadOlder` and
  an unchanged store; `recordLawAcceptStaleVerdict` and
  `recordLawAcceptStaleStore` take a stored entry, a different
  value, a non-superseding stamp and the `TicksPositive p` scope
  premise, and prove the verdict is `kadOlder` and the store does
  not change.
- `recordLawAcceptStaleDiv`: the same law with the clock in the form
  `natDiv t d` (ruling Q-S9-3 (a)).
- `kadLawKeepStampIdentical`, `kadLawReplaceGet`,
  `kadLawSetIdenticalStamp`, `kadLawPutIdenticalStamp` and
  `recordLawAcceptIdenticalStamp`: an Identical record keeps the
  stored stamp (ruling Q-S9-9 (a)).

Law O1 for records (rows 11, 14, 15, 36, 37, 40, 42 and 43; rulings
Q-S9-1 (a), Q-S9-5 (a), Q-S9-6 (a), Q-S9-8 (a)): bounded state.
These one-step laws bound each table's size and account for the
own-key exception in the kad store. `RecordLimits` has
the caps with no constant row: the value size (`rlValueBytesOf`), the
pending cap (`rlPendingOf`) and the request interval
(`rlIntervalOf`). Each law holds for each `RecordLimits` value. The
cap of the kad store is `kadPutCap p ret`: `kadRecordsOf p` (row 37,
1024) with `retainAll`, and the retention cap with
`retainOwners keys cap` (kad.rs:625-627; `max_records` at
retention.rs:206-208). `kadPut` (row 36) has the retention gate
(`kadRetains`, rows 42 and 43), the value cap and the record cap. The
own key and a replacement skip the record cap (`kadFullFlag`). The
bound premises are `KadWithinCap p ret xs` and
`PendingWithinCap l x`.

Laws of O1 for records (in `test/law/record.lang`):
- Part 2, the kad store (23 laws). `kadLawPutCap`: with
  `RecordNotOwn own r` and `KadWithinCap p ret xs`, the store after
  `kadPut` is at or under `kadPutCap p ret`. `kadLawAcceptCap` gives
  the same bound after `kadAccept`. `kadLawPutReplaceCap` and
  `kadLawAcceptReplaceCap`: a replacement keeps the bound for each
  key. `kadLawPutOwnBound` and `kadLawAcceptOwnBound`: a put of the
  own key gives at most the cap plus 1. `kadLawCapNoRetention` and
  `kadLawCapOwners` give the two values of `kadPutCap`.
- Part 3, the record exchange (row 40; 7 laws). `rxLawRequestCap`:
  with `PendingWithinCap l x`, the pending list after `rxRequest` is
  at or under `rlPendingOf l`. A refused request does not change the
  state (`rxLawRefuseUnchanged`).
- Part 4, the S7 carriers of rows 11, 14 and 15 (15 laws and 1
  helper `exchangePickRestLen`, 16 defs; ruling Q-S9-1 (a)).
  `tempBanLawInsertCap` and `banLawTempStartCap`: after one step,
  the temp-ban cache stays at or under `tempBanCap cap`.
  `exchangeLawFitsCap`, `exchangeLawWithDialFits` and
  `exchangeLawFillStepFits`: a peer exchange message stays at or
  under `peerExchangeOf p` (row 15, 128). `exchangeLawDiscoveryCap`
  and `exchangeLawNetDiscoveryCap`: after one exchange
  (`processPeerExchange`, `netExchange`; row 14), the discovery set
  stays at or under `maxDiscoveryPeers`.

Premises of E3 and O1 for records. The domain premises are the seven
S9 premises `TicksPositive`, `RecordOwnKey`, `RecordNotOwn`,
`RecordReplaces`, `RecordIsNew`, `KadWithinCap` and
`PendingWithinCap`, and the S7 premises `FlagElim`, `NatEqSelf`,
`NatLeTrans` and `NatAddSatMono`. The file premises are facts of
saturating arithmetic or of a fold with no proof in the kit:
`RecNatLeSelf`, `RecNatLtSuccLe`, `RecNatLeAddOne`, `RecNatAddSubLe`
and `RecFoldFillLe`.

The law file `test/law/record.lang` had 136 defs before S11a: 5 file premises,
3 top-level helpers (`recordAbsurdNoYes`, `recordStampNone`,
`recordStoredStamp`), 18 E3 laws (Part 1), 23 kad store laws
(Part 2), 7 record exchange laws (Part 3), 15 laws and 1 helper
(`exchangePickRestLen`) of rows 11, 14 and 15 (Part 4, 16 defs),
14 fixtures and 50 closed instances (`recordSees*`, Part 5). It has no copies of `step.lang` defs and declares no family
(ruling Q-S9-4 (a)). The fixtures use the source defaults, cited by
path and line: the value cap 66560, the pending cap 39 and the
request interval 30 s (`RecordLimits`), the record cap 1024 (row 37),
the future skew 300 s (row 39), the temp-ban cap 100, the exchange
cap 128 (row 15) and the rate of 1000 ticks for each second. The eval
rows are in `test/eval/record.lang` (56 names, 86 rows in
`test/eval/expect.txt`).

Limits of E3 and O1 for records. (1) `TicksPositive p` does not make
a `NonZero` value in the kit: `nonZero` is stuck on a variable `Nat`.
So `recordLawObservedDiv` and `recordLawAcceptStaleDiv` take a
witness `d : NonZero Nat` and the path from
`nonZero (ticksPerSecondOf p)` to `some d`. (2) The DOM has no decode
step for row 15, so `exchangeFits p xs` is a premise of the row 15
laws. (3) A put of the own key skips the record cap (kad.rs:628), so
`kadLawPutCap` and `kadLawAcceptCap` take `RecordNotOwn own r`. For
the own key the bound is the cap plus 1 (`kadLawPutOwnBound`,
`kadLawAcceptOwnBound`); the closed instance
`recordSeesKadOwnPastCapAt` reaches it. (4) `Attempts` has no LRU
eviction in the DOM, so the O1 law of row 40 bounds only the pending
list (`rxPendingOf`). (5) S11a Part 6 adds the trace laws over many
steps (see "S11a trace laws" below). The proofs of the 5 file premises
and of the 4 S7 domain premises are owed by S11b (rulings Q-S9-5 (a),
Q-S11-1 (a)).

Law O1 for queues (rows 45 to 51, 53 and 54; rulings Q-S10-1 (a),
Q-S10-2 (a), Q-S10-7 (a)): bounded state. Each law bounds one queue or
cache of the primary and worker network handlers for one step (ruling
Q-S10-6 (a)). `NetLimits` (ruling Q-S10-7 (a), as `RecordLimits`) has
the caps with no constant row: the literal 100 of the command channel
(consensus.rs:989) and `max_rpc_message_size`
(crates/config/src/network.rs:572, default 1 MiB at :691). `Params`
does not change. The five carriers are the command channel (the cap in
`NetLimits`), the epoch votes cache (rows 46 and 48, 1024), the
certificate tally (rows 45, 47 and 49; the cap `certTallyCap p` is
`natMax (committeeSizeOf p) maxConsensusCerts`, with
`maxConsensusCerts` 20 and 2 tallies for each signer and number), the
rejected batch cache (rows 50 and 54, 1024) and the gossip prefetch
pool (rows 51 and 53, 8). The bound premises are `CmdWithinCap`,
`EpochVotesWithinCap`, `CertTalliesWithinCap`, `RejectedWithinCap` and
`PrefetchWithinCap`.

Laws of O1 for queues (in `test/law/net.lang`, Part 1, 47 laws):
- Carrier 1.1, the command channel (8 laws). `cmdLawSendCap`: with
  `CmdWithinCap`, the queue after one send is at or under the cap. A
  send to a full queue does not queue the command (`cmdLawSendFull`).
  `cmdLawPopCap`: a pop keeps the bound.
- Carrier 1.2, the epoch votes cache (9 laws). `evLawRecordCap` and
  `evLawRecordMaxCap`: after `record_epoch_vote` (row 46) the cache is
  at or under its cap and at or under `maxEpochVotes`. `evLawEvictLen`:
  an eviction removes one entry. A vote that the cache has seen does
  not evict (`evLawRecordSeenNoEvict`).
- Carrier 1.3, the certificate tally (13 laws). `certLawCapPositive`:
  `certTallyCap p` is 1 or more. `certLawStepCap`: one tally step keeps
  the bound. `certLawDupSigner`, `certLawEquivDrop`,
  `certLawQuorumWipeExisting` and `certLawQuorumWipeNew`: a duplicate
  signer, an equivocation and a quorum each give the tally of the
  handler (primary handler.rs:445-550).
- Carrier 1.4, the rejected batch cache (10 laws).
  `rejectedLawRecordCap` and `rejectedLawRecordMaxCap`: after one
  record step (row 54) the cache is at or under its cap and at or under
  1024 (LRU eviction at the cap). `rejectedLawNonBodyUnchanged`,
  `rejectedLawInvalidDigestUnchanged` and
  `rejectedLawCanonicalUnchanged`: a failure that is not a body failure
  does not change the cache.
- Carrier 1.5, the gossip prefetch pool (7 laws).
  `prefetchLawShedBeforeDup`: a full pool sheds the request before the
  dedup check (row 53). `prefetchLawAdmitCap` and
  `prefetchLawAdmitMaxCap`: an admit keeps the pool at or under its cap
  and at or under 8. `prefetchLawReleaseCap` and
  `prefetchLawReleaseNotHas`: a release keeps the bound and removes the
  digest.

Law D1 for codecs (rows 28 and 44; ruling Q-S10-3 (a)): a decode
ledger that does not change the S8 defs. It uses the S8 `FrameHead`,
the three length checks of `decode_message` (codec.rs:52, :63 and
:95), the body read (codec.rs:76-81) and the output cap on the reader
(codec.rs:91). The flag is `frameHeadBytes * work <= limit * bytes`
for each frame, with a join over frames. Here `work` counts bytes
returned by the capped reader, and `bytes` counts wire bytes read.
The model stops at the output length check. Decoder errors and BCS
deserialization are outside this verdict. The encode cap is at
codec.rs:135 (row 44).

Laws of D1 for codecs (Part 2, 27 laws):
- `decodeLawWorkBound`: the returned output byte count is at or under
  the limit. `decodeLawBombTake`: if the decoder can produce more than
  `frameRawOf h` bytes, the capped count `decodeCapped h made` equals
  `frameRawOf h`. `decodeLawBombLenOk`: the length predicate alone
  (`decodeLenFlag`, codec.rs:95) passes for that capped count.
  `decodeLawReadWireCap`: the wire read is at or under
  the cap (`FrameInRange`). `decodeLawAdd`, `decodeLawJoin`,
  `decodeLawFrameStep` and `decodeLawFrameStepRpc`: the flag holds for
  a sum, for a join over frames and for each frame step.
- `decodeLawTooLarge`, `decodeLawBadBodyCap` and `decodeLawShortBody`
  (with their zero-work forms `decodeLawTooLargeWork`,
  `decodeLawBadBodyWork` and `decodeLawShortBodyWork`),
  `decodeLawLenMismatch` and `decodeLawOk`: the check order of the
  five `DecodeVerdict` values.
- `encodeLawRefuseOver`, `encodeLawAcceptBound`, `encodeLawSentBound`
  and the RPC forms (`encodeLawRpcRefuseOver`,
  `encodeLawRpcAcceptBound`, `encodeLawRpcSentBound`): the cap applies
  to the serialized payload before Snappy compression and the wire
  prefixes. Encoding refuses a payload above that cap. The RPC forms
  use `NetLimits`.

Law A2 (rows 33, 34 and 45; rulings Q-S10-4 (a), Q-S10-8 (a)): gossip
lead. The law takes a delivery premise `g` and bounds the lead by `g`
plus the handler steps of the TN checks. U1 found that no gossip
verdict reads the peer that delivered the message (`verify_gossip`,
the primary `process_gossip` and the worker `process_gossip`), so S10
adds the one-step law of ruling Q-S10-4 (a).

Laws of A2 (Part 3, 33 laws):
- `gossipLawVerifyDeliverIndep`, `gossipLawPrimaryDeliverIndep` and
  `gossipLawWorkerDeliverIndep`: the verdict of each handler does not
  depend on the deliverer.
- 26 verdict and check-order laws: `verify_gossip` (8 laws: the size
  check before the publisher check), the primary `process_gossip` (12
  laws: the decode and the topic first, then the checks before the
  signature for certificates, consensus results and epoch votes) and
  the worker `process_gossip` (6 laws: the decode and the topic first,
  the epoch before the cache, the cache before the admit, the shed and
  the prefetch).
- `gossipLawGapSum`, `gossipLawHandlerBound`, `gossipLawLead` and
  `gossipLawPathLead`: `gossipHandlerBound p` is `stepWindowOf p`
  times `gossipCheckSteps` (2), saturating, and `gossipLeadBound p g`
  is `g` plus `gossipHandlerBound p`. With `NetGapsWithin`,
  `GossipPathWithin` and `GossipDeliveryWithin`, the handler steps
  and total lead stay within these bounds (`gossipLawHandlerBound`,
  `gossipLawLead` and `gossipLawPathLead` state `StepWindowPositive p`
  as a scope premise and do not use it in their proofs, as in D3).

Premises of O1 for queues, D1 for codecs and A2. The domain premises
are the nine S10 premises `CapPositive`, `CmdWithinCap`,
`EpochVotesWithinCap`, `CertTalliesWithinCap`, `RejectedWithinCap`,
`PrefetchWithinCap`, `DecodeWithinBound`, `GossipDeliveryWithin` and
`GossipPathWithin`, and the earlier premises `FlagElim`, `NatEqSelf`,
`NatLeTrans`, `NatAddSatMono`, `FrameInRange` and
`StepWindowPositive`. The 12 file premises are facts of saturating
arithmetic or of `frameBodyCap` with no proof in the kit (def-level
premise form, rulings Q-S7-10 and Q-S8-5 (a)): `NetNatLeSelf`,
`NetNatZeroLe`, `NetNatLtSuccLe`, `NetNatLeAddOne`,
`NetNatAddSatMonoRight`, `NetNatAddSatLeLeft`,
`NetNatMulSatMonoRight`, `NetNatMulSatComm`, `NetNatMulSatSplit`,
`NetNatMulSatMerge`, `NetNatMulSatStep` and `NetFrameBodyCapMono`.

The law file `test/law/net.lang` had 287 defs before S11a: 12 file premises, the
predicate `NetGapsWithin`, 10 top-level helpers, 47 O1 laws (Part 1),
27 D1 laws (Part 2), 33 A2 laws (Part 3), 35 fixtures (`netCase*`)
and 122 closed instances (`netSees*`, Part 4). It has no copies of
`step.lang` defs and declares no family (ruling Q-S10-5 (a)). The rows
16, 17 and 19 keep the S7 defs and laws in `test/law/guard.lang` with
no change (ruling Q-S10-8 (a)). The eval rows are in
`test/eval/net.lang` (126 defs, 206 rows in `test/eval/expect.txt`).

Limits of O1 for queues, D1 for codecs and A2. (1) Each law holds for
one step in Parts 1 to 4. S11a Part 5 adds the trace laws (ruling
Q-S10-6 (a)). (2) The cap of the command channel is the literal 100 in
`NetLimits`, with no constant row (ruling Q-S10-7 (a)). (3) A2 does
not model the gossip heartbeat: the delivery premise `g` takes its
place (OI-11, OI-28).

S11a trace laws (rulings Q-S11-1 to Q-S11-4 (a), Q-S11-10 (b),
Q-S11-11 (a), UN-1 to UN-6 (a)). S11a adds 229 defs and no kernel
change. `src/` does not change and the premises stay arguments (S11b
discharges them). A trace law uses `mealyInv` or `mealyInvAll` over
`Size` and `Stream E`. An initial law states the bound for the empty
carrier.
- `domain/domain.lang`, block `-- S11a` (33 defs): `DomNatZeroLe`
  (UN-2 (a)); `StreamAll`, `mealyInvAllFrom` and `mealyInvAll` (UN-1
  (a)); `traceGaps` (D3); a Mealy adapter (with a new event type where
  the step takes more than one input) for each of the 10 carriers that
  are not in `NetState` (Q-S11-3 (a)): `kadMealy`, `rxMealy`,
  `tempBanMealy`, `cmdMealy`, `epochVotesMealy` (reusing
  `EpochVoteKey`), `certTallyMealy`, `rejectedMealy`, `prefetchMealy`,
  `decodeMealy` and `ampMealy`; and two `NetState` adapters,
  `exchangeMealy` (reusing `Exchange`) and `netMealy` (over `NetEvent`).
  No law uses `netMealy` (Q-S11-10 (b)). `tempBanMealy` has one step,
  `tempBanInsert` (UN-6 (a)).
- O1 for records and E3, `test/law/record.lang` Part 6 (18 defs): the
  cap laws `kadLawInitCap`, `kadLawStepCap`, `kadLawTraceCap` (premise
  `KadEventNotOwn`), `rxLawInitCap`, `rxLawTraceCap`,
  `tempBanLawInitCap`, `tempBanLawTraceCap`,
  `exchangeLawInitDiscoveryCap` and `exchangeLawTraceDiscoveryCap`. The
  E3 relation law `recordLawTraceStale`: if no event of the first n
  events is a superseding put for key k (`KadNotSuperseding`), the
  record at k does not change. Its step facts are `kadLawReplaceOther`,
  `kadLawPushOther`, `kadLawSetOther`, `kadLawPutOther`,
  `kadLawAcceptOther` and `recordLawStaleKeep`.
- O1 for queues, D1 for codecs and A2, `test/law/net.lang` Part 5 (18
  defs): the initial laws `cmdLawInitCap`, `evLawInitCap`,
  `certLawInitCap`, `rejectedLawInitCap` and `prefetchLawInitCap`; the
  trace cap laws `cmdLawTraceCap` (step law `cmdLawStepCap`),
  `evLawTraceCap`, `evLawTraceMaxCap`, `certLawTraceCap`,
  `rejectedLawTraceCap`, `rejectedLawTraceMaxCap`,
  `prefetchLawTraceCap` and `prefetchLawTraceMaxCap` (step law
  `prefetchLawStepCap`); the D1 decode ledger laws
  `decodeLawTraceBound` and `decodeLawTraceBoundRpc`; and the A2 law
  `gossipLawTracePathLead`, with the shape of `boundLawTraceResponse`
  for `gossipLawPathLead` (Q-S11-4 (a)).
- D1 for amplification and D3, `test/law/admit.lang` (3 defs):
  `ampLawInitFlag`, `ampLawTraceFlag` and `boundLawTraceResponse` over
  `traceGaps`. `boundLawTraceResponse` carries `CommitteeBound p` as a
  scope premise and does not read it (UN-5 (a)).
- E1 and A1 on `netStep`, `test/law/guard.lang` (157 defs: 63 in U6a
  for E1, 94 in U6b for A1): one `netStep` law for each of the 13
  inputs and no `elim` over the 13 inputs (Q-S11-10 (b)). E1: the share
  laws `shareLawStep*` and the discovery laws `discoveryLawStep*`; the
  initial laws `shareLawInitLen`, `shareLawInitAtLen`, `shareLawInitBy`
  and `discoveryLawInitCap`; and `disconnectedLawNetClosed` over
  `inClosed` (UN-4 (a)). `inPenalty` and `inCommittee` can set
  `apDisconnectedUp` with no prune, so the Disconnected counter has no
  trace law. The E1 trace scope is the share-scoped adapter
  `shareNetMealy` over `ShareNetInput` (`inConnHook`, `inConnFree`,
  `inConnected`), with `shareLawScopedTraceCap`,
  `shareLawScopedTraceLen` and `shareLawScopedTraceBy`. A1: the floor
  predicates `tableFloorFlag` and `netFloorFlag`; the floor laws
  `floorLawStep*` and the A1 laws `a1Law*` for the 12 inputs other than
  `inPenalty`; for `inPenalty`, the `AllPeers`-level laws
  `guardFloorProcessPenalty`, `a1LawProcessPenaltySelf`,
  `a1LawProcessPenaltyTelcoin` and `a1LawProcessPenaltyOther` with the
  abstract-`StepOut` lifts `guardFloorReportAt`, `a1ReportAtSelf`,
  `a1ReportAtTelcoin` and `a1ReportAtOther` (Q-S11-11 (a)); and the
  initial law `scoreLawInitFloor`. The PARAM premises `ScoreMinLeMax`
  and `ScoreMinLeDefault` are new (UN-3 (a)).
- Dropped under Q-S11-10 (b): `discoveryLawTraceCap`,
  `scoreLawTraceFloor` and each trace law over `netMealy` (OI-34).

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

S8 gate counts (serial run, clean build, `RAMPART_TN` unset).
Check refusals 222 (S7: 222): S8 adds no refusal row. Evals 1932
(1625): 307 new rows in `test/eval/expect.txt`. The new eval files are
`hold.lang`, `frame.lang`, `class.lang`, `sync.lang`, `amp.lang`,
`reserve.lang` and `bound.lang` in `test/eval`. The law row gives
`law files: 3 checked` (S7: 2): the new file `test/law/admit.lang` (133
defs) has the laws D1, D2 and D3 of section 6. The other counts do not
change (`spine evals: 10 checked`, 32 pin tests). One run takes about 7
minutes (398 s). With `RAMPART_TN` set, the pins row gives
`pins: 40 SAME, 0 CHANGED`.

S9 gate counts (serial run, clean build, `RAMPART_TN` unset).
Check refusals 222 (S8: 222): S9 adds no refusal row. Evals 2018
(1932): 86 new rows in `test/eval/expect.txt`. The new eval file is
`test/eval/record.lang`. The law row gives `law files: 4 checked`
(S8: 3): the new file `test/law/record.lang` (136 defs) has the laws
E3 and O1 (records) of section 6. The other counts do not change
(`spine evals: 10 checked`, 32 pin tests). One run takes about 7
minutes (436 s).
With `RAMPART_TN` set, the pins row gives `pins: 43 SAME, 0 CHANGED`
(S8: 40): the new section 13 rows 41 to 43. Both runs exit 0.

S10 gate counts (serial run, clean build, `RAMPART_TN` unset).
Check refusals 222 (S9: 222): S10 adds no refusal row. Evals 2224
(2018): 206 new rows in `test/eval/expect.txt`. The new eval file is
`test/eval/net.lang`. The law row gives `law files: 5 checked` (S9: 4):
the new file `test/law/net.lang` (287 defs) has the laws O1 (queues),
D1 (codecs) and A2 of section 6. The other counts do not change
(`spine evals: 10 checked`, 32 pin tests). One run takes about 8
minutes (476 s).
With `RAMPART_TN` set, the pins row gives `pins: 54 SAME, 0 CHANGED`
(S9: 43): the new section 13 rows 44 to 54. Both runs exit 0.

S11a gate counts (two serial runs, clean build, `RAMPART_TN` set).
Check refusals 222, evals 2224, `law files: 5 checked`,
`spine evals: 10 checked`, 32 pin tests and `pins: 54 SAME, 0 CHANGED`
(all counts unchanged from S10; no `src/` change and no new eval or
law file). The four extended law files check `ok` with the S11a defs
appended (`admit.lang` 136 defs, `record.lang` 154 defs, `net.lang`
305 defs, `guard.lang` 288 defs; plus 33 defs in `domain/domain.lang`,
229 defs total). Both runs produce byte-identical logs matching the
S10 baseline and exit 0.

S11b gate counts (full `make check`, `RAMPART_TN` unset so pins
SKIPPED). `make build check-clang` 0 warnings. Examples 31/0, parse
refusals 17, check refusals 225 (+3: `base-rule-guest-wrong`,
`flag-elim-case-count-wrong`, `flag-elim-case-type-wrong`), kit-only
refusals 12, kit-ok checks 2 (`flag-elim-ok`, `base-rule-law-ok`),
time hint 1, evals 2244 (+20: `test/eval/rules.lang`), `law files: 5
checked` (all 5 rewired; 374 defs rewired, 895 proved binders dropped,
6 `AmpBound*` binders replaced with `NatMulSatMerge`, 24 copy/alias/moved
defs removed), `lia: 24 reproduced`, builds 1, ir 31 lowered, ir
refusals 7, ir lowerings 3 (+1: `test/ir/flag-elim.lang`), notrap
modules 4, notrap bad rows 7, `spine evals: 10 checked`, wasm 35
modules valid, differential 1898/0, gate 0 failures, review/domain/path
regressions passed, pin tests 32 passed. 526.75 s real, max RSS 2.72
GiB, exit 0.

S12 gate counts (full `make check`, `RAMPART_TN` unset so pins
SKIPPED). `make build check-clang` 0 warnings. Examples 31/0, parse
refusals 17, check refusals 236 (+11 new section 7 rows; 6 `time-*`
rows migrated `REFUSE_TIME` to `REFUSE_CLOCK`), kit-only refusals 12,
guest-ok `foreign-eq-ok.lang` 1, kit-ok checks 2, clock hint 1, evals
2244, `law files: 5 checked`, `lia: 24 reproduced`, builds 1, ir 31
lowered, ir refusals 7, ir lowerings 3, notrap modules 4, notrap bad
rows 7, `spine evals: 10 checked`, wasm 35 modules valid, differential
1898/0, `refusal codes: 22 matched`, `check --pins: 3 checked`,
`json rows: 24 checked (section 7: 10 of 10, fixes: 4)`,
`fmt idempotent: 336 passed`, `round trip: 336 passed`,
`check round trip: 32 passed`, `refused: 20 checked`,
`fmt rows: 11 passed`, `fmt --check: 10 passed`, gate 0 failures,
review/domain/path regressions passed, pin tests 32 passed. 679.13 s
real, max RSS 3.81 GiB (`guard.lang` standalone: 26.49 s, max RSS
1.47 GiB <= 4 GiB), exit 0.

S13 gate counts (full `make check`, `RAMPART_TN` unset so pins
SKIPPED). `make build check-clang` 0 warnings. Examples 31/0, parse
refusals 17, check refusals 236, kit-only refusals 12, kit-ok checks
2, clock hint 1, evals 2244, `law files: 5 checked`, `lia: 24
reproduced`, builds 1, ir 31 lowered, ir refusals 8 (+1:
`test/ir/memhost.lang`), ir lowerings 7 (+4: `elim.lang`,
`hostlist.lang`, `prunewalk.lang`, `foldbound.lang`), notrap modules
4, notrap bad rows 8 (+1: `test/notrap/bad/import.wat`), `spine evals:
10 checked`, wasm 35 modules valid, differential 1898/0 (plus
`wasmtime` check on `entries.wasm`), `t1 wasm: 1 module (47 entries,
4 ir mods), differential: 60 rows (eval=node=wasmtime, 0 mismatches),
overflow: 6 checked` (`domain/t1.lang` builds to 216,496 bytes, 1261
pages, deterministic and `--runtime` byte-identical, `wasm-validate`
and `notraptool` pass), `refusal codes: 22 matched`, `check --pins: 5
checked`, `json rows: 26 checked (section 7: 10 of 10, fixes: 4)`,
`fmt idempotent: 345 passed` (+7 new `.lang` files), `round trip: 345
passed`, `check round trip: 32 passed`, `refused: 20 checked`, `fmt
rows: 11 passed`, `fmt --check: 10 passed`, gate 0 failures,
review/domain/path regressions passed, pin tests 32 passed. 689.81 s
real, max RSS 2.59 GiB (`guard.lang` standalone: 24.46 s, max RSS
1.74 GiB <= 4 GiB), exit 0.

S14 gate counts (full serial `make check`, `RAMPART_TN` unset so pins
SKIPPED; also gates committed `src/front/lower.c` `f90b50d3` under
Q-S14-0 (a)). `make build check-clang` 0 warnings (`tcc` and `clang
-Wall -Wextra -Wswitch-enum -Werror`). Examples 31/0, parse refusals
17, check refusals 236, kit-only refusals 12, kit-ok checks 2, clock
hint 1, evals 2244, `law files: 5 checked`, `lia: 24 reproduced`,
builds 1, ir 31 lowered, ir refusals 8, ir lowerings 7, notrap modules
4 (`notraptool` and `rampartd check`), notrap bad rows 8 (`notraptool`
and `rampartd check`), `spine evals: 10 checked`, wasm 35 modules valid
(with `rampartd check`), differential 1898/0 (4-way `eval == node ==
wasmtime == rampartd`, plus `entries.wasm pick 2 4 9` on all 3 Wasm
engines), `t1 wasm: 1 module (47 entries, 4 ir mods), differential: 60
rows (eval=node=wasmtime=rampartd, 0 mismatches), overflow: 6 checked`,
`rampartd traces: 12 checked` (all 12 `test/traces/*.trace` files
against `test/traces/expect.txt`, file, stdin, and `--verbose` tail, 0
traps), `refusal codes: 22 matched`, `check --pins: 5 checked`, `json
rows: 26 checked (section 7: 10 of 10, fixes: 4)`, `fmt idempotent: 345
passed`, `round trip: 345 passed`, `check round trip: 32 passed`,
`refused: 20 checked`, `fmt rows: 11 passed`, `fmt --check: 10 passed`,
gate 0 failures, review/domain/path regressions passed, pin tests 32
passed, `rampartd tests: 249 passed`. 637.65 s real, max RSS 3.04 GiB
(`guard.lang` standalone: 19.72 s, max RSS 2.19 GiB <= 4 GiB), exit 0.

The staged review added six C checks for T1 ABI binding. It verifies
that Wasm-valid modules with a narrow parameter or result, or with a
different linear memory export name, are rejected before replay.

S15 gate counts (full serial `make check`, `RAMPART_TN` unset so pins
SKIPPED). `make build check-clang` 0 warnings (`tcc` and `clang -Wall
-Wextra -Wswitch-enum -Werror`). Examples 31/0, parse refusals 17, check
refusals 236, kit-only refusals 12, kit-ok checks 2, clock hint 1, evals
2244, `law files: 5 checked`, `lia: 24 reproduced`, builds 1, ir 31
lowered, ir refusals 8, ir lowerings 7, notrap modules 4, notrap bad
rows 8, `spine evals: 10 checked`, wasm 35 modules valid, differential
1898/0, `t1 wasm: 1 module (47 entries, 4 ir mods), differential: 60
rows (eval=node=wasmtime=rampartd, 0 mismatches), overflow: 6 checked`,
`rampartd traces: 13 checked` (+1 FAIL row `demo-fail.trace`, file,
stdin, and `--verbose` tail, 0 traps), `rampartd t2: 15 golden, 4 error`
(12 S14 traces `json` + `demo` `json-verbose` + `demo` `json-properties`
with C2 member parity against `langc --kit check --json domain/t1.lang`
+ `demo-fail` rc 1 + stdin parity on all 13 `json` rows + section 3.6
demo D2/O1/A1/E2 check + 4 rc 2 error rows), `refusal codes: 22
matched`, `check --pins: 5 checked`, `json rows: 26 checked (section 7:
10 of 10, fixes: 4)`, `fmt idempotent: 345 passed`, `round trip: 345
passed`, `check round trip: 32 passed`, `refused: 20 checked`, `fmt
rows: 11 passed`, `fmt --check: 10 passed`, gate 0 failures,
review/domain/path regressions passed, pin tests 32 passed, `rampartd
tests: 297 passed` (+42 T2 C unit checks). 806.23 s real, max RSS 2.45
GiB (`guard.lang` standalone: 31.75 s, max RSS 1.48 GiB <= 4 GiB), exit
0.

S16 gate counts (full serial `make check`, `RAMPART_TN` unset so pins
SKIPPED). `make build check-clang` 0 warnings (`tcc` and `clang -Wall
-Wextra -Wswitch-enum -Werror`). All S15 rows keep their S15 counts:
examples 31/0, parse refusals 17, check refusals 236, kit-only refusals
12, kit-ok checks 2, clock hint 1, evals 2244, `law files: 5 checked`,
`lia: 24 reproduced`, builds 1, ir 31 lowered, ir refusals 8, ir
lowerings 7, notrap modules 4, notrap bad rows 8, `spine evals: 10
checked`, wasm 35 modules valid, differential 1898/0, `t1 wasm: 1 module
(47 entries, 4 ir mods), differential: 60 rows
(eval=node=wasmtime=rampartd, 0 mismatches), overflow: 6 checked`,
`rampartd traces: 13 checked`, `rampartd t2: 15 golden, 4 error`,
`refusal codes: 22 matched`, `check --pins: 5 checked`, `json rows: 26
checked (section 7: 10 of 10, fixes: 4)`, `fmt idempotent: 345 passed`,
`round trip: 345 passed`, `check round trip: 32 passed`, `refused: 20
checked`, `fmt rows: 11 passed`, `fmt --check: 10 passed`. New S16 rows:
`mcp rows: 12 passed` (the 12 `test/mcp/*.in` request files against
their `.out` goldens through `build/mcptool`), `mcp unit: 3 passed` (in
`test/gate.sh` and again as `build/mcptool --unit` in `make check`),
`mcp negatives: 3 of 3`, `mcp tools: 7 of 7`, `mcp long line: 1 of 1`,
`explain codes: 22 of 22`, `base spans: 54 of 54`, `laws: 17 of 17`,
`skill checks: 5 of 5`, `skill quotes: 5 of 5`, `skill outputs: 22 of
22`, `skill negatives: 3 of 3`. Gate 0 failures, review/domain/path
regressions passed, pin tests 32 passed, `rampartd tests: 297 passed`.
815.55 s real, max RSS 2.60 GiB (2791473152 bytes <= 4 GiB), exit 0.

S17 gate counts (full serial `make check`, `RAMPART_TN`,
`RAMPART_PAY_TO`, and `RAMPART_FACILITATOR_URL` unset so pins SKIPPED).
`check-clang` 0 warnings (`tcc` and `clang -Wall -Wextra -Wswitch-enum
-Werror` across all 11 targets including `test/x402stub.c` and
`test/servetool.c`). All 26 S15 rows and all 12 S16 rows keep their S16
counts. New S17 rows: `serve unit: 6 passed` (in `test/gate.sh` and
again as `build/servetool --unit` in `make check`), `serve startup: 5 of
5`, `serve routes: 7 of 7`, `serve http: 6 passed`, `serve x402: 14
passed`, `serve count log: 1 of 1`, `serve negatives: 3 of 3`
(`bad-402`, `bad-replay`, `bad-path`). `pins: SKIPPED (no RAMPART_TN)`,
`gate: 0 failures`, review/domain/path regressions passed, `pin tests:
32 passed`, `rampartd tests: 297 passed`, `mcp unit: 3 passed`. 628.47 s
real, max RSS 2.62 GiB (2810462208 bytes <= 4 GiB), exit 0.

S18 gate counts (full serial `make check`, `RAMPART_TN`,
`RAMPART_PAY_TO`, and `RAMPART_FACILITATOR_URL` unset so pins SKIPPED).
`check-clang` 0 warnings (`tcc` and `clang -Wall -Wextra -Wswitch-enum
-Werror` across all 12 targets including `test/metatool.c`). All 26 S15
rows, all 12 S16 rows, and all 7 S17 rows keep their S17 counts. New S18
rows: `meta unit: 6 passed` (in `test/gate.sh` and again as
`build/metatool --unit` in `make check`), `meta server: 1 of 1`, `meta
openapi: 9 of 9`, `meta llms: 1 of 1`, `meta funding: 1 of 1`, `meta
negatives: 5 of 5`. `pins: SKIPPED (no RAMPART_TN)`, `gate: 0 failures`,
review/domain/path regressions passed, `pin tests: 32 passed`, `rampartd
tests: 297 passed`, `mcp unit: 3 passed`, `serve unit: 6 passed`. 700.04
s real, max RSS 3.16 GiB (3390717952 bytes <= 4 GiB), exit 0. Not in
`make check`: the offline schema cross-check of `server.json`,
`openapi.yaml`, and `funding.json` against local copies of the 3 schemas
passes (zero network), and the verifier mutant run passes 25 of 25
checks.

S19 gate counts (full serial `make check`, `RAMPART_TN`,
`RAMPART_PAY_TO`, `RAMPART_FACILITATOR_URL`, and `RAMPART_X402_PAYMENT`
unset so pins SKIPPED). `check-clang` 0 warnings. All 26 S15 rows, all
12 S16 rows, all 7 S17 rows, and all 6 S18 rows keep their S18 counts.
New S19 rows (offline, with the loopback facilitator `build/x402stub`):
`serve testnet selftest: 4 of 4`, `serve testnet stub stats: 1 of 1`,
`serve testnet count log: 1 of 1`, `serve testnet stop rule: 1 of 1`,
`serve testnet guards: 35 of 35`, `serve testnet redaction: 1 of 1`,
`serve testnet absent input: 1 of 1`,
`serve testnet negatives: 4 of 4`. `pins: SKIPPED (no RAMPART_TN)`,
`gate: 0 failures`, review/domain/path regressions passed,
`pin tests: 32 passed`, `rampartd tests: 297 passed`,
`mcp unit: 3 passed`, `serve unit: 6 passed`. The gate ran 2 times with
equal rows and exit 0. Run 2: 679.11 s real, max RSS 2.42 GiB
(2594504704 bytes <= 4 GiB). Run 1: 629.53 s real, max RSS 4.16 GiB
(4469653504 bytes, above the 4 GiB limit); the step that had this peak
is not known. Not in
`make check`: the live row `make check-testnet` (`base-sepolia`,
through a local TLS proxy; rows and counts only). No live run is
recorded (Q-S19-7 (a)) and none is planned: slice S19b is withdrawn
(Q-S19b-1 (a), section 14). The test tool mutant run passes 10 of 10
(all KILLED).

S20 gate counts (full serial `make check`, `RAMPART_TN`,
`RAMPART_PAY_TO`, `RAMPART_FACILITATOR_URL`, `RAMPART_X402_PAYMENT`,
and `ANTHROPIC_API_KEY` unset so pins SKIPPED and 0 network requests).
`check-clang` 13 of 13 targets with 0 warnings (adding
`test/tokcount.c`). All 69 S19b result rows keep their S19b counts (0
regressions against `W/s19b/check.log`: 61 `test/gate.sh` rows + 8
post-gate tool rows). New S20 post-gate rows in `make check` (2):
`token report hashes: 15 of 15` (`build/tokcount --check`) and `token
estimate: passed` (`cmp` against `build/tokcount --estimate`), giving
71 result lines total (61 `test/gate.sh` + 10 post-gate tool lines,
excluding Make recipe echo lines). `pins: SKIPPED (no RAMPART_TN)`,
`gate: 0 failures`, review (with the new offline producer case and
bad-hash `--check` row), domain, and path regressions passed, `pin
tests: 32 passed`, `rampartd tests: 297 passed`, `mcp unit: 3 passed`,
`serve unit: 6 passed`, `meta unit: 6 passed`. 911.26 s real, max RSS
2.10 GiB (2250063872 bytes <= 4 GiB), exit 0, 0 lingering processes in
R; log `W/s20/check.log` (`70a1eaff`, 117 lines). Not in `make check`:
`make check-baseline` (`CARGO_NET_OFFLINE=true`, 0 network requests)
passes with `token outputs: 10 of 10`, exit 0, 2.74 s real, max RSS 52
MiB (54558720 bytes <= 4 GiB), log `W/s20/check-baseline.log`
(`219764c5`). Offline estimate summary (`docs/TOKEN-BASELINE.md`,
`ceil(bytes / 4)`, 32-line marker block, not a tokenizer count): 5
`.lang` files 3659 B (916 est), 5 Python files 19289 B (4825 est,
5.27x), 5 Rust files 25624 B (6408 est, 7.00x). The API route `make
tokens` fails closed when `ANTHROPIC_API_KEY` is unset (rc 2, 0
network requests) and is not run in S20 (Q-S20-2 (a), OI-38). The
7-mutant run (`W/s20/u5-mutants.log`) passes 6 of 7 KILLED (M1, M2,
M3, M4, M5a, M5b) and 1 of 7 LIVE by design (M6, OI-38); M4 is killed
by the gate log diff only (exit 0, both rows print, diff -1 +33 lines:
1 changed echo line + 32 leaked estimate block lines). Method note:
the `make check` killing checks of M1, M2, M4, and M6 ran the 3-line
tail of the `check:` recipe after `build/metatool --unit` (taken from
`make -n check`, with the Make echo) rather than a second full gate
run; M0 proved this tail is byte-equal to the tail of `W/s20/check.log`.

S21 gate counts (full serial `make check`, `RAMPART_TN`,
`RAMPART_PAY_TO`, `RAMPART_FACILITATOR_URL`, `RAMPART_X402_PAYMENT`,
and `ANTHROPIC_API_KEY` unset so pins SKIPPED and 0 network requests).
`check-clang` 14 of 14 targets with 0 warnings (adding
`test/mintool.c`). All 71 S20 result rows keep their S20 counts (0
regressions against `W/s20/check.log`: 61 `test/gate.sh` rows + 10
post-gate tool rows). New S21 rows in `make check` (2): 1 in
`test/gate.sh`, `r2 minimality: 53 of 54 (1 waived: OI-39)`
(`build/mintool --check docs/R2-MINIMALITY.md`), and 1 post-gate tool
row, `r2 minimality unit: 7 passed` (`build/mintool --unit`), giving
73 result lines total (62 `test/gate.sh` + 11 post-gate tool lines,
excluding Make recipe echo lines). `pins: SKIPPED (no RAMPART_TN)`,
`gate: 0 failures`, `review regressions: passed` (with the S21 U4
count, token-baseline, README/AGENTS, demo, milestone, and
`mintool --negative` checks), `domain regressions: passed`, `path
regressions: passed`, `pin tests: 32 passed`, `rampartd tests: 297
passed`, `mcp unit: 3 passed`, `serve unit: 6 passed`, `meta unit: 6
passed`, `r2 minimality unit: 7 passed`, `token report hashes: 15 of
15`, `token estimate: passed`. 677.33 s real, max RSS 2.60 GiB (2658
MiB, 2787426304 bytes <= 4 GiB), exit 0, 0 lingering processes in R;
log `W/s21/check.log` (`63d824c3`, 103 lines), time `W/s21/u5-time.log`
(`42a4492c`), summary `W/s21/u5-check.summary` (`9bbb1770`). Not in
`make check`: `make demo` (offline) passes in `W/s21/u4-verify.sh`
check 3 (text replay byte-equal to `test/traces/expect.txt` line 1
field 3, JSON replay byte-equal to `test/t2/demo.json` line 1, empty
stderr); `make check-baseline` (`CARGO_NET_OFFLINE=true`, 0 network
requests) is unchanged from S20 (`token outputs: 10 of 10`, 2.74 s
real, 52 MiB, `W/s20/check-baseline.log` `219764c5`); `make
check-testnet` (S19b withdrawn, Q-S19b-1 (a)) and `make tokens` (API
key unset, OI-38) are not run. The 8-mutant run (`W/s21/u5-mutants.log`
`e99e3a18`) passes 8 of 8 KILLED (M1 to M5 on `docs/R2-MINIMALITY.md`
copies via `build/mintool --check`, M6 via `build/mintool --negative
bad-own-step`, M7 on a symlinked shadow directory adding `SPEC.md` to
`llms.txt` via `build/metatool --check`, M8 on a symlinked shadow
directory changing `5.27` to `9.99` in `README.md` via `sh
test/review.sh`) with 3 of 3 controls OK (C0, C7, C8) and R digest
unchanged before and after (`c6b16409`).

S22 close verification (Q-S22-0 (a), Q-S22-1 (a)). S22 is a
records-only close: it changes `docs/PLAN.md`, `docs/STATUS.md`,
`docs/VALIDATION.md`, `README.md`, and `AGENTS.md` only, with 0 edits
to code, `Makefile`, `test/*`, `llms.txt`, `docs/MILESTONES.md`, and
the 122 frozen files (`W/s21/u2-design.md`). The S21 gate counts above
(73 result lines, `W/s21/check.log` `63d824c3`) and the S21 8-mutant
run (8 of 8 KILLED, `W/s21/u5-mutants.log` `e99e3a18`) carry to S22.
S22 runs no full `make check`, no mutants, and no builds. The offline
close verifier `W/s22/u3-verify.sh` passes on the final S22 tree with
0 network requests: `sh test/review.sh` gives
`review regressions: passed`; `build/metatool --check` gives
`meta server: 1 of 1`, `meta openapi: 9 of 9`, `meta llms: 1 of 1`,
and `meta funding: 1 of 1`; `build/mintool --check
docs/R2-MINIMALITY.md` gives `r2 minimality: 53 of 54 (1 waived:
OI-39)`; `build/tokcount --check docs/TOKEN-BASELINE.md` gives
`token report hashes: 15 of 15`; the 5 changed files are pure ASCII
with 0 em dashes and 0 en dashes; `git diff --name-only eb0166e` lists
the 5 changed files only, and 634 of 634 other tracked files keep
their `eb0166e` hashes (`W/s22/u2-kept.sha`, which includes the 122
frozen files); the `build/` tools that the checks use are newer than
their sources; and 0 processes are left in R.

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
| E1 | `oom-bound`: queues, caches, pending maps, peer tables and kad records stay under a `Params` cap | O1; kad records, pending maps, caches and peer tables DONE in S9 (`test/law/record.lang`; eval rows in `test/eval/record.lang` and S7 eval files); queues DONE in S10 (`test/law/net.lang`, Part 1; eval rows in `test/eval/net.lang`) |
| E2 | `dos-amplify`: honest work (serve units) is at most `a * attacker bytes + b` (law D1 has the exact form `frameHeadBytes * work <= frameHeadBytes * b + ampUnitCap * bytes`, section 6) | D1, DONE in S8 (`test/law/admit.lang`; eval rows in `test/eval/amp.lang`); codecs DONE in S10 (`test/law/net.lang`, Part 2; eval rows in `test/eval/net.lang`) |
| E3 | `reserved-slots`: committee peers keep `k` slots or permits under a flood | D2, DONE in S8 (`test/law/admit.lang`; eval rows in `test/eval/reserve.lang`) |
| E4 | `privesc-role`: no event at role `r` changes state above `r` | P1 |
| E5 | `arbitrage-cycle`: no attacker cycle gains score, permits, slots or retention priority | A1, DONE in S7 (`test/law/guard.lang`) |
| E6 | `gossip-lead`: a bound on the lead to a batch or a certificate | A2, DONE in S10 (`test/law/net.lang`, Part 3; eval rows in `test/eval/net.lang`) |
| E7 | `eclipse`: the attacker cannot fill all peer slots | E1, DONE in S7 (`test/law/guard.lang`) |
| E8 | `ban-evasion`: a fresh PeerId after a ban gets the budget of a new peer | E2 |
| E9 | `stale-record`: a stale or replayed record is a `reject` | E3, DONE in S9 (`test/law/record.lang`; eval rows in `test/eval/record.lang`) |
| E10 | `bounded-response`: an admitted request of an honest committee peer ends within `t` events | D3, DONE in S8 (`test/law/admit.lang`; eval rows in `test/eval/bound.lang`) |

## 13. Base draft (R2, Q-S0-15)

CONFIRMED in S6 (OI-10): each of the 40 spans is the declaration line to
its closing line at the pin, so no row changed. S9 adds the rows 41 to
43 with a pin bump (Q-S9-7 (a), Q-S9-8 (a)). S10 adds the rows 44 to
54 with a pin bump at the same pin (Q-S10-2 (a)), so the table has 54
rows.
Each row cites telcoin-network at `6167184c0`. S5 wrote the hash of
each span to `pins/spans.tsv`. "Minimal" is relative to the examples
of section 12.
S21 checks the four-part rule of Q-S0-3 (a) for each row of this table
in `docs/R2-MINIMALITY.md` with `build/mintool` (Q-S21-7 (a), OI-39,
OI-40). The table below does not change in S21.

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
| 41 | `ConsensusNetwork::record_freshness` | method | crates/network-libp2p/src/consensus.rs:3459-3484 | E9 | freshness check before the put: same value is Identical; a different value that does not supersede the cached record is Older; Q-S9-7 (a), Q-S9-9 (a) |
| 42 | `KadStore::retains` | method | crates/network-libp2p/src/kad.rs:460-462 | E1 | the store keeps a row only if an owner retains it; no retention means every key; Q-S9-8 (a) |
| 43 | `RecordRetention::retains` | method | crates/network-libp2p/src/retention.rs:198-208 | E1 | owner gate (required, tracked or connected key) and the `max_records` bound; Q-S9-8 (a) |
| 44 | `encode_message` | fn | crates/network-libp2p/src/codec.rs:113-155 | E2 | encode cap (codec.rs:135); Q-S10-3 (a) |
| 45 | `RequestHandler::process_gossip` (primary) | method | crates/consensus/primary/src/network/handler.rs:340-634 | E1, E6 | topic and checks before the signature; certificate tally (handler.rs:445-550); Q-S10-1 (a), Q-S10-4 (a) |
| 46 | `RequestHandler::record_epoch_vote` | method | crates/consensus/primary/src/network/handler.rs:322-333 | E1 | epoch votes cache, eviction at the cap |
| 47 | `MAX_CONSENSUS_CERTS` | const | crates/consensus/primary/src/network/mod.rs:132-132 | E1 | 20 |
| 48 | `MAX_EPOCH_VOTES` | const | crates/consensus/primary/src/network/mod.rs:142-142 | E1 | 1024 |
| 49 | `MAX_TALLIES_PER_SIGNER_PER_NUMBER` | const | crates/consensus/primary/src/network/mod.rs:149-149 | E1 | 2 |
| 50 | `REJECTED_BATCH_DIGESTS_CAPACITY` | const | crates/consensus/worker/src/network/handler.rs:57-58 | E1 | 1024 |
| 51 | `MAX_CONCURRENT_GOSSIP_PREFETCHES` | const | crates/consensus/worker/src/network/mod.rs:114-114 | E1 | 8 |
| 52 | `GOSSIP_READ_CHUNK` | const | crates/network-libp2p/src/gossip_config.rs:52-52 | E2, E6 | 8192; OI-27 |
| 53 | `try_admit_prefetch` | fn | crates/consensus/worker/src/network/handler.rs:123-134 | E1 | prefetch pool: shed at the cap before the dedup check |
| 54 | `RequestHandler::record_validation_failure` | method | crates/consensus/worker/src/network/handler.rs:204-209 | E1 | rejected batch cache insert on body faults only (`is_body_fault`), LRU at the cap |

Part note (S8, Q-S8-2 (a)). The part "admission" is the rows 20, 21
and 35. Row 21 has the model defs `HoldBudget`, `HoldUse`, `holdLeak`,
`holdLeaseFlag` and `holdDrop` (S8 U2) and the laws of
`test/law/admit.lang`.

Part note (S8 U3). The part "sync frame" is the rows 29 and 30. Row 29
gives the work to `decode_message`
(crates/network-libp2p/src/codec.rs:32-101), which has each length
check (row 28). The model defs are
`FrameHead`, `frameBodyCap`, `frameRawFlag`, `frameBodyFlag`,
`frameReadBytes` and `frameServeUnits` (S8 U3), with the laws of
`test/law/admit.lang`.

S8 U4 part note (rows 22 and 23). The part "service class" is the
class key of row 22: the type `ServiceClass`
(crates/network-libp2p/src/service_class.rs:15, 6 values, no row and
no pin). The class capacity is config (`ServeBudget`,
crates/config/src/network_budget.rs:140; the default 0 = no limit,
and then no per-peer cap). It is a carrier field and has no row
(ruling Q-S8-11 (a)). The release (`Drop`, serve_permits.rs:290-303)
has no row; the model has it as `classRelease`. Row 22 has no
committee reserve, so law D2 does not cover it (Q-S8-10 (a)). The
laws are in `test/law/admit.lang`.

S8 U5 part note (rows 24 to 26). The class type `SyncClass`
(crates/consensus/primary/src/network/mod.rs:545-552) has no row and
no pin (ruling Q-S8-12 (a)). These constants of the row 24 path have
no row and no pin, and the model has them as arguments (rulings
Q-S8-12 (a) and Q-S8-14 (a)): the opening pool 8 and 1 (mod.rs:98,
:109), the slot caps 2 and 1 (:153, :283), the read bounds 5 s and
1 s (:201, :210), the class budgets (:226, :251, :265, :275) and the
opening budget (:299, :305). The opening set is taken before the span
of row 24 (mod.rs:1009-1028, no row). The stall charge is the hold
charge of row 21 with the cut at the class bound and the count of
Mild reports (ruling Q-S8-13 (a)). The laws are in
`test/law/admit.lang`.

S8 U6 part note (law D1; rows 21, 22, 23, 29, 30). U6 adds no row
and no pin. The unit cap 3 of one request has no pin: it is the
count of the unit kinds of ruling Q-S8-4 (a) (ruling Q-S8-18 (a)).
The head of a request frame is 8 bytes (`frameHeadBytes`, row 29).
Row 35 (`budgetAcquire`) is in the U6 list of the S8 design, and it
is not a part of D1 (ruling Q-S8-18 (a)). The laws are in
`test/law/admit.lang`.

S8 U7 part note (law D2; rows 20 and 26). U7 adds no row, no pin
and no `Params` field (ruling Q-S8-19 (a)). Row 22 has no reserve
(ruling Q-S8-10 (a)). The run of public requests is a list of keys
of the family `BlsKeys` (ruling Q-S8-20 (b)). The eval rows of E3
`reserved-slots` are in `test/eval/reserve.lang`. The laws are in
`test/law/admit.lang`.

S8 U8 part note (law D3; rows 24, 26 and 27). U8 adds no row, no
pin and no `Params` field. `t` is the def `syncResponseBound p`
(ruling Q-S8-22 (a)); it reads `stepWindowOf p` (field 19) and
`batchDigestsOf p` (field 9, row 27). The steps of a path are a
list of the family `GapSteps` in `domain/domain.lang` (ruling
Q-S8-26 (a)). The eval rows of E10 `bounded-response` are in
`test/eval/bound.lang`. The laws are in `test/law/admit.lang`.

Coverage notes. E9 has the fewest rows (5); E4 and E6 have 6 each. The gossip heartbeat is an
inline literal at `gossip_config.rs:215`, and no mesh constant is inside
the three paths (OI-11). The ban duration and the excess-peer
reconnection timeout come from config, not from constants in the three
paths (OI-12, Q-S6-1). `Params` carries each as a tick-count field that
cites its config line: `ScoreConfig::banned_before_decay_secs`
(`crates/config/src/network.rs:964`) and
`PeerConfig::excess_peers_reconnection_timeout` (line 872). The longest
span is 295 lines (row 45, S10); in the first 43 rows it is 94
lines (row 24).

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
| S8 | Admission and permits: admission, source admission, serve permits, service class, sync admission; laws D1, D2, D3 | DONE |
| S9 | Records: kad, freshness, record exchange, retention; law E3, O1 (records) | DONE |
| S10 | Primary and worker network handlers and codecs; laws O1 (queues), D1 (codecs), A2 | DONE |
| S11a | Trace laws with no kernel change (Q-S11-1 (a)): a Mealy adapter for each carrier, `mealyInv` and `mealyInvAll` (Q-S11-2 (a), Q-S11-3 (a), UN-1 (a)); the trace laws of O1 (records) and E3 (Q-S9-5 (a)), of O1 (queues), D1 (codecs) and A2 (Q-S10-6 (a)) and of D1 (amp); the netStep lift of the S7 laws A1 and E1 with one law for each input (Q-S7-20, Q-S11-10 (b), Q-S11-11 (a)) and a share-scoped Mealy adapter for the E1 trace scope; the trace law of D3, which carries the premise `CommitteeBound p` and does not read it (Q-S8-5 (a), Q-S8-25 (a), UN-5 (a)); an initial law for each empty carrier; `discoveryLawTraceCap` and `scoreLawTraceFloor` dropped (OI-34); 229 defs, no `src/` change | DONE |
| S11b | Premise discharge (Q-S0-8 (a)): counterexample search over 32 premises and 10 base rules at edge values (0 counterexamples, control caught); 10 law-only kernel base rules R1 to R10 and the kernel `Flag` eliminator (Q-S11-5 (a), Q-S11-6 (a), Q-S11b-4 (a)); `src/lia.c` and `langc lia` discharging 24 premises (24 goldens in `test/lia/`) plus `flagElim` for `FlagElim` in an appended `-- S11` block of `domain/domain.lang` (64 defs: `flagElim`, H0 to H13, 7 shared residue statements, 18 moved proved statements, 24 `NAMEProof` defs; Q-S11-8 (a)); 5 law files rewired (374 defs, 895 proved binders dropped, 6 `AmpBound*` binders replaced with `NatMulSatMerge`, 24 copy/alias/moved statement defs removed); 12 residue premises stay as arguments (OI-35, Q-S11-7 (a), Q-S11b-2 (a)); OI-9 and OI-32 closed (Q-S11-9 (a)) | DONE |
| S12 | Refusal codes, `check --json`, `langc fmt` (Q-S12-1 to Q-S12-8 (a)): `src/front/codes.{h,c}` catalog matching all 22 `REFUSE_` codes in `src/` with concrete fix hints for all 10 section 7 codes; lexer/parser/checker hooks (`REFUSE_CLOCK` migration, `REFUSE_FLOAT`, `REFUSE_FORGE`, `REFUSE_BASE`, `REFUSE_FOREIGN`, `REFUSE_BOUND`, `REFUSE_LAW`, spans, mechanical fixes) and `src/pinmap.{h,c}` (`--pins FILE` for `REFUSE_PIN`, scoped domain references and duplicate-row rejection); `langc check --json` (RFC 8785 JCS via `src/{jsonin,jcs,jsonout,report}.{h,c}`, `schema_version: 1`, progress counts, S15 T2 `properties` section, 26 goldens + 4 fixes in `test/json/`); `langc fmt` (`src/front/fmt.{h,c}`, `--check`, `fronttool dump`/`fix`, 9 `.canon` goldens + witnesses in `test/fmt/`, 338 repo files idempotent and AST round-trip verified) | DONE |
| S13 | T1 lowering to one Wasm module (Q-S13-1 to Q-S13-6 (a)): host-form IR and Wasm backend (`src/ir.h`, `src/front/{core.h,eval.c,check.h,lower.c}`, `src/wasm.c`) with 23-carrier `LIST_BOUNDS`, depth-1/depth-2 linear-memory list I/O, paramorphic `family_elim`, host-form tail-applied `family_elim_app` (`pruneWalk`), bounded host-form `fold_nat` (`FOLD_NAT_HOST_MAX = 256`, `processPeerExchange`), `IR_STMT_CALL` + `IrProgram.helpers` with scalar-helper heap reclamation, and two-pass local-slot reuse; zero edits to `domain/domain.lang` (`6f470ac7`); one total zero-import no-trap module `domain/t1.lang` (47 entries across S7 to S10 + `"memory"`, 216,496 bytes, 1261 pages) with ABI frozen in `docs/T1-ABI.md`; `SECTION_IMPORT` rejection in `test/notraptool.c` (`test/notrap/bad/import.wat`); 5 IR fixtures and 60-row triple differential (`langc eval` == `node` == `wasmtime`, 0 mismatches, 0 traps, law C1) + 6 overflow checks via `test/run-wasm.mjs` and `test/ir/{t1-rows.txt,t1-overflow.txt,t1-eval.lang}` | DONE |
| S14 | `rampartd`: C99 Wasm interpreter, T1 ABI host, stateful trace replay, and `test/traces/` (Q-S0-18, Q-S0-21, Q-S14-0 to Q-S14-5 (a)): standalone C99 interpreter (`src/rampartd/wasm_interp.{h,c}`, 35-opcode subset of `src/wasmop.h`, `WASM_VSTACK_CAP = 65535`, `wasm_module_check_notrap` divisor-guard verifier), frozen 47-entry / 23-list host marshaler (`src/rampartd/abi.{h,c}`), stateful replay engine (`src/rampartd/replay.{h,c}` exposing `RampartReplayReport` for S15 T2 JSON), CLI (`src/rampartd/main.c`: `check`, `call`, `replay`), self-contained C unit tool (`test/rampartdtool.c`, 255 checks), 12-trace corpus (`test/traces/*.trace` + `expect.txt`, 342 steps covering all 47 T1 entries, section 8.5 demo, all 10 law mechanisms, and non-trapping status-1 overflow), and `test/gate.sh` 4-way parity (60 + 6 + 1898 rows, 4 + 8 notrap checks, 12 trace replays); zero edits to `domain/domain.lang` (`6f470ac7`), `domain/t1.lang` (`cbb22fe9`), `docs/T1-ABI.md` (`52fb9067`), `src/wasm.c` (`6842194e`), and `src/wasmop.h` (`afde4bae`) | DONE |
| S15 | T2 JSON report (Q-S0-17, Q-S15-0 to Q-S15-10 (a)): shared `src/schema.h` (`RAMPART_SCHEMA_VERSION 1`, included by `src/report.h` without changing `src/report.c` or S12 goldens); RFC 8785 JCS T2 report writer and `--properties` reader (`src/rampartd/t2report.{h,c}`) linked with `JSONLIB` (`src/front/base.c`, `src/jsonin.c`, `src/jcs.c`, `src/jsonout.c`); `rampartd replay [--json] [--verbose] [--limit N] [--properties FILE]` (`src/rampartd/main.c`: OK rc 0, FAIL rc 1 with one JCS line and empty stderr; ERROR/usage/IO/OOM/bad `--properties` rc 2 with empty stdout); 19 `resource_bound` tables with `ABI_CAP_*` caps, 7 `measures` fields (host counts as numbers, guest/trace words as decimal strings, signed `score_min_seen`), `findings: []` (OI-36), demo A1/E2 limits noted (OI-37); 42 new C unit tests in `test/rampartdtool.c` (297 passed); FAIL fixture `test/traces/demo-fail.trace` + row 13 in `test/traces/expect.txt`; 15 T2 goldens in `test/t2/` + `test/gate.sh` (`rampartd t2: 15 golden, 4 error`, C2 parity with `langc check --json`, stdin parity, section 8.5 demo values); zero edits to `domain/domain.lang` (`6f470ac7`), `domain/t1.lang` (`cbb22fe9`), `docs/T1-ABI.md` (`52fb9067`), `src/wasm.c` (`6842194e`), `src/wasmop.h` (`afde4bae`), `src/report.c`, and `src/rampartd/replay.{h,c}` | DONE |
| S16 | `langc mcp` and `SKILL.md`: MCP stdio server `langc mcp` (`src/mcp.{h,c}`: JSON-RPC 2.0, one JSON line for each message, protocol version `2025-11-25`, no session state) with 7 tools (`check`, `fmt`, `explain`, `list-base`, `show-law`, `show-span`, `drift`; `check` and `fmt` accept `path` or `source`); CLI verbs `explain`, `base`, `law`, and `span` (`src/main.c`) on `src/front/codes.c` (22 refusal codes) and the new `src/front/plantab.{h,c}` (54 base rows of section 13, 17 laws); `git` through `pipe` + `fork` + `execvp` with no shell for `langc pins gate` and `drift` (`src/pins.{h,c}`, no `popen`); `docs/MCP.md`; `test/mcptool.c` with 12 golden rows in `test/mcp/` and 3 unit tests; Agent Skill `skills/rampart-lang/SKILL.md` with 5 graded examples (`examples/skill/g1-policy.lang` to `g5-freshness.lang`, with `kit.txt`), 5 program quotes and 22 command rows checked by `test/skilltool.c`, and 3 negative fixtures in `test/skill/`; 12 new `test/gate.sh` rows (section 10, S16 gate counts); zero edits to `domain/domain.lang` (`6f470ac7`), `domain/t1.lang` (`cbb22fe9`), `docs/T1-ABI.md` (`52fb9067`), `src/wasm.c` (`6842194e`), `src/wasmop.h` (`afde4bae`), `src/rampartd/*`, `pins/spans.tsv` (`de9b2cee`), `AGENTS.md`, and `README.md` | DONE |
| S17 | `langc serve` and x402 with the C stub facilitator (Q-S17-0 to Q-S17-6 (a)): single-process C99 HTTP/1.1 server `langc [--kit] serve` (`src/serve.{h,c}`, `src/main.c`, `Makefile`: `GET /health`, `POST /mcp` with `McpConfig.allow_path = 0` and free discovery, 7 direct `POST /v1/tools/*` routes, 503 pre-charge on unconfigured `drift`, optional 7-column TSV `--count-log`); x402 v2 client and wire layer (`src/x402.{h,c}`, `src/b64.{h,c}`: libc and POSIX TCP sockets only, `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`, CAIP-2 `base` and `base-sepolia`, pre-flight then `/verify` then tool run then `/settle`); `docs/SERVE.md`; loopback C99 stub facilitator `test/x402stub.c` and test harness `test/servetool.c` (6 unit checks, 10 stub checks, 5 integration rows, 3 negative controls); 7 new `test/gate.sh` rows (section 10, S17 gate counts); zero edits to `domain/domain.lang` (`6f470ac7`), `domain/t1.lang` (`cbb22fe9`), `docs/T1-ABI.md` (`52fb9067`), `src/wasm.c` (`6842194e`), `src/wasmop.h` (`afde4bae`), `src/rampartd/*`, `pins/spans.tsv` (`de9b2cee`), `AGENTS.md`, `README.md`, and all S16 files (`src/mcp.{h,c}`, `docs/MCP.md`, `test/mcptool.c`, `test/mcp/*`, `skills/`, `examples/skill/*`, `test/skill/*`, `test/skilltool.c`, `src/pins.{h,c}`, `src/front/plantab.{h,c}`) | DONE |
| S18 | `server.json`, `openapi.yaml`, `llms.txt`, `funding.json`, `.github/FUNDING.yml` (Q-S18-0 to Q-S18-6 (a)): MCP Registry manifest `server.json` (schema `2025-12-11`, `repository` and `websiteUrl`, no `packages`, no `remotes`); `openapi.yaml` (OpenAPI 3.1.0 as JSON text, the 9 `langc serve` routes, the x402 v2 HTTP 402 replies with the exact price of each tier, no `x-*` keys, no hardcoded `payTo`); `llms.txt` (3 H2 sections, repository-relative links to finished files only); `funding.json` `v1.1.1` (entity `MavenRain`, `github-sponsors` channel only, zero crypto addresses) and `.github/FUNDING.yml` (`github: [MavenRain]`); offline C99 verifier `test/metatool.c` (`build/metatool`: 6 unit checks, 1 check run on all 5 files, 5 negative controls) wired into the `build`, `check-clang`, and `check` targets of `Makefile`; 6 new `test/gate.sh` rows (section 10, S18 gate counts); zero edits to `domain/domain.lang` (`6f470ac7`), `domain/t1.lang` (`cbb22fe9`), `docs/T1-ABI.md` (`52fb9067`), `src/wasm.c` (`6842194e`), `src/wasmop.h` (`afde4bae`), `src/rampartd/*`, `pins/spans.tsv` (`de9b2cee`), `AGENTS.md`, `README.md`, and all S16 and S17 files (`src/mcp.{h,c}`, `src/serve.{h,c}`, `src/x402.{h,c}`, `src/b64.{h,c}`, `src/pins.{h,c}`, `src/front/plantab.{h,c}`, `docs/MCP.md`, `docs/SERVE.md`, `skills/`) | DONE |
| S19 | The public test-network row (Q-S19-0 to Q-S19-6 (a)): `build/servetool --testnet` and `make check-testnet` (4 live checks on `POST /v1/tools/list-base`, `base-sepolia` only, spend cap `10000` atomic units, 20 input checks before the first request, pass/fail rows only); `build/servetool --testnet-selftest` and 4 new `--negative` kinds; 8 offline `serve testnet` rows in `test/gate.sh`; `docs/SERVE.md` section `The public test-network row`. Edits only in `test/servetool.c`, `Makefile`, `test/gate.sh`, `docs/SERVE.md`, and `docs/PLAN.md`; the 8 frozen files and all S16 and S17 C sources are byte-equal | DONE |
| S19b | The live run of the public test-network row (Q-S19-7 (a)): one `make check-testnet` run on `base-sepolia` with USER-signed input through the local TLS proxy; record the date, the rows and the counts in `docs/SERVE.md` (`The recorded run`) and in section 10. It can run at any time before S22. Withdrawn on 2026-12-08: no live run is done or planned (Q-S19b-1 (a)) | WITHDRAWN |
| S20 | Token comparison against Python and Rust (Q-S20-0 closed, Q-S20-1 to Q-S20-7 (a)): 5 stdlib-only Python baselines (`test/baseline/g1-policy.py` to `g5-freshness.py`) and 1 zero-dependency Rust crate (`test/baseline/rust/` with `Cargo.toml`, `Cargo.lock`, `src/bin/g1.rs` to `g5.rs`, plus `.gitignore` line `test/baseline/rust/target/`) matching `build/langc eval` byte-for-byte on all 11 `SKILL.md` eval rows across G1 to G5; offline C99 count and hash verifier `test/tokcount.c` (`build/tokcount` linked with `src/sha256.c`, 13th `check-clang` target); `docs/TOKEN-BASELINE.md` with offline `ceil(bytes / 4)` 32-line estimate block (5-file sums: `.lang` 3659 B / 916 est, Python 19289 B / 4825 est = 5.27x, Rust 25624 B / 6408 est = 7.00x; API route not run, OI-38); `Makefile` targets `check-baseline` (`token outputs: 10 of 10`, fail-closed, offline) and `tokens` (fail-closed without `ANTHROPIC_API_KEY`) plus 2 offline `make check` rows (`token report hashes: 15 of 15`, `token estimate: passed`); `test/review.sh` offline producer and bad-hash `--check` regressions; 71 result lines in `make check` and 6 of 7 mutants KILLED + 1 LIVE by design (M6, OI-38) (section 10, S20 gate counts). Zero edits to `test/gate.sh`, `src/*`, `examples/*`, `skills/*`, `domain/*`, `pins/*`, `README.md`, `AGENTS.md`, `docs/SERVE.md`, `docs/MCP.md`, `docs/T1-ABI.md`, `test/servetool.c`, `test/metatool.c`, and S18 metadata files | DONE |
| S21 | README and AGENTS final, the demo, candidate milestones, and the R2 minimality gate row (Q-S21-0 to Q-S21-11 (a)): offline C99 minimality checker `test/mintool.c` (`build/mintool`, 14th `check-clang` target with 0 warnings) and 54-row table `docs/R2-MINIMALITY.md` enforcing rules (i) to (iv) of Q-S0-3 (a) (53 of 54 pass, row 31 `gossipsub_config` waived under OI-39, rows 38/43/54 supplemented under OI-40); 2 new offline `make check` rows (`r2 minimality: 53 of 54 (1 waived: OI-39)` in `test/gate.sh` and `r2 minimality unit: 7 passed` in `Makefile`); offline `Makefile` target `demo`, `docs/DEMO.md` (with OI-36 and OI-37 disclosures), `docs/MILESTONES.md` (5 candidate milestones M1 to M5), final `README.md` and `AGENTS.md`, `llms.txt` (13 links, adding `AGENTS.md`), `test/metatool.c` (`LLMS_DRAFTS` and `unit_llms` updates), and `test/review.sh` S21 U4 count/demo/negative regressions; final `docs/STATUS.md`, `docs/VALIDATION.md`, and `docs/PLAN.md` updates; 73 result lines in `make check` (62 `test/gate.sh` + 11 post-gate, 677.33 s real, max RSS 2658 MiB) and 8 of 8 mutants KILLED with 3 of 3 controls OK (section 10, S21 gate counts). Zero edits to the 122 frozen files (`W/s21/u2-design.md`) | DONE |
| S22 | Close, records only (Q-S22-0 to Q-S22-6 (a)): the `docs/PLAN.md` lead, 7 rulings in section 1.1, the S22 close verification in section 10, and this row; `docs/STATUS.md` and `docs/VALIDATION.md` at S0 to S22; the `README.md` and `AGENTS.md` status `S22 DONE (close)`. The S21 `make check` (73 result lines) and the 8 of 8 KILLED mutant results carry; the offline close verifier passes (section 10, S22 close verification). Zero edits to code, `Makefile`, `test/*`, `llms.txt`, `docs/MILESTONES.md`, and the 122 frozen files (`W/s21/u2-design.md`); OI-36 to OI-40 stay open (section 15) | DONE |

## 15. Open items

- OI-1 The field names of the x402 402 body and of the facilitator routes.
  Check them against the x402 text in S17. Do not guess.
  CLOSED (S17, Q-S17-1 (a)): pinned to x402 v2 (`x402Version: 2`,
  `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`,
  `/verify`, `/settle`, CAIP-2 network IDs); see `docs/SERVE.md`.
- OI-2 The `server.json` schema of the MCP Registry. Check it in S18.
  CLOSED (S18, Q-S18-1 (a)): pinned to the `2025-12-11` MCP Registry
  schema (`server.schema.json`); `server.json` has `repository` and
  `websiteUrl`, no `packages`, and no `remotes`.
- OI-3 The `funding.json` schema. Check it in S18.
  CLOSED (S18, Q-S18-3 (a)): pinned to the `v1.1.1` `funding.json`
  schema; `funding.json` has the `github-sponsors` channel only.
- OI-4 CLOSED (S3). The kit row "a trap is equal to a trap" is gone. By
  Q-S0-22 (a), a `trap` line on either side of the differential is a
  failure.
- OI-5 The facilitator URL and the payTo address are USER inputs. No
  default address in the repo.
  S17: `langc serve` requires `--pay-to` / `RAMPART_PAY_TO` and
  `--facilitator` / `RAMPART_FACILITATOR_URL` at startup.
  S18: the S18 metadata files have zero hardcoded `payTo` values and
  zero wallet addresses; `openapi.yaml` names only the 2 USDC
  contract addresses of Q-S17-1 (a).
  S19: `make check-testnet` gets its 3 inputs (`RAMPART_PAY_TO`,
  `RAMPART_FACILITATOR_URL`, `RAMPART_X402_PAYMENT`) from the
  environment at run time; the repo has no default.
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
  CLOSED (S11b, Q-S11-9 (a)): S7 read a total order from
  `crates/network-libp2p/src/peers/policy.rs:95-117` into `family TrustBasis`
  (`basisBootstrap`, `basisOperator`, `basisValidator`) with `policyGrant`
  (`domain/domain.lang:554-559`, whose comment names OI-9). Law P1 uses
  `retentionProtectedOf` (`test/law/retain.lang`).
- OI-10 CLOSED (S6). Each of the 40 spans of section 13 is CONFIRMED at
  the pin, so `pins/spans.tsv` does not change. Rule (iv) of Q-S0-3 is
  checked in S21.
  S21 close note (Q-S21-6 (a), Q-S21-7 (a)): `build/mintool` checks rule
  (iv), the own-step rule, for each of the 54 rows of
  `docs/R2-MINIMALITY.md` in `test/gate.sh`. 53 rows pass the rules (i)
  to (iv); row 31 has a recorded waiver (OI-39). `pins/spans.tsv` does
  not change. S21 also delivers the final `README.md` and `AGENTS.md`,
  `docs/STATUS.md`, `docs/VALIDATION.md`, `docs/DEMO.md` and
  `docs/MILESTONES.md`.
- OI-11 The gossip lead of law A2 depends on the gossipsub mesh
  parameters in the span. If they are not inside the three paths, A2 is a
  question for S10.
  CLOSED (S10, Q-S10-4 (a)): the mesh parameters are outside the three
  paths; law A2 takes a delivery premise `g` and bounds the lead by
  `g` plus `stepWindowOf p * gossipCheckSteps` (see OI-28).
- OI-12 CLOSED (S6, Q-S6-1 (a)). Ban durations and the excess-peer
  reconnection timeout come from config. `Params` has one `Nat` tick-count
  field for each, and each field cites its config line.
- OI-13 The window `w` and the response bound `t` of law D3 (section 1.3).
  S8 reads them from the cited capacities (reserved slots, queue capacities,
  permits) and puts them in `Params`. If the span gives no bound, it is a
  question for S8.
  S8 (Q-S8-6 (a)): `w` is a `Params` field with the premise `w > 0`.
  `t` is a def over `w` and the cited capacities. The S8 build writes
  the def.
  CLOSED (S8, Q-S8-22 (a)): `t` is the def `syncResponseBound p` in
  `domain/domain.lang`: `w` times `syncPathSteps p` (3 fixed steps
  plus `batchDigestsOf p`), saturating. Law D3 proves the bound for
  this `t`.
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
  CLOSED (S9, Q-S9-1 (a)): S9 owns the rows 11, 14 and 15. The S7 defs
  are the carriers. Part 4 of `test/law/record.lang` has an O1 cap law
  for each def for one step.
- OI-25 The rows 24 to 26 (`crates/consensus/primary/src/network/mod.rs`)
  belong to S8 or S10. S8 decides.
  CLOSED (S8, Q-S8-1 (a)): S8 owns the rows 24 to 26.
- OI-26 The S8 parts "admission" and "service class" and the S9 part
  "retention" have no section 13 row, but design sec 1 lists `admission/`
  and `retention.rs`. S8 and S9 add the rows (a pin bump) or give the
  reason that they do not.
  S8 (Q-S8-2 (a)): no new row. "admission" is the rows 20, 21 and 35.
  "service class" is the class key of row 22. The S9 part "retention"
  stays open.
  CLOSED (S9, Q-S9-2 (a), Q-S9-8 (a)): "retention" is the retention
  gate that row 36 calls. The O1 (records) cap reads text outside row
  36, so Q-S9-8 (a) adds the rows 42 (`KadStore::retains`) and 43
  (`RecordRetention::retains` and `max_records`), with a pin bump.
- OI-27 Row 32 is the sum of two constants: `GOSSIP_FRAME_BOUND` (16387)
  and `GOSSIP_READ_CHUNK` (8192). S10 decides if `GOSSIP_READ_CHUNK` gets
  its own row.
  CLOSED (S10, Q-S10-2 (a)): `GOSSIP_READ_CHUNK` has its own row 52
  (gossip_config.rs:52, 8192), with a pin bump at the same pin. Row 32
  stays the sum.
- OI-28 The gossip heartbeat of law A2 is an inline literal, and the span
  has no mesh constant (OI-11). S10.
  CLOSED (S10, Q-S10-4 (a)): law A2 does not model the heartbeat. It
  takes a delivery premise `g` (`GossipDeliveryWithin`,
  `GossipPathWithin`) and bounds the lead by `g` plus the handler
  steps (`gossipLawLead`, `gossipLawPathLead`). The heartbeat literal
  needs no row.
- OI-29 Design sec 4 gives one example program for each class, but E3
  serves both D2 and D3. S8 decides.
  CLOSED (S8, Q-S8-8 (a)): E3 serves law D2 only. S8 adds a new example
  program for law D3.
- OI-30 The S7 laws use rows of the S8 and S10 themes (16, 17, 19, 20,
  21, 34, 35). S7 states which slice owns each of these rows.
  S8 (Q-S8-3 (a)): S8 owns the rows 20, 21 and 35 and uses the S7 defs
  with no change. The rows 16, 17, 19 and 34 stay open for S10.
  CLOSED (S10, Q-S10-8 (a)): S10 owns the rows 16, 17, 19 and 34. The
  S7 defs and laws of the rows 16, 17 and 19 in `test/law/guard.lang`
  stay with no change. Row 34 (`verify_gossip`) has the A2 laws of
  Part 3 of `test/law/net.lang`.
- OI-31 For S8: `HoldBudget` (row 21) works in nanoseconds. Its `leak` fn
  (`crates/network-libp2p/src/sync/admission.rs:257-259`) divides whole
  nanoseconds. The law of row 21 needs a premise on `ticksPerSecond` that
  makes each of its durations a whole count of ticks.
  CLOSED (S8, Q-S8-7 (a)): the law of row 21 has the premise that each
  budget duration is a whole count of ticks at `ticksPerSecond`.
- OI-32 For S7: no section 13 span names `Multiaddr`. Its cite is
  `crates/network-libp2p/src/peers/all_peers.rs:250`, the first use after
  the import in the file of row 7. S7 confirms that E1 and E2 need
  `Multiaddr`, or removes it (R2).
  CLOSED (S11b, Q-S11-9 (a)) for E1 only: E1 needs `Multiaddr`
  (`family Multiaddr` at `domain/domain.lang:372-374`, `Addrs.adAddrOf` at
  `domain/domain.lang:1248`, used by the discovery laws `discoveryPutLen`,
  `exchangeFillStepLen` and `exchangeFillLen` in `test/law/guard.lang`).
  E2 does not use it, so it stays for E1 only (R2 satisfied).
- OI-33 For S9: `futureSkewSecs` (row 39, a `TimestampSec` skew) stays in
  seconds. `paramsAt` does not scale it by `ticksPerSecond`. The S9
  freshness law states the link between this skew and a tick count.
  CLOSED (S9, Q-S9-3 (a)): the skew stays in seconds. The local clock
  in seconds is `recordObserved p t`, as
  `natDiv tick (ticksPerSecondOf p)`, with the premise
  `TicksPositive p`. `recordLawObservedDiv` and
  `recordLawAcceptStaleDiv` state the link.
- OI-34 For S11b and later: S11a has no trace law over `netMealy` and
  no law with one `elim` over the 13 `NetInput` constructors (Q-S11-10
  (b)), because the checker ran out of memory on that form.
  `discoveryLawTraceCap` and `scoreLawTraceFloor` are dropped; the E1
  trace scope is the share-scoped adapter `shareNetMealy`. The
  Disconnected counter has no trace law, because `inPenalty` and
  `inCommittee` set `apDisconnectedUp` with no prune (UN-4 (a)).
  `tempBanMealy` has one step, `tempBanInsert`; `tempBanExpire` and
  `tempBanForgive` are not in the adapter (UN-6 (a)).
- OI-35 Residue premises after S11b (Q-S11-7 (a), Q-S11b-2 (a)): 12
  non-LIA premises remain as law arguments in `test/law/` (in addition to
  domain PARAM premises). WIDE (1): `WideLeEqRight` (`test/law/admit.lang`).
  DIV (2): `HoldLeakMono` (`test/law/admit.lang`), `FrameBodyCapMono`
  (`domain/domain.lang`). NLA (6): `NatMulSatComm`, `NatMulSatMonoRight`,
  `NatMulSatSplit`, `NatMulSatMerge`, `NatMulSatStep` (`domain/domain.lang`),
  `WideMulMonoLeft` (`test/law/admit.lang`). STRUCT (3): `FoldNatLe`
  (`test/law/guard.lang`), `FoldFillLe` (`domain/domain.lang`),
  `PruneKeptPicked` (`test/law/guard.lang`). `AmpBoundStepProof` and
  `AmpBoundJoinProof` take `NatMulSatMerge` as their sole residue argument.
- OI-36 For S15 and later (Q-S15-8 (a), section 2, Q-S0-1 (a)): the T2
  JSON schema includes `"findings":[]`, which is always empty in S15
  because no T1 entry in `domain/t1.lang` models a Rust panic-site
  `Outcome` branch. Any later slice that adds a panic-site `Outcome`
  branch populates `findings` when a trace reaches it.
- OI-37 For S15 and later (Q-S15-9 (a), section 8.5): in the S15 demo
  T2 report (`test/t2/demo.json`), law A1 ("a score cycle gives no gain")
  and law E2 ("the returning peer gets only the budget of a new peer")
  are evidenced by existing measures (`score_min_seen` `"-100"`,
  `ban_evasion_blocks` `1`, `banned_total` `"2"`) together with the
  passed trace assertions (`trace.asserts_passed`: 62). Dedicated
  measure fields for score gain and new-peer budget are not added in S15.
- OI-38 For S20 and later (Q-S20-2 (a), section 10, `docs/TOKEN-BASELINE.md`):
  the live API route `make tokens` (`GET /v1/models` and 16 `POST
  /v1/messages/count_tokens` requests) is not run in S20 because no
  Anthropic API Console key is available. `docs/TOKEN-BASELINE.md` holds
  the offline `ceil(bytes / 4)` estimate block (32 lines; Python 5.27x,
  Rust 7.00x), and S20 mutant M6 (mutating the `make tokens` API path) is
  LIVE by design. An operator with an API Console key can run `make
  tokens` outside the sandbox and replace the marker block (and remove
  the 2 estimate-compare lines in `Makefile` per `docs/TOKEN-BASELINE.md`).
- OI-39 For S21 and later (Q-S21-9 (a), sections 4 and 13,
  `docs/R2-MINIMALITY.md`): row 31 (`gossipsub_config`,
  `crates/network-libp2p/src/gossip_config.rs:212-238`) has no witness
  and no own step, and it stays pinned with a recorded waiver.
  `build/mintool --check` prints `r2 minimality: 53 of 54 (1 waived:
  OI-39)` and fails when a row other than row 31 has a waiver. The
  waiver keeps `pins/spans.tsv`, `src/*`, `domain/*`, `test/mcp/*`,
  `docs/MCP.md` and `skills/rampart-lang/SKILL.md` frozen in S21. A
  change of row 31 (a witness and an own step, or the removal of the
  row) needs a USER ruling (Q-S21-6 (a)).
- OI-40 For S21 and later (Q-S21-10 (a), Q-S21-11 (a),
  `docs/R2-MINIMALITY.md`): the `SYM_MAP` table of `src/pinmap.c` does
  not give each model symbol of the rows 38, 43 and 54. `src/pinmap.h`,
  `src/pinmap.c` and `test/t2/*` stay frozen (Q-S21-8 (a)).
  `test/mintool.c` links `src/pinmap.c` and adds a checked supplement
  table for these 3 rows only: row 38 (`RecordStamp`, `recordStampOf`,
  `rsSignedOf`, `rsEffectiveOf`, `stamp*`), row 43 (`RecordRetention`,
  `retainAll`, `retainOwners`, `retainKeysOf`, `retainCapOf`,
  `recordKeysHas`; the `PeerPolicy` field `retentionProtectedOf` of row
  5 is not in row 43), and row 54 (`isBodyFault`,
  `rejectedRecordFailure`). The tool fails closed at startup when a
  supplemented symbol is absent from `domain/domain.lang`. Open: the
  correction of `SYM_MAP` in `src/pinmap.c`.
