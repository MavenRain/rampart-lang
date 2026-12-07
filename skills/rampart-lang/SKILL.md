---
name: rampart-lang
description: Write, check, format and repair rampart-lang programs that prove OOM, DoS, privilege escalation, arbitrage, eclipse, ban evasion and stale-record properties of telcoin-network p2p modules at a pinned commit using langc and langc mcp.
---

# rampart-lang

## Routing rule

Use rampart-lang when you state or prove an attack property of the
telcoin-network p2p layer (`network-libp2p`, primary and worker
`src/network`) at the pinned commit (`pins/spans.tsv`). Each base name
cites a Rust file and a line range, and the checker refuses any program
that can have a runtime error.

| Use rampart-lang when | Use something else when |
|---|---|
| You state an attack property of the telcoin-network p2p layer at a pinned SHA. | The property is about consensus safety of the Bullshark DAG outside the network modules. |
| The property is a resource bound: memory, work per attacker byte, reserved slots or permits. | The bug is in the EVM or in execution. |
| The property is about roles: no low-role peer changes high-role state. | The network is another libp2p network. The base is specific to telcoin-network. |
| The property is a no-gain rule: no attacker cycle gains score, permits or slots. | You need crypto soundness. Signatures (`S1`) and hashes (`H1`) are assumed here. |
| You must know when an upstream change makes a proof stale (span hashes). | You need a working Rust exploit PoC. |

Start with examples `G1` to `G5` below, and see `README.md`, `SPEC.md`
and `docs/MCP.md` for full details.

## Guest mode and kit mode

`build/langc` has two check modes:

- Guest mode (`build/langc check PROG`, or `build/langc mcp` without
  `--kit`): admits the pinned domain carriers and definitions of
  `domain/domain.lang` (`PeerId`, `peerIdEq`, `PeerPolicy`,
  `TrustBasis`, `Penalty`, `PenaltyHistory`, `Score`, `ScoreParams`,
  `Signed`, `Sum Unit Unit`, `Unit`, `Path`, `Option`, `FreeMon`,
  `Stream`, `Mealy`, `St`). It refuses `Nat`, `Flag`, numeric literals
  (`REFUSE_KIT` in `langc explain`; `check --json` emits
  `refusal_code: "REFUSE_BASE"`), and raw opaque-carrier constructors or
  projections (`REFUSE_FOREIGN`).
- Kit mode (`build/langc --kit check PROG`, or `build/langc --kit mcp`):
  admits `Nat`, `Flag`, numeric literals, opaque-carrier constructors
  (`peerIdOf`, `blsKeyOf`), and law-only kernel rules for concrete
  witnesses and corpus proofs. In `examples/skill/`, files that need
  `--kit` are listed in `examples/skill/kit.txt`.

## The loop

Run all commands from the repository root after `make build`.

1. Inspect base spans, laws and pinned hashes with `build/langc base`,
   `build/langc law ID` and `build/langc span NAME` (or MCP `list-base`,
   `show-law` and `show-span`).
2. Write `PROG.lang` using only admitted domain carriers and total
   combinators. Do not use wall clocks, floating-point values, `List`,
   new `family` or `cofamily` declarations, `axiom`, or `sorry`.
3. Check the program with
   `build/langc [--kit] check --json [--pins pins/spans.tsv] PROG.lang`
   (or MCP `check`). When `--pins` is given, every cited span must have
   status `SAME`.
4. When a program is refused (exit 1), run `build/langc explain CODE`
   (or MCP `explain`) on the `code` field of the diagnostic and apply
   the hint.
5. Format the program with `build/langc fmt PROG.lang --check` (or MCP
   `fmt`).
6. Evaluate concrete witness entries with
   `build/langc [--kit] eval PROG.lang NAME`. To verify a T1 Wasm trace
   against the proved properties, save the `check --json` line to a file
   and pass it to
   `build/rampartd replay --json --properties FILE MODULE.wasm TRACE`.

An agent can drive steps 1 to 5 over stdio JSON-RPC 2.0 (MCP
`2025-11-25`) by running `build/langc mcp` (guest mode) or
`build/langc --kit mcp` (kit mode). The server exposes 7 tools (`check`,
`fmt`, `explain`, `list-base`, `show-law`, `show-span`, `drift`) and
uses no network and no shell (`docs/MCP.md`).

## Verbs

```text
usage: langc [--kit] check [--json] [--pins FILE] PROG
       langc [--kit] eval PROG NAME [ARGS...]
       langc [--kit] ir PROG
       langc [--kit] abi PROG
       langc [--kit] build PROG -o OUT [--runtime]
       langc [--kit] fmt PROG [--check]
       langc [--kit] mcp
       langc explain CODE
       langc base
       langc law ID
       langc span NAME
       langc pins hash|verify|bump|gate ... (langc pins for its usage)
       langc lia FILE NAME
```

The 7 tools of `langc [--kit] mcp` (`docs/MCP.md`):

| MCP tool | Arguments | Equivalent CLI verb |
|---|---|---|
| `check` | `path` or `source`; optional `name`, `pins` | `langc check --json [--pins PINS] PATH` |
| `fmt` | `path` or `source`; optional `name`, `check` (boolean) | `langc fmt [--check] PATH` |
| `explain` | `code` | `langc explain CODE` |
| `list-base` | none | `langc base` |
| `show-law` | `law` | `langc law ID` |
| `show-span` | `span` | `langc span NAME` |
| `drift` | optional `sha` (4 to 40 lower-case hex chars) | `langc pins` against `RAMPART_TN` |

## Refusal quick reference

These 10 codes cover the section-7 refusals of `src/front/codes.c`. Run
`build/langc explain CODE` for the full text of all 22 refusal codes.

| Code | Cause | Repair |
|---|---|---|
| `REFUSE_PARTIAL` | Partial op, bare `Option` value, or `0` as `NonZero Nat`. | Use total ops (`natSub`, `natAddSat`, `natDiv`/`natMod` with `nonZero`) and unwrap `Option` with `option` or `bind`. |
| `REFUSE_DATA` | Program declares `family`, `cofamily` or `law` def. | Remove the declaration and use carriers from `domain/domain.lang`. |
| `REFUSE_BASE` | Unpinned base name (or kit item in guest mode). | Use an admitted domain name (`langc base`) or pass `--kit`. |
| `REFUSE_FOREIGN` | Non-equality op on an opaque carrier. | Use only domain equality (`peerIdEq`, `ipAddrEq`, `multiaddrEq`, `blsKeyEq`, `digestSame`) and admitted ops. |
| `REFUSE_PIN` | Cited span is `CHANGED` or absent in `--pins`. | Run `langc pins verify --tn DIR` and `langc pins bump NEWSHA --tn DIR`. |
| `REFUSE_CLOCK` | Wall clock word (`Instant`, `SystemTime`). | Measure progress in `Nat` tick counts and convert via `Params.ticksPerSecondOf`. |
| `REFUSE_FLOAT` | Floating-point type or literal. | Use fixed-point `Nat`, `Signed` or `Wide` with an explicit scale such as `ScoreParams.scoreScaleOf`. |
| `REFUSE_BOUND` | Undischarged arithmetic bound obligation. | Discharge with `langc lia FILE NAME`, kernel base rules, or an explicit `Path Flag` proof term. |
| `REFUSE_LAW` | Unproved `DISCHARGED` law, or law-only name in a non-law def. | Give a complete proof term (`refl`, `trans`, `sym`, `cong`, `elim`, `langc lia`) and keep law-only names inside law defs. |
| `REFUSE_FORGE` | Adversary event forges a signature or breaks a hash. | Keep `S1` and `H1` as assumptions over opaque `BlsPublicKey` and `Digest`. |

## Examples

The 5 graded examples run from guest mode (`G1`, `G2`) to `--kit` mode
(`G3`, `G4`, `G5`). Run every command from the repository root. Each
`text` block holds the exact combined stdout and stderr of the command,
verified by `build/skilltool` (`test/skilltool.c`).

### G1

Guest mode example (no `--kit`). It uses opaque `PeerId` equality
(`peerIdEq`) and proves two `P1` role-policy laws: validators are exempt
from mild penalties (`p1ValidatorExempt`), while bootstrap peers are
penalized (`p1BootstrapPenalized`). It cites `PeerPolicy::grant`,
`PeerPolicy::applies` and `AllPeers::process_penalty`.

File: examples/skill/g1-policy.lang

```lang
-- G1: guest mode, opaque PeerId equality, and role penalty exemption (P1).
-- Cites PeerPolicy::grant (row 5), PeerPolicy::applies (row 6), and
-- AllPeers::process_penalty (row 7).
def samePeer : PeerId -> PeerId -> Sum Unit Unit := peerIdEq

def validatorPolicy : PeerPolicy := policyOfBasis basisValidator

def bootstrapPolicy : PeerPolicy := policyOfBasis basisBootstrap

def p1ValidatorExempt : Path (Sum Unit Unit) (policyApplies validatorPolicy penMild) (inr unit) :=
  refl

def p1BootstrapPenalized : Path (Sum Unit Unit) (policyApplies bootstrapPolicy penMild) (inl unit) :=
  refl

def validatorApplies : Sum Unit Unit := policyApplies validatorPolicy penMild

def bootstrapApplies : Sum Unit Unit := policyApplies bootstrapPolicy penMild
```

`build/langc check examples/skill/g1-policy.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc check --json --pins pins/spans.tsv examples/skill/g1-policy.lang` gives:

```text
{"diagnostics":[],"progress":{"laws_discharged":2,"laws_total":2,"parsed":7,"typed":7},"properties":{"cited_spans":[{"name":"PeerPolicy::grant","span":"crates/network-libp2p/src/peers/policy.rs:95-117","status":"SAME"},{"name":"PeerPolicy::applies","span":"crates/network-libp2p/src/peers/policy.rs:140-143","status":"SAME"},{"name":"AllPeers::process_penalty","span":"crates/network-libp2p/src/peers/all_peers.rs:311-354","status":"SAME"}],"law_counts":{"assumed":2,"at_target":2,"discharged":2,"external":3},"properties":[{"class":"P1","name":"p1ValidatorExempt","resource_bound":null,"trace":null,"verdict":"PROVED"},{"class":"P1","name":"p1BootstrapPenalized","resource_bound":null,"trace":null,"verdict":"PROVED"}],"schema_version":1},"schema_version":1}
```

The exit code is 0.

`build/langc eval examples/skill/g1-policy.lang validatorApplies` gives:

```text
inr unit
```

The exit code is 0.

`build/langc eval examples/skill/g1-policy.lang bootstrapApplies` gives:

```text
inl unit
```

The exit code is 0.

### G2

Guest mode example (no `--kit`). It proves three universal `A1` score
and penalty-history laws (`a1ProtocolNoForgive`,
`a1MergeProtocolSticky`, `a1ResetScoreMax`) citing `Score` and
`PenaltyHistory::permits_forgiveness`, and evaluates two concrete
forgiveness witnesses (`loadForgiven`, `protocolForgiven`). It also
shows the refusal and `explain` loop on `test/json/REFUSE_CLOCK.lang`.

File: examples/skill/g2-lockout.lang

```lang
-- G2: guest mode, universal score and penalty-history laws (A1).
-- Cites Score (row 1) and PenaltyHistory::permits_forgiveness (row 4).
def a1ProtocolNoForgive : (h : PenaltyHistory) -> Path (Sum Unit Unit) (permitsForgiveness (historyRecord h penMild)) (inr unit) :=
  fun (h : PenaltyHistory) => refl

def a1MergeProtocolSticky : (h : PenaltyHistory) -> Path PenaltyHistory (historyMerge histProtocol h) histProtocol :=
  fun (h : PenaltyHistory) => refl

def a1ResetScoreMax : (c : ScoreParams) -> (s : Score) -> Path Signed (telcoinScoreOf (scoreResetToMax c (lastUpdatedOf s))) (maxScoreOf c) :=
  fun (c : ScoreParams) (s : Score) => refl

def loadForgiven : Sum Unit Unit :=
  permitsForgiveness (historyRecord histLoadOnly (penLoad loadTimeout))

def protocolForgiven : Sum Unit Unit := permitsForgiveness (historyRecord histLoadOnly penMild)
```

`build/langc check examples/skill/g2-lockout.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc eval examples/skill/g2-lockout.lang loadForgiven` gives:

```text
inl unit
```

The exit code is 0.

`build/langc eval examples/skill/g2-lockout.lang protocolForgiven` gives:

```text
inr unit
```

The exit code is 0.

`build/langc check --json test/json/REFUSE_CLOCK.lang` gives:

```text
{"diagnostics":[{"code":"REFUSE_CLOCK","def":"bad","fix":null,"hint":"Do not use a wall clock: measure progress as a Nat tick count (Tick events) and convert seconds using Params.ticksPerSecondOf.","message":"bad: Instant is a wall-clock word; count Tick events instead and convert seconds using Params.ticksPerSecondOf","refusal_code":"REFUSE_CLOCK","span":{"col":1,"end_col":28,"end_line":1,"file":"test/json/REFUSE_CLOCK.lang","line":1}}],"progress":{"laws_discharged":0,"laws_total":0,"parsed":1,"typed":0},"properties":{"cited_spans":[],"law_counts":{"assumed":2,"at_target":2,"discharged":0,"external":3},"properties":[],"schema_version":1},"schema_version":1}
```

The exit code is 1.

`build/langc explain REFUSE_CLOCK` gives:

```text
REFUSE_CLOCK: a wall clock word; progress is measured in Tick events (PLAN section 5) (Refusals) | hint: Do not use a wall clock: measure progress as a Nat tick count (Tick events) and convert seconds using Params.ticksPerSecondOf.
```

The exit code is 0.

### G3

Kit mode example (listed in `examples/skill/kit.txt`; needs `--kit` for
`Nat`, `Flag` and numeric literals). It proves the wire cap `d1WireCap60`
(`D1`) and oversized frame rejection `o1OversizedRejected` (`O1`), cites
`read_frame`, and evaluates `wireCap60`, `oversizedAllowed` and
`syncLimit`.

File: examples/skill/g3-frame.lang

```lang
-- G3: kit mode (--kit for concrete Nat literals), sync frame caps (D1, O1).
-- Cites read_frame (row 29).
def d1WireCap60 : Path Nat (frameWireCap 60) 110 := refl

def o1OversizedRejected : Path Flag (frameRawFlag 60 (frameHeadOf 61 0)) flagNo := refl

def wireCap60 : Nat := frameWireCap 60

def oversizedAllowed : Flag := frameRawFlag 60 (frameHeadOf 61 0)

def syncLimit : Option Nat := map (fun (p : Params) => syncFrameOf p) (paramsAt 1 1800 600 4 1 1)
```

`build/langc --kit check examples/skill/g3-frame.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc --kit eval examples/skill/g3-frame.lang wireCap60` gives:

```text
110
```

The exit code is 0.

`build/langc --kit eval examples/skill/g3-frame.lang oversizedAllowed` gives:

```text
0
```

The exit code is 0.

`build/langc --kit eval examples/skill/g3-frame.lang syncLimit` gives:

```text
4194304
```

The exit code is 0.

`build/langc span read_frame` gives:

```text
read_frame	fn	crates/network-libp2p/src/sync/frame.rs:223-234	6167184c00736b04c087a34e2b103cb15caa43e7	33b452b7642b90e76434c3ea3a4e57ec07784ec0ebabf2187b94e64850755045	E2	frame size bound
```

The exit code is 0.

### G4

Kit mode example (listed in `examples/skill/kit.txt`; needs `--kit` for
`blsKeyOf` and `Nat` literals). It models a public Sybil flood on
`ReservedPool`, proves `d2PublicDrained` and `d2CommitteeKept` (`D2`),
cites `ReservedPool::try_acquire`, and queries `langc law D2`.

File: examples/skill/g4-reserve.lang

```lang
-- G4: kit mode (--kit for blsKeyOf and Nat literals), committee reserved
-- sync permits under a public Sybil flood (D2).
-- Cites ReservedPool::try_acquire (row 20).
def floodPool : ReservedPool :=
  poolStateOf (poolTryAcquire (blsKeyOf 2) tierPublic (poolStateOf (poolTryAcquire (blsKeyOf 1) tierPublic (reservedPoolOf 2 1 rsvNil))))

def d2PublicDrained : Path Nat (poolPublicFreeOf floodPool) 0 := refl

def d2CommitteeKept : Path Flag (syncReserveFlag (poolPermitOf (poolTryAcquire (blsKeyOf 3) tierCommittee floodPool))) flagYes :=
  refl

def publicFreeAfterFlood : Nat := poolPublicFreeOf floodPool

def committeeGranted : Flag :=
  syncReserveFlag (poolPermitOf (poolTryAcquire (blsKeyOf 3) tierCommittee floodPool))
```

`build/langc --kit check examples/skill/g4-reserve.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc --kit eval examples/skill/g4-reserve.lang publicFreeAfterFlood` gives:

```text
0
```

The exit code is 0.

`build/langc --kit eval examples/skill/g4-reserve.lang committeeGranted` gives:

```text
1
```

The exit code is 0.

`build/langc law D2` gives:

```text
D2 [DISCHARGED] DoS, reserved capacity: Committee peers keep `k` inbound slots or permits under any flood.
```

The exit code is 0.

### G5

Kit mode example (listed in `examples/skill/kit.txt`; needs `--kit` for
`Nat` literals and `recordKeyOf`). It models a stale Kademlia record
put, proves `e3StaleRejected` (`E3`) and `o1StoreKept` (`O1`), verifies
the cited `KadStore::put_with_timestamp` span against `pins/spans.tsv`,
and evaluates `staleVerdict` and `storeLenAfterStale`.

File: examples/skill/g5-freshness.lang

```lang
-- G5: kit mode, stale Kademlia record rejection without store mutation
-- (E3, O1). Cites KadStore::put_with_timestamp (row 36).
def staleStep : Option KadPut :=
  map (fun (p : Params) => kadAccept p (recordLimitsOf 65536 39 30) retainAll (recordKeyOf 1) 1000 (stampAdmit p 800 1000) (kadRecordOf (recordKeyOf 2) 22 64) (ksCons (kadEntryOf (kadRecordOf (recordKeyOf 2) 11 64) (stampAdmit p 900 1000)) ksNil)) (paramsAt 1 1800 600 4 1 1)

def e3StaleRejected : Path (Option KadVerdict) (map (fun (r : KadPut) => kpVerdictOf r) staleStep) (some kadOlder) :=
  refl

def o1StoreKept : Path (Option Nat) (map (fun (r : KadPut) => kadLen (kpStoreOf r)) staleStep) (some 1) :=
  refl

def staleVerdict : Option KadVerdict := map (fun (r : KadPut) => kpVerdictOf r) staleStep

def storeLenAfterStale : Option Nat := map (fun (r : KadPut) => kadLen (kpStoreOf r)) staleStep
```

`build/langc --kit check examples/skill/g5-freshness.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc --kit check --json --pins pins/spans.tsv examples/skill/g5-freshness.lang` gives:

```text
{"diagnostics":[],"progress":{"laws_discharged":2,"laws_total":2,"parsed":5,"typed":5},"properties":{"cited_spans":[{"name":"KadStore::put_with_timestamp","span":"crates/network-libp2p/src/kad.rs:598-661","status":"SAME"}],"law_counts":{"assumed":2,"at_target":2,"discharged":2,"external":3},"properties":[{"class":"E3","name":"e3StaleRejected","resource_bound":null,"trace":null,"verdict":"PROVED"},{"class":"O1","name":"o1StoreKept","resource_bound":null,"trace":null,"verdict":"PROVED"}],"schema_version":1},"schema_version":1}
```

The exit code is 0.

`build/langc --kit eval examples/skill/g5-freshness.lang staleVerdict` gives:

```text
some kadOlder
```

The exit code is 0.

`build/langc --kit eval examples/skill/g5-freshness.lang storeLenAfterStale` gives:

```text
1
```

The exit code is 0.
