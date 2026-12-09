# Demo

The demo is the run of `docs/PLAN.md` section 8.5. One short trace shows
an attacker that opens many inbound connections and many sync requests
(a Sybil inbound flood and a sync flood). The trace shows that committee
peers keep their reserve, that memory stays in its limits, that a score
cycle gives no gain, and that a banned peer that comes back with a new
PeerId gets no more than a new peer. `rampartd` replays the trace on the
total Wasm module that `langc` emits from `domain/t1.lang`. The module has
0 imports and `rampartd` keeps no state between runs.

## Run it offline

The demo needs no network, no key and no external tool.

```sh
make demo
```

`make demo` runs these commands. It writes only below `build/demo/`.

```sh
mkdir -p build/demo
build/langc --kit build domain/t1.lang -o build/demo/t1.wasm
build/rampartd replay build/demo/t1.wasm test/traces/demo.trace
build/rampartd replay --json build/demo/t1.wasm test/traces/demo.trace
```

The full form of the replay command is:

```sh
build/rampartd replay [--json] [--verbose] [--limit N] [--properties FILE] build/demo/t1.wasm test/traces/demo.trace
```

To see a failed assertion, replay `test/traces/demo-fail.trace`. The
first line of the output starts with `fail step=3 line=16` and gives the
metric, the value and the expected value.

```sh
build/rampartd replay build/demo/t1.wasm test/traces/demo-fail.trace
```

## Trace walkthrough (`test/traces/demo.trace`)

The trace has 133 lines and 6 phases.

| Phase | Lines | Laws | What the trace does |
|---|---|---|---|
| Setup | 5-9 | | Sets tick 100, `share_cap 3`, `share_per_peer 1` and `lim_prefix 2`. Gives peer 7 the validator role. |
| Inbound flood | 11-40 | D1, O1 | 3 public peers pass `conn_hook` and fill the public share (`held == 3`). The 4th `conn_hook` gets `ShareFull` and the next `share_reserve` gets `Full`. The connection budget permits 2 connections for each address and 2 for each prefix: the 3rd gets `AddressFull`, the next prefix request gets `PrefixFull`, and `occ_conn == 2`. |
| Committee inbound bypass | 42-50 | D2 | Validator peer 7 passes `conn_hook` during the flood and uses no public share slot (`held` stays 3). Its budget request is accepted (`occ_conn == 3`). |
| Sync flood and hold budget | 52-87 | D1, D2, D3 | 2 public keys take the 2 public permits (`pool_public_free == 0`). The 3rd public key gets `None` (`public_permits_denied == 1`). Committee key 77 gets `Reserve` (`committee_permits_granted == 1`) and `Granted` on `sync_open` and `sync_serve`, while public key 63 gets `DenyAtCapacity` and `DenyBusy`. A lease to tick 115 uses 15 of the hold budget of 20 (`hold_used == 15`) and the next lease is refused. After one public permit is released, a public `sync_open` still gets `DenyBusy` and committee key 77 still gets `Granted`. |
| Score penalty and decay | 89-100 | A1 | A severe timeout penalty gives `score_tel_mag == 10`. The score decays to 5 at tick 415 and to 0 at tick 1015 (`score_tel_neg == 0`, `score_tel_mag == 0`). The score does not go above 0. |
| Ban evasion and memory bounds | 102-133 | E2, O1 | 2 fatal penalties on peers 50 and 51 of IP 900 give `temp_bans == 2` and `banned_total == 2`, and this bans the IP. New peer 59 from IP 900 gets `Banned` at `conn_hook` (`ban_evasion_blocks == 1`). After slot 201 is released (`held == 2`), new peer 58 from IP 901 gets the free slot, and the next `share_reserve` gets `Full`. The last 7 assertions check `peak_held <= 3`, `peak_peers <= 128`, `occ_conn <= 128`, `peak_occ_addrs <= 128`, `peak_temp_bans <= 100`, `hold_used <= 20` and `overflows == 0`. |

## Expected output

The first replay prints this line. It is field 3 of
`test/traces/expect.txt` line 1.

```text
ok steps=42 calls=43 asserts=62 overflows=0 peers=6/6 held=3/3 temp_bans=2/2 kad=0/0 cmd=0/0 events=10 banned=2
```

The second replay prints one RFC 8785 JCS line. It is byte-equal to
`test/t2/demo.json` line 1. These are its main fields:

| Field | Value |
|---|---|
| `schema_version` | `1` |
| `trace.status` | `"OK"` |
| `trace.steps` | `42` |
| `trace.calls` | `43` |
| `trace.asserts_passed` | `62` |
| `trace.asserts_failed` | `0` |
| `trace.overflows` | `0` |
| `measures` | 7 fields: `amp_ok`, `ban_evasion_blocks`, `banned_total`, `committee_permits_granted`, `disconnected`, `public_permits_denied`, `score_min_seen` |
| `resource_bound` | 19 tables, each with `cap`, `cur` and `peak` |
| `findings` | `[]` |

## Claim map (section 8.5 to T2 JSON fields)

`test/gate.sh` lines 686-688 check each quoted substring below in
`test/t2/demo.json`.

| Law | Section 8.5 claim | Evidence in `test/t2/demo.json` | Gate check |
|---|---|---|---|
| D2 | Committee peers keep their slots and permits during a flood. | `measures.committee_permits_granted` is `1`, `measures.public_permits_denied` is `1`, and `resource_bound.reserves` is `{"cap":64,"cur":1,"peak":1}`. | `"committee_permits_granted":1`, `"public_permits_denied":1`, `"reserves":{"cap":64,"cur":1,"peak":1}` |
| O1 | The memory measure stays at or below its cap. | Each of the 19 `resource_bound` tables has `peak <= cap` (for example `peer_table` 6 of 128, `held` 3 of 128, `temp_bans` 2 of 100, `event_queue` 10 of 128). `trace.overflows` is `0`. | `"overflows":0` |
| A1 | A score cycle gives no net gain. | `measures.score_min_seen` is `"-100"`. `trace.asserts_passed` is `62`; these include lines 93-100 of the trace, where the decay stops at 0. | `"score_min_seen":"-100"`, `"asserts_passed":62` |
| E2 | A banned peer that comes back gets no more than the budget of a new peer, and is refused on a banned IP. | `measures.ban_evasion_blocks` is `1` and `measures.banned_total` is `"2"`. `trace.asserts_passed` is `62`; these include lines 114-124 of the trace. | `"ban_evasion_blocks":1`, `"banned_total":"2"` |

## Limits and disclosures (`OI-37`, `OI-36`)

Disclosure (OI-37): in the T2 JSON report (`test/t2/demo.json`), laws A1 (no net score gain) and E2 (returning peer limited to new-peer budget) do not have dedicated `score_gain` or `new_peer_budget` measure fields; they are evidenced by the existing measures (`score_min_seen` `"-100"`, `ban_evasion_blocks` `1`, `banned_total` `"2"`) together with the 62 passed trace assertions in `test/traces/demo.trace` (`docs/PLAN.md` section 15, `OI-37`).

Disclosure (OI-36): `"findings":[]` is always empty in `test/t2/demo.json` because no T1 entry in `domain/t1.lang` models a Rust panic-site `Outcome` branch (`docs/PLAN.md` section 15, `OI-36`).

The demo is a replay of a model. It is not an exploit and it does not run
telcoin-network code. `docs/MILESTONES.md` lists candidate work that would
close `OI-36` and `OI-37`.
