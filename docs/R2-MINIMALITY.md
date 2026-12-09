# R2 Base-Span Minimality Table

This document records the R2 minimality check for all 54 rows of the `rampart-lang` base span (`pins/spans.tsv`, `src/front/plantab.c`, `src/pinmap.c`). The offline verifier `build/mintool --check docs/R2-MINIMALITY.md` checks each row against rules (i) to (iv) (`Q-S0-3 (a)`, `Q-S21-5 (a)` to `Q-S21-7 (a)`, `Q-S21-9 (a)` to `Q-S21-11 (a)`).

`SPEC.md` is an S0 draft. The exact token classes and AST forms used by `test/mintool.c` come from `src/front/lexer.c` and `src/front/check.c`.

## Rules

- **Rule (i), path prefix:** Each row's span path must start with one of the 3 permitted prefixes, with no `..` segment:
  - `crates/network-libp2p/src/` (`ok (libp2p)`)
  - `crates/consensus/primary/src/network/` (`ok (primary)`)
  - `crates/consensus/worker/src/network/` (`ok (worker)`)
- **Rule (ii), span citation:** Each row must cite `path:start-end` with `1 <= start <= end`, and its `Name`, `Kind`, and `Span` must agree with `pinmap_row(i)`, `base_at(i)`, and `pins/spans.tsv`.
- **Rule (iii), declared witness (`Q-S21-5 (a)`):** Each non-waived row must name a witness `FILE:DEF` in the checked corpus (`test/law/*.lang`, `test/eval/*.lang`, `examples/skill/*.lang`, or `domain/t1.lang`; no `..`, no leading `/`, and no `examples/*.lang` outside `examples/skill/`). Parsing `FILE` and tracing unshadowed domain symbols from the body of `DEF` through `domain/domain.lang` def bodies must reach at least one domain symbol mapped to that row.
- **Rule (iv), own-step test (`Q-S21-6 (a)`):** Each non-waived operation row (`method` or `fn`) must have a non-empty set of non-law `domain/domain.lang` defs mapped to the row, and the def named first in the `Own step` cell (before `:`) must belong to that set and contain at least one unshadowed direct own-step token from the 4 classes:
  - `BRANCH`: `flagIf`, `elim`, `either`, `option`, `fold`, `unfold`, `filter`.
  - `ARITH`: `natAdd`, `natSub`, `natEq`, `natLe`, `natDiv`, `natMod`, `wideMul`, `wideOf`, `wideAdd`, `wideEq`, `wideLe`, `wideNarrow`, `finAdd`, `finNeg`, `nonZero`, `nonZeroValue`, `len`, `mapEmpty`, `mapGet`, `mapSet`.
  - `LIT`: any natural number literal (`TERM_NAT`), or `flagYes`, `flagNo`, `unit`, `none`, `nil`, `i0`, `i1`.
  - `CONST_ROW`: any domain symbol whose pin row has kind `const`.
  - Struct rows (`struct`) use `n/a (struct)` in `Own step`. Constant rows (`const`) use `n/a (const)`.
- **Waiver guard (`Q-S21-9 (a)`):** Only row 31 (`gossipsub_config`) may carry `WAIVED (OI-39)` in `Witness` and `Own step`. Any other row carrying `WAIVED` fails verification.

## Table

| # | Name | Kind | Path | Span | Witness | Own step |
|---:|---|---|---|---|---|---|
| 1 | `Score` | struct | ok (libp2p) | `crates/network-libp2p/src/peers/score.rs:18-33` | `test/law/guard.lang:ScoreMinLeDefault` | n/a (struct) |
| 2 | `Score::apply_penalty` | method | ok (libp2p) | `crates/network-libp2p/src/peers/score.rs:69-83` | `test/law/guard.lang:a1LawProcessPenaltyOther` | `scoreApplyPenalty`: `elim`, `natAdd` |
| 3 | `Score::update_at` | method | ok (libp2p) | `crates/network-libp2p/src/peers/score.rs:105-114` | `test/law/guard.lang:decayMagLe` | `scoreUpdateAt`: `flagIf`, `natLe`, `natSub` |
| 4 | `PenaltyHistory::permits_forgiveness` | method | ok (libp2p) | `crates/network-libp2p/src/peers/penalty.rs:98-100` | `test/law/guard.lang:a1LawProcessPenaltyTelcoin` | `permitsForgiveness`: `elim`, `unit` |
| 5 | `PeerPolicy::grant` | method | ok (libp2p) | `crates/network-libp2p/src/peers/policy.rs:95-117` | `test/law/guard.lang:a1LawProcessPenaltyOther` | `policyGrant`: `elim`, `flagYes`, `flagNo` |
| 6 | `PeerPolicy::applies` | method | ok (libp2p) | `crates/network-libp2p/src/peers/policy.rs:140-143` | `test/law/guard.lang:a1LawProcessPenaltyTelcoin` | `policyAppliesFlag`: `flagIf`, `flagNo`, `flagYes` |
| 7 | `AllPeers::process_penalty` | method | ok (libp2p) | `crates/network-libp2p/src/peers/all_peers.rs:311-354` | `test/law/guard.lang:ShareNetInput` | `processPenalty`: `flagIf`, `elim`, `option` |
| 8 | `PeerManager::forgive_temporarily_banned` | method | ok (libp2p) | `crates/network-libp2p/src/peers/manager.rs:1823-1831` | `test/law/admit.lang:boundLawCommitteeGrant` | `tempBanForgive`: `elim`, `flagIf` |
| 9 | `BannedPeers::ip_banned` | method | ok (libp2p) | `crates/network-libp2p/src/peers/banned.rs:126-128` | `test/law/guard.lang:discoveryLawExchangeCap` | `ipBanned`: `natLe`, `bannedPeersPerIpThreshold` |
| 10 | `BANNED_PEERS_PER_IP_THRESHOLD` | const | ok (libp2p) | `crates/network-libp2p/src/peers/banned.rs:21-21` | `test/eval/peers.lang:ipBannedAtOne` | n/a (const) |
| 11 | `BannedPeerCache::insert` | method | ok (libp2p) | `crates/network-libp2p/src/peers/cache.rs:137-170` | `test/law/guard.lang:scoreLawInitFloor` | `tempBanInsert`: `flagIf`, `natLe` |
| 12 | `PeerManager::peer_limit_reached` | method | ok (libp2p) | `crates/network-libp2p/src/peers/manager.rs:1301-1310` | `test/eval/slots.lang:limitDialer` | `peerLimitReached`: `elim`, `natLe` |
| 13 | `PeerManager::prune_connected_peers` | method | ok (libp2p) | `crates/network-libp2p/src/peers/manager.rs:1504-1535` | `test/law/guard.lang:disconnectedLawNetClosed` | `pruneDisconnected`: `flagIf`, `natSub`, `0` |
| 14 | `PeerManager::process_peer_exchange` | method | ok (libp2p) | `crates/network-libp2p/src/peers/manager.rs:1555-1593` | `test/law/guard.lang:a1LawExchange` | `exchangeFits`: `natLe`, `flagIf` |
| 15 | `MAX_PEER_EXCHANGE_ENTRIES` | const | ok (libp2p) | `crates/network-libp2p/src/peers/types.rs:155-155` | `test/law/record.lang:recordCaseParams` | n/a (const) |
| 16 | `PublicConnectionShare::reserve` | method | ok (libp2p) | `crates/network-libp2p/src/peers/public_share.rs:75-91` | `test/law/guard.lang:discoveryLawInitCap` | `publicShareAt`: `natSub` |
| 17 | `MAX_ESTABLISHED_CONNECTIONS` | const | ok (libp2p) | `crates/network-libp2p/src/consensus.rs:255-255` | `test/law/admit.lang:admitParams` | n/a (const) |
| 18 | `PRIVILEGED_ESTABLISHED_CONNECTION_RESERVE` | const | ok (libp2p) | `crates/network-libp2p/src/consensus.rs:267-267` | `test/law/admit.lang:admitParams` | n/a (const) |
| 19 | `MAX_ESTABLISHED_CONNECTIONS_PER_PUBLIC_PEER` | const | ok (libp2p) | `crates/network-libp2p/src/consensus.rs:276-276` | `test/eval/slots.lang:exFits` | n/a (const) |
| 20 | `ReservedPool::try_acquire` | method | ok (libp2p) | `crates/network-libp2p/src/sync/admission.rs:119-126` | `test/law/admit.lang:poolKeyFree` | `poolRelease`: `elim`, `1` |
| 21 | `HoldBudget::try_lease` | method | ok (libp2p) | `crates/network-libp2p/src/sync/admission.rs:284-292` | `test/law/admit.lang:HoldLeakMono` | `holdLeaseFlag`: `natLe` |
| 22 | `ClassPermits::try_acquire` | method | ok (libp2p) | `crates/network-libp2p/src/serve_permits.rs:174-198` | `test/law/admit.lang:classLawFirst` | `classAcquire`: `flagIf`, `natEq`, `0` |
| 23 | `MAX_PERMITS_PER_PEER` | const | ok (libp2p) | `crates/network-libp2p/src/serve_permits.rs:64-64` | `test/eval/amp.lang:ampRequestAt` | n/a (const) |
| 24 | `admit_and_serve_sync_stream` | fn | ok (primary) | `crates/consensus/primary/src/network/mod.rs:1144-1237` | `test/law/admit.lang:boundLawCommitteeGrant` | `syncServeAdmit`: `elim` |
| 25 | `MAX_CONCURRENT_EPOCH_STREAMS` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:78-78` | `test/eval/sync.lang:syncBasePerKey` | n/a (const) |
| 26 | `COMMITTEE_RESERVED_SYNC_STREAMS` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:89-89` | `test/eval/amp.lang:ampBaseBase` | n/a (const) |
| 27 | `MAX_BATCH_DIGESTS_PER_REQUEST` | const | ok (worker) | `crates/consensus/worker/src/network/mod.rs:91-91` | `test/eval/base.lang:banTicksAt` | n/a (const) |
| 28 | `decode_message` | fn | ok (libp2p) | `crates/network-libp2p/src/codec.rs:32-101` | `test/law/net.lang:decodeLawAdd` | `decodeVerdict`: `flagIf`, `natLe` |
| 29 | `read_frame` | fn | ok (libp2p) | `crates/network-libp2p/src/sync/frame.rs:223-234` | `test/law/admit.lang:admitFrameHeldUse` | `frameReadBytes`: `flagIf`, `frameHeadBytes` (`8`) |
| 30 | `MAX_SYNC_REQUEST_FRAME_SIZE` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:322-322` | `test/eval/amp.lang:ampRequestAt` | n/a (const) |
| 31 | `gossipsub_config` | fn | ok (libp2p) | `crates/network-libp2p/src/gossip_config.rs:212-238` | `WAIVED (OI-39)` | `WAIVED (OI-39)` |
| 32 | `GOSSIP_MAX_TRANSMIT_SIZE` | const | ok (libp2p) | `crates/network-libp2p/src/gossip_config.rs:79-79` | `test/eval/base.lang:banTicksAt` | n/a (const) |
| 33 | `RequestHandler::process_gossip (worker)` | method | ok (worker) | `crates/consensus/worker/src/network/handler.rs:218-290` | `test/eval/net.lang:netEvalWg` | `workerGossipVerdict`: `flagIf`, `natEq`, `0` |
| 34 | `ConsensusNetwork::verify_gossip` | method | ok (libp2p) | `crates/network-libp2p/src/consensus.rs:2741-2766` | `test/law/net.lang:gossipLawUnauthReject` | `verifyGossip`: `flagIf`, `natLe` |
| 35 | `Budget::acquire` | method | ok (libp2p) | `crates/network-libp2p/src/source_admission/core.rs:162-198` | `test/eval/slots.lang:occA` | `budgetAcquire`: `flagIf`, `natLe` |
| 36 | `KadStore::put_with_timestamp` | method | ok (libp2p) | `crates/network-libp2p/src/kad.rs:598-661` | `test/law/record.lang:kadLawAcceptCap` | `kadPut`: `flagIf`, `natLe` |
| 37 | `KAD_MAX_STORED_RECORDS` | const | ok (libp2p) | `crates/network-libp2p/src/peers/manager.rs:128-128` | `test/law/record.lang:recordCaseParams` | n/a (const) |
| 38 | `RecordTimestamp::supersedes` | method | ok (libp2p) | `crates/network-libp2p/src/freshness.rs:57-76` | `test/law/record.lang:stampLawEqualNo` | `stampSupersedes`: `flagIf`, `natEq`, `flagNo` |
| 39 | `FUTURE_SKEW` | const | ok (libp2p) | `crates/network-libp2p/src/freshness.rs:13-13` | `test/law/record.lang:recordCaseParams` | n/a (const) |
| 40 | `RecordExchange::allow_request` | method | ok (libp2p) | `crates/network-libp2p/src/record_exchange.rs:59-63` | `test/law/record.lang:recordCaseRxEmpty` | `rxAllow`: `flagIf`, `natLe`, `flagNo`, `flagYes` |
| 41 | `ConsensusNetwork::record_freshness` | method | ok (libp2p) | `crates/network-libp2p/src/consensus.rs:3459-3484` | `test/law/record.lang:kadLawAcceptCap` | `recordFreshness`: `option`, `flagIf`, `natEq` |
| 42 | `KadStore::retains` | method | ok (libp2p) | `crates/network-libp2p/src/kad.rs:460-462` | `test/law/record.lang:kadLawPutFullReject` | `kadRetains`: `elim`, `flagYes` |
| 43 | `RecordRetention::retains` | method | ok (libp2p) | `crates/network-libp2p/src/retention.rs:198-208` | `test/law/record.lang:kadLawAcceptCap` | `recordKeysHas`: `elim`, `flagIf`, `flagNo`, `flagYes` |
| 44 | `encode_message` | fn | ok (libp2p) | `crates/network-libp2p/src/codec.rs:113-155` | `test/law/net.lang:encodeLawAcceptBound` | `encodeCapFlag`: `natLe` |
| 45 | `RequestHandler::process_gossip (primary)` | method | ok (primary) | `crates/consensus/primary/src/network/handler.rs:340-634` | `test/law/net.lang:certLawCapPositive` | `certTallyCap`: `maxConsensusCerts` (`CONST_ROW`); `primaryGossipVerdict`: `flagIf` |
| 46 | `RequestHandler::record_epoch_vote` | method | ok (primary) | `crates/consensus/primary/src/network/handler.rs:322-333` | `test/law/net.lang:evLawEvictLen` | `epochVotesInsertAt`: `flagIf`, `natLe` |
| 47 | `MAX_CONSENSUS_CERTS` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:132-132` | `test/law/net.lang:certLawCapCommittee` | n/a (const) |
| 48 | `MAX_EPOCH_VOTES` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:142-142` | `test/law/net.lang:evLawRecordMaxCap` | n/a (const) |
| 49 | `MAX_TALLIES_PER_SIGNER_PER_NUMBER` | const | ok (primary) | `crates/consensus/primary/src/network/mod.rs:149-149` | `test/law/net.lang:certLawStepCap` | n/a (const) |
| 50 | `REJECTED_BATCH_DIGESTS_CAPACITY` | const | ok (worker) | `crates/consensus/worker/src/network/handler.rs:57-58` | `test/law/net.lang:rejectedLawCanonicalUnchanged` | n/a (const) |
| 51 | `MAX_CONCURRENT_GOSSIP_PREFETCHES` | const | ok (worker) | `crates/consensus/worker/src/network/mod.rs:114-114` | `test/law/net.lang:prefetchLawAdmitMaxCap` | n/a (const) |
| 52 | `GOSSIP_READ_CHUNK` | const | ok (libp2p) | `crates/network-libp2p/src/gossip_config.rs:52-52` | `test/eval/net.lang:netEvalReadChunk` | n/a (const) |
| 53 | `try_admit_prefetch` | fn | ok (worker) | `crates/consensus/worker/src/network/handler.rs:123-134` | `test/law/net.lang:netCasePf1` | `prefetchAdmit`: `flagIf`, `natLe` |
| 54 | `RequestHandler::record_validation_failure` | method | ok (worker) | `crates/consensus/worker/src/network/handler.rs:204-209` | `test/law/net.lang:netCaseRb1` | `rejectedRecordFailure`: `flagIf`; `isBodyFault`: `elim`, `flagNo`, `flagYes` |

## Notes

- **`OI-39` (row 31 waiver, `Q-S21-9 (a)`):** Row 31 (`gossipsub_config`, `crates/network-libp2p/src/gossip_config.rs:212-238`) stays pinned as an explicit recorded waiver in `docs/R2-MINIMALITY.md` and `test/mintool.c`. The verifier prints `r2 minimality: 53 of 54 (1 waived: OI-39)` and enforces that only row 31 may carry a waiver; all other 53 rows must pass rules (i) to (iv) strictly. This keeps `pins/spans.tsv`, `src/*`, `domain/*`, `test/mcp/*`, `docs/MCP.md`, and `skills/rampart-lang/SKILL.md` frozen.
- **`OI-40` (`src/pinmap.c` `SYM_MAP` drift, `Q-S21-10 (a)`, `Q-S21-11 (a)`):** `src/pinmap.h`, `src/pinmap.c`, and `test/t2/*` stay frozen (`Q-S21-8 (a)`). `test/mintool.c` links `src/pinmap.c`, queries `pinmap_collect_program` for all rows, and applies a narrow checked supplement table only for the 3 drifted rows (failing closed at startup if any supplemented symbol is absent from `domain/domain.lang`):
  - Row 38 (`RecordTimestamp::supersedes`, index 37): `RecordStamp`, `recordStampOf`, `rsSignedOf`, `rsEffectiveOf`, `stampCeiling`, `stampAdmit`, `stampClamped`, `stampLegacy`, `stampNormalize`, `stampSupersedesNorm`, `stampSupersedes`.
  - Row 43 (`RecordRetention::retains`, index 42, `Q-S21-11 (a)`): `RecordRetention`, `retainAll`, `retainOwners`, `retainKeysOf`, `retainCapOf`, `recordKeysHas`. Excludes the cross-family `PeerPolicy` field `retentionProtectedOf`, which belongs to row 5 (`PeerPolicy::grant`, index 4).
  - Row 54 (`RequestHandler::record_validation_failure`, index 53): `isBodyFault`, `rejectedRecordFailure` (in addition to `BatchFault` from `src/pinmap.c`).
