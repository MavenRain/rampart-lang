# Rampart T1 Wasm Module ABI (S13, Frozen for S14 `rampartd`)

This document freezes the binary Wasm 1.0 (MVP) ABI emitted by:

```sh
build/langc --kit build domain/t1.lang -o build/t1.wasm
```

Under rulings Q-S0-20 (a), Q-S0-21 (a), Q-S0-22 (a), and Q-S13-1 (a) to Q-S13-6 (a):
- **One self-contained Wasm module**: zero imports (`SECTION_IMPORT` absent, rejected statically by `test/notraptool.c`), `--runtime` emits byte-identical output.
- **No traps (R0)**: all instructions come from `src/wasmop.h` (35 MVP opcodes); every `i64.div_u` / `i64.rem_u` is preceded by the 5-instruction nonzero guard; `memory 0` has fixed limits `initial == max` (no `memory.grow`).
- **Linear memory**: exported as `"memory"` (export kind `0x02`, index `0`). `global 0` is the bump allocator reset at every entry call; `global 1` is the bound-overflow status flag reset to `0` at every entry call.
- **Stateless calls**: every entry is pure with respect to its Wasm scalar args and linear-memory input buffers. S14 `rampartd` replays traces of arbitrary length with zero heap growth by passing list buffers into the input region and copying updated list buffers out of the output region.

---

## 1. Calling Conventions

All Wasm parameters and return values are unsigned 64-bit integers (`i64`). `Flag` parameters normalize `0 -> 0` and any nonzero value `-> 1`.

1. **Old-form scalar entries** (6 of 47: `policyAppliesT1`, `frameReadT1`, `frameServeT1`, `syncMildCountT1`, `syncBoundT1`, `stampSupersedesT1`):
   - Take scalar `i64` arguments only, read no host memory, and return the `Nat` or `Flag` (`0`/`1`) value directly as `i64`.
2. **Host-form entries** (41 of 47):
   - **Flat output header**: bytes `0 .. 255` (`IR_OUT_WORDS_MAX = 32` 64-bit little-endian words). On status `0`, words `0 .. out_words - 1` hold the flattened scalar/enum fields of the result (unused words in shorter enum arms are zero-filled).
   - **Input host lists**: consecutive buffers starting at byte `256` (`IR_HOST_IN_BASE`), in parameter order. Each list of family `F` (static bound `B`, element width `k` words) occupies `8 * (1 + B * k)` bytes: word `0` is `count` (`0 <= count <= B`), followed by `count` fixed-stride elements of `k` little-endian `u64` words (elements `0 .. count - 1` in head-to-tail list order).
   - **Output host lists**: consecutive buffers immediately after the last input list, using the identical `[count, elem_0, ..., elem_{count-1}]` wire format.
   - **Per-call bump heap**: starts at `heap_base` (immediately after the last output list).
   - **Return status (`i64`)**: `0` = ok (outputs valid), `1` = static list bound, fold bound (`FOLD_NAT_HOST_MAX = 256`), or invalid wire enum tag exceeded (total; never a Wasm trap).

---

## 2. Wire Encodings for Domain Types

- `Nat`: 1 `u64` word.
- `Flag`: 1 `u64` word (`0` = `flagNo`, nonzero -> `1` = `flagYes`).
- Opaque carriers (`PeerId`, `IpAddr`, `Multiaddr`, `BlsPublicKey`, `Digest`, `RecordKey`): 1 `u64` key word.
- `Signed`: 2 words `[tag, mag]` (`tag = 0`: `sgnPlus mag`, `tag = 1`: `sgnMinus mag`).
- `Score`: 5 words `[telTag, telMag, aggTag, aggMag, lastUpdated]`.
- `PeerPolicy`: 5 words `[admission, retention, loadExempt, protocolExempt, recordBudget]`.
- `ConnStatus`: 2 words `[tag, payload]` (`0=Unknown, 1=Connected, 2=Dialing, 3=Disconnecting(flag), 4=Disconnected(tick), 5=Banned(tick)`).
- `AddrIp`: 2 words `[tag, ip]` (`0=addrNoIp, 1=addrIp(ip)`).
- `PeerEvent`: 2 words `[tag, peer]` (`0=Banned, 1=Unbanned, 2=Disconnect, 3=DisconnectPx, 4=PeerConnected, 5=PeerDisconnected`).
- `Evicted`: 2 words `[tag, peer]` (`0=evictedNone, 1=evictedOne(peer)`).
- `PeerAction` (in `StepOut`): 1 flat tag word (`0=None, 1=Ban, 2=Disconnect, 3=DisconnectPx, 4=Unban`) + `out[2]` `IpList` (count `0` when tag not in `{1, 4}`).
- Flat enum tags (1 word, 0-based constructor order in `domain/domain.lang`):
  - `Reputation`: `0=Trusted, 1=Disconnected, 2=Banned`
  - `ShareResult`: `0=Ok, 1=Full, 2=PerPeerFull`
  - `PermitSource`: `0=None, 1=Reserve, 2=Public`
  - `AdmitResult`: `0=Ok, 1=ProcessFull, 2=PeerFull, 3=AddressFull, 4=PrefixFull, 5=SourcesFull`
  - `HookResult`: `0=Ok, 1=Local, 2=Banned, 3=ShareFull, 4=PerPeerFull`
  - `ConnectResult`: `0=Ok, 1=Dropped`
  - `SyncAdmit`: `0=Granted, 1=DenyBusy, 2=DenyAtCapacity`
  - `KadVerdict`: `0=kadStored, 1=kadOlder, 2=kadMaxRecords, 3=kadValueTooLarge`
  - `CmdSendVerdict`: `0=Queued, 1=Full`
  - `CertTallyVerdict`: `0=ctRecorded, 1=ctQuorumCleared, 2=ctDupSigner, 3=ctEquivocationDrop`
  - `PrefetchVerdict`: `0=Admitted, 1=ShedFull, 2=DupInFlight`
  - `DecodeVerdict`: `0=decOk, 1=decTooLarge, 2=decBadBodyCap, 3=decShortBody, 4=decLenMismatch`
  - `EncodeVerdict`: `0=Ok, 1=TooLarge`
  - `GossipAcceptance`: `0=Accept, 1=RejectTooLarge, 2=RejectUnauthorized`
  - `PrimaryGossipVerdict`: `0=Accept, 1=Ignore, 2=DecodeErr, 3=InvalidTopic, 4=InvalidCert, 5=NotInCommittee, 6=BadSig, 7=InvalidEpochVote`
  - `WorkerGossipVerdict`: `0=wgPrefetch, 1=wgIgnore, 2=wgDecodeErr, 3=wgInvalidTopic, 4=wgEpochMismatch`

---

## 3. Bounded List Carriers (`LIST_BOUNDS`, Q-S13-3 (a))

| Family | Bound `B` | Elem Words `k` | Element Layout (words) | Buffer Bytes |
|---|---:|---:|---|---:|
| `IpList` | 16 | 1 | `[ip]` | 136 |
| `PrefetchPool` | 8 | 1 | `[digest]` | 72 |
| `TempBans` | 100 | 2 | `[peer, tick]` | 1,608 |
| `CmdQueue` | 100 | 1 | `[item]` | 808 |
| `Held` | 128 | 2 | `[connId, peer]` | 2,056 |
| `Reserves` | 64 | 2 | `[blsKey, free]` | 1,032 |
| `BlsKeys` | 64 | 1 | `[blsKey]` | 520 |
| `KeyCounts` | 128 | 2 | `[key, count]` | 2,056 |
| `IpCounts` | 128 | 2 | `[ip, count]` | 2,056 |
| `PeerIds` | 128 | 1 | `[peer]` | 1,032 |
| `Roles` | 128 | 7 | `[peer, policy(5), admitted]` | 7,176 |
| `Addrs` | 8 | 3 | `[multiaddr, addrIp(2)]` | 200 |
| `RecordKeys` | 64 | 1 | `[key]` | 520 |
| `Attempts` | 64 | 2 | `[peer, tick]` | 1,032 |
| `GapSteps` | 64 | 1 | `[step]` | 520 |
| `EventQueue` | 128 | 2 | `[eventTag, peer]` | 2,056 |
| `KadStore` | 1024 | 5 | `[recKey, recVal, recBytes, sig, eff]` | 40,968 |
| `EpochVotes` | 1024 | 3 | `[author, epoch, seq]` | 24,584 |
| `RejectedBatches` | 1024 | 1 | `[digest]` | 8,200 |
| `PeerTable` | 128 | 27 | `[peer, score(5), history(1), status(2), ipList(1+16*1), routable]` | 27,656 |
| `Discovery` | 128 | 26 | `[peer, addrs(1+8*3)]` | 26,632 |
| `Exchange` | 128 | 28 | `[peer, addrs(1+8*3), dialable, inScope]` | 28,680 |
| `CertTallies` | 64 | 68 | `[digest, seq, count, blsKeys(1+64*1)]` | 34,824 |

---

## 4. Exported Entries (47 Functions + `"memory"`)

Exact byte offsets (matching `build/langc --kit ir domain/t1.lang`):

| # | Export | Scalar Params | `out` | Input Lists (`Family@off:B*k`) | Output Lists (`Family@off:B*k`) | `heap_base` |
|---:|---|---:|---:|---|---|---:|
| 1 | `scorePenaltyT1` | 10 | 6 | - | - | 256 |
| 2 | `scoreDecayT1` | 10 | 6 | - | - | 256 |
| 3 | `policyGrantT1` | 6 | 5 | - | - | 256 |
| 4 | `policyAppliesT1` | 7 | old (`flag`) | - | - | 0 |
| 5 | `processPenaltyT1` | 14 | 3 | `PeerTable@256`, `IpCounts@27912` | `PeerTable@29968`, `IpCounts@57624`, `IpList@59680` | 59,816 |
| 6 | `reportPenaltyT1` | 16 | 2 | `PeerTable@256`, `IpCounts@27912`, `TempBans@29968`, `EventQueue@31576` | `PeerTable@33632`, `IpCounts@61288`, `TempBans@63344`, `EventQueue@64952` | 67,008 |
| 7 | `tempBanInsertT1` | 3 | 2 | `TempBans@256` | `TempBans@1864` | 3,472 |
| 8 | `tempBanExpireT1` | 2 | 0 | `TempBans@256` | `TempBans@1864` | 3,472 |
| 9 | `tempBanForgiveT1` | 0 | 0 | `PeerIds@256`, `TempBans@1288` | `TempBans@2896` | 4,504 |
| 10 | `shareReserveT1` | 4 | 3 | `Held@256` | `Held@2312` | 4,368 |
| 11 | `shareReleaseT1` | 3 | 2 | `Held@256` | `Held@2312` | 4,368 |
| 12 | `poolAcquireT1` | 4 | 3 | `Reserves@256` | `Reserves@1288` | 2,320 |
| 13 | `poolReleaseT1` | 4 | 2 | `Reserves@256` | `Reserves@1288` | 2,320 |
| 14 | `budgetAcquireT1` | 9 | 2 | `KeyCounts@256`, `KeyCounts@2312`, `KeyCounts@4368` | `KeyCounts@6424`, `KeyCounts@8480`, `KeyCounts@10536` | 12,592 |
| 15 | `connHookT1` | 9 | 3 | `Roles@256`, `PeerTable@7432`, `IpCounts@35088`, `TempBans@37144`, `EventQueue@38752`, `Held@40808` | `Held@42864` | 44,920 |
| 16 | `connConnectedT1` | 16 | 3 | `Roles@256`, `PeerTable@7432`, `IpCounts@35088`, `TempBans@37144`, `EventQueue@38752` | `PeerTable@40808`, `IpCounts@68464`, `TempBans@70520`, `EventQueue@72128` | 74,184 |
| 17 | `connClosedT1` | 13 | 2 | `Roles@256`, `PeerTable@7432`, `IpCounts@35088`, `TempBans@37144`, `EventQueue@38752` | `PeerTable@40808`, `IpCounts@68464`, `TempBans@70520`, `EventQueue@72128` | 74,184 |
| 18 | `committeeUpdateT1` | 6 | 2 | `PeerIds@256`, `PeerTable@1288`, `IpCounts@28944`, `TempBans@31000`, `EventQueue@32608` | `PeerTable@34664`, `IpCounts@62320`, `TempBans@64376`, `EventQueue@65984` | 68,040 |
| 19 | `exchangeT1` | 4 | 0 | `IpCounts@256`, `Exchange@2312`, `Discovery@30992` | `Discovery@57624` | 84,256 |
| 20 | `pruneT1` | 12 | 2 | `Roles@256`, `PeerIds@7432`, `PeerTable@8464`, `IpCounts@36120`, `TempBans@38176`, `EventQueue@39784` | `PeerTable@41840`, `IpCounts@69496`, `TempBans@71552`, `EventQueue@73160` | 75,216 |
| 21 | `holdStepT1` | 7 | 3 | - | - | 256 |
| 22 | `frameReadT1` | 4 | old (`nat`) | - | - | 0 |
| 23 | `frameServeT1` | 5 | old (`nat`) | - | - | 0 |
| 24 | `classAcquireT1` | 5 | 2 | - | - | 256 |
| 25 | `classReleaseT1` | 4 | 2 | - | - | 256 |
| 26 | `syncOpeningAdmitT1` | 12 | 1 | `Reserves@256` | - | 1,288 |
| 27 | `syncServeAdmitT1` | 12 | 1 | `Reserves@256` | - | 1,288 |
| 28 | `syncServeDropT1` | 7 | 2 | - | - | 256 |
| 29 | `syncMildCountT1` | 3 | old (`nat`) | - | - | 0 |
| 30 | `ampStepT1` | 5 | 3 | - | - | 256 |
| 31 | `syncBoundT1` | 2 | old (`nat`) | - | - | 0 |
| 32 | `stampSupersedesT1` | 7 | old (`flag`) | - | - | 0 |
| 33 | `kadPutT1` | 14 | 1 | `RecordKeys@256`, `KadStore@776` | `KadStore@41744` | 82,712 |
| 34 | `kadAcceptT1` | 15 | 1 | `RecordKeys@256`, `KadStore@776` | `KadStore@41744` | 82,712 |
| 35 | `rxRequestT1` | 5 | 1 | `PeerIds@256`, `Attempts@1288` | `PeerIds@2320`, `Attempts@3352` | 4,384 |
| 36 | `cmdSendT1` | 3 | 1 | `CmdQueue@256` | `CmdQueue@1064` | 1,872 |
| 37 | `cmdPopT1` | 0 | 0 | `CmdQueue@256` | `CmdQueue@1064` | 1,872 |
| 38 | `epochVotesT1` | 3 | 0 | `EpochVotes@256` | `EpochVotes@24840` | 49,424 |
| 39 | `certTallyT1` | 4 | 1 | `CertTallies@256` | `CertTallies@35080` | 69,904 |
| 40 | `rejectedBatchT1` | 3 | 0 | `RejectedBatches@256` | `RejectedBatches@8456` | 16,656 |
| 41 | `prefetchAdmitT1` | 2 | 1 | `PrefetchPool@256` | `PrefetchPool@328` | 400 |
| 42 | `prefetchReleaseT1` | 1 | 0 | `PrefetchPool@256` | `PrefetchPool@328` | 400 |
| 43 | `decodeFrameT1` | 7 | 3 | - | - | 256 |
| 44 | `encodeVerdictT1` | 2 | 1 | - | - | 256 |
| 45 | `gossipVerifyT1` | 5 | 1 | `BlsKeys@256` | - | 776 |
| 46 | `primaryGossipT1` | 9 | 1 | - | - | 256 |
| 47 | `workerGossipT1` | 5 | 1 | - | - | 256 |
