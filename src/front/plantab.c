/* Base-span and law catalog tables (S16 U2a, Q-S16-4 (a)). BASE_ROWS holds
   the 54 base-span rows of docs/PLAN.md section 13 (spliced from
   W/s16/plantab-base.inc). LAW_ROWS holds the 10 DISCHARGED laws of
   design/DESIGN.md section 4 (spliced from W/s16/plantab-law-discharged.inc)
   followed by the 7 ASSUMED, AT TARGET and EXTERNAL laws of docs/PLAN.md
   section 6 and design/DESIGN.md. Ported in shape from permit-lang 279f3c2
   src/front/plantab.c. */
#include <string.h>

#include "front/plantab.h"

static const BaseRow BASE_ROWS[] = {
  {"Score", "struct", "crates/network-libp2p/src/peers/score.rs:18-33", "E4, E5", "`f64` fields (lines 25, 29); fixed point per Q-S0-9"},
  {"Score::apply_penalty", "method", "crates/network-libp2p/src/peers/score.rs:69-83", "E5, E8", "penalty grades lower the score"},
  {"Score::update_at", "method", "crates/network-libp2p/src/peers/score.rs:105-114", "E5, E8", "decay over time; ban lockout"},
  {"PenaltyHistory::permits_forgiveness", "method", "crates/network-libp2p/src/peers/penalty.rs:98-100", "E5", "forgiveness depends on the penalty history"},
  {"PeerPolicy::grant", "method", "crates/network-libp2p/src/peers/policy.rs:95-117", "E4", "role grants scoring exemptions"},
  {"PeerPolicy::applies", "method", "crates/network-libp2p/src/peers/policy.rs:140-143", "E4, E5", "whether a penalty counts"},
  {"AllPeers::process_penalty", "method", "crates/network-libp2p/src/peers/all_peers.rs:311-354", "E5, E8", "policy-filtered penalty to ban or disconnect"},
  {"PeerManager::forgive_temporarily_banned", "method", "crates/network-libp2p/src/peers/manager.rs:1823-1831", "E4, E8", "committee members leave the temp-ban cache"},
  {"BannedPeers::ip_banned", "method", "crates/network-libp2p/src/peers/banned.rs:126-128", "E8", "IP ban by banned-peer count"},
  {"BANNED_PEERS_PER_IP_THRESHOLD", "const", "crates/network-libp2p/src/peers/banned.rs:21-21", "E8", "1"},
  {"BannedPeerCache::insert", "method", "crates/network-libp2p/src/peers/cache.rs:137-170", "E1, E8", "capped at `max_len`"},
  {"PeerManager::peer_limit_reached", "method", "crates/network-libp2p/src/peers/manager.rs:1301-1310", "E7", "dial and listen peer limits"},
  {"PeerManager::prune_connected_peers", "method", "crates/network-libp2p/src/peers/manager.rs:1504-1535", "E5, E7", "prune above the target peer count"},
  {"PeerManager::process_peer_exchange", "method", "crates/network-libp2p/src/peers/manager.rs:1555-1593", "E1, E7", "discovery set cap"},
  {"MAX_PEER_EXCHANGE_ENTRIES", "const", "crates/network-libp2p/src/peers/types.rs:155-155", "E1, E7", "128"},
  {"PublicConnectionShare::reserve", "method", "crates/network-libp2p/src/peers/public_share.rs:75-91", "E3, E7", "public share and per-peer ceiling"},
  {"MAX_ESTABLISHED_CONNECTIONS", "const", "crates/network-libp2p/src/consensus.rs:255-255", "E3, E7", "128"},
  {"PRIVILEGED_ESTABLISHED_CONNECTION_RESERVE", "const", "crates/network-libp2p/src/consensus.rs:267-267", "E3", "50"},
  {"MAX_ESTABLISHED_CONNECTIONS_PER_PUBLIC_PEER", "const", "crates/network-libp2p/src/consensus.rs:276-276", "E3, E7", "2"},
  {"ReservedPool::try_acquire", "method", "crates/network-libp2p/src/sync/admission.rs:119-126", "E3, E4", "committee reserve, then the public pool"},
  {"HoldBudget::try_lease", "method", "crates/network-libp2p/src/sync/admission.rs:284-292", "E2, E5", "leaky budget per key"},
  {"ClassPermits::try_acquire", "method", "crates/network-libp2p/src/serve_permits.rs:174-198", "E2, E3", "class semaphore and a per-peer cap"},
  {"MAX_PERMITS_PER_PEER", "const", "crates/network-libp2p/src/serve_permits.rs:64-64", "E2, E3", "2"},
  {"admit_and_serve_sync_stream", "fn", "crates/consensus/primary/src/network/mod.rs:1144-1237", "E2, E3", "read bound, serve pools, stall charge"},
  {"MAX_CONCURRENT_EPOCH_STREAMS", "const", "crates/consensus/primary/src/network/mod.rs:78-78", "E2, E3", "5"},
  {"COMMITTEE_RESERVED_SYNC_STREAMS", "const", "crates/consensus/primary/src/network/mod.rs:89-89", "E3", "1"},
  {"MAX_BATCH_DIGESTS_PER_REQUEST", "const", "crates/consensus/worker/src/network/mod.rs:91-91", "E2", "500"},
  {"decode_message", "fn", "crates/network-libp2p/src/codec.rs:32-101", "E1, E2", "size caps before and after decompression"},
  {"read_frame", "fn", "crates/network-libp2p/src/sync/frame.rs:223-234", "E2", "frame size bound"},
  {"MAX_SYNC_REQUEST_FRAME_SIZE", "const", "crates/consensus/primary/src/network/mod.rs:322-322", "E1, E2", "4 MiB"},
  {"gossipsub_config", "fn", "crates/network-libp2p/src/gossip_config.rs:212-238", "E2, E6", "heartbeat, validation, size caps"},
  {"GOSSIP_MAX_TRANSMIT_SIZE", "const", "crates/network-libp2p/src/gossip_config.rs:79-79", "E2, E6", "frame bound plus read chunk"},
  {"RequestHandler::process_gossip (worker)", "method", "crates/consensus/worker/src/network/handler.rs:218-290", "E2, E6", "topic and epoch check, prefetch"},
  {"ConsensusNetwork::verify_gossip", "method", "crates/network-libp2p/src/consensus.rs:2741-2766", "E4, E6", "size cap, publishers per topic"},
  {"Budget::acquire", "method", "crates/network-libp2p/src/source_admission/core.rs:162-198", "E7, E8", "process, peer, address and prefix caps"},
  {"KadStore::put_with_timestamp", "method", "crates/network-libp2p/src/kad.rs:598-661", "E1, E9", "retention gate, value and record caps"},
  {"KAD_MAX_STORED_RECORDS", "const", "crates/network-libp2p/src/peers/manager.rs:128-128", "E1", "1024"},
  {"RecordTimestamp::supersedes", "method", "crates/network-libp2p/src/freshness.rs:57-76", "E9", "newer signed record wins; future skew clamp"},
  {"FUTURE_SKEW", "const", "crates/network-libp2p/src/freshness.rs:13-13", "E9", "300 s"},
  {"RecordExchange::allow_request", "method", "crates/network-libp2p/src/record_exchange.rs:59-63", "E1, E9", "pending and interval caps"},
  {"ConsensusNetwork::record_freshness", "method", "crates/network-libp2p/src/consensus.rs:3459-3484", "E9", "freshness check before the put: same value is Identical; a different value that does not supersede the cached record is Older; Q-S9-7 (a), Q-S9-9 (a)"},
  {"KadStore::retains", "method", "crates/network-libp2p/src/kad.rs:460-462", "E1", "the store keeps a row only if an owner retains it; no retention means every key; Q-S9-8 (a)"},
  {"RecordRetention::retains", "method", "crates/network-libp2p/src/retention.rs:198-208", "E1", "owner gate (required, tracked or connected key) and the `max_records` bound; Q-S9-8 (a)"},
  {"encode_message", "fn", "crates/network-libp2p/src/codec.rs:113-155", "E2", "encode cap (codec.rs:135); Q-S10-3 (a)"},
  {"RequestHandler::process_gossip (primary)", "method", "crates/consensus/primary/src/network/handler.rs:340-634", "E1, E6", "topic and checks before the signature; certificate tally (handler.rs:445-550); Q-S10-1 (a), Q-S10-4 (a)"},
  {"RequestHandler::record_epoch_vote", "method", "crates/consensus/primary/src/network/handler.rs:322-333", "E1", "epoch votes cache, eviction at the cap"},
  {"MAX_CONSENSUS_CERTS", "const", "crates/consensus/primary/src/network/mod.rs:132-132", "E1", "20"},
  {"MAX_EPOCH_VOTES", "const", "crates/consensus/primary/src/network/mod.rs:142-142", "E1", "1024"},
  {"MAX_TALLIES_PER_SIGNER_PER_NUMBER", "const", "crates/consensus/primary/src/network/mod.rs:149-149", "E1", "2"},
  {"REJECTED_BATCH_DIGESTS_CAPACITY", "const", "crates/consensus/worker/src/network/handler.rs:57-58", "E1", "1024"},
  {"MAX_CONCURRENT_GOSSIP_PREFETCHES", "const", "crates/consensus/worker/src/network/mod.rs:114-114", "E1", "8"},
  {"GOSSIP_READ_CHUNK", "const", "crates/network-libp2p/src/gossip_config.rs:52-52", "E2, E6", "8192; OI-27"},
  {"try_admit_prefetch", "fn", "crates/consensus/worker/src/network/handler.rs:123-134", "E1", "prefetch pool: shed at the cap before the dedup check"},
  {"RequestHandler::record_validation_failure", "method", "crates/consensus/worker/src/network/handler.rs:204-209", "E1", "rejected batch cache insert on body faults only (`is_body_fault`), LRU at the cap"},
};

static const LawRow LAW_ROWS[] = {
  {"O1", "DISCHARGED", "OOM", "For each trace, the memory measure stays at or below a cap. The measure counts bytes held in queues, caches, pending-request maps, peer tables and kad records. The cap depends only on `Params` (cited limits). It never depends on the trace length or on the attacker volume."},
  {"D1", "DISCHARGED", "DoS, amplification", "Honest work units (bytes sent, decode steps, store reads) are at most `a * attacker bytes + b`, per peer and in total."},
  {"D2", "DISCHARGED", "DoS, reserved capacity", "Committee peers keep `k` inbound slots or permits under any flood."},
  {"D3", "DISCHARGED", "DoS, bounded response", "In each trace that meets the window premise of sec 2.2, a request from an honest committee peer that the span admits gets its response or an explicit refusal `Outcome` within `t` step events. `t` and `w` depend only on `Params`. The premise is part of the law. That the runtime scheduler meets it is EXTERNAL (law X3). Q-S0-11 (b), Q-S1-1 to Q-S1-3."},
  {"P1", "DISCHARGED", "Privilege escalation", "A role lattice comes from the span, for example `unknown < known < committee < trusted < self`. No event from a peer at role `r` changes state that the span reserves for a role above `r` (non-interference on the high projection). This covers ban lifting, score reset, slot reservation and gossip topic authority."},
  {"A1", "DISCHARGED", "Arbitrage, resource", "No cycle of attacker actions gives a net gain in a scored resource (peer score, permits, slots, bandwidth credit, retention priority) at no net cost. This is the no-positive-cycle rule of exchange rates."},
  {"A2", "DISCHARGED", "Arbitrage, information", "The lead (in trace steps) that one peer gets over another, when it learns a batch or a certificate by gossip fan-out, has a bound. FOR USER ATTENTION (Q-S0-13)."},
  {"E1", "DISCHARGED", "Eclipse", "The attacker cannot fill all the peer slots."},
  {"E2", "DISCHARGED", "Ban evasion", "A fresh PeerId after a ban gets no more than the budget of a new peer."},
  {"E3", "DISCHARGED", "Stale or replayed records", "A record outside the freshness window, or a replayed record, is a `reject`, never a state change (`freshness.rs`, `kad.rs`, `record_exchange.rs`)."},
  {"S1", "ASSUMED", "Crypto, signature unforgeability", "The adversary cannot forge a BLS or an ed25519 signature (law S1, ASSUMED)."},
  {"H1", "ASSUMED", "Crypto, hash collision resistance", "The adversary cannot find a hash collision (law H1, ASSUMED)."},
  {"C1", "AT TARGET", "Differential test, eval", "The Wasm module agrees with `langc eval` on the trace corpus."},
  {"C2", "AT TARGET", "Differential test, T2 report", "The T2 report agrees with `check --json`."},
  {"X1", "EXTERNAL", "Numbers, IEEE f64", "The gap from fixed point to IEEE `f64`. The model reads each score as a fixed-point integer at a cited scale; the gap to IEEE `f64` is EXTERNAL (law X1)."},
  {"X2", "EXTERNAL", "Concurrency, await grain", "Races below the await grain. A race inside one step is out of scope (EXTERNAL, law X2)."},
  {"X3", "EXTERNAL", "Environment, transport and scheduler", "The transport, the libp2p internals and the runtime scheduler, also that the scheduler meets the window premise of law D3."},
};

size_t base_count(void) { return sizeof BASE_ROWS / sizeof BASE_ROWS[0]; }

const BaseRow *base_at(size_t index) { return index < base_count() ? &BASE_ROWS[index] : NULL; }

const BaseRow *base_find(const char *name) {
  if (name == NULL) return NULL;
  for (size_t i = 0; i < base_count(); i++) {
    if (strcmp(BASE_ROWS[i].name, name) == 0) return &BASE_ROWS[i];
  }
  return NULL;
}

size_t law_count(void) { return sizeof LAW_ROWS / sizeof LAW_ROWS[0]; }

const LawRow *law_at(size_t index) { return index < law_count() ? &LAW_ROWS[index] : NULL; }

const LawRow *law_find(const char *id) {
  if (id == NULL) return NULL;
  for (size_t i = 0; i < law_count(); i++) {
    if (strcmp(LAW_ROWS[i].id, id) == 0) return &LAW_ROWS[i];
  }
  return NULL;
}
