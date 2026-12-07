/* Frozen T1 Wasm ABI implementation for rampart-lang S14 (rampartd).
 * Matches docs/T1-ABI.md (52fb9067) and domain/t1.lang (cbb22fe9). */
#include "abi.h"

#include <stdio.h>
#include <string.h>

static void set_err(char *buf, size_t cap, const char *msg) {
  if (buf != NULL && cap > 0u) snprintf(buf, cap, "%s", msg);
}

static uint64_t norm_flag(uint64_t v) { return v != 0u ? 1u : 0u; }

const char *abi_err_str(AbiErr err) {
  switch (err) {
    case ABI_OK: return "ok";
    case ABI_ERR_BOUND: return "list length exceeds static LIST_BOUNDS";
    case ABI_ERR_EXPORT: return "missing or mismatched T1 export";
    case ABI_ERR_MEMORY: return "missing exported memory or offset out of range";
    case ABI_ERR_WASM: return "wasm runtime error";
    case ABI_ERR_TRAP: return "wasm trap";
    case ABI_ERR_DECODE: return "invalid ABI output length or word";
  }
  return "unknown abi error";
}

/* ---- 23 static LIST_BOUNDS descriptors ---- */

static const AbiListDesc ABI_LISTS[ABI_LIST_FAMILY_COUNT] = {
  {ABI_LIST_IP_LIST,          "IpList",          16u,   1u,   136u},
  {ABI_LIST_PREFETCH_POOL,    "PrefetchPool",     8u,   1u,    72u},
  {ABI_LIST_TEMP_BANS,        "TempBans",       100u,   2u,  1608u},
  {ABI_LIST_CMD_QUEUE,        "CmdQueue",       100u,   1u,   808u},
  {ABI_LIST_HELD,             "Held",           128u,   2u,  2056u},
  {ABI_LIST_RESERVES,         "Reserves",        64u,   2u,  1032u},
  {ABI_LIST_BLS_KEYS,         "BlsKeys",         64u,   1u,   520u},
  {ABI_LIST_KEY_COUNTS,       "KeyCounts",      128u,   2u,  2056u},
  {ABI_LIST_IP_COUNTS,        "IpCounts",       128u,   2u,  2056u},
  {ABI_LIST_PEER_IDS,         "PeerIds",        128u,   1u,  1032u},
  {ABI_LIST_ROLES,            "Roles",          128u,   7u,  7176u},
  {ABI_LIST_ADDRS,            "Addrs",            8u,   3u,   200u},
  {ABI_LIST_RECORD_KEYS,      "RecordKeys",      64u,   1u,   520u},
  {ABI_LIST_ATTEMPTS,         "Attempts",        64u,   2u,  1032u},
  {ABI_LIST_GAP_STEPS,        "GapSteps",        64u,   1u,   520u},
  {ABI_LIST_EVENT_QUEUE,      "EventQueue",     128u,   2u,  2056u},
  {ABI_LIST_KAD_STORE,        "KadStore",      1024u,   5u, 40968u},
  {ABI_LIST_EPOCH_VOTES,      "EpochVotes",    1024u,   3u, 24584u},
  {ABI_LIST_REJECTED_BATCHES, "RejectedBatches",1024u,  1u,  8200u},
  {ABI_LIST_PEER_TABLE,       "PeerTable",      128u,  27u, 27656u},
  {ABI_LIST_DISCOVERY,        "Discovery",      128u,  26u, 26632u},
  {ABI_LIST_EXCHANGE,         "Exchange",       128u,  28u, 28680u},
  {ABI_LIST_CERT_TALLIES,     "CertTallies",     64u,  68u, 34824u}
};

const AbiListDesc *abi_list_desc(AbiListFamily fam) {
  return fam < ABI_LIST_FAMILY_COUNT ? &ABI_LISTS[fam] : NULL;
}

/* ---- 47 frozen T1 entry descriptors ---- */

#define L_PAD ABI_LIST_IP_LIST
#define IN0 0u, {L_PAD, L_PAD, L_PAD, L_PAD, L_PAD, L_PAD}
#define IN1(a) 1u, {a, L_PAD, L_PAD, L_PAD, L_PAD, L_PAD}
#define IN2(a, b) 2u, {a, b, L_PAD, L_PAD, L_PAD, L_PAD}
#define IN3(a, b, c) 3u, {a, b, c, L_PAD, L_PAD, L_PAD}
#define IN4(a, b, c, d) 4u, {a, b, c, d, L_PAD, L_PAD}
#define IN5(a, b, c, d, e) 5u, {a, b, c, d, e, L_PAD}
#define IN6(a, b, c, d, e, f) 6u, {a, b, c, d, e, f}
#define OUT0 0u, {L_PAD, L_PAD, L_PAD, L_PAD}
#define OUT1(a) 1u, {a, L_PAD, L_PAD, L_PAD}
#define OUT2(a, b) 2u, {a, b, L_PAD, L_PAD}
#define OUT3(a, b, c) 3u, {a, b, c, L_PAD}
#define OUT4(a, b, c, d) 4u, {a, b, c, d}

static const AbiEntryDesc ABI_ENTRIES[ABI_ENTRY_COUNT] = {
  {ABI_ENTRY_SCORE_PENALTY,     "scorePenaltyT1",     10u, 1, 6u, IN0, OUT0, 256u},
  {ABI_ENTRY_SCORE_DECAY,       "scoreDecayT1",       10u, 1, 6u, IN0, OUT0, 256u},
  {ABI_ENTRY_POLICY_GRANT,      "policyGrantT1",       6u, 1, 5u, IN0, OUT0, 256u},
  {ABI_ENTRY_POLICY_APPLIES,    "policyAppliesT1",     7u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_PROCESS_PENALTY,   "processPenaltyT1",   14u, 1, 3u,
    IN2(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS),
    OUT3(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_IP_LIST), 59816u},
  {ABI_ENTRY_REPORT_PENALTY,    "reportPenaltyT1",    16u, 1, 2u,
    IN4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE),
    OUT4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE), 67008u},
  {ABI_ENTRY_TEMP_BAN_INSERT,   "tempBanInsertT1",     3u, 1, 2u,
    IN1(ABI_LIST_TEMP_BANS), OUT1(ABI_LIST_TEMP_BANS), 3472u},
  {ABI_ENTRY_TEMP_BAN_EXPIRE,   "tempBanExpireT1",     2u, 1, 0u,
    IN1(ABI_LIST_TEMP_BANS), OUT1(ABI_LIST_TEMP_BANS), 3472u},
  {ABI_ENTRY_TEMP_BAN_FORGIVE,  "tempBanForgiveT1",    0u, 1, 0u,
    IN2(ABI_LIST_PEER_IDS, ABI_LIST_TEMP_BANS), OUT1(ABI_LIST_TEMP_BANS), 4504u},
  {ABI_ENTRY_SHARE_RESERVE,     "shareReserveT1",      4u, 1, 3u,
    IN1(ABI_LIST_HELD), OUT1(ABI_LIST_HELD), 4368u},
  {ABI_ENTRY_SHARE_RELEASE,     "shareReleaseT1",      3u, 1, 2u,
    IN1(ABI_LIST_HELD), OUT1(ABI_LIST_HELD), 4368u},
  {ABI_ENTRY_POOL_ACQUIRE,      "poolAcquireT1",       4u, 1, 3u,
    IN1(ABI_LIST_RESERVES), OUT1(ABI_LIST_RESERVES), 2320u},
  {ABI_ENTRY_POOL_RELEASE,      "poolReleaseT1",       4u, 1, 2u,
    IN1(ABI_LIST_RESERVES), OUT1(ABI_LIST_RESERVES), 2320u},
  {ABI_ENTRY_BUDGET_ACQUIRE,    "budgetAcquireT1",     9u, 1, 2u,
    IN3(ABI_LIST_KEY_COUNTS, ABI_LIST_KEY_COUNTS, ABI_LIST_KEY_COUNTS),
    OUT3(ABI_LIST_KEY_COUNTS, ABI_LIST_KEY_COUNTS, ABI_LIST_KEY_COUNTS), 12592u},
  {ABI_ENTRY_CONN_HOOK,         "connHookT1",          9u, 1, 3u,
    IN6(ABI_LIST_ROLES, ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS,
        ABI_LIST_EVENT_QUEUE, ABI_LIST_HELD),
    OUT1(ABI_LIST_HELD), 44920u},
  {ABI_ENTRY_CONN_CONNECTED,    "connConnectedT1",    16u, 1, 3u,
    IN5(ABI_LIST_ROLES, ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS,
        ABI_LIST_EVENT_QUEUE),
    OUT4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE), 74184u},
  {ABI_ENTRY_CONN_CLOSED,       "connClosedT1",       13u, 1, 2u,
    IN5(ABI_LIST_ROLES, ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS,
        ABI_LIST_EVENT_QUEUE),
    OUT4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE), 74184u},
  {ABI_ENTRY_COMMITTEE_UPDATE,  "committeeUpdateT1",   6u, 1, 2u,
    IN5(ABI_LIST_PEER_IDS, ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS,
        ABI_LIST_EVENT_QUEUE),
    OUT4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE), 68040u},
  {ABI_ENTRY_EXCHANGE,          "exchangeT1",          4u, 1, 0u,
    IN3(ABI_LIST_IP_COUNTS, ABI_LIST_EXCHANGE, ABI_LIST_DISCOVERY),
    OUT1(ABI_LIST_DISCOVERY), 84256u},
  {ABI_ENTRY_PRUNE,             "pruneT1",            12u, 1, 2u,
    IN6(ABI_LIST_ROLES, ABI_LIST_PEER_IDS, ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS,
        ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE),
    OUT4(ABI_LIST_PEER_TABLE, ABI_LIST_IP_COUNTS, ABI_LIST_TEMP_BANS, ABI_LIST_EVENT_QUEUE), 75216u},
  {ABI_ENTRY_HOLD_STEP,         "holdStepT1",          7u, 1, 3u, IN0, OUT0, 256u},
  {ABI_ENTRY_FRAME_READ,        "frameReadT1",         4u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_FRAME_SERVE,       "frameServeT1",        5u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_CLASS_ACQUIRE,     "classAcquireT1",      5u, 1, 2u, IN0, OUT0, 256u},
  {ABI_ENTRY_CLASS_RELEASE,     "classReleaseT1",      4u, 1, 2u, IN0, OUT0, 256u},
  {ABI_ENTRY_SYNC_OPENING_ADMIT,"syncOpeningAdmitT1", 12u, 1, 1u,
    IN1(ABI_LIST_RESERVES), OUT0, 1288u},
  {ABI_ENTRY_SYNC_SERVE_ADMIT,  "syncServeAdmitT1",   12u, 1, 1u,
    IN1(ABI_LIST_RESERVES), OUT0, 1288u},
  {ABI_ENTRY_SYNC_SERVE_DROP,   "syncServeDropT1",     7u, 1, 2u, IN0, OUT0, 256u},
  {ABI_ENTRY_SYNC_MILD_COUNT,   "syncMildCountT1",     3u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_AMP_STEP,          "ampStepT1",           5u, 1, 3u, IN0, OUT0, 256u},
  {ABI_ENTRY_SYNC_BOUND,        "syncBoundT1",         2u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_STAMP_SUPERSEDES,  "stampSupersedesT1",   7u, 0, 0u, IN0, OUT0,   0u},
  {ABI_ENTRY_KAD_PUT,           "kadPutT1",           14u, 1, 1u,
    IN2(ABI_LIST_RECORD_KEYS, ABI_LIST_KAD_STORE), OUT1(ABI_LIST_KAD_STORE), 82712u},
  {ABI_ENTRY_KAD_ACCEPT,        "kadAcceptT1",        15u, 1, 1u,
    IN2(ABI_LIST_RECORD_KEYS, ABI_LIST_KAD_STORE), OUT1(ABI_LIST_KAD_STORE), 82712u},
  {ABI_ENTRY_RX_REQUEST,        "rxRequestT1",         5u, 1, 1u,
    IN2(ABI_LIST_PEER_IDS, ABI_LIST_ATTEMPTS), OUT2(ABI_LIST_PEER_IDS, ABI_LIST_ATTEMPTS), 4384u},
  {ABI_ENTRY_CMD_SEND,          "cmdSendT1",           3u, 1, 1u,
    IN1(ABI_LIST_CMD_QUEUE), OUT1(ABI_LIST_CMD_QUEUE), 1872u},
  {ABI_ENTRY_CMD_POP,           "cmdPopT1",            0u, 1, 0u,
    IN1(ABI_LIST_CMD_QUEUE), OUT1(ABI_LIST_CMD_QUEUE), 1872u},
  {ABI_ENTRY_EPOCH_VOTES,       "epochVotesT1",        3u, 1, 0u,
    IN1(ABI_LIST_EPOCH_VOTES), OUT1(ABI_LIST_EPOCH_VOTES), 49424u},
  {ABI_ENTRY_CERT_TALLY,        "certTallyT1",         4u, 1, 1u,
    IN1(ABI_LIST_CERT_TALLIES), OUT1(ABI_LIST_CERT_TALLIES), 69904u},
  {ABI_ENTRY_REJECTED_BATCH,    "rejectedBatchT1",     3u, 1, 0u,
    IN1(ABI_LIST_REJECTED_BATCHES), OUT1(ABI_LIST_REJECTED_BATCHES), 16656u},
  {ABI_ENTRY_PREFETCH_ADMIT,    "prefetchAdmitT1",     2u, 1, 1u,
    IN1(ABI_LIST_PREFETCH_POOL), OUT1(ABI_LIST_PREFETCH_POOL), 400u},
  {ABI_ENTRY_PREFETCH_RELEASE,  "prefetchReleaseT1",   1u, 1, 0u,
    IN1(ABI_LIST_PREFETCH_POOL), OUT1(ABI_LIST_PREFETCH_POOL), 400u},
  {ABI_ENTRY_DECODE_FRAME,      "decodeFrameT1",       7u, 1, 3u, IN0, OUT0, 256u},
  {ABI_ENTRY_ENCODE_VERDICT,    "encodeVerdictT1",     2u, 1, 1u, IN0, OUT0, 256u},
  {ABI_ENTRY_GOSSIP_VERIFY,     "gossipVerifyT1",      5u, 1, 1u,
    IN1(ABI_LIST_BLS_KEYS), OUT0, 776u},
  {ABI_ENTRY_PRIMARY_GOSSIP,    "primaryGossipT1",     9u, 1, 1u, IN0, OUT0, 256u},
  {ABI_ENTRY_WORKER_GOSSIP,     "workerGossipT1",      5u, 1, 1u, IN0, OUT0, 256u}
};

#undef L_PAD
#undef IN0
#undef IN1
#undef IN2
#undef IN3
#undef IN4
#undef IN5
#undef IN6
#undef OUT0
#undef OUT1
#undef OUT2
#undef OUT3
#undef OUT4

const AbiEntryDesc *abi_entry_desc(AbiEntryId id) {
  return id < ABI_ENTRY_COUNT ? &ABI_ENTRIES[id] : NULL;
}

int abi_entry_by_name(const char *name, AbiEntryId *out) {
  uint32_t i;
  if (name == NULL) return 0;
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    if (strcmp(ABI_ENTRIES[i].name, name) == 0) {
      if (out != NULL) *out = (AbiEntryId)i;
      return 1;
    }
  }
  return 0;
}

uint64_t abi_entry_in_offset(AbiEntryId id, uint32_t list_idx) {
  const AbiEntryDesc *d = abi_entry_desc(id);
  uint64_t off = ABI_HOST_IN_BASE;
  uint32_t i;
  if (d == NULL || !d->is_host || list_idx >= d->n_in_lists) return 0u;
  for (i = 0u; i < list_idx; i++) off += ABI_LISTS[d->in_lists[i]].buffer_bytes;
  return off;
}

uint64_t abi_entry_out_offset(AbiEntryId id, uint32_t list_idx) {
  const AbiEntryDesc *d = abi_entry_desc(id);
  uint64_t off = ABI_HOST_IN_BASE;
  uint32_t i;
  if (d == NULL || !d->is_host || list_idx >= d->n_out_lists) return 0u;
  for (i = 0u; i < d->n_in_lists; i++) off += ABI_LISTS[d->in_lists[i]].buffer_bytes;
  for (i = 0u; i < list_idx; i++) off += ABI_LISTS[d->out_lists[i]].buffer_bytes;
  return off;
}

/* ---- Verdict and domain enum name tables (docs/T1-ABI.md section 2) ---- */

typedef struct {
  const char *const *names;
  uint32_t count;
} AbiEnumTable;

static const char *const ENUM_REPUTATION[3] = {"Trusted", "Disconnected", "Banned"};
static const char *const ENUM_SHARE_RESULT[3] = {"Ok", "Full", "PerPeerFull"};
static const char *const ENUM_PERMIT_SOURCE[3] = {"None", "Reserve", "Public"};
static const char *const ENUM_ADMIT_RESULT[6] = {
  "Ok", "ProcessFull", "PeerFull", "AddressFull", "PrefixFull", "SourcesFull"
};
static const char *const ENUM_HOOK_RESULT[5] = {
  "Ok", "Local", "Banned", "ShareFull", "PerPeerFull"
};
static const char *const ENUM_CONNECT_RESULT[2] = {"Ok", "Dropped"};
static const char *const ENUM_SYNC_ADMIT[3] = {"Granted", "DenyBusy", "DenyAtCapacity"};
static const char *const ENUM_KAD_VERDICT[4] = {
  "kadStored", "kadOlder", "kadMaxRecords", "kadValueTooLarge"
};
static const char *const ENUM_CMD_SEND_VERDICT[2] = {"Queued", "Full"};
static const char *const ENUM_CERT_TALLY_VERDICT[4] = {
  "ctRecorded", "ctQuorumCleared", "ctDupSigner", "ctEquivocationDrop"
};
static const char *const ENUM_PREFETCH_VERDICT[3] = {"Admitted", "ShedFull", "DupInFlight"};
static const char *const ENUM_DECODE_VERDICT[5] = {
  "decOk", "decTooLarge", "decBadBodyCap", "decShortBody", "decLenMismatch"
};
static const char *const ENUM_ENCODE_VERDICT[2] = {"Ok", "TooLarge"};
static const char *const ENUM_GOSSIP_ACCEPTANCE[3] = {
  "Accept", "RejectTooLarge", "RejectUnauthorized"
};
static const char *const ENUM_PRIMARY_GOSSIP_VERDICT[8] = {
  "Accept", "Ignore", "DecodeErr", "InvalidTopic",
  "InvalidCert", "NotInCommittee", "BadSig", "InvalidEpochVote"
};
static const char *const ENUM_WORKER_GOSSIP_VERDICT[5] = {
  "wgPrefetch", "wgIgnore", "wgDecodeErr", "wgInvalidTopic", "wgEpochMismatch"
};
static const char *const ENUM_PEER_ACTION[5] = {
  "None", "Ban", "Disconnect", "DisconnectPx", "Unban"
};
static const char *const ENUM_CONN_STATUS[6] = {
  "Unknown", "Connected", "Dialing", "Disconnecting", "Disconnected", "Banned"
};
static const char *const ENUM_PEER_EVENT[6] = {
  "Banned", "Unbanned", "Disconnect", "DisconnectPx", "PeerConnected", "PeerDisconnected"
};
static const char *const ENUM_EVICTED[2] = {"evictedNone", "evictedOne"};
static const char *const ENUM_PENALTY_HISTORY[2] = {"histLoadOnly", "histProtocol"};

static const AbiEnumTable ABI_ENUMS[ABI_ENUM_FAMILY_COUNT] = {
  {ENUM_REPUTATION,            3u},
  {ENUM_SHARE_RESULT,          3u},
  {ENUM_PERMIT_SOURCE,         3u},
  {ENUM_ADMIT_RESULT,          6u},
  {ENUM_HOOK_RESULT,           5u},
  {ENUM_CONNECT_RESULT,        2u},
  {ENUM_SYNC_ADMIT,            3u},
  {ENUM_KAD_VERDICT,           4u},
  {ENUM_CMD_SEND_VERDICT,      2u},
  {ENUM_CERT_TALLY_VERDICT,    4u},
  {ENUM_PREFETCH_VERDICT,      3u},
  {ENUM_DECODE_VERDICT,        5u},
  {ENUM_ENCODE_VERDICT,        2u},
  {ENUM_GOSSIP_ACCEPTANCE,     3u},
  {ENUM_PRIMARY_GOSSIP_VERDICT,8u},
  {ENUM_WORKER_GOSSIP_VERDICT, 5u},
  {ENUM_PEER_ACTION,           5u},
  {ENUM_CONN_STATUS,           6u},
  {ENUM_PEER_EVENT,            6u},
  {ENUM_EVICTED,               2u},
  {ENUM_PENALTY_HISTORY,       2u}
};

const char *abi_enum_name(AbiEnumFamily fam, uint64_t tag) {
  if (fam >= ABI_ENUM_FAMILY_COUNT) return NULL;
  return tag < (uint64_t)ABI_ENUMS[fam].count ? ABI_ENUMS[fam].names[tag] : NULL;
}

uint32_t abi_enum_count(AbiEnumFamily fam) {
  return fam < ABI_ENUM_FAMILY_COUNT ? ABI_ENUMS[fam].count : 0u;
}

int abi_enum_parse(AbiEnumFamily fam, const char *name, uint64_t *out) {
  uint32_t i;
  if (fam >= ABI_ENUM_FAMILY_COUNT || name == NULL) return 0;
  for (i = 0u; i < ABI_ENUMS[fam].count; i++) {
    if (strcmp(ABI_ENUMS[fam].names[i], name) == 0) {
      if (out != NULL) *out = (uint64_t)i;
      return 1;
    }
  }
  return 0;
}

/* ---- Module export binding ---- */

AbiErr abi_bind(const WasmModule *m, AbiExports *out, char *errbuf, size_t errcap) {
  WasmInfo info;
  uint32_t i;
  uint64_t max_heap = 0u;
  if (m == NULL || out == NULL) {
    set_err(errbuf, errcap, "null module or export table");
    return ABI_ERR_EXPORT;
  }
  memset(out, 0, sizeof *out);
  wasm_module_info(m, &info);
  if (!wasm_has_memory_export(m, "memory")) {
    set_err(errbuf, errcap, "T1 module must export linear memory as 'memory'");
    return ABI_ERR_MEMORY;
  }
  out->mem_bytes = (size_t)info.mem_pages * (size_t)WASM_PAGE_BYTES;
  for (i = 0u; i < ABI_ENTRY_COUNT; i++) {
    const AbiEntryDesc *d = &ABI_ENTRIES[i];
    uint32_t fidx = 0u, nparams = 0u, nresults = 0u;
    if (!wasm_find_export_func(m, d->name, &fidx, &nparams, &nresults)) {
      if (errbuf != NULL && errcap > 0u)
        snprintf(errbuf, errcap, "missing export %s", d->name);
      return ABI_ERR_EXPORT;
    }
    if (nparams != d->scalar_params || nresults != 1u) {
      if (errbuf != NULL && errcap > 0u)
        snprintf(errbuf, errcap, "arity mismatch on %s (got %u->%u, want %u->1)",
                 d->name, (unsigned)nparams, (unsigned)nresults, (unsigned)d->scalar_params);
      return ABI_ERR_EXPORT;
    }
    if (!wasm_func_has_i64_signature(m, fidx)) {
      if (errbuf != NULL && errcap > 0u)
        snprintf(errbuf, errcap, "type mismatch on %s (expected i64 parameters and result)", d->name);
      return ABI_ERR_EXPORT;
    }
    out->func_idx[i] = fidx;
    if (d->heap_base > max_heap) max_heap = d->heap_base;
  }
  if ((uint64_t)out->mem_bytes < max_heap) {
    set_err(errbuf, errcap, "T1 linear memory is smaller than max heap_base");
    return ABI_ERR_MEMORY;
  }
  return ABI_OK;
}

void abi_call_ctx_init(AbiCallCtx *ctx, WasmInstance *inst, const AbiExports *exp,
                       uint64_t step_limit) {
  memset(ctx, 0, sizeof *ctx);
  ctx->inst = inst;
  ctx->exp = exp;
  ctx->step_limit = step_limit;
}

/* ---- Linear-memory buffer check and depth-1 / depth-2 pack & unpack ---- */

static AbiErr check_buf(const WasmInstance *inst, uint64_t off, AbiListFamily fam) {
  uint64_t mem = (uint64_t)wasm_mem_bytes(inst);
  uint64_t bytes = (uint64_t)ABI_LISTS[fam].buffer_bytes;
  if (inst == NULL || (off % 8u) != 0u || off > mem || bytes > mem - off) return ABI_ERR_MEMORY;
  return ABI_OK;
}

static AbiErr write_words(WasmInstance *inst, uint64_t off, const uint64_t *w, size_t n) {
  WasmErr err = wasm_mem_write_u64s(inst, off, w, n);
  if (err == WASM_OK) return ABI_OK;
  return err == WASM_TRAP_OOB ? ABI_ERR_MEMORY : ABI_ERR_WASM;
}

static AbiErr read_words(const WasmInstance *inst, uint64_t off, uint64_t *w, size_t n) {
  WasmErr err = wasm_mem_read_u64s(inst, off, w, n);
  if (err == WASM_OK) return ABI_OK;
  return err == WASM_TRAP_OOB ? ABI_ERR_MEMORY : ABI_ERR_WASM;
}

static AbiErr pack_u64_list(WasmInstance *inst, uint64_t off, AbiListFamily fam,
                            uint64_t len, const uint64_t *items) {
  AbiErr err;
  if (len > (uint64_t)ABI_LISTS[fam].bound) return ABI_ERR_BOUND;
  err = check_buf(inst, off, fam);
  if (err != ABI_OK) return err;
  err = write_words(inst, off, &len, 1u);
  if (err != ABI_OK || len == 0u) return err;
  return write_words(inst, off + 8u, items, (size_t)len);
}

static AbiErr unpack_u64_list(const WasmInstance *inst, uint64_t off, AbiListFamily fam,
                              uint64_t *len_out, uint64_t *items_out) {
  uint64_t len = 0u;
  AbiErr err = check_buf(inst, off, fam);
  if (err != ABI_OK) return err;
  err = read_words(inst, off, &len, 1u);
  if (err != ABI_OK) return err;
  if (len > (uint64_t)ABI_LISTS[fam].bound) return ABI_ERR_DECODE;
  *len_out = len;
  if (len == 0u) return ABI_OK;
  return read_words(inst, off + 8u, items_out, (size_t)len);
}

AbiErr abi_pack_ip_list(WasmInstance *inst, uint64_t off, const AbiIpList *src) {
  return pack_u64_list(inst, off, ABI_LIST_IP_LIST, src->len, src->items);
}
AbiErr abi_unpack_ip_list(const WasmInstance *inst, uint64_t off, AbiIpList *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_IP_LIST, &dst->len, dst->items);
}

AbiErr abi_pack_prefetch_pool(WasmInstance *inst, uint64_t off, const AbiPrefetchPool *src) {
  return pack_u64_list(inst, off, ABI_LIST_PREFETCH_POOL, src->len, src->items);
}
AbiErr abi_unpack_prefetch_pool(const WasmInstance *inst, uint64_t off, AbiPrefetchPool *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_PREFETCH_POOL, &dst->len, dst->items);
}

AbiErr abi_pack_cmd_queue(WasmInstance *inst, uint64_t off, const AbiCmdQueue *src) {
  return pack_u64_list(inst, off, ABI_LIST_CMD_QUEUE, src->len, src->items);
}
AbiErr abi_unpack_cmd_queue(const WasmInstance *inst, uint64_t off, AbiCmdQueue *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_CMD_QUEUE, &dst->len, dst->items);
}

AbiErr abi_pack_bls_keys(WasmInstance *inst, uint64_t off, const AbiBlsKeys *src) {
  return pack_u64_list(inst, off, ABI_LIST_BLS_KEYS, src->len, src->items);
}
AbiErr abi_unpack_bls_keys(const WasmInstance *inst, uint64_t off, AbiBlsKeys *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_BLS_KEYS, &dst->len, dst->items);
}

AbiErr abi_pack_peer_ids(WasmInstance *inst, uint64_t off, const AbiPeerIds *src) {
  return pack_u64_list(inst, off, ABI_LIST_PEER_IDS, src->len, src->items);
}
AbiErr abi_unpack_peer_ids(const WasmInstance *inst, uint64_t off, AbiPeerIds *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_PEER_IDS, &dst->len, dst->items);
}

AbiErr abi_pack_record_keys(WasmInstance *inst, uint64_t off, const AbiRecordKeys *src) {
  return pack_u64_list(inst, off, ABI_LIST_RECORD_KEYS, src->len, src->items);
}
AbiErr abi_unpack_record_keys(const WasmInstance *inst, uint64_t off, AbiRecordKeys *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_RECORD_KEYS, &dst->len, dst->items);
}

AbiErr abi_pack_gap_steps(WasmInstance *inst, uint64_t off, const AbiGapSteps *src) {
  return pack_u64_list(inst, off, ABI_LIST_GAP_STEPS, src->len, src->items);
}
AbiErr abi_unpack_gap_steps(const WasmInstance *inst, uint64_t off, AbiGapSteps *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_GAP_STEPS, &dst->len, dst->items);
}

AbiErr abi_pack_rejected_batches(WasmInstance *inst, uint64_t off, const AbiRejectedBatches *src) {
  return pack_u64_list(inst, off, ABI_LIST_REJECTED_BATCHES, src->len, src->items);
}
AbiErr abi_unpack_rejected_batches(const WasmInstance *inst, uint64_t off,
                                   AbiRejectedBatches *dst) {
  return unpack_u64_list(inst, off, ABI_LIST_REJECTED_BATCHES, &dst->len, dst->items);
}

/* Depth-1 multi-word carriers. */

AbiErr abi_pack_temp_bans(WasmInstance *inst, uint64_t off, const AbiTempBans *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_TEMP_BANS) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_TEMP_BANS)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].peer;
    w[1] = src->items[i].tick;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_temp_bans(const WasmInstance *inst, uint64_t off, AbiTempBans *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_TEMP_BANS)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_TEMP_BANS) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].peer = w[0];
    dst->items[i].tick = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_held(WasmInstance *inst, uint64_t off, const AbiHeld *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_HELD) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_HELD)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].conn_id;
    w[1] = src->items[i].peer;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_held(const WasmInstance *inst, uint64_t off, AbiHeld *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_HELD)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_HELD) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].conn_id = w[0];
    dst->items[i].peer = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_reserves(WasmInstance *inst, uint64_t off, const AbiReserves *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_RESERVES) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_RESERVES)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].bls_key;
    w[1] = src->items[i].free_count;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_reserves(const WasmInstance *inst, uint64_t off, AbiReserves *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_RESERVES)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_RESERVES) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].bls_key = w[0];
    dst->items[i].free_count = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_key_counts(WasmInstance *inst, uint64_t off, const AbiKeyCounts *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_KEY_COUNTS) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_KEY_COUNTS)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].key;
    w[1] = src->items[i].count;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_key_counts(const WasmInstance *inst, uint64_t off, AbiKeyCounts *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_KEY_COUNTS)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_KEY_COUNTS) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].key = w[0];
    dst->items[i].count = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_ip_counts(WasmInstance *inst, uint64_t off, const AbiIpCounts *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_IP_COUNTS) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_IP_COUNTS)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].ip;
    w[1] = src->items[i].count;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_ip_counts(const WasmInstance *inst, uint64_t off, AbiIpCounts *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_IP_COUNTS)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_IP_COUNTS) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].ip = w[0];
    dst->items[i].count = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_roles(WasmInstance *inst, uint64_t off, const AbiRoles *src) {
  uint64_t i, w[7];
  AbiErr err;
  if (src->len > ABI_CAP_ROLES) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_ROLES)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    const AbiRoleEntry *r = &src->items[i];
    w[0] = r->peer;
    w[1] = norm_flag(r->policy.admission);
    w[2] = norm_flag(r->policy.retention);
    w[3] = norm_flag(r->policy.load_exempt);
    w[4] = norm_flag(r->policy.protocol_exempt);
    w[5] = norm_flag(r->policy.record_budget);
    w[6] = norm_flag(r->admitted);
    if ((err = write_words(inst, off + 8u + 56u * i, w, 7u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_roles(const WasmInstance *inst, uint64_t off, AbiRoles *dst) {
  uint64_t i, len = 0u, w[7];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_ROLES)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_ROLES) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    AbiRoleEntry *r = &dst->items[i];
    if ((err = read_words(inst, off + 8u + 56u * i, w, 7u)) != ABI_OK) return err;
    r->peer = w[0];
    r->policy.admission = w[1];
    r->policy.retention = w[2];
    r->policy.load_exempt = w[3];
    r->policy.protocol_exempt = w[4];
    r->policy.record_budget = w[5];
    r->admitted = w[6];
  }
  return ABI_OK;
}

AbiErr abi_pack_addrs(WasmInstance *inst, uint64_t off, const AbiAddrs *src) {
  uint64_t i, w[3];
  AbiErr err;
  if (src->len > ABI_CAP_ADDRS) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_ADDRS)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].multiaddr;
    w[1] = src->items[i].ip.tag;
    w[2] = src->items[i].ip.ip;
    if ((err = write_words(inst, off + 8u + 24u * i, w, 3u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_addrs(const WasmInstance *inst, uint64_t off, AbiAddrs *dst) {
  uint64_t i, len = 0u, w[3];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_ADDRS)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_ADDRS) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 24u * i, w, 3u)) != ABI_OK) return err;
    dst->items[i].multiaddr = w[0];
    dst->items[i].ip.tag = w[1];
    dst->items[i].ip.ip = w[2];
  }
  return ABI_OK;
}

AbiErr abi_pack_attempts(WasmInstance *inst, uint64_t off, const AbiAttempts *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_ATTEMPTS) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_ATTEMPTS)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].peer;
    w[1] = src->items[i].tick;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_attempts(const WasmInstance *inst, uint64_t off, AbiAttempts *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_ATTEMPTS)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_ATTEMPTS) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].peer = w[0];
    dst->items[i].tick = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_event_queue(WasmInstance *inst, uint64_t off, const AbiEventQueue *src) {
  uint64_t i, w[2];
  AbiErr err;
  if (src->len > ABI_CAP_EVENT_QUEUE) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_EVENT_QUEUE)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].tag;
    w[1] = src->items[i].peer;
    if ((err = write_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_event_queue(const WasmInstance *inst, uint64_t off, AbiEventQueue *dst) {
  uint64_t i, len = 0u, w[2];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_EVENT_QUEUE)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_EVENT_QUEUE) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 16u * i, w, 2u)) != ABI_OK) return err;
    dst->items[i].tag = w[0];
    dst->items[i].peer = w[1];
  }
  return ABI_OK;
}

AbiErr abi_pack_kad_store(WasmInstance *inst, uint64_t off, const AbiKadStore *src) {
  uint64_t i, w[5];
  AbiErr err;
  if (src->len > ABI_CAP_KAD_STORE) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_KAD_STORE)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    const AbiKadEntry *e = &src->items[i];
    w[0] = e->rec_key;
    w[1] = e->rec_val;
    w[2] = e->rec_bytes;
    w[3] = e->sig;
    w[4] = e->eff;
    if ((err = write_words(inst, off + 8u + 40u * i, w, 5u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_kad_store(const WasmInstance *inst, uint64_t off, AbiKadStore *dst) {
  uint64_t i, len = 0u, w[5];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_KAD_STORE)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_KAD_STORE) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    AbiKadEntry *e = &dst->items[i];
    if ((err = read_words(inst, off + 8u + 40u * i, w, 5u)) != ABI_OK) return err;
    e->rec_key = w[0];
    e->rec_val = w[1];
    e->rec_bytes = w[2];
    e->sig = w[3];
    e->eff = w[4];
  }
  return ABI_OK;
}

AbiErr abi_pack_epoch_votes(WasmInstance *inst, uint64_t off, const AbiEpochVotes *src) {
  uint64_t i, w[3];
  AbiErr err;
  if (src->len > ABI_CAP_EPOCH_VOTES) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_EPOCH_VOTES)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    w[0] = src->items[i].author;
    w[1] = src->items[i].epoch;
    w[2] = src->items[i].seq;
    if ((err = write_words(inst, off + 8u + 24u * i, w, 3u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_epoch_votes(const WasmInstance *inst, uint64_t off, AbiEpochVotes *dst) {
  uint64_t i, len = 0u, w[3];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_EPOCH_VOTES)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_EPOCH_VOTES) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 24u * i, w, 3u)) != ABI_OK) return err;
    dst->items[i].author = w[0];
    dst->items[i].epoch = w[1];
    dst->items[i].seq = w[2];
  }
  return ABI_OK;
}

/* Depth-2 carriers: fixed-stride inline sub-list buffers. */

static void pack_addrs_inline(const AbiAddrs *a, uint64_t out[25]) {
  uint64_t j;
  memset(out, 0, 25u * sizeof *out);
  out[0] = a->len;
  for (j = 0u; j < a->len; j++) {
    out[1u + 3u * j] = a->items[j].multiaddr;
    out[2u + 3u * j] = a->items[j].ip.tag;
    out[3u + 3u * j] = a->items[j].ip.ip;
  }
}

static AbiErr unpack_addrs_inline(const uint64_t in[25], AbiAddrs *a) {
  uint64_t j;
  if (in[0] > ABI_CAP_ADDRS) return ABI_ERR_DECODE;
  memset(a, 0, sizeof *a);
  a->len = in[0];
  for (j = 0u; j < a->len; j++) {
    a->items[j].multiaddr = in[1u + 3u * j];
    a->items[j].ip.tag = in[2u + 3u * j];
    a->items[j].ip.ip = in[3u + 3u * j];
  }
  return ABI_OK;
}

AbiErr abi_pack_peer_table(WasmInstance *inst, uint64_t off, const AbiPeerTable *src) {
  uint64_t i, j, w[27];
  AbiErr err;
  if (src->len > ABI_CAP_PEER_TABLE) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_PEER_TABLE)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    const AbiPeerEntry *p = &src->items[i];
    if (p->ips.len > ABI_CAP_IP_LIST) return ABI_ERR_BOUND;
    memset(w, 0, sizeof w);
    w[0] = p->peer;
    w[1] = p->score.tel.neg;
    w[2] = p->score.tel.mag;
    w[3] = p->score.agg.neg;
    w[4] = p->score.agg.mag;
    w[5] = p->score.last_updated;
    w[6] = p->history;
    w[7] = p->status.tag;
    w[8] = p->status.payload;
    w[9] = p->ips.len;
    for (j = 0u; j < p->ips.len; j++) w[10u + j] = p->ips.items[j];
    w[26] = norm_flag(p->routable);
    if ((err = write_words(inst, off + 8u + 216u * i, w, 27u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_peer_table(const WasmInstance *inst, uint64_t off, AbiPeerTable *dst) {
  uint64_t i, j, len = 0u, w[27];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_PEER_TABLE)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_PEER_TABLE) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    AbiPeerEntry *p = &dst->items[i];
    if ((err = read_words(inst, off + 8u + 216u * i, w, 27u)) != ABI_OK) return err;
    if (w[9] > ABI_CAP_IP_LIST) return ABI_ERR_DECODE;
    memset(p, 0, sizeof *p);
    p->peer = w[0];
    p->score.tel.neg = w[1];
    p->score.tel.mag = w[2];
    p->score.agg.neg = w[3];
    p->score.agg.mag = w[4];
    p->score.last_updated = w[5];
    p->history = w[6];
    p->status.tag = w[7];
    p->status.payload = w[8];
    p->ips.len = w[9];
    for (j = 0u; j < p->ips.len; j++) p->ips.items[j] = w[10u + j];
    p->routable = w[26];
  }
  return ABI_OK;
}

AbiErr abi_pack_discovery(WasmInstance *inst, uint64_t off, const AbiDiscovery *src) {
  uint64_t i, w[26];
  AbiErr err;
  if (src->len > ABI_CAP_DISCOVERY) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_DISCOVERY)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    if (src->items[i].addrs.len > ABI_CAP_ADDRS) return ABI_ERR_BOUND;
    w[0] = src->items[i].peer;
    pack_addrs_inline(&src->items[i].addrs, w + 1u);
    if ((err = write_words(inst, off + 8u + 208u * i, w, 26u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_discovery(const WasmInstance *inst, uint64_t off, AbiDiscovery *dst) {
  uint64_t i, len = 0u, w[26];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_DISCOVERY)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_DISCOVERY) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 208u * i, w, 26u)) != ABI_OK) return err;
    dst->items[i].peer = w[0];
    if ((err = unpack_addrs_inline(w + 1u, &dst->items[i].addrs)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_pack_exchange(WasmInstance *inst, uint64_t off, const AbiExchange *src) {
  uint64_t i, w[28];
  AbiErr err;
  if (src->len > ABI_CAP_EXCHANGE) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_EXCHANGE)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    if (src->items[i].addrs.len > ABI_CAP_ADDRS) return ABI_ERR_BOUND;
    w[0] = src->items[i].peer;
    pack_addrs_inline(&src->items[i].addrs, w + 1u);
    w[26] = norm_flag(src->items[i].dialable);
    w[27] = norm_flag(src->items[i].in_scope);
    if ((err = write_words(inst, off + 8u + 224u * i, w, 28u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_exchange(const WasmInstance *inst, uint64_t off, AbiExchange *dst) {
  uint64_t i, len = 0u, w[28];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_EXCHANGE)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_EXCHANGE) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    if ((err = read_words(inst, off + 8u + 224u * i, w, 28u)) != ABI_OK) return err;
    dst->items[i].peer = w[0];
    if ((err = unpack_addrs_inline(w + 1u, &dst->items[i].addrs)) != ABI_OK) return err;
    dst->items[i].dialable = w[26];
    dst->items[i].in_scope = w[27];
  }
  return ABI_OK;
}

AbiErr abi_pack_cert_tallies(WasmInstance *inst, uint64_t off, const AbiCertTallies *src) {
  uint64_t i, j, w[68];
  AbiErr err;
  if (src->len > ABI_CAP_CERT_TALLIES) return ABI_ERR_BOUND;
  if ((err = check_buf(inst, off, ABI_LIST_CERT_TALLIES)) != ABI_OK) return err;
  if ((err = write_words(inst, off, &src->len, 1u)) != ABI_OK) return err;
  for (i = 0u; i < src->len; i++) {
    const AbiCertTally *c = &src->items[i];
    if (c->signers.len > ABI_CAP_BLS_KEYS) return ABI_ERR_BOUND;
    memset(w, 0, sizeof w);
    w[0] = c->digest;
    w[1] = c->seq;
    w[2] = c->count;
    w[3] = c->signers.len;
    for (j = 0u; j < c->signers.len; j++) w[4u + j] = c->signers.items[j];
    if ((err = write_words(inst, off + 8u + 544u * i, w, 68u)) != ABI_OK) return err;
  }
  return ABI_OK;
}

AbiErr abi_unpack_cert_tallies(const WasmInstance *inst, uint64_t off, AbiCertTallies *dst) {
  uint64_t i, j, len = 0u, w[68];
  AbiErr err;
  if ((err = check_buf(inst, off, ABI_LIST_CERT_TALLIES)) != ABI_OK) return err;
  if ((err = read_words(inst, off, &len, 1u)) != ABI_OK) return err;
  if (len > ABI_CAP_CERT_TALLIES) return ABI_ERR_DECODE;
  dst->len = len;
  for (i = 0u; i < len; i++) {
    AbiCertTally *c = &dst->items[i];
    if ((err = read_words(inst, off + 8u + 544u * i, w, 68u)) != ABI_OK) return err;
    if (w[3] > ABI_CAP_BLS_KEYS) return ABI_ERR_DECODE;
    memset(c, 0, sizeof *c);
    c->digest = w[0];
    c->seq = w[1];
    c->count = w[2];
    c->signers.len = w[3];
    for (j = 0u; j < c->signers.len; j++) c->signers.items[j] = w[4u + j];
  }
  return ABI_OK;
}

/* ---- Flat output header decoders ---- */

void abi_decode_score_out(const uint64_t w[6], AbiScoreOut *out) {
  out->score.tel.neg = w[0];
  out->score.tel.mag = w[1];
  out->score.agg.neg = w[2];
  out->score.agg.mag = w[3];
  out->score.last_updated = w[4];
  out->rep_tag = w[5];
}

void abi_decode_policy(const uint64_t w[5], AbiPolicy *out) {
  out->admission = w[0];
  out->retention = w[1];
  out->load_exempt = w[2];
  out->protocol_exempt = w[3];
  out->record_budget = w[4];
}

void abi_decode_process_penalty(const uint64_t w[3], AbiProcessPenaltyOut *out) {
  out->banned_total = w[0];
  out->disconnected = w[1];
  out->action_tag = w[2];
}

void abi_decode_ban_state(const uint64_t w[2], AbiBanStateOut *out) {
  out->banned_total = w[0];
  out->disconnected = w[1];
}

void abi_decode_evicted(const uint64_t w[2], AbiEvicted *out) {
  out->tag = w[0];
  out->peer = w[1];
}

void abi_decode_share_out(const uint64_t w[3], AbiShareOut *out) {
  out->share_cap = w[0];
  out->share_per_peer = w[1];
  out->result_tag = w[2];
}

void abi_decode_public_share(const uint64_t w[2], AbiPublicShareOut *out) {
  out->share_cap = w[0];
  out->share_per_peer = w[1];
}

void abi_decode_pool_out(const uint64_t w[3], AbiPoolOut *out) {
  out->pub_free = w[0];
  out->per_key = w[1];
  out->permit_source_tag = w[2];
}

void abi_decode_reserved_pool(const uint64_t w[2], AbiReservedPoolOut *out) {
  out->pub_free = w[0];
  out->per_key = w[1];
}

void abi_decode_budget_out(const uint64_t w[2], AbiBudgetOut *out) {
  out->occ_connections = w[0];
  out->admit_result_tag = w[1];
}

void abi_decode_conn_connected(const uint64_t w[3], AbiConnConnectedOut *out) {
  out->banned_total = w[0];
  out->disconnected = w[1];
  out->connect_result_tag = w[2];
}

void abi_decode_hold_step(const uint64_t w[3], AbiHoldStepOut *out) {
  out->hold.used = w[0];
  out->hold.at = w[1];
  out->lease_flag = w[2];
}

void abi_decode_hold_use(const uint64_t w[2], AbiHoldUse *out) {
  out->used = w[0];
  out->at = w[1];
}

void abi_decode_class_use(const uint64_t w[2], AbiClassUse *out) {
  out->held = w[0];
  out->mine = w[1];
}

void abi_decode_amp_step(const uint64_t w[3], AbiAmpStepOut *out) {
  out->ledger.work = w[0];
  out->ledger.bytes = w[1];
  out->amp_ok_flag = w[2];
}

void abi_decode_decode_frame(const uint64_t w[3], AbiDecodeFrameOut *out) {
  out->ledger.work = w[0];
  out->ledger.bytes = w[1];
  out->verdict_tag = w[2];
}

/* ---- Common Wasm invocation helpers ---- */

static AbiErr invoke_old(AbiCallCtx *ctx, AbiEntryId id, const uint64_t *argv,
                         uint64_t *val_out) {
  const AbiEntryDesc *d = &ABI_ENTRIES[id];
  WasmErr err;
  ctx->errbuf[0] = '\0';
  err = wasm_call(ctx->inst, ctx->exp->func_idx[id], argv, d->scalar_params,
                  ctx->step_limit, val_out, &ctx->last_stats, ctx->errbuf, sizeof ctx->errbuf);
  ctx->last_wasm_err = err;
  if (err == WASM_OK) return ABI_OK;
  return wasm_err_is_trap(err) ? ABI_ERR_TRAP : ABI_ERR_WASM;
}

static AbiErr invoke_host(AbiCallCtx *ctx, AbiEntryId id, const uint64_t *argv,
                          uint64_t *status_out, uint64_t *out_words) {
  static const uint64_t zeros[ABI_OUT_WORDS_MAX] = {0u};
  const AbiEntryDesc *d = &ABI_ENTRIES[id];
  uint32_t i;
  uint64_t res = 0u;
  WasmErr err;
  AbiErr aerr;
  ctx->errbuf[0] = '\0';
  if (d->out_words > 0u) {
    aerr = write_words(ctx->inst, 0u, zeros, d->out_words);
    if (aerr != ABI_OK) {
      set_err(ctx->errbuf, sizeof ctx->errbuf, "cannot clear flat output header");
      return aerr;
    }
  }
  for (i = 0u; i < d->n_out_lists; i++) {
    aerr = write_words(ctx->inst, abi_entry_out_offset(id, i), zeros, 1u);
    if (aerr != ABI_OK) {
      set_err(ctx->errbuf, sizeof ctx->errbuf, "cannot clear output list header");
      return aerr;
    }
  }
  err = wasm_call(ctx->inst, ctx->exp->func_idx[id], argv, d->scalar_params,
                  ctx->step_limit, &res, &ctx->last_stats, ctx->errbuf, sizeof ctx->errbuf);
  ctx->last_wasm_err = err;
  if (err != WASM_OK) return wasm_err_is_trap(err) ? ABI_ERR_TRAP : ABI_ERR_WASM;
  *status_out = res;
  if (res == 0u && d->out_words > 0u && out_words != NULL) {
    aerr = read_words(ctx->inst, 0u, out_words, d->out_words);
    if (aerr != ABI_OK) {
      set_err(ctx->errbuf, sizeof ctx->errbuf, "cannot read flat output header");
      return aerr;
    }
  }
  return ABI_OK;
}

static AbiErr note_err(AbiCallCtx *ctx, AbiErr err, const char *what) {
  if (err != ABI_OK && ctx->errbuf[0] == '\0') set_err(ctx->errbuf, sizeof ctx->errbuf, what);
  return err;
}

/* ---- 47 typed T1 entry wrappers ---- */

AbiErr abi_call_score_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                              uint64_t pen_tag, uint64_t load_tag, const AbiScore *in_score,
                              uint64_t *status_out, AbiScoreOut *out) {
  uint64_t a[10], w[6];
  AbiErr err;
  a[0] = ban_ticks; a[1] = scale; a[2] = hl; a[3] = pen_tag; a[4] = load_tag;
  a[5] = norm_flag(in_score->tel.neg); a[6] = in_score->tel.mag;
  a[7] = norm_flag(in_score->agg.neg); a[8] = in_score->agg.mag;
  a[9] = in_score->last_updated;
  err = invoke_host(ctx, ABI_ENTRY_SCORE_PENALTY, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_score_out(w, out);
  return err;
}

AbiErr abi_call_score_decay(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                            uint64_t fast, uint64_t tick, const AbiScore *in_score,
                            uint64_t *status_out, AbiScoreOut *out) {
  uint64_t a[10], w[6];
  AbiErr err;
  a[0] = ban_ticks; a[1] = scale; a[2] = hl; a[3] = norm_flag(fast); a[4] = tick;
  a[5] = norm_flag(in_score->tel.neg); a[6] = in_score->tel.mag;
  a[7] = norm_flag(in_score->agg.neg); a[8] = in_score->agg.mag;
  a[9] = in_score->last_updated;
  err = invoke_host(ctx, ABI_ENTRY_SCORE_DECAY, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_score_out(w, out);
  return err;
}

AbiErr abi_call_policy_grant(AbiCallCtx *ctx, const AbiPolicy *in_pol, uint64_t basis,
                             uint64_t *status_out, AbiPolicy *out) {
  uint64_t a[6], w[5];
  AbiErr err;
  a[0] = norm_flag(in_pol->admission); a[1] = norm_flag(in_pol->retention);
  a[2] = norm_flag(in_pol->load_exempt); a[3] = norm_flag(in_pol->protocol_exempt);
  a[4] = norm_flag(in_pol->record_budget); a[5] = basis;
  err = invoke_host(ctx, ABI_ENTRY_POLICY_GRANT, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_policy(w, out);
  return err;
}

AbiErr abi_call_policy_applies(AbiCallCtx *ctx, const AbiPolicy *pol, uint64_t pen_tag,
                               uint64_t load_tag, uint64_t *flag_out) {
  uint64_t a[7];
  a[0] = norm_flag(pol->admission); a[1] = norm_flag(pol->retention);
  a[2] = norm_flag(pol->load_exempt); a[3] = norm_flag(pol->protocol_exempt);
  a[4] = norm_flag(pol->record_budget); a[5] = pen_tag; a[6] = load_tag;
  return invoke_old(ctx, ABI_ENTRY_POLICY_APPLIES, a, flag_out);
}

AbiErr abi_call_process_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                                const AbiPolicy *pol, uint64_t pen_tag, uint64_t load_tag,
                                uint64_t tick, uint64_t peer, uint64_t banned_total, uint64_t disc,
                                const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                                uint64_t *status_out, AbiProcessPenaltyOut *out,
                                AbiPeerTable *pt_out, AbiIpCounts *ic_out, AbiIpList *ips_out) {
  const AbiEntryId id = ABI_ENTRY_PROCESS_PENALTY;
  uint64_t a[14], w[3];
  AbiErr err;
  a[0] = ban_ticks; a[1] = scale; a[2] = hl;
  a[3] = norm_flag(pol->admission); a[4] = norm_flag(pol->retention);
  a[5] = norm_flag(pol->load_exempt); a[6] = norm_flag(pol->protocol_exempt);
  a[7] = norm_flag(pol->record_budget);
  a[8] = pen_tag; a[9] = load_tag; a[10] = tick; a[11] = peer;
  a[12] = banned_total; a[13] = disc;
  if ((err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 0u), pt_in)) != ABI_OK)
    return note_err(ctx, err, "pack PeerTable for processPenaltyT1");
  if ((err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 1u), ic_in)) != ABI_OK)
    return note_err(ctx, err, "pack IpCounts for processPenaltyT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_process_penalty(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK)
    return note_err(ctx, err, "unpack PeerTable for processPenaltyT1");
  if ((err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK)
    return note_err(ctx, err, "unpack IpCounts for processPenaltyT1");
  if ((err = abi_unpack_ip_list(ctx->inst, abi_entry_out_offset(id, 2u), ips_out)) != ABI_OK)
    return note_err(ctx, err, "unpack IpList for processPenaltyT1");
  return ABI_OK;
}

AbiErr abi_call_report_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                               const AbiPolicy *pol, uint64_t pen_tag, uint64_t load_tag,
                               uint64_t tcap, uint64_t tick, uint64_t local, uint64_t peer,
                               uint64_t banned_total, uint64_t disc,
                               const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                               const AbiTempBans *tb_in, const AbiEventQueue *eq_in,
                               uint64_t *status_out, AbiBanStateOut *out,
                               AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                               AbiTempBans *tb_out, AbiEventQueue *eq_out) {
  const AbiEntryId id = ABI_ENTRY_REPORT_PENALTY;
  uint64_t a[16], w[2];
  AbiErr err;
  a[0] = ban_ticks; a[1] = scale; a[2] = hl;
  a[3] = norm_flag(pol->admission); a[4] = norm_flag(pol->retention);
  a[5] = norm_flag(pol->load_exempt); a[6] = norm_flag(pol->protocol_exempt);
  a[7] = norm_flag(pol->record_budget);
  a[8] = pen_tag; a[9] = load_tag; a[10] = tcap; a[11] = tick;
  a[12] = local; a[13] = peer; a[14] = banned_total; a[15] = disc;
  if ((err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 0u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 1u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 2u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 3u), eq_in)) != ABI_OK)
    return note_err(ctx, err, "pack BanState for reportPenaltyT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_ban_state(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK ||
      (err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK ||
      (err = abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 2u), tb_out)) != ABI_OK ||
      (err = abi_unpack_event_queue(ctx->inst, abi_entry_out_offset(id, 3u), eq_out)) != ABI_OK)
    return note_err(ctx, err, "unpack BanState for reportPenaltyT1");
  return ABI_OK;
}

AbiErr abi_call_temp_ban_insert(AbiCallCtx *ctx, uint64_t cap, uint64_t peer, uint64_t tick,
                                const AbiTempBans *tb_in, uint64_t *status_out,
                                AbiEvicted *evicted_out, AbiTempBans *tb_out) {
  const AbiEntryId id = ABI_ENTRY_TEMP_BAN_INSERT;
  uint64_t a[3], w[2];
  AbiErr err;
  a[0] = cap; a[1] = peer; a[2] = tick;
  if ((err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 0u), tb_in)) != ABI_OK)
    return note_err(ctx, err, "pack TempBans for tempBanInsertT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_evicted(w, evicted_out);
  return note_err(ctx, abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 0u), tb_out),
                  "unpack TempBans for tempBanInsertT1");
}

AbiErr abi_call_temp_ban_expire(AbiCallCtx *ctx, uint64_t dur, uint64_t tick,
                                const AbiTempBans *tb_in, uint64_t *status_out,
                                AbiTempBans *tb_out) {
  const AbiEntryId id = ABI_ENTRY_TEMP_BAN_EXPIRE;
  uint64_t a[2];
  AbiErr err;
  a[0] = dur; a[1] = tick;
  if ((err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 0u), tb_in)) != ABI_OK)
    return note_err(ctx, err, "pack TempBans for tempBanExpireT1");
  if ((err = invoke_host(ctx, id, a, status_out, NULL)) != ABI_OK || *status_out != 0u) return err;
  return note_err(ctx, abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 0u), tb_out),
                  "unpack TempBans for tempBanExpireT1");
}

AbiErr abi_call_temp_ban_forgive(AbiCallCtx *ctx, const AbiPeerIds *ks_in,
                                 const AbiTempBans *tb_in, uint64_t *status_out,
                                 AbiTempBans *tb_out) {
  const AbiEntryId id = ABI_ENTRY_TEMP_BAN_FORGIVE;
  AbiErr err;
  if ((err = abi_pack_peer_ids(ctx->inst, abi_entry_in_offset(id, 0u), ks_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 1u), tb_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for tempBanForgiveT1");
  if ((err = invoke_host(ctx, id, NULL, status_out, NULL)) != ABI_OK || *status_out != 0u)
    return err;
  return note_err(ctx, abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 0u), tb_out),
                  "unpack TempBans for tempBanForgiveT1");
}

AbiErr abi_call_share_reserve(AbiCallCtx *ctx, uint64_t cap, uint64_t per_peer, uint64_t conn_id,
                              uint64_t peer, const AbiHeld *held_in, uint64_t *status_out,
                              AbiShareOut *out, AbiHeld *held_out) {
  const AbiEntryId id = ABI_ENTRY_SHARE_RESERVE;
  uint64_t a[4], w[3];
  AbiErr err;
  a[0] = cap; a[1] = per_peer; a[2] = conn_id; a[3] = peer;
  if ((err = abi_pack_held(ctx->inst, abi_entry_in_offset(id, 0u), held_in)) != ABI_OK)
    return note_err(ctx, err, "pack Held for shareReserveT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_share_out(w, out);
  return note_err(ctx, abi_unpack_held(ctx->inst, abi_entry_out_offset(id, 0u), held_out),
                  "unpack Held for shareReserveT1");
}

AbiErr abi_call_share_release(AbiCallCtx *ctx, uint64_t cap, uint64_t per_peer, uint64_t conn_id,
                              const AbiHeld *held_in, uint64_t *status_out,
                              AbiPublicShareOut *out, AbiHeld *held_out) {
  const AbiEntryId id = ABI_ENTRY_SHARE_RELEASE;
  uint64_t a[3], w[2];
  AbiErr err;
  a[0] = cap; a[1] = per_peer; a[2] = conn_id;
  if ((err = abi_pack_held(ctx->inst, abi_entry_in_offset(id, 0u), held_in)) != ABI_OK)
    return note_err(ctx, err, "pack Held for shareReleaseT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_public_share(w, out);
  return note_err(ctx, abi_unpack_held(ctx->inst, abi_entry_out_offset(id, 0u), held_out),
                  "unpack Held for shareReleaseT1");
}

AbiErr abi_call_pool_acquire(AbiCallCtx *ctx, uint64_t pub_free, uint64_t per_key, uint64_t key,
                             uint64_t is_comm, const AbiReserves *rsv_in, uint64_t *status_out,
                             AbiPoolOut *out, AbiReserves *rsv_out) {
  const AbiEntryId id = ABI_ENTRY_POOL_ACQUIRE;
  uint64_t a[4], w[3];
  AbiErr err;
  a[0] = pub_free; a[1] = per_key; a[2] = key; a[3] = norm_flag(is_comm);
  if ((err = abi_pack_reserves(ctx->inst, abi_entry_in_offset(id, 0u), rsv_in)) != ABI_OK)
    return note_err(ctx, err, "pack Reserves for poolAcquireT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_pool_out(w, out);
  return note_err(ctx, abi_unpack_reserves(ctx->inst, abi_entry_out_offset(id, 0u), rsv_out),
                  "unpack Reserves for poolAcquireT1");
}

AbiErr abi_call_pool_release(AbiCallCtx *ctx, uint64_t pub_free, uint64_t per_key, uint64_t key,
                             uint64_t src_tag, const AbiReserves *rsv_in, uint64_t *status_out,
                             AbiReservedPoolOut *out, AbiReserves *rsv_out) {
  const AbiEntryId id = ABI_ENTRY_POOL_RELEASE;
  uint64_t a[4], w[2];
  AbiErr err;
  a[0] = pub_free; a[1] = per_key; a[2] = key; a[3] = src_tag;
  if ((err = abi_pack_reserves(ctx->inst, abi_entry_in_offset(id, 0u), rsv_in)) != ABI_OK)
    return note_err(ctx, err, "pack Reserves for poolReleaseT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_reserved_pool(w, out);
  return note_err(ctx, abi_unpack_reserves(ctx->inst, abi_entry_out_offset(id, 0u), rsv_out),
                  "unpack Reserves for poolReleaseT1");
}

AbiErr abi_call_budget_acquire(AbiCallCtx *ctx, uint64_t lim_conn, uint64_t lim_peer,
                               uint64_t lim_addr, uint64_t lim_pref, uint64_t lim_src,
                               uint64_t addr, uint64_t pref, uint64_t peer, uint64_t cur_conn,
                               const AbiKeyCounts *ps_in, const AbiKeyCounts *as_in,
                               const AbiKeyCounts *xs_in, uint64_t *status_out, AbiBudgetOut *out,
                               AbiKeyCounts *ps_out, AbiKeyCounts *as_out, AbiKeyCounts *xs_out) {
  const AbiEntryId id = ABI_ENTRY_BUDGET_ACQUIRE;
  uint64_t a[9], w[2];
  AbiErr err;
  a[0] = lim_conn; a[1] = lim_peer; a[2] = lim_addr; a[3] = lim_pref; a[4] = lim_src;
  a[5] = addr; a[6] = pref; a[7] = peer; a[8] = cur_conn;
  if ((err = abi_pack_key_counts(ctx->inst, abi_entry_in_offset(id, 0u), ps_in)) != ABI_OK ||
      (err = abi_pack_key_counts(ctx->inst, abi_entry_in_offset(id, 1u), as_in)) != ABI_OK ||
      (err = abi_pack_key_counts(ctx->inst, abi_entry_in_offset(id, 2u), xs_in)) != ABI_OK)
    return note_err(ctx, err, "pack KeyCounts for budgetAcquireT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_budget_out(w, out);
  if ((err = abi_unpack_key_counts(ctx->inst, abi_entry_out_offset(id, 0u), ps_out)) != ABI_OK ||
      (err = abi_unpack_key_counts(ctx->inst, abi_entry_out_offset(id, 1u), as_out)) != ABI_OK ||
      (err = abi_unpack_key_counts(ctx->inst, abi_entry_out_offset(id, 2u), xs_out)) != ABI_OK)
    return note_err(ctx, err, "unpack KeyCounts for budgetAcquireT1");
  return ABI_OK;
}

AbiErr abi_call_conn_hook(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t local,
                          uint64_t conn_id, uint64_t peer, uint64_t banned_total, uint64_t disc,
                          uint64_t share_cap, uint64_t share_per_peer,
                          const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                          const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                          const AbiEventQueue *eq_in, const AbiHeld *held_in,
                          uint64_t *status_out, AbiShareOut *out, AbiHeld *held_out) {
  const AbiEntryId id = ABI_ENTRY_CONN_HOOK;
  uint64_t a[9], w[3];
  AbiErr err;
  a[0] = scale; a[1] = hl; a[2] = local; a[3] = conn_id; a[4] = peer;
  a[5] = banned_total; a[6] = disc; a[7] = share_cap; a[8] = share_per_peer;
  if ((err = abi_pack_roles(ctx->inst, abi_entry_in_offset(id, 0u), roles_in)) != ABI_OK ||
      (err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 1u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 2u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 3u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 4u), eq_in)) != ABI_OK ||
      (err = abi_pack_held(ctx->inst, abi_entry_in_offset(id, 5u), held_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for connHookT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_share_out(w, out);
  return note_err(ctx, abi_unpack_held(ctx->inst, abi_entry_out_offset(id, 0u), held_out),
                  "unpack Held for connHookT1");
}

AbiErr abi_call_conn_connected(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                               uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                               uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t peer,
                               uint64_t is_listener, uint64_t has_ip, uint64_t ip,
                               uint64_t banned_total, uint64_t disc,
                               const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                               const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                               const AbiEventQueue *eq_in, uint64_t *status_out,
                               AbiConnConnectedOut *out, AbiPeerTable *pt_out,
                               AbiIpCounts *ic_out, AbiTempBans *tb_out, AbiEventQueue *eq_out) {
  const AbiEntryId id = ABI_ENTRY_CONN_CONNECTED;
  uint64_t a[16], w[3];
  AbiErr err;
  a[0] = scale; a[1] = hl; a[2] = tgt; a[3] = max_p; a[4] = max_dial; a[5] = tcap;
  a[6] = max_a; a[7] = max_b; a[8] = max_d; a[9] = tick; a[10] = peer;
  a[11] = norm_flag(is_listener); a[12] = norm_flag(has_ip); a[13] = ip;
  a[14] = banned_total; a[15] = disc;
  if ((err = abi_pack_roles(ctx->inst, abi_entry_in_offset(id, 0u), roles_in)) != ABI_OK ||
      (err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 1u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 2u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 3u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 4u), eq_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for connConnectedT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_conn_connected(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK ||
      (err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK ||
      (err = abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 2u), tb_out)) != ABI_OK ||
      (err = abi_unpack_event_queue(ctx->inst, abi_entry_out_offset(id, 3u), eq_out)) != ABI_OK)
    return note_err(ctx, err, "unpack BanState for connConnectedT1");
  return ABI_OK;
}

AbiErr abi_call_conn_closed(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                            uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                            uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t peer,
                            uint64_t banned_total, uint64_t disc,
                            const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                            const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                            const AbiEventQueue *eq_in, uint64_t *status_out, AbiBanStateOut *out,
                            AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                            AbiTempBans *tb_out, AbiEventQueue *eq_out) {
  const AbiEntryId id = ABI_ENTRY_CONN_CLOSED;
  uint64_t a[13], w[2];
  AbiErr err;
  a[0] = scale; a[1] = hl; a[2] = tgt; a[3] = max_p; a[4] = max_dial; a[5] = tcap;
  a[6] = max_a; a[7] = max_b; a[8] = max_d; a[9] = tick; a[10] = peer;
  a[11] = banned_total; a[12] = disc;
  if ((err = abi_pack_roles(ctx->inst, abi_entry_in_offset(id, 0u), roles_in)) != ABI_OK ||
      (err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 1u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 2u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 3u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 4u), eq_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for connClosedT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_ban_state(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK ||
      (err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK ||
      (err = abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 2u), tb_out)) != ABI_OK ||
      (err = abi_unpack_event_queue(ctx->inst, abi_entry_out_offset(id, 3u), eq_out)) != ABI_OK)
    return note_err(ctx, err, "unpack BanState for connClosedT1");
  return ABI_OK;
}

AbiErr abi_call_committee_update(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tcap,
                                 uint64_t tick, uint64_t banned_total, uint64_t disc,
                                 const AbiPeerIds *ks_in, const AbiPeerTable *pt_in,
                                 const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                                 const AbiEventQueue *eq_in, uint64_t *status_out,
                                 AbiBanStateOut *out, AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                                 AbiTempBans *tb_out, AbiEventQueue *eq_out) {
  const AbiEntryId id = ABI_ENTRY_COMMITTEE_UPDATE;
  uint64_t a[6], w[2];
  AbiErr err;
  a[0] = scale; a[1] = hl; a[2] = tcap; a[3] = tick; a[4] = banned_total; a[5] = disc;
  if ((err = abi_pack_peer_ids(ctx->inst, abi_entry_in_offset(id, 0u), ks_in)) != ABI_OK ||
      (err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 1u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 2u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 3u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 4u), eq_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for committeeUpdateT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_ban_state(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK ||
      (err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK ||
      (err = abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 2u), tb_out)) != ABI_OK ||
      (err = abi_unpack_event_queue(ctx->inst, abi_entry_out_offset(id, 3u), eq_out)) != ABI_OK)
    return note_err(ctx, err, "unpack BanState for committeeUpdateT1");
  return ABI_OK;
}

AbiErr abi_call_exchange(AbiCallCtx *ctx, uint64_t tgt, uint64_t max_a, uint64_t local,
                         uint64_t banned_total, const AbiIpCounts *ic_in,
                         const AbiExchange *ex_in, const AbiDiscovery *disc_in,
                         uint64_t *status_out, AbiDiscovery *disc_out) {
  const AbiEntryId id = ABI_ENTRY_EXCHANGE;
  uint64_t a[4];
  AbiErr err;
  a[0] = tgt; a[1] = max_a; a[2] = local; a[3] = banned_total;
  if ((err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 0u), ic_in)) != ABI_OK ||
      (err = abi_pack_exchange(ctx->inst, abi_entry_in_offset(id, 1u), ex_in)) != ABI_OK ||
      (err = abi_pack_discovery(ctx->inst, abi_entry_in_offset(id, 2u), disc_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for exchangeT1");
  if ((err = invoke_host(ctx, id, a, status_out, NULL)) != ABI_OK || *status_out != 0u) return err;
  return note_err(ctx, abi_unpack_discovery(ctx->inst, abi_entry_out_offset(id, 0u), disc_out),
                  "unpack Discovery for exchangeT1");
}

AbiErr abi_call_prune(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                      uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                      uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t banned_total,
                      uint64_t disc, const AbiRoles *roles_in, const AbiPeerIds *ks_in,
                      const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                      const AbiTempBans *tb_in, const AbiEventQueue *eq_in,
                      uint64_t *status_out, AbiBanStateOut *out, AbiPeerTable *pt_out,
                      AbiIpCounts *ic_out, AbiTempBans *tb_out, AbiEventQueue *eq_out) {
  const AbiEntryId id = ABI_ENTRY_PRUNE;
  uint64_t a[12], w[2];
  AbiErr err;
  a[0] = scale; a[1] = hl; a[2] = tgt; a[3] = max_p; a[4] = max_dial; a[5] = tcap;
  a[6] = max_a; a[7] = max_b; a[8] = max_d; a[9] = tick; a[10] = banned_total; a[11] = disc;
  if ((err = abi_pack_roles(ctx->inst, abi_entry_in_offset(id, 0u), roles_in)) != ABI_OK ||
      (err = abi_pack_peer_ids(ctx->inst, abi_entry_in_offset(id, 1u), ks_in)) != ABI_OK ||
      (err = abi_pack_peer_table(ctx->inst, abi_entry_in_offset(id, 2u), pt_in)) != ABI_OK ||
      (err = abi_pack_ip_counts(ctx->inst, abi_entry_in_offset(id, 3u), ic_in)) != ABI_OK ||
      (err = abi_pack_temp_bans(ctx->inst, abi_entry_in_offset(id, 4u), tb_in)) != ABI_OK ||
      (err = abi_pack_event_queue(ctx->inst, abi_entry_in_offset(id, 5u), eq_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for pruneT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  abi_decode_ban_state(w, out);
  if ((err = abi_unpack_peer_table(ctx->inst, abi_entry_out_offset(id, 0u), pt_out)) != ABI_OK ||
      (err = abi_unpack_ip_counts(ctx->inst, abi_entry_out_offset(id, 1u), ic_out)) != ABI_OK ||
      (err = abi_unpack_temp_bans(ctx->inst, abi_entry_out_offset(id, 2u), tb_out)) != ABI_OK ||
      (err = abi_unpack_event_queue(ctx->inst, abi_entry_out_offset(id, 3u), eq_out)) != ABI_OK)
    return note_err(ctx, err, "unpack BanState for pruneT1");
  return ABI_OK;
}

AbiErr abi_call_hold_step(AbiCallCtx *ctx, uint64_t hold, uint64_t budget, uint64_t window,
                          const AbiHoldUse *in_use, uint64_t tick, uint64_t charge,
                          uint64_t *status_out, AbiHoldStepOut *out) {
  uint64_t a[7], w[3];
  AbiErr err;
  a[0] = hold; a[1] = budget; a[2] = window;
  a[3] = in_use->used; a[4] = in_use->at; a[5] = tick; a[6] = charge;
  err = invoke_host(ctx, ABI_ENTRY_HOLD_STEP, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_hold_step(w, out);
  return err;
}

AbiErr abi_call_frame_read(AbiCallCtx *ctx, uint64_t max_body, uint64_t raw_len,
                           uint64_t body_len, uint64_t chunk, uint64_t *val_out) {
  uint64_t a[4];
  a[0] = max_body; a[1] = raw_len; a[2] = body_len; a[3] = chunk;
  return invoke_old(ctx, ABI_ENTRY_FRAME_READ, a, val_out);
}

AbiErr abi_call_frame_serve(AbiCallCtx *ctx, uint64_t max_body, uint64_t raw_len,
                            uint64_t body_len, uint64_t chunk, uint64_t is_comm,
                            uint64_t *val_out) {
  uint64_t a[5];
  a[0] = max_body; a[1] = raw_len; a[2] = body_len; a[3] = chunk; a[4] = norm_flag(is_comm);
  return invoke_old(ctx, ABI_ENTRY_FRAME_SERVE, a, val_out);
}

AbiErr abi_call_class_acquire(AbiCallCtx *ctx, uint64_t cls_tag, uint64_t cap, uint64_t amt,
                              const AbiClassUse *in_use, uint64_t *status_out, AbiClassUse *out) {
  uint64_t a[5], w[2];
  AbiErr err;
  a[0] = cls_tag; a[1] = cap; a[2] = amt; a[3] = in_use->held; a[4] = in_use->mine;
  err = invoke_host(ctx, ABI_ENTRY_CLASS_ACQUIRE, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_class_use(w, out);
  return err;
}

AbiErr abi_call_class_release(AbiCallCtx *ctx, uint64_t cls_tag, uint64_t cap,
                              const AbiClassUse *in_use, uint64_t *status_out, AbiClassUse *out) {
  uint64_t a[4], w[2];
  AbiErr err;
  a[0] = cls_tag; a[1] = cap; a[2] = in_use->held; a[3] = in_use->mine;
  err = invoke_host(ctx, ABI_ENTRY_CLASS_RELEASE, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_class_use(w, out);
  return err;
}

static AbiErr call_sync_admit(AbiCallCtx *ctx, AbiEntryId id, uint64_t is_comm, uint64_t cap,
                              uint64_t active, uint64_t hold, uint64_t budget, uint64_t window,
                              const AbiHoldUse *in_use, uint64_t tick, uint64_t key,
                              uint64_t pub_free, uint64_t per_key, const AbiReserves *rsv_in,
                              uint64_t *status_out, uint64_t *verdict_out) {
  uint64_t a[12], w[1];
  AbiErr err;
  a[0] = norm_flag(is_comm); a[1] = cap; a[2] = active; a[3] = hold; a[4] = budget;
  a[5] = window; a[6] = in_use->used; a[7] = in_use->at; a[8] = tick;
  a[9] = key; a[10] = pub_free; a[11] = per_key;
  if ((err = abi_pack_reserves(ctx->inst, abi_entry_in_offset(id, 0u), rsv_in)) != ABI_OK)
    return note_err(ctx, err, "pack Reserves for sync admit");
  err = invoke_host(ctx, id, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) *verdict_out = w[0];
  return err;
}

AbiErr abi_call_sync_opening_admit(AbiCallCtx *ctx, uint64_t is_comm, uint64_t cap,
                                   uint64_t active, uint64_t hold, uint64_t budget,
                                   uint64_t window, const AbiHoldUse *in_use, uint64_t tick,
                                   uint64_t key, uint64_t pub_free, uint64_t per_key,
                                   const AbiReserves *rsv_in, uint64_t *status_out,
                                   uint64_t *verdict_out) {
  return call_sync_admit(ctx, ABI_ENTRY_SYNC_OPENING_ADMIT, is_comm, cap, active, hold, budget,
                         window, in_use, tick, key, pub_free, per_key, rsv_in,
                         status_out, verdict_out);
}

AbiErr abi_call_sync_serve_admit(AbiCallCtx *ctx, uint64_t is_comm, uint64_t cap,
                                 uint64_t active, uint64_t hold, uint64_t budget,
                                 uint64_t window, const AbiHoldUse *in_use, uint64_t tick,
                                 uint64_t key, uint64_t pub_free, uint64_t per_key,
                                 const AbiReserves *rsv_in, uint64_t *status_out,
                                 uint64_t *verdict_out) {
  return call_sync_admit(ctx, ABI_ENTRY_SYNC_SERVE_ADMIT, is_comm, cap, active, hold, budget,
                         window, in_use, tick, key, pub_free, per_key, rsv_in,
                         status_out, verdict_out);
}

AbiErr abi_call_sync_serve_drop(AbiCallCtx *ctx, uint64_t hold, uint64_t budget, uint64_t window,
                                const AbiHoldUse *in_use, uint64_t tick, uint64_t charge,
                                uint64_t *status_out, AbiHoldUse *out) {
  uint64_t a[7], w[2];
  AbiErr err;
  a[0] = hold; a[1] = budget; a[2] = window;
  a[3] = in_use->used; a[4] = in_use->at; a[5] = tick; a[6] = charge;
  err = invoke_host(ctx, ABI_ENTRY_SYNC_SERVE_DROP, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_hold_use(w, out);
  return err;
}

AbiErr abi_call_sync_mild_count(AbiCallCtx *ctx, uint64_t is_comm, uint64_t out_tag,
                                uint64_t stalled, uint64_t *val_out) {
  uint64_t a[3];
  a[0] = norm_flag(is_comm); a[1] = out_tag; a[2] = norm_flag(stalled);
  return invoke_old(ctx, ABI_ENTRY_SYNC_MILD_COUNT, a, val_out);
}

AbiErr abi_call_amp_step(AbiCallCtx *ctx, const AbiAmpLedger *in_ledger, uint64_t add_work,
                         uint64_t add_bytes, uint64_t b0, uint64_t *status_out,
                         AbiAmpStepOut *out) {
  uint64_t a[5], w[3];
  AbiErr err;
  a[0] = in_ledger->work; a[1] = in_ledger->bytes;
  a[2] = add_work; a[3] = add_bytes; a[4] = b0;
  err = invoke_host(ctx, ABI_ENTRY_AMP_STEP, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_amp_step(w, out);
  return err;
}

AbiErr abi_call_sync_bound(AbiCallCtx *ctx, uint64_t batch_digests, uint64_t w,
                           uint64_t *val_out) {
  uint64_t a[2];
  a[0] = batch_digests; a[1] = w;
  return invoke_old(ctx, ABI_ENTRY_SYNC_BOUND, a, val_out);
}

AbiErr abi_call_stamp_supersedes(AbiCallCtx *ctx, uint64_t skew_secs, uint64_t tps,
                                 uint64_t now_tick, uint64_t old_sig, uint64_t old_eff,
                                 uint64_t new_sig, uint64_t new_eff, uint64_t *flag_out) {
  uint64_t a[7];
  a[0] = skew_secs; a[1] = tps; a[2] = now_tick;
  a[3] = old_sig; a[4] = old_eff; a[5] = new_sig; a[6] = new_eff;
  return invoke_old(ctx, ABI_ENTRY_STAMP_SUPERSEDES, a, flag_out);
}

AbiErr abi_call_kad_put(AbiCallCtx *ctx, uint64_t kad_cap, uint64_t skew_secs, uint64_t tps,
                        uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                        uint64_t owners_mode, uint64_t ret_cap, uint64_t own_key,
                        uint64_t rec_key, uint64_t rec_val, uint64_t rec_bytes,
                        uint64_t sig, uint64_t eff, const AbiRecordKeys *rks_in,
                        const AbiKadStore *ks_in, uint64_t *status_out,
                        uint64_t *verdict_out, AbiKadStore *ks_out) {
  const AbiEntryId id = ABI_ENTRY_KAD_PUT;
  uint64_t a[14], w[1];
  AbiErr err;
  a[0] = kad_cap; a[1] = skew_secs; a[2] = tps; a[3] = val_bytes; a[4] = max_pend;
  a[5] = intv; a[6] = norm_flag(owners_mode); a[7] = ret_cap; a[8] = own_key;
  a[9] = rec_key; a[10] = rec_val; a[11] = rec_bytes; a[12] = sig; a[13] = eff;
  if ((err = abi_pack_record_keys(ctx->inst, abi_entry_in_offset(id, 0u), rks_in)) != ABI_OK ||
      (err = abi_pack_kad_store(ctx->inst, abi_entry_in_offset(id, 1u), ks_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for kadPutT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *verdict_out = w[0];
  return note_err(ctx, abi_unpack_kad_store(ctx->inst, abi_entry_out_offset(id, 0u), ks_out),
                  "unpack KadStore for kadPutT1");
}

AbiErr abi_call_kad_accept(AbiCallCtx *ctx, uint64_t kad_cap, uint64_t skew_secs, uint64_t tps,
                           uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                           uint64_t owners_mode, uint64_t ret_cap, uint64_t own_key,
                           uint64_t tick, uint64_t rec_key, uint64_t rec_val, uint64_t rec_bytes,
                           uint64_t sig, uint64_t eff, const AbiRecordKeys *rks_in,
                           const AbiKadStore *ks_in, uint64_t *status_out,
                           uint64_t *verdict_out, AbiKadStore *ks_out) {
  const AbiEntryId id = ABI_ENTRY_KAD_ACCEPT;
  uint64_t a[15], w[1];
  AbiErr err;
  a[0] = kad_cap; a[1] = skew_secs; a[2] = tps; a[3] = val_bytes; a[4] = max_pend;
  a[5] = intv; a[6] = norm_flag(owners_mode); a[7] = ret_cap; a[8] = own_key;
  a[9] = tick; a[10] = rec_key; a[11] = rec_val; a[12] = rec_bytes; a[13] = sig; a[14] = eff;
  if ((err = abi_pack_record_keys(ctx->inst, abi_entry_in_offset(id, 0u), rks_in)) != ABI_OK ||
      (err = abi_pack_kad_store(ctx->inst, abi_entry_in_offset(id, 1u), ks_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for kadAcceptT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *verdict_out = w[0];
  return note_err(ctx, abi_unpack_kad_store(ctx->inst, abi_entry_out_offset(id, 0u), ks_out),
                  "unpack KadStore for kadAcceptT1");
}

AbiErr abi_call_rx_request(AbiCallCtx *ctx, uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                           uint64_t tick, uint64_t peer, const AbiPeerIds *pend_in,
                           const AbiAttempts *att_in, uint64_t *status_out, uint64_t *allow_out,
                           AbiPeerIds *pend_out, AbiAttempts *att_out) {
  const AbiEntryId id = ABI_ENTRY_RX_REQUEST;
  uint64_t a[5], w[1];
  AbiErr err;
  a[0] = val_bytes; a[1] = max_pend; a[2] = intv; a[3] = tick; a[4] = peer;
  if ((err = abi_pack_peer_ids(ctx->inst, abi_entry_in_offset(id, 0u), pend_in)) != ABI_OK ||
      (err = abi_pack_attempts(ctx->inst, abi_entry_in_offset(id, 1u), att_in)) != ABI_OK)
    return note_err(ctx, err, "pack inputs for rxRequestT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *allow_out = w[0];
  if ((err = abi_unpack_peer_ids(ctx->inst, abi_entry_out_offset(id, 0u), pend_out)) != ABI_OK ||
      (err = abi_unpack_attempts(ctx->inst, abi_entry_out_offset(id, 1u), att_out)) != ABI_OK)
    return note_err(ctx, err, "unpack outputs for rxRequestT1");
  return ABI_OK;
}

AbiErr abi_call_cmd_send(AbiCallCtx *ctx, uint64_t max_rpc, uint64_t cap, uint64_t item,
                         const AbiCmdQueue *q_in, uint64_t *status_out,
                         uint64_t *verdict_out, AbiCmdQueue *q_out) {
  const AbiEntryId id = ABI_ENTRY_CMD_SEND;
  uint64_t a[3], w[1];
  AbiErr err;
  a[0] = max_rpc; a[1] = cap; a[2] = item;
  if ((err = abi_pack_cmd_queue(ctx->inst, abi_entry_in_offset(id, 0u), q_in)) != ABI_OK)
    return note_err(ctx, err, "pack CmdQueue for cmdSendT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *verdict_out = w[0];
  return note_err(ctx, abi_unpack_cmd_queue(ctx->inst, abi_entry_out_offset(id, 0u), q_out),
                  "unpack CmdQueue for cmdSendT1");
}

AbiErr abi_call_cmd_pop(AbiCallCtx *ctx, const AbiCmdQueue *q_in, uint64_t *status_out,
                        AbiCmdQueue *q_out) {
  const AbiEntryId id = ABI_ENTRY_CMD_POP;
  AbiErr err;
  if ((err = abi_pack_cmd_queue(ctx->inst, abi_entry_in_offset(id, 0u), q_in)) != ABI_OK)
    return note_err(ctx, err, "pack CmdQueue for cmdPopT1");
  if ((err = invoke_host(ctx, id, NULL, status_out, NULL)) != ABI_OK || *status_out != 0u)
    return err;
  return note_err(ctx, abi_unpack_cmd_queue(ctx->inst, abi_entry_out_offset(id, 0u), q_out),
                  "unpack CmdQueue for cmdPopT1");
}

AbiErr abi_call_epoch_votes(AbiCallCtx *ctx, uint64_t cap, uint64_t author, uint64_t ep,
                            const AbiEpochVotes *ev_in, uint64_t *status_out,
                            AbiEpochVotes *ev_out) {
  const AbiEntryId id = ABI_ENTRY_EPOCH_VOTES;
  uint64_t a[3];
  AbiErr err;
  a[0] = cap; a[1] = author; a[2] = ep;
  if ((err = abi_pack_epoch_votes(ctx->inst, abi_entry_in_offset(id, 0u), ev_in)) != ABI_OK)
    return note_err(ctx, err, "pack EpochVotes for epochVotesT1");
  if ((err = invoke_host(ctx, id, a, status_out, NULL)) != ABI_OK || *status_out != 0u) return err;
  return note_err(ctx, abi_unpack_epoch_votes(ctx->inst, abi_entry_out_offset(id, 0u), ev_out),
                  "unpack EpochVotes for epochVotesT1");
}

AbiErr abi_call_cert_tally(AbiCallCtx *ctx, uint64_t n, uint64_t dig, uint64_t seq,
                           uint64_t author, const AbiCertTallies *ct_in, uint64_t *status_out,
                           uint64_t *verdict_out, AbiCertTallies *ct_out) {
  const AbiEntryId id = ABI_ENTRY_CERT_TALLY;
  uint64_t a[4], w[1];
  AbiErr err;
  a[0] = n; a[1] = dig; a[2] = seq; a[3] = author;
  if ((err = abi_pack_cert_tallies(ctx->inst, abi_entry_in_offset(id, 0u), ct_in)) != ABI_OK)
    return note_err(ctx, err, "pack CertTallies for certTallyT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *verdict_out = w[0];
  return note_err(ctx, abi_unpack_cert_tallies(ctx->inst, abi_entry_out_offset(id, 0u), ct_out),
                  "unpack CertTallies for certTallyT1");
}

AbiErr abi_call_rejected_batch(AbiCallCtx *ctx, uint64_t cap, uint64_t dig, uint64_t fault_tag,
                               const AbiRejectedBatches *rb_in, uint64_t *status_out,
                               AbiRejectedBatches *rb_out) {
  const AbiEntryId id = ABI_ENTRY_REJECTED_BATCH;
  uint64_t a[3];
  AbiErr err;
  a[0] = cap; a[1] = dig; a[2] = fault_tag;
  if ((err = abi_pack_rejected_batches(ctx->inst, abi_entry_in_offset(id, 0u), rb_in)) != ABI_OK)
    return note_err(ctx, err, "pack RejectedBatches for rejectedBatchT1");
  if ((err = invoke_host(ctx, id, a, status_out, NULL)) != ABI_OK || *status_out != 0u) return err;
  return note_err(ctx, abi_unpack_rejected_batches(ctx->inst, abi_entry_out_offset(id, 0u), rb_out),
                  "unpack RejectedBatches for rejectedBatchT1");
}

AbiErr abi_call_prefetch_admit(AbiCallCtx *ctx, uint64_t cap, uint64_t dig,
                               const AbiPrefetchPool *pf_in, uint64_t *status_out,
                               uint64_t *verdict_out, AbiPrefetchPool *pf_out) {
  const AbiEntryId id = ABI_ENTRY_PREFETCH_ADMIT;
  uint64_t a[2], w[1];
  AbiErr err;
  a[0] = cap; a[1] = dig;
  if ((err = abi_pack_prefetch_pool(ctx->inst, abi_entry_in_offset(id, 0u), pf_in)) != ABI_OK)
    return note_err(ctx, err, "pack PrefetchPool for prefetchAdmitT1");
  if ((err = invoke_host(ctx, id, a, status_out, w)) != ABI_OK || *status_out != 0u) return err;
  *verdict_out = w[0];
  return note_err(ctx, abi_unpack_prefetch_pool(ctx->inst, abi_entry_out_offset(id, 0u), pf_out),
                  "unpack PrefetchPool for prefetchAdmitT1");
}

AbiErr abi_call_prefetch_release(AbiCallCtx *ctx, uint64_t dig, const AbiPrefetchPool *pf_in,
                                 uint64_t *status_out, AbiPrefetchPool *pf_out) {
  const AbiEntryId id = ABI_ENTRY_PREFETCH_RELEASE;
  uint64_t a[1];
  AbiErr err;
  a[0] = dig;
  if ((err = abi_pack_prefetch_pool(ctx->inst, abi_entry_in_offset(id, 0u), pf_in)) != ABI_OK)
    return note_err(ctx, err, "pack PrefetchPool for prefetchReleaseT1");
  if ((err = invoke_host(ctx, id, a, status_out, NULL)) != ABI_OK || *status_out != 0u) return err;
  return note_err(ctx, abi_unpack_prefetch_pool(ctx->inst, abi_entry_out_offset(id, 0u), pf_out),
                  "unpack PrefetchPool for prefetchReleaseT1");
}

AbiErr abi_call_decode_frame(AbiCallCtx *ctx, uint64_t max_body, const AbiDecodeLedger *in_ledger,
                             uint64_t raw_len, uint64_t body_len, uint64_t chunk, uint64_t actual,
                             uint64_t *status_out, AbiDecodeFrameOut *out) {
  uint64_t a[7], w[3];
  AbiErr err;
  a[0] = max_body; a[1] = in_ledger->work; a[2] = in_ledger->bytes;
  a[3] = raw_len; a[4] = body_len; a[5] = chunk; a[6] = actual;
  err = invoke_host(ctx, ABI_ENTRY_DECODE_FRAME, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) abi_decode_decode_frame(w, out);
  return err;
}

AbiErr abi_call_encode_verdict(AbiCallCtx *ctx, uint64_t max_rpc, uint64_t len,
                               uint64_t *status_out, uint64_t *verdict_out) {
  uint64_t a[2], w[1];
  AbiErr err;
  a[0] = max_rpc; a[1] = len;
  err = invoke_host(ctx, ABI_ENTRY_ENCODE_VERDICT, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) *verdict_out = w[0];
  return err;
}

AbiErr abi_call_gossip_verify(AbiCallCtx *ctx, uint64_t max_bytes, uint64_t len, uint64_t src_tag,
                              uint64_t src_key, uint64_t auth_tag, const AbiBlsKeys *ks_in,
                              uint64_t *status_out, uint64_t *verdict_out) {
  const AbiEntryId id = ABI_ENTRY_GOSSIP_VERIFY;
  uint64_t a[5], w[1];
  AbiErr err;
  a[0] = max_bytes; a[1] = len; a[2] = src_tag; a[3] = src_key; a[4] = auth_tag;
  if ((err = abi_pack_bls_keys(ctx->inst, abi_entry_in_offset(id, 0u), ks_in)) != ABI_OK)
    return note_err(ctx, err, "pack BlsKeys for gossipVerifyT1");
  err = invoke_host(ctx, id, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) *verdict_out = w[0];
  return err;
}

AbiErr abi_call_primary_gossip(AbiCallCtx *ctx, uint64_t decode_ok, uint64_t kind, uint64_t f0,
                               uint64_t f1, uint64_t f2, uint64_t f3, uint64_t f4, uint64_t f5,
                               uint64_t f6, uint64_t *status_out, uint64_t *verdict_out) {
  uint64_t a[9], w[1];
  AbiErr err;
  a[0] = norm_flag(decode_ok); a[1] = kind;
  a[2] = norm_flag(f0); a[3] = norm_flag(f1); a[4] = norm_flag(f2); a[5] = norm_flag(f3);
  a[6] = norm_flag(f4); a[7] = norm_flag(f5); a[8] = norm_flag(f6);
  err = invoke_host(ctx, ABI_ENTRY_PRIMARY_GOSSIP, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) *verdict_out = w[0];
  return err;
}

AbiErr abi_call_worker_gossip(AbiCallCtx *ctx, uint64_t decode_ok, uint64_t topic_ok,
                              uint64_t epoch_ok, uint64_t in_cache, uint64_t admitted,
                              uint64_t *status_out, uint64_t *verdict_out) {
  uint64_t a[5], w[1];
  AbiErr err;
  a[0] = norm_flag(decode_ok); a[1] = norm_flag(topic_ok); a[2] = norm_flag(epoch_ok);
  a[3] = norm_flag(in_cache); a[4] = norm_flag(admitted);
  err = invoke_host(ctx, ABI_ENTRY_WORKER_GOSSIP, a, status_out, w);
  if (err == ABI_OK && *status_out == 0u) *verdict_out = w[0];
  return err;
}

AbiErr abi_call_raw_overflow(AbiCallCtx *ctx, AbiEntryId id, uint32_t in_list_idx,
                             uint64_t count, uint64_t *status_out) {
  static const uint64_t zeros[16] = {0u};
  const AbiEntryDesc *d = abi_entry_desc(id);
  uint32_t i;
  uint64_t zero = 0u;
  AbiErr err;
  if (d == NULL || !d->is_host || in_list_idx >= d->n_in_lists) {
    set_err(ctx->errbuf, sizeof ctx->errbuf, "raw_overflow entry or input list index out of range");
    return ABI_ERR_BOUND;
  }
  for (i = 0u; i < d->n_in_lists; i++) {
    uint64_t v = (i == in_list_idx) ? count : zero;
    err = write_words(ctx->inst, abi_entry_in_offset(id, i), &v, 1u);
    if (err != ABI_OK) return note_err(ctx, err, "write raw_overflow input header");
  }
  return invoke_host(ctx, id, zeros, status_out, NULL);
}
