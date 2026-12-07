/* Frozen T1 Wasm ABI layer for rampart-lang S14 (rampartd).
 * Constants, 23 bounded list carriers, 47 entry descriptors and wrappers,
 * depth-1/depth-2 linear-memory pack/unpack, flat output decoders, and
 * verdict/enum name tables from docs/T1-ABI.md (52fb9067). */
#ifndef RAMPART_ABI_H
#define RAMPART_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "wasm_interp.h"

/* Frozen host calling convention and static LIST_BOUNDS constants. */
enum {
  ABI_OUT_WORDS_MAX = 32u,
  ABI_HOST_IN_BASE = 256u,
  ABI_FOLD_NAT_MAX = 256u,
  ABI_MAX_IN_LISTS = 6u,
  ABI_MAX_OUT_LISTS = 4u,
  ABI_MAX_ELEM_WORDS = 68u,

  ABI_CAP_IP_LIST = 16u,
  ABI_CAP_PREFETCH_POOL = 8u,
  ABI_CAP_TEMP_BANS = 100u,
  ABI_CAP_CMD_QUEUE = 100u,
  ABI_CAP_HELD = 128u,
  ABI_CAP_RESERVES = 64u,
  ABI_CAP_BLS_KEYS = 64u,
  ABI_CAP_KEY_COUNTS = 128u,
  ABI_CAP_IP_COUNTS = 128u,
  ABI_CAP_PEER_IDS = 128u,
  ABI_CAP_ROLES = 128u,
  ABI_CAP_ADDRS = 8u,
  ABI_CAP_RECORD_KEYS = 64u,
  ABI_CAP_ATTEMPTS = 64u,
  ABI_CAP_GAP_STEPS = 64u,
  ABI_CAP_EVENT_QUEUE = 128u,
  ABI_CAP_KAD_STORE = 1024u,
  ABI_CAP_EPOCH_VOTES = 1024u,
  ABI_CAP_REJECTED_BATCHES = 1024u,
  ABI_CAP_PEER_TABLE = 128u,
  ABI_CAP_DISCOVERY = 128u,
  ABI_CAP_EXCHANGE = 128u,
  ABI_CAP_CERT_TALLIES = 64u
};

/* Error codes returned by ABI pack, unpack, bind, and wrapper calls. */
typedef enum {
  ABI_OK = 0,
  ABI_ERR_BOUND,
  ABI_ERR_EXPORT,
  ABI_ERR_MEMORY,
  ABI_ERR_WASM,
  ABI_ERR_TRAP,
  ABI_ERR_DECODE
} AbiErr;

/* The 23 bounded list families in docs/T1-ABI.md section 3 order. */
typedef enum {
  ABI_LIST_IP_LIST = 0,
  ABI_LIST_PREFETCH_POOL,
  ABI_LIST_TEMP_BANS,
  ABI_LIST_CMD_QUEUE,
  ABI_LIST_HELD,
  ABI_LIST_RESERVES,
  ABI_LIST_BLS_KEYS,
  ABI_LIST_KEY_COUNTS,
  ABI_LIST_IP_COUNTS,
  ABI_LIST_PEER_IDS,
  ABI_LIST_ROLES,
  ABI_LIST_ADDRS,
  ABI_LIST_RECORD_KEYS,
  ABI_LIST_ATTEMPTS,
  ABI_LIST_GAP_STEPS,
  ABI_LIST_EVENT_QUEUE,
  ABI_LIST_KAD_STORE,
  ABI_LIST_EPOCH_VOTES,
  ABI_LIST_REJECTED_BATCHES,
  ABI_LIST_PEER_TABLE,
  ABI_LIST_DISCOVERY,
  ABI_LIST_EXCHANGE,
  ABI_LIST_CERT_TALLIES,
  ABI_LIST_FAMILY_COUNT
} AbiListFamily;

typedef struct {
  AbiListFamily family;
  const char *name;
  uint32_t bound;
  uint32_t elem_words;
  uint32_t buffer_bytes;
} AbiListDesc;

/* Output verdict and domain enum families in docs/T1-ABI.md section 2. */
typedef enum {
  ABI_ENUM_REPUTATION = 0,
  ABI_ENUM_SHARE_RESULT,
  ABI_ENUM_PERMIT_SOURCE,
  ABI_ENUM_ADMIT_RESULT,
  ABI_ENUM_HOOK_RESULT,
  ABI_ENUM_CONNECT_RESULT,
  ABI_ENUM_SYNC_ADMIT,
  ABI_ENUM_KAD_VERDICT,
  ABI_ENUM_CMD_SEND_VERDICT,
  ABI_ENUM_CERT_TALLY_VERDICT,
  ABI_ENUM_PREFETCH_VERDICT,
  ABI_ENUM_DECODE_VERDICT,
  ABI_ENUM_ENCODE_VERDICT,
  ABI_ENUM_GOSSIP_ACCEPTANCE,
  ABI_ENUM_PRIMARY_GOSSIP_VERDICT,
  ABI_ENUM_WORKER_GOSSIP_VERDICT,
  ABI_ENUM_PEER_ACTION,
  ABI_ENUM_CONN_STATUS,
  ABI_ENUM_PEER_EVENT,
  ABI_ENUM_EVICTED,
  ABI_ENUM_PENALTY_HISTORY,
  ABI_ENUM_FAMILY_COUNT
} AbiEnumFamily;

/* The 47 exported T1 entry IDs in docs/T1-ABI.md section 4 order. */
typedef enum {
  ABI_ENTRY_SCORE_PENALTY = 0,
  ABI_ENTRY_SCORE_DECAY,
  ABI_ENTRY_POLICY_GRANT,
  ABI_ENTRY_POLICY_APPLIES,
  ABI_ENTRY_PROCESS_PENALTY,
  ABI_ENTRY_REPORT_PENALTY,
  ABI_ENTRY_TEMP_BAN_INSERT,
  ABI_ENTRY_TEMP_BAN_EXPIRE,
  ABI_ENTRY_TEMP_BAN_FORGIVE,
  ABI_ENTRY_SHARE_RESERVE,
  ABI_ENTRY_SHARE_RELEASE,
  ABI_ENTRY_POOL_ACQUIRE,
  ABI_ENTRY_POOL_RELEASE,
  ABI_ENTRY_BUDGET_ACQUIRE,
  ABI_ENTRY_CONN_HOOK,
  ABI_ENTRY_CONN_CONNECTED,
  ABI_ENTRY_CONN_CLOSED,
  ABI_ENTRY_COMMITTEE_UPDATE,
  ABI_ENTRY_EXCHANGE,
  ABI_ENTRY_PRUNE,
  ABI_ENTRY_HOLD_STEP,
  ABI_ENTRY_FRAME_READ,
  ABI_ENTRY_FRAME_SERVE,
  ABI_ENTRY_CLASS_ACQUIRE,
  ABI_ENTRY_CLASS_RELEASE,
  ABI_ENTRY_SYNC_OPENING_ADMIT,
  ABI_ENTRY_SYNC_SERVE_ADMIT,
  ABI_ENTRY_SYNC_SERVE_DROP,
  ABI_ENTRY_SYNC_MILD_COUNT,
  ABI_ENTRY_AMP_STEP,
  ABI_ENTRY_SYNC_BOUND,
  ABI_ENTRY_STAMP_SUPERSEDES,
  ABI_ENTRY_KAD_PUT,
  ABI_ENTRY_KAD_ACCEPT,
  ABI_ENTRY_RX_REQUEST,
  ABI_ENTRY_CMD_SEND,
  ABI_ENTRY_CMD_POP,
  ABI_ENTRY_EPOCH_VOTES,
  ABI_ENTRY_CERT_TALLY,
  ABI_ENTRY_REJECTED_BATCH,
  ABI_ENTRY_PREFETCH_ADMIT,
  ABI_ENTRY_PREFETCH_RELEASE,
  ABI_ENTRY_DECODE_FRAME,
  ABI_ENTRY_ENCODE_VERDICT,
  ABI_ENTRY_GOSSIP_VERIFY,
  ABI_ENTRY_PRIMARY_GOSSIP,
  ABI_ENTRY_WORKER_GOSSIP,
  ABI_ENTRY_COUNT
} AbiEntryId;

typedef struct {
  AbiEntryId id;
  const char *name;
  uint32_t scalar_params;
  int is_host;
  uint32_t out_words;
  uint32_t n_in_lists;
  AbiListFamily in_lists[ABI_MAX_IN_LISTS];
  uint32_t n_out_lists;
  AbiListFamily out_lists[ABI_MAX_OUT_LISTS];
  uint64_t heap_base;
} AbiEntryDesc;

/* ---- Scalar and flat domain record structs ---- */

typedef struct { uint64_t neg, mag; } AbiSigned;
typedef struct { AbiSigned tel, agg; uint64_t last_updated; } AbiScore;
typedef struct {
  uint64_t admission, retention, load_exempt, protocol_exempt, record_budget;
} AbiPolicy;
typedef struct { uint64_t tag, payload; } AbiConnStatus;
typedef struct { uint64_t tag, ip; } AbiAddrIp;
typedef struct { uint64_t tag, peer; } AbiPeerEvent;
typedef struct { uint64_t tag, peer; } AbiEvicted;
typedef struct { uint64_t used, at; } AbiHoldUse;
typedef struct { uint64_t held, mine; } AbiClassUse;
typedef struct { uint64_t work, bytes; } AbiAmpLedger;
typedef struct { uint64_t work, bytes; } AbiDecodeLedger;

/* ---- 23 bounded list carrier structs ---- */

typedef struct { uint64_t len; uint64_t items[ABI_CAP_IP_LIST]; } AbiIpList;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_PREFETCH_POOL]; } AbiPrefetchPool;
typedef struct { uint64_t peer, tick; } AbiTempBan;
typedef struct { uint64_t len; AbiTempBan items[ABI_CAP_TEMP_BANS]; } AbiTempBans;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_CMD_QUEUE]; } AbiCmdQueue;
typedef struct { uint64_t conn_id, peer; } AbiHeldItem;
typedef struct { uint64_t len; AbiHeldItem items[ABI_CAP_HELD]; } AbiHeld;
typedef struct { uint64_t bls_key, free_count; } AbiReserveItem;
typedef struct { uint64_t len; AbiReserveItem items[ABI_CAP_RESERVES]; } AbiReserves;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_BLS_KEYS]; } AbiBlsKeys;
typedef struct { uint64_t key, count; } AbiKeyCount;
typedef struct { uint64_t len; AbiKeyCount items[ABI_CAP_KEY_COUNTS]; } AbiKeyCounts;
typedef struct { uint64_t ip, count; } AbiIpCount;
typedef struct { uint64_t len; AbiIpCount items[ABI_CAP_IP_COUNTS]; } AbiIpCounts;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_PEER_IDS]; } AbiPeerIds;
typedef struct { uint64_t peer; AbiPolicy policy; uint64_t admitted; } AbiRoleEntry;
typedef struct { uint64_t len; AbiRoleEntry items[ABI_CAP_ROLES]; } AbiRoles;
typedef struct { uint64_t multiaddr; AbiAddrIp ip; } AbiAddrEntry;
typedef struct { uint64_t len; AbiAddrEntry items[ABI_CAP_ADDRS]; } AbiAddrs;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_RECORD_KEYS]; } AbiRecordKeys;
typedef struct { uint64_t peer, tick; } AbiAttempt;
typedef struct { uint64_t len; AbiAttempt items[ABI_CAP_ATTEMPTS]; } AbiAttempts;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_GAP_STEPS]; } AbiGapSteps;
typedef struct { uint64_t len; AbiPeerEvent items[ABI_CAP_EVENT_QUEUE]; } AbiEventQueue;
typedef struct { uint64_t rec_key, rec_val, rec_bytes, sig, eff; } AbiKadEntry;
typedef struct { uint64_t len; AbiKadEntry items[ABI_CAP_KAD_STORE]; } AbiKadStore;
typedef struct { uint64_t author, epoch, seq; } AbiEpochVote;
typedef struct { uint64_t len; AbiEpochVote items[ABI_CAP_EPOCH_VOTES]; } AbiEpochVotes;
typedef struct { uint64_t len; uint64_t items[ABI_CAP_REJECTED_BATCHES]; } AbiRejectedBatches;

/* Depth-2 carriers (fixed-stride inline sub-list buffers). */
typedef struct {
  uint64_t peer;
  AbiScore score;
  uint64_t history;
  AbiConnStatus status;
  AbiIpList ips;
  uint64_t routable;
} AbiPeerEntry;
typedef struct { uint64_t len; AbiPeerEntry items[ABI_CAP_PEER_TABLE]; } AbiPeerTable;

typedef struct { uint64_t peer; AbiAddrs addrs; } AbiDiscoveryEntry;
typedef struct { uint64_t len; AbiDiscoveryEntry items[ABI_CAP_DISCOVERY]; } AbiDiscovery;

typedef struct {
  uint64_t peer;
  AbiAddrs addrs;
  uint64_t dialable, in_scope;
} AbiExchangeEntry;
typedef struct { uint64_t len; AbiExchangeEntry items[ABI_CAP_EXCHANGE]; } AbiExchange;

typedef struct {
  uint64_t digest, seq, count;
  AbiBlsKeys signers;
} AbiCertTally;
typedef struct { uint64_t len; AbiCertTally items[ABI_CAP_CERT_TALLIES]; } AbiCertTallies;

/* ---- Flat output header structs ---- */

typedef struct { AbiScore score; uint64_t rep_tag; } AbiScoreOut;
typedef struct { uint64_t banned_total, disconnected, action_tag; } AbiProcessPenaltyOut;
typedef struct { uint64_t banned_total, disconnected; } AbiBanStateOut;
typedef struct { uint64_t share_cap, share_per_peer, result_tag; } AbiShareOut;
typedef struct { uint64_t share_cap, share_per_peer; } AbiPublicShareOut;
typedef struct { uint64_t pub_free, per_key, permit_source_tag; } AbiPoolOut;
typedef struct { uint64_t pub_free, per_key; } AbiReservedPoolOut;
typedef struct { uint64_t occ_connections, admit_result_tag; } AbiBudgetOut;
typedef struct { uint64_t banned_total, disconnected, connect_result_tag; } AbiConnConnectedOut;
typedef struct { AbiHoldUse hold; uint64_t lease_flag; } AbiHoldStepOut;
typedef struct { AbiAmpLedger ledger; uint64_t amp_ok_flag; } AbiAmpStepOut;
typedef struct { AbiDecodeLedger ledger; uint64_t verdict_tag; } AbiDecodeFrameOut;

/* ---- Resolved exports and call context ---- */

typedef struct {
  uint32_t func_idx[ABI_ENTRY_COUNT];
  size_t mem_bytes;
} AbiExports;

typedef struct {
  WasmInstance *inst;
  const AbiExports *exp;
  uint64_t step_limit;
  WasmStats last_stats;
  WasmErr last_wasm_err;
  char errbuf[256];
} AbiCallCtx;

/* ---- Metadata and enum helpers ---- */

const char *abi_err_str(AbiErr err);
const AbiListDesc *abi_list_desc(AbiListFamily fam);
const AbiEntryDesc *abi_entry_desc(AbiEntryId id);
int abi_entry_by_name(const char *name, AbiEntryId *out);
uint64_t abi_entry_in_offset(AbiEntryId id, uint32_t list_idx);
uint64_t abi_entry_out_offset(AbiEntryId id, uint32_t list_idx);

const char *abi_enum_name(AbiEnumFamily fam, uint64_t tag);
uint32_t abi_enum_count(AbiEnumFamily fam);
int abi_enum_parse(AbiEnumFamily fam, const char *name, uint64_t *out);

/* Binds all 47 frozen T1 exports and checks exported linear memory size. */
AbiErr abi_bind(const WasmModule *m, AbiExports *out, char *errbuf, size_t errcap);
void abi_call_ctx_init(AbiCallCtx *ctx, WasmInstance *inst, const AbiExports *exp,
                       uint64_t step_limit);

/* ---- Depth-1 and depth-2 linear-memory pack and unpack ---- */

AbiErr abi_pack_ip_list(WasmInstance *inst, uint64_t off, const AbiIpList *src);
AbiErr abi_unpack_ip_list(const WasmInstance *inst, uint64_t off, AbiIpList *dst);
AbiErr abi_pack_prefetch_pool(WasmInstance *inst, uint64_t off, const AbiPrefetchPool *src);
AbiErr abi_unpack_prefetch_pool(const WasmInstance *inst, uint64_t off, AbiPrefetchPool *dst);
AbiErr abi_pack_temp_bans(WasmInstance *inst, uint64_t off, const AbiTempBans *src);
AbiErr abi_unpack_temp_bans(const WasmInstance *inst, uint64_t off, AbiTempBans *dst);
AbiErr abi_pack_cmd_queue(WasmInstance *inst, uint64_t off, const AbiCmdQueue *src);
AbiErr abi_unpack_cmd_queue(const WasmInstance *inst, uint64_t off, AbiCmdQueue *dst);
AbiErr abi_pack_held(WasmInstance *inst, uint64_t off, const AbiHeld *src);
AbiErr abi_unpack_held(const WasmInstance *inst, uint64_t off, AbiHeld *dst);
AbiErr abi_pack_reserves(WasmInstance *inst, uint64_t off, const AbiReserves *src);
AbiErr abi_unpack_reserves(const WasmInstance *inst, uint64_t off, AbiReserves *dst);
AbiErr abi_pack_bls_keys(WasmInstance *inst, uint64_t off, const AbiBlsKeys *src);
AbiErr abi_unpack_bls_keys(const WasmInstance *inst, uint64_t off, AbiBlsKeys *dst);
AbiErr abi_pack_key_counts(WasmInstance *inst, uint64_t off, const AbiKeyCounts *src);
AbiErr abi_unpack_key_counts(const WasmInstance *inst, uint64_t off, AbiKeyCounts *dst);
AbiErr abi_pack_ip_counts(WasmInstance *inst, uint64_t off, const AbiIpCounts *src);
AbiErr abi_unpack_ip_counts(const WasmInstance *inst, uint64_t off, AbiIpCounts *dst);
AbiErr abi_pack_peer_ids(WasmInstance *inst, uint64_t off, const AbiPeerIds *src);
AbiErr abi_unpack_peer_ids(const WasmInstance *inst, uint64_t off, AbiPeerIds *dst);
AbiErr abi_pack_roles(WasmInstance *inst, uint64_t off, const AbiRoles *src);
AbiErr abi_unpack_roles(const WasmInstance *inst, uint64_t off, AbiRoles *dst);
AbiErr abi_pack_addrs(WasmInstance *inst, uint64_t off, const AbiAddrs *src);
AbiErr abi_unpack_addrs(const WasmInstance *inst, uint64_t off, AbiAddrs *dst);
AbiErr abi_pack_record_keys(WasmInstance *inst, uint64_t off, const AbiRecordKeys *src);
AbiErr abi_unpack_record_keys(const WasmInstance *inst, uint64_t off, AbiRecordKeys *dst);
AbiErr abi_pack_attempts(WasmInstance *inst, uint64_t off, const AbiAttempts *src);
AbiErr abi_unpack_attempts(const WasmInstance *inst, uint64_t off, AbiAttempts *dst);
AbiErr abi_pack_gap_steps(WasmInstance *inst, uint64_t off, const AbiGapSteps *src);
AbiErr abi_unpack_gap_steps(const WasmInstance *inst, uint64_t off, AbiGapSteps *dst);
AbiErr abi_pack_event_queue(WasmInstance *inst, uint64_t off, const AbiEventQueue *src);
AbiErr abi_unpack_event_queue(const WasmInstance *inst, uint64_t off, AbiEventQueue *dst);
AbiErr abi_pack_kad_store(WasmInstance *inst, uint64_t off, const AbiKadStore *src);
AbiErr abi_unpack_kad_store(const WasmInstance *inst, uint64_t off, AbiKadStore *dst);
AbiErr abi_pack_epoch_votes(WasmInstance *inst, uint64_t off, const AbiEpochVotes *src);
AbiErr abi_unpack_epoch_votes(const WasmInstance *inst, uint64_t off, AbiEpochVotes *dst);
AbiErr abi_pack_rejected_batches(WasmInstance *inst, uint64_t off, const AbiRejectedBatches *src);
AbiErr abi_unpack_rejected_batches(const WasmInstance *inst, uint64_t off, AbiRejectedBatches *dst);
AbiErr abi_pack_peer_table(WasmInstance *inst, uint64_t off, const AbiPeerTable *src);
AbiErr abi_unpack_peer_table(const WasmInstance *inst, uint64_t off, AbiPeerTable *dst);
AbiErr abi_pack_discovery(WasmInstance *inst, uint64_t off, const AbiDiscovery *src);
AbiErr abi_unpack_discovery(const WasmInstance *inst, uint64_t off, AbiDiscovery *dst);
AbiErr abi_pack_exchange(WasmInstance *inst, uint64_t off, const AbiExchange *src);
AbiErr abi_unpack_exchange(const WasmInstance *inst, uint64_t off, AbiExchange *dst);
AbiErr abi_pack_cert_tallies(WasmInstance *inst, uint64_t off, const AbiCertTallies *src);
AbiErr abi_unpack_cert_tallies(const WasmInstance *inst, uint64_t off, AbiCertTallies *dst);

/* ---- Flat output header decoders ---- */

void abi_decode_score_out(const uint64_t w[6], AbiScoreOut *out);
void abi_decode_policy(const uint64_t w[5], AbiPolicy *out);
void abi_decode_process_penalty(const uint64_t w[3], AbiProcessPenaltyOut *out);
void abi_decode_ban_state(const uint64_t w[2], AbiBanStateOut *out);
void abi_decode_evicted(const uint64_t w[2], AbiEvicted *out);
void abi_decode_share_out(const uint64_t w[3], AbiShareOut *out);
void abi_decode_public_share(const uint64_t w[2], AbiPublicShareOut *out);
void abi_decode_pool_out(const uint64_t w[3], AbiPoolOut *out);
void abi_decode_reserved_pool(const uint64_t w[2], AbiReservedPoolOut *out);
void abi_decode_budget_out(const uint64_t w[2], AbiBudgetOut *out);
void abi_decode_conn_connected(const uint64_t w[3], AbiConnConnectedOut *out);
void abi_decode_hold_step(const uint64_t w[3], AbiHoldStepOut *out);
void abi_decode_hold_use(const uint64_t w[2], AbiHoldUse *out);
void abi_decode_class_use(const uint64_t w[2], AbiClassUse *out);
void abi_decode_amp_step(const uint64_t w[3], AbiAmpStepOut *out);
void abi_decode_decode_frame(const uint64_t w[3], AbiDecodeFrameOut *out);

/* ---- 47 typed T1 entry wrappers ---- */

/* S7: Score and Policy */
AbiErr abi_call_score_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                              uint64_t pen_tag, uint64_t load_tag, const AbiScore *in_score,
                              uint64_t *status_out, AbiScoreOut *out);
AbiErr abi_call_score_decay(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                            uint64_t fast, uint64_t tick, const AbiScore *in_score,
                            uint64_t *status_out, AbiScoreOut *out);
AbiErr abi_call_policy_grant(AbiCallCtx *ctx, const AbiPolicy *in_pol, uint64_t basis,
                             uint64_t *status_out, AbiPolicy *out);
AbiErr abi_call_policy_applies(AbiCallCtx *ctx, const AbiPolicy *pol, uint64_t pen_tag,
                               uint64_t load_tag, uint64_t *flag_out);

/* S7: Peer Bans and TempBans */
AbiErr abi_call_process_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                                const AbiPolicy *pol, uint64_t pen_tag, uint64_t load_tag,
                                uint64_t tick, uint64_t peer, uint64_t banned_total, uint64_t disc,
                                const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                                uint64_t *status_out, AbiProcessPenaltyOut *out,
                                AbiPeerTable *pt_out, AbiIpCounts *ic_out, AbiIpList *ips_out);
AbiErr abi_call_report_penalty(AbiCallCtx *ctx, uint64_t ban_ticks, uint64_t scale, uint64_t hl,
                               const AbiPolicy *pol, uint64_t pen_tag, uint64_t load_tag,
                               uint64_t tcap, uint64_t tick, uint64_t local, uint64_t peer,
                               uint64_t banned_total, uint64_t disc,
                               const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                               const AbiTempBans *tb_in, const AbiEventQueue *eq_in,
                               uint64_t *status_out, AbiBanStateOut *out,
                               AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                               AbiTempBans *tb_out, AbiEventQueue *eq_out);
AbiErr abi_call_temp_ban_insert(AbiCallCtx *ctx, uint64_t cap, uint64_t peer, uint64_t tick,
                                const AbiTempBans *tb_in, uint64_t *status_out,
                                AbiEvicted *evicted_out, AbiTempBans *tb_out);
AbiErr abi_call_temp_ban_expire(AbiCallCtx *ctx, uint64_t dur, uint64_t tick,
                                const AbiTempBans *tb_in, uint64_t *status_out,
                                AbiTempBans *tb_out);
AbiErr abi_call_temp_ban_forgive(AbiCallCtx *ctx, const AbiPeerIds *ks_in,
                                 const AbiTempBans *tb_in, uint64_t *status_out,
                                 AbiTempBans *tb_out);

/* S7: Slots, Reserve Pool, Source Budget */
AbiErr abi_call_share_reserve(AbiCallCtx *ctx, uint64_t cap, uint64_t per_peer, uint64_t conn_id,
                              uint64_t peer, const AbiHeld *held_in, uint64_t *status_out,
                              AbiShareOut *out, AbiHeld *held_out);
AbiErr abi_call_share_release(AbiCallCtx *ctx, uint64_t cap, uint64_t per_peer, uint64_t conn_id,
                              const AbiHeld *held_in, uint64_t *status_out,
                              AbiPublicShareOut *out, AbiHeld *held_out);
AbiErr abi_call_pool_acquire(AbiCallCtx *ctx, uint64_t pub_free, uint64_t per_key, uint64_t key,
                             uint64_t is_comm, const AbiReserves *rsv_in, uint64_t *status_out,
                             AbiPoolOut *out, AbiReserves *rsv_out);
AbiErr abi_call_pool_release(AbiCallCtx *ctx, uint64_t pub_free, uint64_t per_key, uint64_t key,
                             uint64_t src_tag, const AbiReserves *rsv_in, uint64_t *status_out,
                             AbiReservedPoolOut *out, AbiReserves *rsv_out);
AbiErr abi_call_budget_acquire(AbiCallCtx *ctx, uint64_t lim_conn, uint64_t lim_peer,
                               uint64_t lim_addr, uint64_t lim_pref, uint64_t lim_src,
                               uint64_t addr, uint64_t pref, uint64_t peer, uint64_t cur_conn,
                               const AbiKeyCounts *ps_in, const AbiKeyCounts *as_in,
                               const AbiKeyCounts *xs_in, uint64_t *status_out, AbiBudgetOut *out,
                               AbiKeyCounts *ps_out, AbiKeyCounts *as_out, AbiKeyCounts *xs_out);

/* S7: Connection Lifecycle, Committee, Discovery, Prune */
AbiErr abi_call_conn_hook(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t local,
                          uint64_t conn_id, uint64_t peer, uint64_t banned_total, uint64_t disc,
                          uint64_t share_cap, uint64_t share_per_peer,
                          const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                          const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                          const AbiEventQueue *eq_in, const AbiHeld *held_in,
                          uint64_t *status_out, AbiShareOut *out, AbiHeld *held_out);
AbiErr abi_call_conn_connected(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                               uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                               uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t peer,
                               uint64_t is_listener, uint64_t has_ip, uint64_t ip,
                               uint64_t banned_total, uint64_t disc,
                               const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                               const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                               const AbiEventQueue *eq_in, uint64_t *status_out,
                               AbiConnConnectedOut *out, AbiPeerTable *pt_out,
                               AbiIpCounts *ic_out, AbiTempBans *tb_out, AbiEventQueue *eq_out);
AbiErr abi_call_conn_closed(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                            uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                            uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t peer,
                            uint64_t banned_total, uint64_t disc,
                            const AbiRoles *roles_in, const AbiPeerTable *pt_in,
                            const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                            const AbiEventQueue *eq_in, uint64_t *status_out, AbiBanStateOut *out,
                            AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                            AbiTempBans *tb_out, AbiEventQueue *eq_out);
AbiErr abi_call_committee_update(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tcap,
                                 uint64_t tick, uint64_t banned_total, uint64_t disc,
                                 const AbiPeerIds *ks_in, const AbiPeerTable *pt_in,
                                 const AbiIpCounts *ic_in, const AbiTempBans *tb_in,
                                 const AbiEventQueue *eq_in, uint64_t *status_out,
                                 AbiBanStateOut *out, AbiPeerTable *pt_out, AbiIpCounts *ic_out,
                                 AbiTempBans *tb_out, AbiEventQueue *eq_out);
AbiErr abi_call_exchange(AbiCallCtx *ctx, uint64_t tgt, uint64_t max_a, uint64_t local,
                         uint64_t banned_total, const AbiIpCounts *ic_in,
                         const AbiExchange *ex_in, const AbiDiscovery *disc_in,
                         uint64_t *status_out, AbiDiscovery *disc_out);
AbiErr abi_call_prune(AbiCallCtx *ctx, uint64_t scale, uint64_t hl, uint64_t tgt,
                      uint64_t max_p, uint64_t max_dial, uint64_t tcap, uint64_t max_a,
                      uint64_t max_b, uint64_t max_d, uint64_t tick, uint64_t banned_total,
                      uint64_t disc, const AbiRoles *roles_in, const AbiPeerIds *ks_in,
                      const AbiPeerTable *pt_in, const AbiIpCounts *ic_in,
                      const AbiTempBans *tb_in, const AbiEventQueue *eq_in,
                      uint64_t *status_out, AbiBanStateOut *out, AbiPeerTable *pt_out,
                      AbiIpCounts *ic_out, AbiTempBans *tb_out, AbiEventQueue *eq_out);

/* S8: Admission, Frame, Class Permits, Sync Serve, Amp, Response Bound */
AbiErr abi_call_hold_step(AbiCallCtx *ctx, uint64_t hold, uint64_t budget, uint64_t window,
                          const AbiHoldUse *in_use, uint64_t tick, uint64_t charge,
                          uint64_t *status_out, AbiHoldStepOut *out);
AbiErr abi_call_frame_read(AbiCallCtx *ctx, uint64_t max_body, uint64_t raw_len,
                           uint64_t body_len, uint64_t chunk, uint64_t *val_out);
AbiErr abi_call_frame_serve(AbiCallCtx *ctx, uint64_t max_body, uint64_t raw_len,
                            uint64_t body_len, uint64_t chunk, uint64_t is_comm,
                            uint64_t *val_out);
AbiErr abi_call_class_acquire(AbiCallCtx *ctx, uint64_t cls_tag, uint64_t cap, uint64_t amt,
                              const AbiClassUse *in_use, uint64_t *status_out, AbiClassUse *out);
AbiErr abi_call_class_release(AbiCallCtx *ctx, uint64_t cls_tag, uint64_t cap,
                              const AbiClassUse *in_use, uint64_t *status_out, AbiClassUse *out);
AbiErr abi_call_sync_opening_admit(AbiCallCtx *ctx, uint64_t is_comm, uint64_t cap,
                                   uint64_t active, uint64_t hold, uint64_t budget,
                                   uint64_t window, const AbiHoldUse *in_use, uint64_t tick,
                                   uint64_t key, uint64_t pub_free, uint64_t per_key,
                                   const AbiReserves *rsv_in, uint64_t *status_out,
                                   uint64_t *verdict_out);
AbiErr abi_call_sync_serve_admit(AbiCallCtx *ctx, uint64_t is_comm, uint64_t cap,
                                 uint64_t active, uint64_t hold, uint64_t budget,
                                 uint64_t window, const AbiHoldUse *in_use, uint64_t tick,
                                 uint64_t key, uint64_t pub_free, uint64_t per_key,
                                 const AbiReserves *rsv_in, uint64_t *status_out,
                                 uint64_t *verdict_out);
AbiErr abi_call_sync_serve_drop(AbiCallCtx *ctx, uint64_t hold, uint64_t budget, uint64_t window,
                                const AbiHoldUse *in_use, uint64_t tick, uint64_t charge,
                                uint64_t *status_out, AbiHoldUse *out);
AbiErr abi_call_sync_mild_count(AbiCallCtx *ctx, uint64_t is_comm, uint64_t out_tag,
                                uint64_t stalled, uint64_t *val_out);
AbiErr abi_call_amp_step(AbiCallCtx *ctx, const AbiAmpLedger *in_ledger, uint64_t add_work,
                         uint64_t add_bytes, uint64_t b0, uint64_t *status_out,
                         AbiAmpStepOut *out);
AbiErr abi_call_sync_bound(AbiCallCtx *ctx, uint64_t batch_digests, uint64_t w,
                           uint64_t *val_out);

/* S9: Records, Freshness, Record Exchange */
AbiErr abi_call_stamp_supersedes(AbiCallCtx *ctx, uint64_t skew_secs, uint64_t tps,
                                 uint64_t now_tick, uint64_t old_sig, uint64_t old_eff,
                                 uint64_t new_sig, uint64_t new_eff, uint64_t *flag_out);
AbiErr abi_call_kad_put(AbiCallCtx *ctx, uint64_t kad_cap, uint64_t skew_secs, uint64_t tps,
                        uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                        uint64_t owners_mode, uint64_t ret_cap, uint64_t own_key,
                        uint64_t rec_key, uint64_t rec_val, uint64_t rec_bytes,
                        uint64_t sig, uint64_t eff, const AbiRecordKeys *rks_in,
                        const AbiKadStore *ks_in, uint64_t *status_out,
                        uint64_t *verdict_out, AbiKadStore *ks_out);
AbiErr abi_call_kad_accept(AbiCallCtx *ctx, uint64_t kad_cap, uint64_t skew_secs, uint64_t tps,
                           uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                           uint64_t owners_mode, uint64_t ret_cap, uint64_t own_key,
                           uint64_t tick, uint64_t rec_key, uint64_t rec_val, uint64_t rec_bytes,
                           uint64_t sig, uint64_t eff, const AbiRecordKeys *rks_in,
                           const AbiKadStore *ks_in, uint64_t *status_out,
                           uint64_t *verdict_out, AbiKadStore *ks_out);
AbiErr abi_call_rx_request(AbiCallCtx *ctx, uint64_t val_bytes, uint64_t max_pend, uint64_t intv,
                           uint64_t tick, uint64_t peer, const AbiPeerIds *pend_in,
                           const AbiAttempts *att_in, uint64_t *status_out, uint64_t *allow_out,
                           AbiPeerIds *pend_out, AbiAttempts *att_out);

/* S10: Queues, Caches, Codecs, Gossip */
AbiErr abi_call_cmd_send(AbiCallCtx *ctx, uint64_t max_rpc, uint64_t cap, uint64_t item,
                         const AbiCmdQueue *q_in, uint64_t *status_out,
                         uint64_t *verdict_out, AbiCmdQueue *q_out);
AbiErr abi_call_cmd_pop(AbiCallCtx *ctx, const AbiCmdQueue *q_in, uint64_t *status_out,
                        AbiCmdQueue *q_out);
AbiErr abi_call_epoch_votes(AbiCallCtx *ctx, uint64_t cap, uint64_t author, uint64_t ep,
                            const AbiEpochVotes *ev_in, uint64_t *status_out,
                            AbiEpochVotes *ev_out);
AbiErr abi_call_cert_tally(AbiCallCtx *ctx, uint64_t n, uint64_t dig, uint64_t seq,
                           uint64_t author, const AbiCertTallies *ct_in, uint64_t *status_out,
                           uint64_t *verdict_out, AbiCertTallies *ct_out);
AbiErr abi_call_rejected_batch(AbiCallCtx *ctx, uint64_t cap, uint64_t dig, uint64_t fault_tag,
                               const AbiRejectedBatches *rb_in, uint64_t *status_out,
                               AbiRejectedBatches *rb_out);
AbiErr abi_call_prefetch_admit(AbiCallCtx *ctx, uint64_t cap, uint64_t dig,
                               const AbiPrefetchPool *pf_in, uint64_t *status_out,
                               uint64_t *verdict_out, AbiPrefetchPool *pf_out);
AbiErr abi_call_prefetch_release(AbiCallCtx *ctx, uint64_t dig, const AbiPrefetchPool *pf_in,
                                 uint64_t *status_out, AbiPrefetchPool *pf_out);
AbiErr abi_call_decode_frame(AbiCallCtx *ctx, uint64_t max_body, const AbiDecodeLedger *in_ledger,
                             uint64_t raw_len, uint64_t body_len, uint64_t chunk, uint64_t actual,
                             uint64_t *status_out, AbiDecodeFrameOut *out);
AbiErr abi_call_encode_verdict(AbiCallCtx *ctx, uint64_t max_rpc, uint64_t len,
                               uint64_t *status_out, uint64_t *verdict_out);
AbiErr abi_call_gossip_verify(AbiCallCtx *ctx, uint64_t max_bytes, uint64_t len, uint64_t src_tag,
                              uint64_t src_key, uint64_t auth_tag, const AbiBlsKeys *ks_in,
                              uint64_t *status_out, uint64_t *verdict_out);
AbiErr abi_call_primary_gossip(AbiCallCtx *ctx, uint64_t decode_ok, uint64_t kind, uint64_t f0,
                               uint64_t f1, uint64_t f2, uint64_t f3, uint64_t f4, uint64_t f5,
                               uint64_t f6, uint64_t *status_out, uint64_t *verdict_out);
AbiErr abi_call_worker_gossip(AbiCallCtx *ctx, uint64_t decode_ok, uint64_t topic_ok,
                              uint64_t epoch_ok, uint64_t in_cache, uint64_t admitted,
                              uint64_t *status_out, uint64_t *verdict_out);

/* Triggers an input-list bound overflow on a host-form entry by writing COUNT
 * to input list IN_LIST_IDX and calling the entry with zero scalar args. */
AbiErr abi_call_raw_overflow(AbiCallCtx *ctx, AbiEntryId id, uint32_t in_list_idx,
                             uint64_t count, uint64_t *status_out);

#endif
