/* Stateful trace replay engine for rampart-lang S14 (rampartd).
 * Parses line-based ASCII traces, dispatches all 47 frozen T1 entries through
 * abi.c, enforces atomic state updates on status == 0, checks expect lines,
 * and populates RampartReplayReport for CLI output and S15 T2 JSON handoff. */
#ifndef RAMPART_REPLAY_H
#define RAMPART_REPLAY_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "abi.h"
#include "wasm_interp.h"

typedef enum {
  REPLAY_OK = 0,
  REPLAY_FAIL = 1,
  REPLAY_ERROR = 2
} RampartReplayStatus;

typedef enum {
  REPLAY_LINE_OK = 0,
  REPLAY_LINE_IO,
  REPLAY_LINE_NUL
} RampartLineErr;

typedef struct {
  int verbose;
  uint64_t step_limit;
} RampartReplayOpts;

/* Configuration scalars matching domain/t1.lang and domain/domain.lang. */
typedef struct {
  uint64_t scale;
  uint64_t halflife;
  uint64_t ban_ticks;
  uint64_t local;
  uint64_t target_peers;
  uint64_t max_peers;
  uint64_t max_dialing;
  uint64_t temp_ban_cap;
  uint64_t max_addrs;
  uint64_t max_banned;
  uint64_t max_disconnected;
  uint64_t share_cap;
  uint64_t share_per_peer;
  uint64_t pool_public_free;
  uint64_t pool_per_key;
  uint64_t lim_conn;
  uint64_t lim_peer;
  uint64_t lim_addr;
  uint64_t lim_prefix;
  uint64_t lim_sources;
  uint64_t hold;
  uint64_t hold_budget;
  uint64_t hold_window;
  uint64_t sync_cap;
  uint64_t max_body;
  uint64_t max_rpc;
  uint64_t cmd_cap;
  uint64_t kad_cap;
  uint64_t kad_val_bytes;
  uint64_t kad_max_pending;
  uint64_t kad_interval;
  uint64_t skew_secs;
  uint64_t tps;
  uint64_t kad_own_key;
  uint64_t kad_owners_mode;
  uint64_t kad_ret_cap;
  uint64_t committee_n;
  uint64_t step_window;
  uint64_t batch_digests;
  uint64_t gossip_max_bytes;
  uint64_t amp_b0;
  uint64_t epoch_votes_cap;
  uint64_t rejected_cap;
  uint64_t prefetch_cap;
  uint64_t class_cap[6];
} RampartConfig;

/* Host-side state threaded across pure stateless T1 Wasm calls. */
typedef struct {
  uint64_t tick;
  AbiScore score;
  AbiRoles roles;

  /* S7 BanState and last processPenalty action IPs */
  AbiPeerTable peer_table;
  uint64_t banned_total;
  AbiIpCounts ip_counts;
  uint64_t disconnected;
  AbiTempBans temp_bans;
  AbiEventQueue event_queue;
  AbiIpList last_action_ips;

  /* S7 PublicShare, ReservedPool, Occupancy, Discovery/Exchange */
  uint64_t share_cap;
  uint64_t share_per_peer;
  AbiHeld held;
  uint64_t pool_public_free;
  uint64_t pool_per_key;
  AbiReserves reserves;
  uint64_t occ_connections;
  AbiKeyCounts occ_peers;
  AbiKeyCounts occ_addrs;
  AbiKeyCounts occ_prefixes;
  AbiExchange pending_exchange;
  AbiDiscovery discovery;

  /* S8 Sync and Amp */
  AbiHoldUse hold_use;
  AbiClassUse class_use[6];
  AbiAmpLedger amp_ledger;
  uint64_t amp_ok;

  /* S9 Records and Record Exchange */
  AbiRecordKeys kad_owners;
  AbiKadStore kad_store;
  AbiPeerIds rx_pending;
  AbiAttempts rx_attempts;

  /* S10 Queues, Caches, Codecs, Gossip */
  AbiCmdQueue cmd_queue;
  AbiEpochVotes epoch_votes;
  AbiCertTallies cert_tallies;
  AbiRejectedBatches rejected_batches;
  AbiPrefetchPool prefetch_pool;
  AbiDecodeLedger decode_ledger;
  AbiBlsKeys gossip_keys;
} RampartState;

/* Record of one executed trace event step. */
typedef struct {
  uint64_t step_idx;
  uint64_t line_no;
  uint64_t tick;
  AbiEntryId entry_id;
  const char *cmd_name;
  uint64_t wasm_status;
  uint64_t verdict_tag;
  const char *verdict_str;
  uint64_t scalar_val;
} RampartStep;

/* Current and peak count of a bounded O1 structure. */
typedef struct {
  uint64_t cur;
  uint64_t peak;
} RampartPeak;

/* Resource and law metrics populated during replay (for CLI and S15 T2 JSON). */
typedef struct {
  RampartPeak peer_table;
  RampartPeak ip_counts;
  RampartPeak temp_bans;
  RampartPeak event_queue;
  RampartPeak held;
  RampartPeak reserves;
  RampartPeak occ_peers;
  RampartPeak occ_addrs;
  RampartPeak occ_prefixes;
  RampartPeak discovery;
  RampartPeak kad_store;
  RampartPeak attempts;
  RampartPeak rx_pending;
  RampartPeak cmd_queue;
  RampartPeak epoch_votes;
  RampartPeak cert_tallies;
  RampartPeak rejected_batches;
  RampartPeak prefetch_pool;
  RampartPeak roles;
  uint64_t banned_total;
  uint64_t disconnected;
  uint64_t amp_ok;
  uint64_t committee_permits_granted;
  uint64_t public_permits_denied;
  int64_t score_min_seen;
  uint64_t ban_evasion_blocks;
} RampartMeasures;

/* Full replay result structure (S15 T2 handoff, ruling Q-S14-3 (a)). */
typedef struct {
  RampartReplayStatus status;
  uint64_t steps_total;
  uint64_t wasm_calls;
  uint64_t asserts_passed;
  uint64_t asserts_failed;
  uint64_t overflows;
  uint64_t fail_step;
  uint64_t fail_line;
  char fail_reason[128];
  RampartMeasures measures;
  RampartStep *steps;
  size_t n_steps;
  size_t cap_steps;
} RampartReplayReport;

/* Initializes CFG to the frozen defaults of domain/t1.lang and domain.lang. */
void rampart_config_defaults(RampartConfig *cfg);
/* Initializes ST to empty lists and scalar defaults derived from CFG. */
void rampart_state_init(RampartState *st, const RampartConfig *cfg);

/* Parses a strict unsigned 64-bit decimal or 0x hex string. */
int rampart_parse_u64(const char *s, uint64_t *out);
/* Reads one dynamic line from F (strips trailing CR/LF); rejects NUL bytes. */
char *rampart_read_line(FILE *f, RampartLineErr *err);
const char *rampart_line_err_str(RampartLineErr err);

/* Replays trace text from stream IN against validated module M and instance INST. */
RampartReplayStatus rampart_replay_stream(WasmModule *m, WasmInstance *inst, FILE *in,
                                          const RampartReplayOpts *opts,
                                          RampartReplayReport *rep,
                                          char *errbuf, size_t errcap);
/* Opens TRACE_PATH (or uses stdin when TRACE_PATH is "-") and replays it. */
RampartReplayStatus rampart_replay_file(WasmModule *m, WasmInstance *inst,
                                        const char *trace_path,
                                        const RampartReplayOpts *opts,
                                        RampartReplayReport *rep,
                                        char *errbuf, size_t errcap);
void rampart_replay_report_free(RampartReplayReport *rep);

/* Writes deterministic --verbose step lines and the final summary line. */
int rampart_replay_write_verbose(FILE *out, const RampartReplayReport *rep);
int rampart_replay_write_summary(FILE *out, const RampartReplayReport *rep);

#endif
