/* Rampart base-symbol to pins/spans.tsv mapping and --pins verification.
   See pinmap.h. The 54 rows match pins/spans.tsv (PLAN.md section 13). */
#include <stdio.h>
#include <string.h>

#include "pinmap.h"

static const PinMeta PIN_ROWS[PINMAP_ROW_COUNT] = {
  {"Score", "crates/network-libp2p/src/peers/score.rs:18-33"},
  {"Score::apply_penalty", "crates/network-libp2p/src/peers/score.rs:69-83"},
  {"Score::update_at", "crates/network-libp2p/src/peers/score.rs:105-114"},
  {"PenaltyHistory::permits_forgiveness", "crates/network-libp2p/src/peers/penalty.rs:98-100"},
  {"PeerPolicy::grant", "crates/network-libp2p/src/peers/policy.rs:95-117"},
  {"PeerPolicy::applies", "crates/network-libp2p/src/peers/policy.rs:140-143"},
  {"AllPeers::process_penalty", "crates/network-libp2p/src/peers/all_peers.rs:311-354"},
  {"PeerManager::forgive_temporarily_banned", "crates/network-libp2p/src/peers/manager.rs:1823-1831"},
  {"BannedPeers::ip_banned", "crates/network-libp2p/src/peers/banned.rs:126-128"},
  {"BANNED_PEERS_PER_IP_THRESHOLD", "crates/network-libp2p/src/peers/banned.rs:21-21"},
  {"BannedPeerCache::insert", "crates/network-libp2p/src/peers/cache.rs:137-170"},
  {"PeerManager::peer_limit_reached", "crates/network-libp2p/src/peers/manager.rs:1301-1310"},
  {"PeerManager::prune_connected_peers", "crates/network-libp2p/src/peers/manager.rs:1504-1535"},
  {"PeerManager::process_peer_exchange", "crates/network-libp2p/src/peers/manager.rs:1555-1593"},
  {"MAX_PEER_EXCHANGE_ENTRIES", "crates/network-libp2p/src/peers/types.rs:155-155"},
  {"PublicConnectionShare::reserve", "crates/network-libp2p/src/peers/public_share.rs:75-91"},
  {"MAX_ESTABLISHED_CONNECTIONS", "crates/network-libp2p/src/consensus.rs:255-255"},
  {"PRIVILEGED_ESTABLISHED_CONNECTION_RESERVE", "crates/network-libp2p/src/consensus.rs:267-267"},
  {"MAX_ESTABLISHED_CONNECTIONS_PER_PUBLIC_PEER", "crates/network-libp2p/src/consensus.rs:276-276"},
  {"ReservedPool::try_acquire", "crates/network-libp2p/src/sync/admission.rs:119-126"},
  {"HoldBudget::try_lease", "crates/network-libp2p/src/sync/admission.rs:284-292"},
  {"ClassPermits::try_acquire", "crates/network-libp2p/src/serve_permits.rs:174-198"},
  {"MAX_PERMITS_PER_PEER", "crates/network-libp2p/src/serve_permits.rs:64-64"},
  {"admit_and_serve_sync_stream", "crates/consensus/primary/src/network/mod.rs:1144-1237"},
  {"MAX_CONCURRENT_EPOCH_STREAMS", "crates/consensus/primary/src/network/mod.rs:78-78"},
  {"COMMITTEE_RESERVED_SYNC_STREAMS", "crates/consensus/primary/src/network/mod.rs:89-89"},
  {"MAX_BATCH_DIGESTS_PER_REQUEST", "crates/consensus/worker/src/network/mod.rs:91-91"},
  {"decode_message", "crates/network-libp2p/src/codec.rs:32-101"},
  {"read_frame", "crates/network-libp2p/src/sync/frame.rs:223-234"},
  {"MAX_SYNC_REQUEST_FRAME_SIZE", "crates/consensus/primary/src/network/mod.rs:322-322"},
  {"gossipsub_config", "crates/network-libp2p/src/gossip_config.rs:212-238"},
  {"GOSSIP_MAX_TRANSMIT_SIZE", "crates/network-libp2p/src/gossip_config.rs:79-79"},
  {"RequestHandler::process_gossip (worker)", "crates/consensus/worker/src/network/handler.rs:218-290"},
  {"ConsensusNetwork::verify_gossip", "crates/network-libp2p/src/consensus.rs:2741-2766"},
  {"Budget::acquire", "crates/network-libp2p/src/source_admission/core.rs:162-198"},
  {"KadStore::put_with_timestamp", "crates/network-libp2p/src/kad.rs:598-661"},
  {"KAD_MAX_STORED_RECORDS", "crates/network-libp2p/src/peers/manager.rs:128-128"},
  {"RecordTimestamp::supersedes", "crates/network-libp2p/src/freshness.rs:57-76"},
  {"FUTURE_SKEW", "crates/network-libp2p/src/freshness.rs:13-13"},
  {"RecordExchange::allow_request", "crates/network-libp2p/src/record_exchange.rs:59-63"},
  {"ConsensusNetwork::record_freshness", "crates/network-libp2p/src/consensus.rs:3459-3484"},
  {"KadStore::retains", "crates/network-libp2p/src/kad.rs:460-462"},
  {"RecordRetention::retains", "crates/network-libp2p/src/retention.rs:198-208"},
  {"encode_message", "crates/network-libp2p/src/codec.rs:113-155"},
  {"RequestHandler::process_gossip (primary)", "crates/consensus/primary/src/network/handler.rs:340-634"},
  {"RequestHandler::record_epoch_vote", "crates/consensus/primary/src/network/handler.rs:322-333"},
  {"MAX_CONSENSUS_CERTS", "crates/consensus/primary/src/network/mod.rs:132-132"},
  {"MAX_EPOCH_VOTES", "crates/consensus/primary/src/network/mod.rs:142-142"},
  {"MAX_TALLIES_PER_SIGNER_PER_NUMBER", "crates/consensus/primary/src/network/mod.rs:149-149"},
  {"REJECTED_BATCH_DIGESTS_CAPACITY", "crates/consensus/worker/src/network/handler.rs:57-58"},
  {"MAX_CONCURRENT_GOSSIP_PREFETCHES", "crates/consensus/worker/src/network/mod.rs:114-114"},
  {"GOSSIP_READ_CHUNK", "crates/network-libp2p/src/gossip_config.rs:52-52"},
  {"try_admit_prefetch", "crates/consensus/worker/src/network/handler.rs:123-134"},
  {"RequestHandler::record_validation_failure", "crates/consensus/worker/src/network/handler.rs:204-209"}
};

/* Maps Rampart domain/domain.lang symbol prefixes or exact names to pin row
   indices (0-based in PIN_ROWS). Exact entries come before shorter prefixes. */
typedef struct {
  const char *key;
  int exact;
  size_t row;
} SymMap;

static const SymMap SYM_MAP[] = {
  /* Row 0: Score */
  {"Score", 1, 0},
  {"scoreOf", 1, 0},
  {"scoreNew", 1, 0},
  {"scoreResetToMax", 1, 0},
  {"scoreBanned", 1, 0},
  {"scoreIsBanned", 1, 0},
  {"scoreSettle", 1, 0},
  {"scoreAdd", 1, 0},
  {"scoreReputation", 1, 0},
  {"ScoreParams", 1, 0},
  {"scoreParams", 0, 0},
  /* Row 1: Score::apply_penalty */
  {"scoreApplyPenalty", 1, 1},
  {"peerApplyPenalty", 1, 1},
  {"Penalty", 1, 1},
  {"penaltySeverity", 1, 1},
  /* Row 2: Score::update_at */
  {"scoreUpdateAt", 1, 2},
  {"sgnDecay", 1, 2},
  {"DecaySide", 1, 2},
  /* Row 3: PenaltyHistory::permits_forgiveness */
  {"PenaltyHistory", 1, 3},
  {"permitsForgiveness", 1, 3},
  {"historyRecord", 1, 3},
  {"historyMerge", 1, 3},
  /* Row 4: PeerPolicy::grant */
  {"PeerPolicy", 1, 4},
  {"policyGrant", 1, 4},
  {"policyDefault", 1, 4},
  {"policyOfBasis", 1, 4},
  {"policyWith", 1, 4},
  {"policyFromBases", 1, 4},
  /* Row 5: PeerPolicy::applies */
  {"policyApplies", 0, 5},
  /* Row 6: AllPeers::process_penalty */
  {"AllPeers", 1, 6},
  {"PeerId", 1, 6},
  {"peerIdEq", 1, 6},
  {"peerIdSame", 1, 6},
  {"processPenalty", 0, 6},
  {"netStep", 1, 6},
  {"netMealy", 1, 6},
  /* Row 7: PeerManager::forgive_temporarily_banned */
  {"BlsPublicKey", 1, 7},
  {"blsKeyEq", 1, 7},
  {"blsKeySame", 1, 7},
  {"forgiveTemp", 0, 7},
  {"tempBanForgive", 1, 7},
  /* Row 8: BannedPeers::ip_banned */
  {"IpAddr", 1, 8},
  {"ipAddrEq", 1, 8},
  {"ipAddrSame", 1, 8},
  {"BannedPeers", 1, 8},
  {"ipBanned", 1, 8},
  /* Row 9: BANNED_PEERS_PER_IP_THRESHOLD */
  {"bannedPeersPerIpThreshold", 1, 9},
  /* Row 10: BannedPeerCache::insert */
  {"TempBans", 1, 10},
  {"tempBanInsert", 1, 10},
  {"tempBanPush", 1, 10},
  {"tempBanTrim", 1, 10},
  {"tempBanExpire", 1, 10},
  {"banTemp", 0, 10},
  /* Row 11: PeerManager::peer_limit_reached */
  {"peerLimit", 0, 11},
  /* Row 12: PeerManager::prune_connected_peers */
  {"pruneDisconnected", 0, 12},
  {"pruneConnected", 0, 12},
  /* Row 13: PeerManager::process_peer_exchange */
  {"Exchange", 1, 13},
  {"exchange", 0, 13},
  {"discovery", 0, 13},
  /* Row 14: MAX_PEER_EXCHANGE_ENTRIES */
  {"maxPeerExchangeEntries", 1, 14},
  /* Row 15: PublicConnectionShare::reserve */
  {"publicShare", 0, 15},
  {"PublicShare", 1, 15},
  /* Row 16: MAX_ESTABLISHED_CONNECTIONS */
  {"maxEstablishedConnections", 1, 16},
  /* Row 17: PRIVILEGED_ESTABLISHED_CONNECTION_RESERVE */
  {"privilegedEstablishedConnectionReserve", 1, 17},
  /* Row 18: MAX_ESTABLISHED_CONNECTIONS_PER_PUBLIC_PEER */
  {"maxEstablishedConnectionsPerPublicPeer", 1, 18},
  /* Row 19: ReservedPool::try_acquire */
  {"ReservedPool", 1, 19},
  {"poolAcquire", 0, 19},
  {"poolRelease", 0, 19},
  {"poolPublic", 0, 19},
  /* Row 20: HoldBudget::try_lease */
  {"HoldBudget", 1, 20},
  {"holdLease", 0, 20},
  {"hold", 0, 20},
  /* Row 21: ClassPermits::try_acquire */
  {"ClassPermits", 1, 21},
  {"classAcquire", 1, 21},
  {"classRelease", 1, 21},
  {"classDrop", 0, 21},
  {"classTake", 0, 21},
  /* Row 22: MAX_PERMITS_PER_PEER */
  {"maxPermitsPerPeer", 1, 22},
  /* Row 23: admit_and_serve_sync_stream */
  {"syncAdmit", 0, 23},
  {"syncServe", 0, 23},
  {"SyncClass", 1, 23},
  /* Row 24: MAX_CONCURRENT_EPOCH_STREAMS */
  {"maxConcurrentEpochStreams", 1, 24},
  /* Row 25: COMMITTEE_RESERVED_SYNC_STREAMS */
  {"committeeReservedSyncStreams", 1, 25},
  /* Row 26: MAX_BATCH_DIGESTS_PER_REQUEST */
  {"maxBatchDigestsPerRequest", 1, 26},
  /* Row 27: decode_message */
  {"decode", 0, 27},
  /* Row 28: read_frame */
  {"frame", 0, 28},
  {"readFrame", 0, 28},
  /* Row 29: MAX_SYNC_REQUEST_FRAME_SIZE */
  {"maxSyncRequestFrameSize", 1, 29},
  /* Row 30: gossipsub_config */
  {"gossipConfig", 0, 30},
  /* Row 31: GOSSIP_MAX_TRANSMIT_SIZE */
  {"gossipMaxTransmitSize", 1, 31},
  /* Row 32: RequestHandler::process_gossip (worker) */
  {"workerGossip", 0, 32},
  {"WorkerGossip", 0, 32},
  /* Row 33: ConsensusNetwork::verify_gossip */
  {"verifyGossip", 0, 33},
  {"gossipVerify", 0, 33},
  /* Row 34: Budget::acquire */
  {"budgetAcquire", 1, 34},
  {"Budget", 1, 34},
  /* Row 35: KadStore::put_with_timestamp */
  {"kadPut", 0, 35},
  {"KadStore", 1, 35},
  {"kad", 0, 35},
  /* Row 36: KAD_MAX_STORED_RECORDS */
  {"kadMaxStoredRecords", 1, 36},
  /* Row 37: RecordTimestamp::supersedes */
  {"supersedes", 0, 37},
  {"recordTimestamp", 0, 37},
  /* Row 38: FUTURE_SKEW */
  {"futureSkewSecs", 1, 38},
  /* Row 39: RecordExchange::allow_request */
  {"RecordExchange", 1, 39},
  {"rxAllow", 0, 39},
  {"recordExchange", 0, 39},
  /* Row 40: ConsensusNetwork::record_freshness */
  {"recordFreshness", 0, 40},
  {"freshness", 0, 40},
  /* Row 41: KadStore::retains */
  {"kadRetains", 0, 41},
  /* Row 42: RecordRetention::retains */
  {"recordRetains", 0, 42},
  {"retention", 0, 42},
  /* Row 43: encode_message */
  {"encode", 0, 43},
  /* Row 44: RequestHandler::process_gossip (primary) */
  {"primaryGossip", 0, 44},
  {"certTally", 0, 44},
  {"certTallies", 0, 44},
  {"CertTallies", 1, 44},
  {"CertTally", 0, 44},
  /* Row 45: RequestHandler::record_epoch_vote */
  {"epochVotes", 0, 45},
  {"EpochVotes", 1, 45},
  {"EpochVoteKey", 1, 45},
  {"epochVote", 0, 45},
  /* Row 46: MAX_CONSENSUS_CERTS */
  {"maxConsensusCerts", 1, 46},
  /* Row 47: MAX_EPOCH_VOTES */
  {"maxEpochVotes", 1, 47},
  /* Row 48: MAX_TALLIES_PER_SIGNER_PER_NUMBER */
  {"maxTalliesPerSignerPerNumber", 1, 48},
  /* Row 49: REJECTED_BATCH_DIGESTS_CAPACITY */
  {"rejectedBatchDigestsCapacity", 1, 49},
  {"RejectedBatches", 1, 49},
  {"rejectedBatches", 0, 49},
  /* Row 50: MAX_CONCURRENT_GOSSIP_PREFETCHES */
  {"maxConcurrentGossipPrefetches", 1, 50},
  /* Row 51: GOSSIP_READ_CHUNK */
  {"gossipReadChunk", 1, 51},
  /* Row 52: try_admit_prefetch */
  {"PrefetchPool", 1, 52},
  {"prefetch", 0, 52},
  {"admitPrefetch", 0, 52},
  /* Row 53: RequestHandler::record_validation_failure */
  {"validationFailure", 0, 53},
  {"recordValidationFailure", 0, 53},
  {"BatchFault", 1, 53}
};

#define SYM_MAP_COUNT (sizeof SYM_MAP / sizeof SYM_MAP[0])

void pinmap_table_init(PinTable *table) {
  size_t i;
  table->active = 0;
  for (i = 0; i < PINMAP_ROW_COUNT; i++)
    table->status[i] = PIN_STATUS_UNCHECKED;
}

const PinMeta *pinmap_row(size_t index) {
  return index < PINMAP_ROW_COUNT ? &PIN_ROWS[index] : NULL;
}

const char *pinmap_status_name(PinStatus status) {
  switch (status) {
    case PIN_STATUS_UNCHECKED: return "UNCHECKED";
    case PIN_STATUS_SAME: return "SAME";
    case PIN_STATUS_CHANGED: return "CHANGED";
    case PIN_STATUS_ABSENT: return "ABSENT";
  }
  return "UNCHECKED";
}

static int find_row_by_name(const char *name, size_t *out) {
  size_t i;
  for (i = 0; i < PINMAP_ROW_COUNT; i++) {
    if (strcmp(PIN_ROWS[i].name, name) == 0) {
      *out = i;
      return 1;
    }
  }
  return 0;
}

static int is_hex64(const char *s) {
  size_t i;
  for (i = 0; i < 64u; i++) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return 0;
  }
  return s[64] == '\0';
}

int pinmap_load_file(const char *path, PinTable *table, Diag *diag) {
  FILE *f = fopen(path, "rb");
  char line[1024];
  size_t i;
  size_t lineno = 0;
  if (f == NULL)
    return diag_fail(diag, "IO", NULL, "cannot open pins file %s", path);
  table->active = 1;
  for (i = 0; i < PINMAP_ROW_COUNT; i++)
    table->status[i] = PIN_STATUS_ABSENT;
  while (fgets(line, (int)sizeof line, f) != NULL) {
    char *cols[6];
    size_t ncol = 0;
    char *p;
    size_t len = strlen(line);
    size_t row = 0;
    lineno++;
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
      line[--len] = '\0';
    if (len == 0 || line[0] == '#')
      continue;
    p = line;
    cols[ncol++] = p;
    while (*p != '\0') {
      if (*p == '\t') {
        *p = '\0';
        if (ncol >= 6u) {
          fclose(f);
          return diag_fail(diag, "USAGE", NULL, "%s:%zu: too many columns in pins file", path, lineno);
        }
        cols[ncol++] = p + 1;
      }
      p++;
    }
    if (ncol < 5u) {
      fclose(f);
      return diag_fail(diag, "USAGE", NULL, "%s:%zu: expected 5 or 6 tab-separated columns", path, lineno);
    }
    if (!find_row_by_name(cols[0], &row))
      continue;
    if (table->status[row] != PIN_STATUS_ABSENT) {
      fclose(f);
      return diag_fail(diag, "USAGE", NULL, "%s:%zu: duplicate pin row %s", path, lineno, cols[0]);
    }
    if (ncol == 6u) {
      if (strcmp(cols[5], "SAME") == 0) {
        table->status[row] = PIN_STATUS_SAME;
      } else if (strcmp(cols[5], "CHANGED") == 0) {
        table->status[row] = PIN_STATUS_CHANGED;
      } else {
        fclose(f);
        return diag_fail(diag, "USAGE", NULL, "%s:%zu: status column must be SAME or CHANGED", path, lineno);
      }
    } else if (strcmp(cols[4], "CHANGED") == 0) {
      table->status[row] = PIN_STATUS_CHANGED;
    } else if (is_hex64(cols[4])) {
      table->status[row] = PIN_STATUS_SAME;
    } else {
      fclose(f);
      return diag_fail(diag, "USAGE", NULL, "%s:%zu: invalid sha256 or status in pins file", path, lineno);
    }
  }
  if (ferror(f)) {
    fclose(f);
    return diag_fail(diag, "IO", NULL, "cannot read pins file %s", path);
  }
  fclose(f);
  return 1;
}

static int sym_to_row(const char *name, size_t *out) {
  size_t i;
  size_t prefix_len = 0;
  for (i = 0; i < SYM_MAP_COUNT; i++) {
    if (SYM_MAP[i].exact) {
      if (strcmp(name, SYM_MAP[i].key) == 0) {
        *out = SYM_MAP[i].row;
        return 1;
      }
    } else {
      size_t klen = strlen(SYM_MAP[i].key);
      if (klen > prefix_len && strncmp(name, SYM_MAP[i].key, klen) == 0) {
        *out = SYM_MAP[i].row;
        prefix_len = klen;
      }
    }
  }
  return prefix_len != 0;
}

typedef struct PinScope {
  const char *name;
  const Field *fields;
  size_t field_count;
  const struct PinScope *outer;
} PinScope;

typedef struct {
  const DeclList *decls;
  unsigned char *cited;
  const PinTable *table;
  Diag *diag;
} PinScan;

static int field_named(const Field *fields, size_t count, const char *name) {
  for (size_t i = 0; i < count; i++)
    if (strcmp(fields[i].name, name) == 0) return 1;
  return 0;
}

static int is_local(const PinScope *scope, const char *name) {
  for (; scope != NULL; scope = scope->outer)
    if ((scope->name != NULL && strcmp(scope->name, name) == 0)
        || field_named(scope->fields, scope->field_count, name))
      return 1;
  return 0;
}

static int is_domain_symbol(const DeclList *decls, const char *name) {
  for (size_t i = 0; i < decls->count; i++) {
    const Decl *d = &decls->items[i];
    if (d->origin != ORIGIN_DOMAIN) continue;
    if (strcmp(d->name, name) == 0) return 1;
    for (size_t j = 0; j < d->ctor_count; j++) {
      const Ctor *ctor = &d->ctors[j];
      if (strcmp(ctor->name, name) == 0
          || (d->ctor_count == 1u && ctor->boundary == NULL
              && field_named(ctor->fields, ctor->field_count, name)))
        return 1;
    }
  }
  return 0;
}

static int scan_reference(const PinScan *scan, const Decl *d, const char *name, const PinScope *scope) {
  size_t row;
  if (!sym_to_row(name, &row) || is_local(scope, name) || !is_domain_symbol(scan->decls, name))
    return 1;
  if (scan->cited != NULL) scan->cited[row] = 1;
  if (scan->table != NULL) {
    PinStatus st = scan->table->status[row];
    if (st == PIN_STATUS_CHANGED || st == PIN_STATUS_ABSENT) {
      Span sp = span_make(d->line, d->col, d->end_line, d->end_col);
      return diag_fail_at(scan->diag, sp, "REFUSE_PIN", d->name,
                          "base symbol %s cites pin row %s (%s) which is %s",
                          name, PIN_ROWS[row].name, PIN_ROWS[row].span,
                          st == PIN_STATUS_CHANGED ? "CHANGED" : "absent");
    }
  }
  return 1;
}

static int scan_term(const PinScan *scan, const Decl *d, const Term *t, const PinScope *scope) {
  if (t == NULL) return 1;
  if (t->kind == TERM_VAR) return scan_reference(scan, d, t->name, scope);
  if (!scan_term(scan, d, t->left, scope)) return 0;
  if (t->kind == TERM_LAM || t->kind == TERM_PI || t->kind == TERM_SIGMA) {
    PinScope binder = {t->name, NULL, 0, scope};
    return scan_term(scan, d, t->right, &binder);
  }
  return scan_term(scan, d, t->right, scope);
}

static int scan_fields(const PinScan *scan, const Decl *d, PinScope *scope, size_t count) {
  for (scope->field_count = 0; scope->field_count < count; scope->field_count++)
    if (!scan_term(scan, d, scope->fields[scope->field_count].type, scope))
      return 0;
  return 1;
}

static int scan_decl(const PinScan *scan, const Decl *d) {
  PinScope params = {NULL, d->params, 0, NULL};
  if (!scan_fields(scan, d, &params, d->param_count)
      || !scan_term(scan, d, d->index, &params)
      || !scan_term(scan, d, d->type, &params)
      || !scan_term(scan, d, d->body, &params))
    return 0;
  for (size_t j = 0; j < d->ctor_count; j++) {
    const Ctor *ctor = &d->ctors[j];
    PinScope fields = {NULL, ctor->fields, 0, &params};
    if (!scan_fields(scan, d, &fields, ctor->field_count)
        || !scan_term(scan, d, ctor->result, &fields)
        || !scan_term(scan, d, ctor->boundary, &fields))
      return 0;
  }
  return 1;
}

static int scan_program(const PinScan *scan) {
  for (size_t i = 0; i < scan->decls->count; i++) {
    const Decl *d = &scan->decls->items[i];
    if (d->origin == ORIGIN_PROGRAM && !scan_decl(scan, d)) return 0;
  }
  return 1;
}

void pinmap_collect_program(const DeclList *decls, unsigned char cited[PINMAP_ROW_COUNT]) {
  PinScan scan = {decls, cited, NULL, NULL};
  memset(cited, 0, PINMAP_ROW_COUNT);
  scan_program(&scan);
}

int pinmap_verify_program(const DeclList *decls, const PinTable *table, Diag *diag) {
  PinScan scan = {decls, NULL, table, diag};
  return !table->active || scan_program(&scan);
}
