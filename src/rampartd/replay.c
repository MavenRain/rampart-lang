/* Stateful trace replay engine for rampart-lang S14 (rampartd).
 * Dispatches all 47 frozen T1 entries through abi.c and populates
 * RampartReplayReport for deterministic CLI output and S15 T2 JSON handoff. */
#include "replay.h"

#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

enum { REPLAY_TOKENS_MAX = 256u };

/* Heap-allocated staging buffers so large ABI structs stay off the C stack
 * and state commits remain atomic on status == 0. */
typedef struct {
  AbiPeerTable pt;
  AbiIpCounts ic;
  AbiTempBans tb;
  AbiEventQueue eq;
  AbiIpList ips;
  AbiHeld held;
  AbiReserves rsv;
  AbiKeyCounts ps, as, xs;
  AbiDiscovery disc;
  AbiKadStore ks;
  AbiPeerIds pids, in_pids;
  AbiAttempts att;
  AbiCmdQueue cq;
  AbiEpochVotes ev;
  AbiCertTallies ct;
  AbiRejectedBatches rb;
  AbiPrefetchPool pf;
} ReplayScratch;

typedef struct {
  RampartConfig cfg;
  RampartState *st;
  ReplayScratch *scr;
  AbiCallCtx call;
  RampartReplayReport *rep;
  int allow_overflow;
  char *errbuf;
  size_t errcap;
} ReplayCtx;

static void set_errf(char *buf, size_t cap, const char *fmt, ...) {
  va_list ap;
  if (buf == NULL || cap == 0u) return;
  va_start(ap, fmt);
  vsnprintf(buf, cap, fmt, ap);
  va_end(ap);
}

static RampartReplayStatus line_err(ReplayCtx *rc, uint64_t line_no, const char *msg) {
  set_errf(rc->errbuf, rc->errcap, "line %llu: %s", (unsigned long long)line_no, msg);
  rc->rep->status = REPLAY_ERROR;
  return REPLAY_ERROR;
}

static RampartReplayStatus abi_fail(ReplayCtx *rc, uint64_t line_no, const char *cmd, AbiErr err) {
  const char *detail = rc->call.errbuf[0] != '\0' ? rc->call.errbuf : abi_err_str(err);
  set_errf(rc->errbuf, rc->errcap, "line %llu: %s: %s (%s)",
           (unsigned long long)line_no, cmd, abi_err_str(err), detail);
  rc->rep->status = REPLAY_ERROR;
  return REPLAY_ERROR;
}

static RampartReplayStatus set_fail(ReplayCtx *rc, uint64_t step_idx, uint64_t line_no,
                                    const char *fmt, ...) {
  va_list ap;
  rc->rep->status = REPLAY_FAIL;
  rc->rep->fail_step = step_idx;
  rc->rep->fail_line = line_no;
  va_start(ap, fmt);
  vsnprintf(rc->rep->fail_reason, sizeof rc->rep->fail_reason, fmt, ap);
  va_end(ap);
  return REPLAY_FAIL;
}

/* ---- Config and state initialization ---- */

void rampart_config_defaults(RampartConfig *cfg) {
  size_t i;
  memset(cfg, 0, sizeof *cfg);
  cfg->scale = 1u;
  cfg->halflife = 300u;
  cfg->ban_ticks = 1800u;
  cfg->local = 1u;
  cfg->target_peers = 50u;
  cfg->max_peers = 128u;
  cfg->max_dialing = 32u;
  cfg->temp_ban_cap = 100u;
  cfg->max_addrs = 8u;
  cfg->max_banned = 64u;
  cfg->max_disconnected = 64u;
  cfg->share_cap = 78u;
  cfg->share_per_peer = 2u;
  cfg->pool_public_free = 2u;
  cfg->pool_per_key = 2u;
  cfg->lim_conn = 128u;
  cfg->lim_peer = 2u;
  cfg->lim_addr = 2u;
  cfg->lim_prefix = 8u;
  cfg->lim_sources = 128u;
  cfg->hold = 10u;
  cfg->hold_budget = 20u;
  cfg->hold_window = 100u;
  cfg->sync_cap = 4u;
  cfg->max_body = 4194304u;
  cfg->max_rpc = 1048576u;
  cfg->cmd_cap = 100u;
  cfg->kad_cap = 1024u;
  cfg->kad_val_bytes = 66560u;
  cfg->kad_max_pending = 39u;
  cfg->kad_interval = 30u;
  cfg->skew_secs = 300u;
  cfg->tps = 1u;
  cfg->kad_own_key = 1u;
  cfg->kad_owners_mode = 0u;
  cfg->kad_ret_cap = 1024u;
  cfg->committee_n = 4u;
  cfg->step_window = 2u;
  cfg->batch_digests = 500u;
  cfg->gossip_max_bytes = 24579u;
  cfg->amp_b0 = 10u;
  cfg->epoch_votes_cap = 1024u;
  cfg->rejected_cap = 1024u;
  cfg->prefetch_cap = 8u;
  for (i = 0u; i < 6u; i++) cfg->class_cap[i] = 10u;
}

void rampart_state_init(RampartState *st, const RampartConfig *cfg) {
  memset(st, 0, sizeof *st);
  st->share_cap = cfg->share_cap;
  st->share_per_peer = cfg->share_per_peer;
  st->pool_public_free = cfg->pool_public_free;
  st->pool_per_key = cfg->pool_per_key;
  st->amp_ok = 1u;
}

/* ---- Line reader and token parsers ---- */

int rampart_parse_u64(const char *s, uint64_t *out) {
  uint64_t v = 0u;
  unsigned base = 10u;
  size_t i = 0u, n;
  if (s == NULL) return 0;
  n = strlen(s);
  if (n > 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16u; i = 2u; }
  if (i >= n) return 0;
  for (; i < n; i++) {
    char c = s[i];
    unsigned d = 16u;
    if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
    else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a') + 10u;
    else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A') + 10u;
    if (d >= base || v > (UINT64_MAX - d) / base) return 0;
    v = v * base + d;
  }
  *out = v;
  return 1;
}

const char *rampart_line_err_str(RampartLineErr err) {
  switch (err) {
    case REPLAY_LINE_OK: return "ok";
    case REPLAY_LINE_NUL: return "NUL byte in trace input";
    case REPLAY_LINE_IO: return "read error or out of memory";
  }
  return "line read error";
}

char *rampart_read_line(FILE *f, RampartLineErr *err) {
  size_t cap = 256u, len = 0u;
  char *buf = malloc(cap);
  int ch;
  *err = REPLAY_LINE_OK;
  if (buf == NULL) { *err = REPLAY_LINE_IO; return NULL; }
  for (;;) {
    ch = fgetc(f);
    if (ch == EOF) {
      if (ferror(f)) { free(buf); *err = REPLAY_LINE_IO; return NULL; }
      if (len == 0u) { free(buf); return NULL; }
      break;
    }
    if (ch == '\n') break;
    if (ch == '\0') { free(buf); *err = REPLAY_LINE_NUL; return NULL; }
    if (len + 2u >= cap) {
      char *nb;
      if (cap > SIZE_MAX / 2u) { free(buf); *err = REPLAY_LINE_IO; return NULL; }
      nb = realloc(buf, cap * 2u);
      if (nb == NULL) { free(buf); *err = REPLAY_LINE_IO; return NULL; }
      buf = nb;
      cap *= 2u;
    }
    buf[len++] = (char)ch;
  }
  if (len > 0u && buf[len - 1u] == '\r') len--;
  buf[len] = '\0';
  return buf;
}

static int parse_flag(const char *s, uint64_t *out) {
  uint64_t v = 0u;
  if (strcmp(s, "no") == 0 || strcmp(s, "flagNo") == 0) { *out = 0u; return 1; }
  if (strcmp(s, "yes") == 0 || strcmp(s, "flagYes") == 0) { *out = 1u; return 1; }
  if (!rampart_parse_u64(s, &v)) return 0;
  *out = v != 0u ? 1u : 0u;
  return 1;
}

typedef struct { const char *name; uint64_t val; } KwMap;

static int parse_kw_or_u64(const char *s, const KwMap *map, size_t n, uint64_t *out) {
  size_t i;
  for (i = 0u; i < n; i++) {
    if (strcmp(s, map[i].name) == 0) { *out = map[i].val; return 1; }
  }
  return rampart_parse_u64(s, out);
}

static int parse_penalty(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"mild", 0u}, {"penMild", 0u},
    {"medium", 1u}, {"penMedium", 1u},
    {"severe", 2u}, {"penSevere", 2u},
    {"fatal", 3u}, {"penFatal", 3u},
    {"load", 4u}, {"penLoad", 4u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_load_penalty(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"timeout", 0u}, {"loadTimeout", 0u},
    {"slow_peer", 1u}, {"loadSlowPeer", 1u},
    {"stream_rate_limit", 2u}, {"loadStreamRateLimit", 2u},
    {"kademlia_rate_limit", 3u}, {"loadKademliaRateLimit", 3u},
    {"kademlia_flood", 4u}, {"loadKademliaFlood", 4u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_trust_basis(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"bootstrap", 0u}, {"basisBootstrap", 0u},
    {"operator", 1u}, {"basisOperator", 1u},
    {"validator", 2u}, {"basisValidator", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_service_class(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"vote", 0u}, {"classVote", 0u},
    {"epoch_record", 1u}, {"classEpochRecord", 1u},
    {"certificate_sync", 2u}, {"classCertificateSync", 2u},
    {"batch", 3u}, {"classBatch", 3u},
    {"gossip", 4u}, {"classGossip", 4u},
    {"other", 5u}, {"classOther", 5u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out) && *out < 6u;
}

static int parse_permit_source(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"None", 0u}, {"none", 0u}, {"permitNone", 0u},
    {"Reserve", 1u}, {"reserve", 1u}, {"permitReserve", 1u},
    {"Public", 2u}, {"public", 2u}, {"permitPublic", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_sync_outcome(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"bad_opening", 0u}, {"syncBadOpening", 0u},
    {"refused", 1u}, {"syncRefused", 1u},
    {"completed", 2u}, {"syncCompleted", 2u},
    {"stalled", 3u}, {"syncStalled", 3u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_batch_fault(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"invalid_digest", 0u}, {"faultInvalidDigest", 0u},
    {"canonical_chain", 1u}, {"faultCanonicalChain", 1u},
    {"body", 2u}, {"faultBody", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_gossip_source(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"none", 0u}, {"srcNone", 0u},
    {"unresolved", 1u}, {"srcUnresolved", 1u},
    {"key", 2u}, {"srcKey", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_topic_auth(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"absent", 0u}, {"topicAbsent", 0u},
    {"open", 1u}, {"topicOpen", 1u},
    {"restricted", 2u}, {"topicRestricted", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

static int parse_primary_kind(const char *s, uint64_t *out) {
  static const KwMap M[] = {
    {"cert", 0u}, {"pgCert", 0u},
    {"consensus", 1u}, {"pgConsensus", 1u},
    {"epoch_vote", 2u}, {"pgEpochVote", 2u}
  };
  return parse_kw_or_u64(s, M, sizeof M / sizeof M[0], out);
}

/* ---- State and measure helpers ---- */

static void peak_set(RampartPeak *p, uint64_t cur) {
  p->cur = cur;
  if (cur > p->peak) p->peak = cur;
}

static int64_t signed_to_i64(const AbiSigned *s) {
  if (s->neg == 0u) return s->mag > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)s->mag;
  if (s->mag > (uint64_t)INT64_MAX) return INT64_MIN;
  return -(int64_t)s->mag;
}

static void update_measures(ReplayCtx *rc) {
  const RampartState *st = rc->st;
  RampartMeasures *m = &rc->rep->measures;
  uint64_t i;
  int64_t sc;
  peak_set(&m->peer_table, st->peer_table.len);
  peak_set(&m->ip_counts, st->ip_counts.len);
  peak_set(&m->temp_bans, st->temp_bans.len);
  peak_set(&m->event_queue, st->event_queue.len);
  peak_set(&m->held, st->held.len);
  peak_set(&m->reserves, st->reserves.len);
  peak_set(&m->occ_peers, st->occ_peers.len);
  peak_set(&m->occ_addrs, st->occ_addrs.len);
  peak_set(&m->occ_prefixes, st->occ_prefixes.len);
  peak_set(&m->discovery, st->discovery.len);
  peak_set(&m->kad_store, st->kad_store.len);
  peak_set(&m->attempts, st->rx_attempts.len);
  peak_set(&m->rx_pending, st->rx_pending.len);
  peak_set(&m->cmd_queue, st->cmd_queue.len);
  peak_set(&m->epoch_votes, st->epoch_votes.len);
  peak_set(&m->cert_tallies, st->cert_tallies.len);
  peak_set(&m->rejected_batches, st->rejected_batches.len);
  peak_set(&m->prefetch_pool, st->prefetch_pool.len);
  peak_set(&m->roles, st->roles.len);
  m->banned_total = st->banned_total;
  m->disconnected = st->disconnected;
  m->amp_ok = st->amp_ok;
  sc = signed_to_i64(&st->score.tel);
  if (sc < m->score_min_seen) m->score_min_seen = sc;
  for (i = 0u; i < st->peer_table.len; i++) {
    sc = signed_to_i64(&st->peer_table.items[i].score.tel);
    if (sc < m->score_min_seen) m->score_min_seen = sc;
  }
}

static AbiPolicy find_policy(const AbiRoles *roles, uint64_t peer, uint64_t *admitted_out) {
  AbiPolicy zero;
  uint64_t i;
  memset(&zero, 0, sizeof zero);
  if (admitted_out != NULL) *admitted_out = 0u;
  for (i = 0u; i < roles->len; i++) {
    if (roles->items[i].peer == peer) {
      if (admitted_out != NULL) *admitted_out = roles->items[i].admitted;
      return roles->items[i].policy;
    }
  }
  return zero;
}

static int upsert_role(AbiRoles *roles, uint64_t peer, const AbiPolicy *pol, uint64_t admitted) {
  uint64_t i;
  for (i = 0u; i < roles->len; i++) {
    if (roles->items[i].peer == peer) {
      roles->items[i].policy = *pol;
      roles->items[i].admitted = admitted != 0u ? 1u : 0u;
      return 1;
    }
  }
  if (roles->len >= ABI_CAP_ROLES) return 0;
  roles->items[roles->len].peer = peer;
  roles->items[roles->len].policy = *pol;
  roles->items[roles->len].admitted = admitted != 0u ? 1u : 0u;
  roles->len++;
  return 1;
}

static int record_step(ReplayCtx *rc, uint64_t line_no, AbiEntryId id, const char *cmd_name,
                       uint64_t wasm_status, uint64_t verdict_tag, const char *verdict_str,
                       uint64_t scalar_val) {
  RampartReplayReport *rep = rc->rep;
  RampartStep *s;
  if (rep->n_steps == rep->cap_steps) {
    size_t nc = rep->cap_steps == 0u ? 64u : rep->cap_steps * 2u;
    RampartStep *ns = nc <= SIZE_MAX / sizeof *ns ? realloc(rep->steps, nc * sizeof *ns) : NULL;
    if (ns == NULL) return 0;
    rep->steps = ns;
    rep->cap_steps = nc;
  }
  rep->steps_total++;
  s = &rep->steps[rep->n_steps++];
  s->step_idx = rep->steps_total;
  s->line_no = line_no;
  s->tick = rc->st->tick;
  s->entry_id = id;
  s->cmd_name = cmd_name;
  s->wasm_status = wasm_status;
  s->verdict_tag = verdict_tag;
  s->verdict_str = verdict_str;
  s->scalar_val = scalar_val;
  return 1;
}

/* Finishes one host-form or old-form event step, handling overflow and measures. */
static RampartReplayStatus finish_step(ReplayCtx *rc, uint64_t line_no, AbiEntryId id,
                                       const char *cmd, uint64_t wasm_status,
                                       uint64_t verdict_tag, const char *verdict_str,
                                       uint64_t scalar_val) {
  if (wasm_status > 1u) return line_err(rc, line_no, "unexpected host status from Wasm");
  if (wasm_status == 1u) {
    rc->rep->overflows++;
    if (!record_step(rc, line_no, id, cmd, 1u, 0u, "overflow", 0u))
      return line_err(rc, line_no, "out of memory recording step");
    if (!rc->allow_overflow)
      return set_fail(rc, rc->rep->steps_total, line_no, "unexpected overflow (status=1)");
    return REPLAY_OK;
  }
  if (verdict_str == NULL) return line_err(rc, line_no, "unknown verdict enum tag from Wasm");
  update_measures(rc);
  if (!record_step(rc, line_no, id, cmd, 0u, verdict_tag, verdict_str, scalar_val))
    return line_err(rc, line_no, "out of memory recording step");
  return REPLAY_OK;
}

static void commit_ban_state(RampartState *st, const AbiBanStateOut *out, const ReplayScratch *scr) {
  st->banned_total = out->banned_total;
  st->disconnected = out->disconnected;
  st->peer_table = scr->pt;
  st->ip_counts = scr->ic;
  st->temp_bans = scr->tb;
  st->event_queue = scr->eq;
}

static int parse_peer_id_list(char **toks, size_t ntok, AbiPeerIds *out) {
  size_t i;
  if (ntok > ABI_CAP_PEER_IDS) return 0;
  out->len = (uint64_t)ntok;
  for (i = 0u; i < ntok; i++) {
    if (!rampart_parse_u64(toks[i], &out->items[i])) return 0;
  }
  return 1;
}

/* ---- Setup and configuration commands ---- */

static RampartReplayStatus handle_config(ReplayCtx *rc, uint64_t line_no,
                                         char **toks, size_t ntok) {
  uint64_t v = 0u, cls = 0u;
  const char *k;
  if (ntok == 4u && strcmp(toks[1], "class_cap") == 0) {
    if (!parse_service_class(toks[2], &cls) || !rampart_parse_u64(toks[3], &v))
      return line_err(rc, line_no, "bad config class_cap arguments");
    rc->cfg.class_cap[cls] = v;
    return REPLAY_OK;
  }
  if (ntok != 3u || !rampart_parse_u64(toks[2], &v))
    return line_err(rc, line_no, "usage: config <key> <u64>");
  k = toks[1];
  if (strcmp(k, "scale") == 0) rc->cfg.scale = v;
  else if (strcmp(k, "halflife") == 0) rc->cfg.halflife = v;
  else if (strcmp(k, "ban_ticks") == 0) rc->cfg.ban_ticks = v;
  else if (strcmp(k, "local") == 0) rc->cfg.local = v;
  else if (strcmp(k, "target_peers") == 0) rc->cfg.target_peers = v;
  else if (strcmp(k, "max_peers") == 0) rc->cfg.max_peers = v;
  else if (strcmp(k, "max_dialing") == 0) rc->cfg.max_dialing = v;
  else if (strcmp(k, "temp_ban_cap") == 0) rc->cfg.temp_ban_cap = v;
  else if (strcmp(k, "max_addrs") == 0) rc->cfg.max_addrs = v;
  else if (strcmp(k, "max_banned") == 0) rc->cfg.max_banned = v;
  else if (strcmp(k, "max_disconnected") == 0) rc->cfg.max_disconnected = v;
  else if (strcmp(k, "share_cap") == 0) { rc->cfg.share_cap = v; rc->st->share_cap = v; }
  else if (strcmp(k, "share_per_peer") == 0) {
    rc->cfg.share_per_peer = v; rc->st->share_per_peer = v;
  }
  else if (strcmp(k, "pool_public_free") == 0) {
    rc->cfg.pool_public_free = v; rc->st->pool_public_free = v;
  }
  else if (strcmp(k, "pool_per_key") == 0) {
    rc->cfg.pool_per_key = v; rc->st->pool_per_key = v;
  }
  else if (strcmp(k, "lim_conn") == 0) rc->cfg.lim_conn = v;
  else if (strcmp(k, "lim_peer") == 0) rc->cfg.lim_peer = v;
  else if (strcmp(k, "lim_addr") == 0) rc->cfg.lim_addr = v;
  else if (strcmp(k, "lim_prefix") == 0) rc->cfg.lim_prefix = v;
  else if (strcmp(k, "lim_sources") == 0) rc->cfg.lim_sources = v;
  else if (strcmp(k, "hold") == 0) rc->cfg.hold = v;
  else if (strcmp(k, "hold_budget") == 0) rc->cfg.hold_budget = v;
  else if (strcmp(k, "hold_window") == 0) rc->cfg.hold_window = v;
  else if (strcmp(k, "sync_cap") == 0) rc->cfg.sync_cap = v;
  else if (strcmp(k, "max_body") == 0) rc->cfg.max_body = v;
  else if (strcmp(k, "max_rpc") == 0) rc->cfg.max_rpc = v;
  else if (strcmp(k, "cmd_cap") == 0) rc->cfg.cmd_cap = v;
  else if (strcmp(k, "kad_cap") == 0) rc->cfg.kad_cap = v;
  else if (strcmp(k, "kad_val_bytes") == 0) rc->cfg.kad_val_bytes = v;
  else if (strcmp(k, "kad_max_pending") == 0) rc->cfg.kad_max_pending = v;
  else if (strcmp(k, "kad_interval") == 0) rc->cfg.kad_interval = v;
  else if (strcmp(k, "skew_secs") == 0) rc->cfg.skew_secs = v;
  else if (strcmp(k, "tps") == 0) rc->cfg.tps = v;
  else if (strcmp(k, "kad_own_key") == 0) rc->cfg.kad_own_key = v;
  else if (strcmp(k, "kad_owners_mode") == 0) rc->cfg.kad_owners_mode = v != 0u ? 1u : 0u;
  else if (strcmp(k, "kad_ret_cap") == 0) rc->cfg.kad_ret_cap = v;
  else if (strcmp(k, "committee_n") == 0) rc->cfg.committee_n = v;
  else if (strcmp(k, "step_window") == 0) rc->cfg.step_window = v;
  else if (strcmp(k, "batch_digests") == 0) rc->cfg.batch_digests = v;
  else if (strcmp(k, "gossip_max_bytes") == 0) rc->cfg.gossip_max_bytes = v;
  else if (strcmp(k, "amp_b0") == 0) rc->cfg.amp_b0 = v;
  else if (strcmp(k, "epoch_votes_cap") == 0) rc->cfg.epoch_votes_cap = v;
  else if (strcmp(k, "rejected_cap") == 0) rc->cfg.rejected_cap = v;
  else if (strcmp(k, "prefetch_cap") == 0) rc->cfg.prefetch_cap = v;
  else return line_err(rc, line_no, "unknown config key");
  return REPLAY_OK;
}

/* ---- Expect assertions ---- */

static int lookup_metric(const ReplayCtx *rc, const char *name, uint64_t *out) {
  const RampartMeasures *m = &rc->rep->measures;
  const RampartState *st = rc->st;
  if (strcmp(name, "peers") == 0) *out = m->peer_table.cur;
  else if (strcmp(name, "peak_peers") == 0) *out = m->peer_table.peak;
  else if (strcmp(name, "ip_counts") == 0) *out = m->ip_counts.cur;
  else if (strcmp(name, "peak_ip_counts") == 0) *out = m->ip_counts.peak;
  else if (strcmp(name, "temp_bans") == 0) *out = m->temp_bans.cur;
  else if (strcmp(name, "peak_temp_bans") == 0) *out = m->temp_bans.peak;
  else if (strcmp(name, "events") == 0) *out = m->event_queue.cur;
  else if (strcmp(name, "peak_events") == 0) *out = m->event_queue.peak;
  else if (strcmp(name, "held") == 0) *out = m->held.cur;
  else if (strcmp(name, "peak_held") == 0) *out = m->held.peak;
  else if (strcmp(name, "reserves") == 0) *out = m->reserves.cur;
  else if (strcmp(name, "peak_reserves") == 0) *out = m->reserves.peak;
  else if (strcmp(name, "occ_peers") == 0) *out = m->occ_peers.cur;
  else if (strcmp(name, "peak_occ_peers") == 0) *out = m->occ_peers.peak;
  else if (strcmp(name, "occ_addrs") == 0) *out = m->occ_addrs.cur;
  else if (strcmp(name, "peak_occ_addrs") == 0) *out = m->occ_addrs.peak;
  else if (strcmp(name, "occ_prefixes") == 0) *out = m->occ_prefixes.cur;
  else if (strcmp(name, "peak_occ_prefixes") == 0) *out = m->occ_prefixes.peak;
  else if (strcmp(name, "discovery") == 0) *out = m->discovery.cur;
  else if (strcmp(name, "peak_discovery") == 0) *out = m->discovery.peak;
  else if (strcmp(name, "kad") == 0) *out = m->kad_store.cur;
  else if (strcmp(name, "peak_kad") == 0) *out = m->kad_store.peak;
  else if (strcmp(name, "attempts") == 0) *out = m->attempts.cur;
  else if (strcmp(name, "peak_attempts") == 0) *out = m->attempts.peak;
  else if (strcmp(name, "rx_pending") == 0) *out = m->rx_pending.cur;
  else if (strcmp(name, "peak_rx_pending") == 0) *out = m->rx_pending.peak;
  else if (strcmp(name, "cmd") == 0) *out = m->cmd_queue.cur;
  else if (strcmp(name, "peak_cmd") == 0) *out = m->cmd_queue.peak;
  else if (strcmp(name, "epoch_votes") == 0) *out = m->epoch_votes.cur;
  else if (strcmp(name, "peak_epoch_votes") == 0) *out = m->epoch_votes.peak;
  else if (strcmp(name, "cert_tallies") == 0) *out = m->cert_tallies.cur;
  else if (strcmp(name, "peak_cert_tallies") == 0) *out = m->cert_tallies.peak;
  else if (strcmp(name, "rejected") == 0) *out = m->rejected_batches.cur;
  else if (strcmp(name, "peak_rejected") == 0) *out = m->rejected_batches.peak;
  else if (strcmp(name, "prefetch") == 0) *out = m->prefetch_pool.cur;
  else if (strcmp(name, "peak_prefetch") == 0) *out = m->prefetch_pool.peak;
  else if (strcmp(name, "roles") == 0) *out = m->roles.cur;
  else if (strcmp(name, "peak_roles") == 0) *out = m->roles.peak;
  else if (strcmp(name, "banned_total") == 0) *out = m->banned_total;
  else if (strcmp(name, "disconnected") == 0) *out = m->disconnected;
  else if (strcmp(name, "pool_public_free") == 0) *out = st->pool_public_free;
  else if (strcmp(name, "occ_conn") == 0) *out = st->occ_connections;
  else if (strcmp(name, "amp_work") == 0) *out = st->amp_ledger.work;
  else if (strcmp(name, "amp_bytes") == 0) *out = st->amp_ledger.bytes;
  else if (strcmp(name, "amp_ok") == 0) *out = m->amp_ok;
  else if (strcmp(name, "decode_work") == 0) *out = st->decode_ledger.work;
  else if (strcmp(name, "decode_bytes") == 0) *out = st->decode_ledger.bytes;
  else if (strcmp(name, "hold_used") == 0) *out = st->hold_use.used;
  else if (strcmp(name, "hold_at") == 0) *out = st->hold_use.at;
  else if (strcmp(name, "score_tel_neg") == 0) *out = st->score.tel.neg;
  else if (strcmp(name, "score_tel_mag") == 0) *out = st->score.tel.mag;
  else if (strcmp(name, "score_agg_neg") == 0) *out = st->score.agg.neg;
  else if (strcmp(name, "score_agg_mag") == 0) *out = st->score.agg.mag;
  else if (strcmp(name, "committee_permits_granted") == 0) *out = m->committee_permits_granted;
  else if (strcmp(name, "public_permits_denied") == 0) *out = m->public_permits_denied;
  else if (strcmp(name, "ban_evasion_blocks") == 0) *out = m->ban_evasion_blocks;
  else if (strcmp(name, "overflows") == 0) *out = rc->rep->overflows;
  else if (strcmp(name, "steps") == 0) *out = rc->rep->steps_total;
  else if (strcmp(name, "calls") == 0) *out = rc->rep->wasm_calls;
  else return 0;
  return 1;
}

static RampartReplayStatus handle_expect(ReplayCtx *rc, uint64_t line_no,
                                         char **toks, size_t ntok) {
  const RampartStep *last = rc->rep->n_steps > 0u ? &rc->rep->steps[rc->rep->n_steps - 1u] : NULL;
  uint64_t want = 0u, got = 0u;
  if (ntok < 3u) return line_err(rc, line_no, "bad expect directive");
  if (strcmp(toks[1], "status") == 0) {
    if (ntok != 3u || !rampart_parse_u64(toks[2], &want) || want > 1u)
      return line_err(rc, line_no, "usage: expect status <0|1>");
    if (last == NULL) return line_err(rc, line_no, "expect status requires a preceding step");
    if (last->wasm_status != want) {
      rc->rep->asserts_failed++;
      return set_fail(rc, last->step_idx, line_no, "expect status got %llu want %llu",
                      (unsigned long long)last->wasm_status, (unsigned long long)want);
    }
    rc->rep->asserts_passed++;
    return REPLAY_OK;
  }
  if (strcmp(toks[1], "verdict") == 0) {
    if (ntok != 3u) return line_err(rc, line_no, "usage: expect verdict <name>");
    if (last == NULL) return line_err(rc, line_no, "expect verdict requires a preceding step");
    if (strcmp(last->verdict_str, toks[2]) != 0) {
      rc->rep->asserts_failed++;
      return set_fail(rc, last->step_idx, line_no, "expect verdict got %s want %s",
                      last->verdict_str, toks[2]);
    }
    rc->rep->asserts_passed++;
    return REPLAY_OK;
  }
  if (strcmp(toks[1], "val") == 0) {
    if (ntok != 3u || !rampart_parse_u64(toks[2], &want))
      return line_err(rc, line_no, "usage: expect val <u64>");
    if (last == NULL) return line_err(rc, line_no, "expect val requires a preceding step");
    if (last->scalar_val != want) {
      rc->rep->asserts_failed++;
      return set_fail(rc, last->step_idx, line_no, "expect val got %llu want %llu",
                      (unsigned long long)last->scalar_val, (unsigned long long)want);
    }
    rc->rep->asserts_passed++;
    return REPLAY_OK;
  }
  if (strcmp(toks[1], "metric") == 0) {
    int ok = 0;
    if (ntok != 5u || !rampart_parse_u64(toks[4], &want))
      return line_err(rc, line_no, "usage: expect metric <name> <op> <u64>");
    if (!lookup_metric(rc, toks[2], &got)) return line_err(rc, line_no, "unknown metric name");
    if (strcmp(toks[3], "==") == 0) ok = (got == want);
    else if (strcmp(toks[3], "!=") == 0) ok = (got != want);
    else if (strcmp(toks[3], "<=") == 0) ok = (got <= want);
    else if (strcmp(toks[3], ">=") == 0) ok = (got >= want);
    else if (strcmp(toks[3], "<") == 0) ok = (got < want);
    else if (strcmp(toks[3], ">") == 0) ok = (got > want);
    else return line_err(rc, line_no, "unknown metric comparator");
    if (!ok) {
      rc->rep->asserts_failed++;
      return set_fail(rc, last != NULL ? last->step_idx : 0u, line_no,
                      "expect metric %s got %llu want %s %llu",
                      toks[2], (unsigned long long)got, toks[3], (unsigned long long)want);
    }
    rc->rep->asserts_passed++;
    return REPLAY_OK;
  }
  return line_err(rc, line_no, "unknown expect kind");
}

/* ---- Dispatch of one parsed line ---- */

static RampartReplayStatus dispatch_line(ReplayCtx *rc, uint64_t line_no,
                                         char **toks, size_t ntok) {
  const char *cmd = toks[0];
  const RampartConfig *c = &rc->cfg;
  RampartState *st = rc->st;
  ReplayScratch *scr = rc->scr;
  uint64_t status = 0u, v0 = 0u, v1 = 0u, v2 = 0u, v3 = 0u, v4 = 0u, v5 = 0u, v6 = 0u, v7 = 0u, v8 = 0u;
  AbiErr aerr;

  /* ---- Setup, helpers, and assertions ---- */
  if (strcmp(cmd, "config") == 0) return handle_config(rc, line_no, toks, ntok);
  if (strcmp(cmd, "expect") == 0) return handle_expect(rc, line_no, toks, ntok);
  if (strcmp(cmd, "allow_overflow") == 0) {
    if (ntok != 1u) return line_err(rc, line_no, "allow_overflow takes no arguments");
    rc->allow_overflow = 1;
    return REPLAY_OK;
  }
  if (strcmp(cmd, "tick") == 0) {
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: tick <u64>");
    st->tick = v0;
    return REPLAY_OK;
  }
  if (strcmp(cmd, "score_reset") == 0) {
    if (ntok != 1u) return line_err(rc, line_no, "score_reset takes no arguments");
    memset(&st->score, 0, sizeof st->score);
    return REPLAY_OK;
  }
  if (strcmp(cmd, "score_set") == 0) {
    if (ntok != 6u || !parse_flag(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !parse_flag(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3) ||
        !rampart_parse_u64(toks[5], &v4))
      return line_err(rc, line_no, "usage: score_set <tNeg> <tMag> <aNeg> <aMag> <lastUp>");
    st->score.tel.neg = v0; st->score.tel.mag = v1;
    st->score.agg.neg = v2; st->score.agg.mag = v3;
    st->score.last_updated = v4;
    update_measures(rc);
    return REPLAY_OK;
  }
  if (strcmp(cmd, "role") == 0) {
    AbiPolicy pol;
    if (ntok != 8u || !rampart_parse_u64(toks[1], &v0) || !parse_flag(toks[2], &pol.admission) ||
        !parse_flag(toks[3], &pol.retention) || !parse_flag(toks[4], &pol.load_exempt) ||
        !parse_flag(toks[5], &pol.protocol_exempt) || !parse_flag(toks[6], &pol.record_budget) ||
        !parse_flag(toks[7], &v1))
      return line_err(rc, line_no, "usage: role <peer> <adm> <ret> <loadEx> <protEx> <recB> <admitted>");
    if (!upsert_role(&st->roles, v0, &pol, v1)) return line_err(rc, line_no, "Roles table full");
    update_measures(rc);
    return REPLAY_OK;
  }
  if (strcmp(cmd, "role_grant") == 0) {
    AbiPolicy cur, out_pol;
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !parse_trust_basis(toks[2], &v1) ||
        !parse_flag(toks[3], &v2))
      return line_err(rc, line_no, "usage: role_grant <peer> <basis> <admitted>");
    cur = find_policy(&st->roles, v0, NULL);
    rc->rep->wasm_calls++;
    aerr = abi_call_policy_grant(&rc->call, &cur, v1, &status, &out_pol);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status != 0u) return line_err(rc, line_no, "role_grant returned nonzero status");
    if (!upsert_role(&st->roles, v0, &out_pol, v2))
      return line_err(rc, line_no, "Roles table full");
    update_measures(rc);
    return REPLAY_OK;
  }
  if (strcmp(cmd, "gossip_key") == 0) {
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: gossip_key <blsKey>");
    if (st->gossip_keys.len >= ABI_CAP_BLS_KEYS)
      return line_err(rc, line_no, "gossip_keys list full");
    st->gossip_keys.items[st->gossip_keys.len++] = v0;
    return REPLAY_OK;
  }
  if (strcmp(cmd, "kad_owner") == 0) {
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: kad_owner <recordKey>");
    if (st->kad_owners.len >= ABI_CAP_RECORD_KEYS)
      return line_err(rc, line_no, "kad_owners list full");
    st->kad_owners.items[st->kad_owners.len++] = v0;
    return REPLAY_OK;
  }
  if (strcmp(cmd, "exchange_entry") == 0) {
    AbiExchangeEntry *e;
    if (ntok != 7u || !rampart_parse_u64(toks[1], &v0) || !parse_flag(toks[2], &v1) ||
        !parse_flag(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3) ||
        !parse_flag(toks[5], &v4) || !rampart_parse_u64(toks[6], &v5))
      return line_err(rc, line_no,
                      "usage: exchange_entry <peer> <dialable> <inScope> <multiaddr> <hasIp> <ip>");
    if (st->pending_exchange.len >= ABI_CAP_EXCHANGE)
      return line_err(rc, line_no, "pending Exchange batch full");
    e = &st->pending_exchange.items[st->pending_exchange.len++];
    memset(e, 0, sizeof *e);
    e->peer = v0;
    e->dialable = v1;
    e->in_scope = v2;
    e->addrs.len = 1u;
    e->addrs.items[0].multiaddr = v3;
    e->addrs.items[0].ip.tag = v4;
    e->addrs.items[0].ip.ip = v4 != 0u ? v5 : 0u;
    return REPLAY_OK;
  }
  if (strcmp(cmd, "raw_overflow") == 0) {
    AbiEntryId eid = ABI_ENTRY_SCORE_PENALTY;
    if (ntok != 4u || !abi_entry_by_name(toks[1], &eid) ||
        !rampart_parse_u64(toks[2], &v0) || !rampart_parse_u64(toks[3], &v1) ||
        v0 >= (uint64_t)abi_entry_desc(eid)->n_in_lists)
      return line_err(rc, line_no, "usage: raw_overflow <entry> <in_list_idx> <count>");
    rc->rep->wasm_calls++;
    aerr = abi_call_raw_overflow(&rc->call, eid, (uint32_t)v0, v1, &status);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, eid, "raw_overflow", status, 0u, "ok", status);
  }

  /* ---- S7: Score and Policy ---- */
  if (strcmp(cmd, "score_penalty") == 0) {
    AbiScoreOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !parse_penalty(toks[1], &v0) || !parse_load_penalty(toks[2], &v1))
      return line_err(rc, line_no, "usage: score_penalty <penTag> <loadTag>");
    rc->rep->wasm_calls++;
    aerr = abi_call_score_penalty(&rc->call, c->ban_ticks, c->scale, c->halflife, v0, v1,
                                  &st->score, &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->score = out.score;
    return finish_step(rc, line_no, ABI_ENTRY_SCORE_PENALTY, "score_penalty", status,
                       out.rep_tag, status == 0u ? abi_enum_name(ABI_ENUM_REPUTATION, out.rep_tag) : "overflow",
                       out.rep_tag);
  }
  if (strcmp(cmd, "score_decay") == 0) {
    AbiScoreOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 2u || !parse_flag(toks[1], &v0))
      return line_err(rc, line_no, "usage: score_decay <fast>");
    rc->rep->wasm_calls++;
    aerr = abi_call_score_decay(&rc->call, c->ban_ticks, c->scale, c->halflife, v0, st->tick,
                                &st->score, &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->score = out.score;
    return finish_step(rc, line_no, ABI_ENTRY_SCORE_DECAY, "score_decay", status,
                       out.rep_tag, status == 0u ? abi_enum_name(ABI_ENUM_REPUTATION, out.rep_tag) : "overflow",
                       out.rep_tag);
  }
  if (strcmp(cmd, "policy_grant") == 0) {
    AbiPolicy cur, out_pol;
    uint64_t admitted = 0u;
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !parse_trust_basis(toks[2], &v1))
      return line_err(rc, line_no, "usage: policy_grant <peer> <basis>");
    cur = find_policy(&st->roles, v0, &admitted);
    rc->rep->wasm_calls++;
    aerr = abi_call_policy_grant(&rc->call, &cur, v1, &status, &out_pol);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u && !upsert_role(&st->roles, v0, &out_pol, admitted))
      return line_err(rc, line_no, "Roles table full");
    return finish_step(rc, line_no, ABI_ENTRY_POLICY_GRANT, "policy_grant", status, 0u, "ok", 0u);
  }
  if (strcmp(cmd, "policy_applies") == 0) {
    AbiPolicy pol;
    uint64_t flag = 0u;
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !parse_penalty(toks[2], &v1) ||
        !parse_load_penalty(toks[3], &v2))
      return line_err(rc, line_no, "usage: policy_applies <peer> <penTag> <loadTag>");
    pol = find_policy(&st->roles, v0, NULL);
    rc->rep->wasm_calls++;
    aerr = abi_call_policy_applies(&rc->call, &pol, v1, v2, &flag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_POLICY_APPLIES, "policy_applies", 0u,
                       flag, flag != 0u ? "yes" : "no", flag);
  }

  /* ---- S7: Peer Bans and TempBans ---- */
  if (strcmp(cmd, "process_penalty") == 0) {
    AbiPolicy pol;
    AbiProcessPenaltyOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !parse_penalty(toks[2], &v1) ||
        !parse_load_penalty(toks[3], &v2))
      return line_err(rc, line_no, "usage: process_penalty <peer> <penTag> <loadTag>");
    pol = find_policy(&st->roles, v0, NULL);
    rc->rep->wasm_calls++;
    aerr = abi_call_process_penalty(&rc->call, c->ban_ticks, c->scale, c->halflife, &pol,
                                    v1, v2, st->tick, v0, st->banned_total, st->disconnected,
                                    &st->peer_table, &st->ip_counts, &status, &out,
                                    &scr->pt, &scr->ic, &scr->ips);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->banned_total = out.banned_total;
      st->disconnected = out.disconnected;
      st->peer_table = scr->pt;
      st->ip_counts = scr->ic;
      st->last_action_ips = scr->ips;
    }
    return finish_step(rc, line_no, ABI_ENTRY_PROCESS_PENALTY, "process_penalty", status,
                       out.action_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_PEER_ACTION, out.action_tag) : "overflow",
                       out.action_tag);
  }
  if (strcmp(cmd, "report_penalty") == 0) {
    AbiPolicy pol;
    AbiBanStateOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !parse_penalty(toks[2], &v1) ||
        !parse_load_penalty(toks[3], &v2))
      return line_err(rc, line_no, "usage: report_penalty <peer> <penTag> <loadTag>");
    pol = find_policy(&st->roles, v0, NULL);
    rc->rep->wasm_calls++;
    aerr = abi_call_report_penalty(&rc->call, c->ban_ticks, c->scale, c->halflife, &pol,
                                   v1, v2, c->temp_ban_cap, st->tick, c->local, v0,
                                   st->banned_total, st->disconnected, &st->peer_table,
                                   &st->ip_counts, &st->temp_bans, &st->event_queue,
                                   &status, &out, &scr->pt, &scr->ic, &scr->tb, &scr->eq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) commit_ban_state(st, &out, scr);
    return finish_step(rc, line_no, ABI_ENTRY_REPORT_PENALTY, "report_penalty", status,
                       0u, "ok", st->banned_total);
  }
  if (strcmp(cmd, "temp_ban_insert") == 0) {
    AbiEvicted ev;
    memset(&ev, 0, sizeof ev);
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: temp_ban_insert <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_temp_ban_insert(&rc->call, c->temp_ban_cap, v0, st->tick, &st->temp_bans,
                                    &status, &ev, &scr->tb);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->temp_bans = scr->tb;
    return finish_step(rc, line_no, ABI_ENTRY_TEMP_BAN_INSERT, "temp_ban_insert", status,
                       ev.tag, status == 0u ? abi_enum_name(ABI_ENUM_EVICTED, ev.tag) : "overflow",
                       ev.peer);
  }
  if (strcmp(cmd, "temp_ban_expire") == 0) {
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: temp_ban_expire <dur>");
    rc->rep->wasm_calls++;
    aerr = abi_call_temp_ban_expire(&rc->call, v0, st->tick, &st->temp_bans, &status, &scr->tb);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->temp_bans = scr->tb;
    return finish_step(rc, line_no, ABI_ENTRY_TEMP_BAN_EXPIRE, "temp_ban_expire", status,
                       0u, "ok", st->temp_bans.len);
  }
  if (strcmp(cmd, "temp_ban_forgive") == 0) {
    if (!parse_peer_id_list(toks + 1, ntok - 1u, &scr->in_pids))
      return line_err(rc, line_no, "usage: temp_ban_forgive [peer1 peer2 ...]");
    rc->rep->wasm_calls++;
    aerr = abi_call_temp_ban_forgive(&rc->call, &scr->in_pids, &st->temp_bans, &status, &scr->tb);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->temp_bans = scr->tb;
    return finish_step(rc, line_no, ABI_ENTRY_TEMP_BAN_FORGIVE, "temp_ban_forgive", status,
                       0u, "ok", st->temp_bans.len);
  }

  /* ---- S7: Slots, Reserve Pool, Source Budget ---- */
  if (strcmp(cmd, "share_reserve") == 0) {
    AbiShareOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1))
      return line_err(rc, line_no, "usage: share_reserve <connId> <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_share_reserve(&rc->call, st->share_cap, st->share_per_peer, v0, v1,
                                  &st->held, &status, &out, &scr->held);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->share_cap = out.share_cap;
      st->share_per_peer = out.share_per_peer;
      st->held = scr->held;
    }
    return finish_step(rc, line_no, ABI_ENTRY_SHARE_RESERVE, "share_reserve", status,
                       out.result_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_SHARE_RESULT, out.result_tag) : "overflow",
                       out.result_tag);
  }
  if (strcmp(cmd, "share_release") == 0) {
    AbiPublicShareOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: share_release <connId>");
    rc->rep->wasm_calls++;
    aerr = abi_call_share_release(&rc->call, st->share_cap, st->share_per_peer, v0,
                                  &st->held, &status, &out, &scr->held);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->share_cap = out.share_cap;
      st->share_per_peer = out.share_per_peer;
      st->held = scr->held;
    }
    return finish_step(rc, line_no, ABI_ENTRY_SHARE_RELEASE, "share_release", status,
                       0u, "ok", st->held.len);
  }
  if (strcmp(cmd, "pool_acquire") == 0) {
    AbiPoolOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !parse_flag(toks[2], &v1))
      return line_err(rc, line_no, "usage: pool_acquire <blsKey> <isComm>");
    rc->rep->wasm_calls++;
    aerr = abi_call_pool_acquire(&rc->call, st->pool_public_free, st->pool_per_key, v0, v1,
                                 &st->reserves, &status, &out, &scr->rsv);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->pool_public_free = out.pub_free;
      st->pool_per_key = out.per_key;
      st->reserves = scr->rsv;
      if (v1 != 0u && out.permit_source_tag != 0u) rc->rep->measures.committee_permits_granted++;
      if (v1 == 0u && out.permit_source_tag == 0u) rc->rep->measures.public_permits_denied++;
    }
    return finish_step(rc, line_no, ABI_ENTRY_POOL_ACQUIRE, "pool_acquire", status,
                       out.permit_source_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_PERMIT_SOURCE, out.permit_source_tag) : "overflow",
                       out.permit_source_tag);
  }
  if (strcmp(cmd, "pool_release") == 0) {
    AbiReservedPoolOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !parse_permit_source(toks[2], &v1))
      return line_err(rc, line_no, "usage: pool_release <blsKey> <srcTag>");
    rc->rep->wasm_calls++;
    aerr = abi_call_pool_release(&rc->call, st->pool_public_free, st->pool_per_key, v0, v1,
                                 &st->reserves, &status, &out, &scr->rsv);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->pool_public_free = out.pub_free;
      st->pool_per_key = out.per_key;
      st->reserves = scr->rsv;
    }
    return finish_step(rc, line_no, ABI_ENTRY_POOL_RELEASE, "pool_release", status,
                       0u, "ok", st->pool_public_free);
  }
  if (strcmp(cmd, "budget_acquire") == 0) {
    AbiBudgetOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2))
      return line_err(rc, line_no, "usage: budget_acquire <addr> <prefix> <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_budget_acquire(&rc->call, c->lim_conn, c->lim_peer, c->lim_addr, c->lim_prefix,
                                   c->lim_sources, v0, v1, v2, st->occ_connections,
                                   &st->occ_peers, &st->occ_addrs, &st->occ_prefixes,
                                   &status, &out, &scr->ps, &scr->as, &scr->xs);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->occ_connections = out.occ_connections;
      st->occ_peers = scr->ps;
      st->occ_addrs = scr->as;
      st->occ_prefixes = scr->xs;
    }
    return finish_step(rc, line_no, ABI_ENTRY_BUDGET_ACQUIRE, "budget_acquire", status,
                       out.admit_result_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_ADMIT_RESULT, out.admit_result_tag) : "overflow",
                       out.admit_result_tag);
  }

  /* ---- S7: Connection Lifecycle, Committee, Discovery, Prune ---- */
  if (strcmp(cmd, "conn_hook") == 0) {
    AbiShareOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1))
      return line_err(rc, line_no, "usage: conn_hook <connId> <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_conn_hook(&rc->call, c->scale, c->halflife, c->local, v0, v1,
                              st->banned_total, st->disconnected, st->share_cap,
                              st->share_per_peer, &st->roles, &st->peer_table, &st->ip_counts,
                              &st->temp_bans, &st->event_queue, &st->held,
                              &status, &out, &scr->held);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->share_cap = out.share_cap;
      st->share_per_peer = out.share_per_peer;
      st->held = scr->held;
      if (out.result_tag == 2u) rc->rep->measures.ban_evasion_blocks++;
    }
    return finish_step(rc, line_no, ABI_ENTRY_CONN_HOOK, "conn_hook", status,
                       out.result_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_HOOK_RESULT, out.result_tag) : "overflow",
                       out.result_tag);
  }
  if (strcmp(cmd, "conn_connected") == 0) {
    AbiConnConnectedOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 5u || !rampart_parse_u64(toks[1], &v0) || !parse_flag(toks[2], &v1) ||
        !parse_flag(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3))
      return line_err(rc, line_no, "usage: conn_connected <peer> <isListener> <hasIp> <ip>");
    rc->rep->wasm_calls++;
    aerr = abi_call_conn_connected(&rc->call, c->scale, c->halflife, c->target_peers, c->max_peers,
                                   c->max_dialing, c->temp_ban_cap, c->max_addrs, c->max_banned,
                                   c->max_disconnected, st->tick, v0, v1, v2, v3,
                                   st->banned_total, st->disconnected, &st->roles, &st->peer_table,
                                   &st->ip_counts, &st->temp_bans, &st->event_queue,
                                   &status, &out, &scr->pt, &scr->ic, &scr->tb, &scr->eq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      AbiBanStateOut bs;
      bs.banned_total = out.banned_total;
      bs.disconnected = out.disconnected;
      commit_ban_state(st, &bs, scr);
    }
    return finish_step(rc, line_no, ABI_ENTRY_CONN_CONNECTED, "conn_connected", status,
                       out.connect_result_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_CONNECT_RESULT, out.connect_result_tag) : "overflow",
                       out.connect_result_tag);
  }
  if (strcmp(cmd, "conn_closed") == 0) {
    AbiBanStateOut out;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: conn_closed <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_conn_closed(&rc->call, c->scale, c->halflife, c->target_peers, c->max_peers,
                                c->max_dialing, c->temp_ban_cap, c->max_addrs, c->max_banned,
                                c->max_disconnected, st->tick, v0, st->banned_total,
                                st->disconnected, &st->roles, &st->peer_table, &st->ip_counts,
                                &st->temp_bans, &st->event_queue, &status, &out,
                                &scr->pt, &scr->ic, &scr->tb, &scr->eq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) commit_ban_state(st, &out, scr);
    return finish_step(rc, line_no, ABI_ENTRY_CONN_CLOSED, "conn_closed", status,
                       0u, "ok", st->disconnected);
  }
  if (strcmp(cmd, "committee_update") == 0) {
    AbiBanStateOut out;
    if (!parse_peer_id_list(toks + 1, ntok - 1u, &scr->in_pids))
      return line_err(rc, line_no, "usage: committee_update [peer1 peer2 ...]");
    rc->rep->wasm_calls++;
    aerr = abi_call_committee_update(&rc->call, c->scale, c->halflife, c->temp_ban_cap, st->tick,
                                     st->banned_total, st->disconnected, &scr->in_pids,
                                     &st->peer_table, &st->ip_counts, &st->temp_bans,
                                     &st->event_queue, &status, &out,
                                     &scr->pt, &scr->ic, &scr->tb, &scr->eq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) commit_ban_state(st, &out, scr);
    return finish_step(rc, line_no, ABI_ENTRY_COMMITTEE_UPDATE, "committee_update", status,
                       0u, "ok", st->banned_total);
  }
  if (strcmp(cmd, "exchange") == 0) {
    if (ntok != 1u) return line_err(rc, line_no, "exchange takes no arguments");
    rc->rep->wasm_calls++;
    aerr = abi_call_exchange(&rc->call, c->target_peers, c->max_addrs, c->local, st->banned_total,
                             &st->ip_counts, &st->pending_exchange, &st->discovery,
                             &status, &scr->disc);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->discovery = scr->disc;
      st->pending_exchange.len = 0u;
    }
    return finish_step(rc, line_no, ABI_ENTRY_EXCHANGE, "exchange", status,
                       0u, "ok", st->discovery.len);
  }
  if (strcmp(cmd, "prune") == 0) {
    AbiBanStateOut out;
    if (!parse_peer_id_list(toks + 1, ntok - 1u, &scr->in_pids))
      return line_err(rc, line_no, "usage: prune [peer1 peer2 ...]");
    rc->rep->wasm_calls++;
    aerr = abi_call_prune(&rc->call, c->scale, c->halflife, c->target_peers, c->max_peers,
                          c->max_dialing, c->temp_ban_cap, c->max_addrs, c->max_banned,
                          c->max_disconnected, st->tick, st->banned_total, st->disconnected,
                          &st->roles, &scr->in_pids, &st->peer_table, &st->ip_counts,
                          &st->temp_bans, &st->event_queue, &status, &out,
                          &scr->pt, &scr->ic, &scr->tb, &scr->eq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) commit_ban_state(st, &out, scr);
    return finish_step(rc, line_no, ABI_ENTRY_PRUNE, "prune", status,
                       0u, "ok", st->peer_table.len);
  }

  /* ---- S8: Sync and Amp ---- */
  if (strcmp(cmd, "hold_step") == 0) {
    AbiHoldStepOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: hold_step <charge>");
    rc->rep->wasm_calls++;
    aerr = abi_call_hold_step(&rc->call, c->hold, c->hold_budget, c->hold_window,
                              &st->hold_use, st->tick, v0, &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->hold_use = out.hold;
    return finish_step(rc, line_no, ABI_ENTRY_HOLD_STEP, "hold_step", status,
                       out.lease_flag, out.lease_flag != 0u ? "yes" : "no", out.lease_flag);
  }
  if (strcmp(cmd, "frame_read") == 0) {
    uint64_t val = 0u;
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2))
      return line_err(rc, line_no, "usage: frame_read <rawLen> <bodyLen> <chunk>");
    rc->rep->wasm_calls++;
    aerr = abi_call_frame_read(&rc->call, c->max_body, v0, v1, v2, &val);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_FRAME_READ, "frame_read", 0u, 0u, "ok", val);
  }
  if (strcmp(cmd, "frame_serve") == 0) {
    uint64_t val = 0u;
    if (ntok != 5u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !parse_flag(toks[4], &v3))
      return line_err(rc, line_no, "usage: frame_serve <rawLen> <bodyLen> <chunk> <isComm>");
    rc->rep->wasm_calls++;
    aerr = abi_call_frame_serve(&rc->call, c->max_body, v0, v1, v2, v3, &val);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_FRAME_SERVE, "frame_serve", 0u, 0u, "ok", val);
  }
  if (strcmp(cmd, "class_acquire") == 0) {
    AbiClassUse out;
    if (ntok != 3u || !parse_service_class(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1))
      return line_err(rc, line_no, "usage: class_acquire <cls> <amt>");
    rc->rep->wasm_calls++;
    aerr = abi_call_class_acquire(&rc->call, v0, c->class_cap[v0], v1, &st->class_use[v0],
                                  &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->class_use[v0] = out;
    return finish_step(rc, line_no, ABI_ENTRY_CLASS_ACQUIRE, "class_acquire", status,
                       0u, "ok", st->class_use[v0].held);
  }
  if (strcmp(cmd, "class_release") == 0) {
    AbiClassUse out;
    if (ntok != 2u || !parse_service_class(toks[1], &v0))
      return line_err(rc, line_no, "usage: class_release <cls>");
    rc->rep->wasm_calls++;
    aerr = abi_call_class_release(&rc->call, v0, c->class_cap[v0], &st->class_use[v0],
                                  &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->class_use[v0] = out;
    return finish_step(rc, line_no, ABI_ENTRY_CLASS_RELEASE, "class_release", status,
                       0u, "ok", st->class_use[v0].held);
  }
  if (strcmp(cmd, "sync_open") == 0) {
    uint64_t tag = 0u;
    if (ntok != 4u || !parse_flag(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2))
      return line_err(rc, line_no, "usage: sync_open <isComm> <active> <blsKey>");
    rc->rep->wasm_calls++;
    aerr = abi_call_sync_opening_admit(&rc->call, v0, c->sync_cap, v1, c->hold, c->hold_budget,
                                       c->hold_window, &st->hold_use, st->tick, v2,
                                       st->pool_public_free, st->pool_per_key, &st->reserves,
                                       &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_SYNC_OPENING_ADMIT, "sync_open", status,
                       tag, abi_enum_name(ABI_ENUM_SYNC_ADMIT, tag), tag);
  }
  if (strcmp(cmd, "sync_serve") == 0) {
    uint64_t tag = 0u;
    if (ntok != 4u || !parse_flag(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2))
      return line_err(rc, line_no, "usage: sync_serve <isComm> <active> <blsKey>");
    rc->rep->wasm_calls++;
    aerr = abi_call_sync_serve_admit(&rc->call, v0, c->sync_cap, v1, c->hold, c->hold_budget,
                                     c->hold_window, &st->hold_use, st->tick, v2,
                                     st->pool_public_free, st->pool_per_key, &st->reserves,
                                     &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_SYNC_SERVE_ADMIT, "sync_serve", status,
                       tag, abi_enum_name(ABI_ENUM_SYNC_ADMIT, tag), tag);
  }
  if (strcmp(cmd, "sync_drop") == 0) {
    AbiHoldUse out;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: sync_drop <charge>");
    rc->rep->wasm_calls++;
    aerr = abi_call_sync_serve_drop(&rc->call, c->hold, c->hold_budget, c->hold_window,
                                    &st->hold_use, st->tick, v0, &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->hold_use = out;
    return finish_step(rc, line_no, ABI_ENTRY_SYNC_SERVE_DROP, "sync_drop", status,
                       0u, "ok", st->hold_use.used);
  }
  if (strcmp(cmd, "sync_mild") == 0) {
    uint64_t val = 0u;
    if (ntok != 4u || !parse_flag(toks[1], &v0) || !parse_sync_outcome(toks[2], &v1) ||
        !parse_flag(toks[3], &v2))
      return line_err(rc, line_no, "usage: sync_mild <isComm> <outTag> <stalled>");
    rc->rep->wasm_calls++;
    aerr = abi_call_sync_mild_count(&rc->call, v0, v1, v2, &val);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_SYNC_MILD_COUNT, "sync_mild", 0u, 0u, "ok", val);
  }
  if (strcmp(cmd, "amp_step") == 0) {
    AbiAmpStepOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1))
      return line_err(rc, line_no, "usage: amp_step <addWork> <addBytes>");
    rc->rep->wasm_calls++;
    aerr = abi_call_amp_step(&rc->call, &st->amp_ledger, v0, v1, c->amp_b0, &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->amp_ledger = out.ledger;
      st->amp_ok = out.amp_ok_flag;
    }
    return finish_step(rc, line_no, ABI_ENTRY_AMP_STEP, "amp_step", status,
                       out.amp_ok_flag, out.amp_ok_flag != 0u ? "yes" : "no", out.amp_ok_flag);
  }
  if (strcmp(cmd, "sync_bound") == 0) {
    uint64_t val = 0u;
    if (ntok != 1u) return line_err(rc, line_no, "sync_bound takes no arguments");
    rc->rep->wasm_calls++;
    aerr = abi_call_sync_bound(&rc->call, c->batch_digests, c->step_window, &val);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_SYNC_BOUND, "sync_bound", 0u, 0u, "ok", val);
  }

  /* ---- S9: Records, Freshness, Record Exchange ---- */
  if (strcmp(cmd, "stamp_supersedes") == 0) {
    uint64_t flag = 0u;
    if (ntok != 5u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3))
      return line_err(rc, line_no, "usage: stamp_supersedes <oldSig> <oldEff> <newSig> <newEff>");
    rc->rep->wasm_calls++;
    aerr = abi_call_stamp_supersedes(&rc->call, c->skew_secs, c->tps, st->tick,
                                     v0, v1, v2, v3, &flag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_STAMP_SUPERSEDES, "stamp_supersedes", 0u,
                       flag, flag != 0u ? "yes" : "no", flag);
  }
  if (strcmp(cmd, "kad_put") == 0) {
    uint64_t tag = 0u;
    if (ntok != 6u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3) ||
        !rampart_parse_u64(toks[5], &v4))
      return line_err(rc, line_no, "usage: kad_put <recKey> <recVal> <recBytes> <sig> <eff>");
    rc->rep->wasm_calls++;
    aerr = abi_call_kad_put(&rc->call, c->kad_cap, c->skew_secs, c->tps, c->kad_val_bytes,
                            c->kad_max_pending, c->kad_interval, c->kad_owners_mode, c->kad_ret_cap,
                            c->kad_own_key, v0, v1, v2, v3, v4, &st->kad_owners, &st->kad_store,
                            &status, &tag, &scr->ks);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->kad_store = scr->ks;
    return finish_step(rc, line_no, ABI_ENTRY_KAD_PUT, "kad_put", status,
                       tag, abi_enum_name(ABI_ENUM_KAD_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "kad_accept") == 0) {
    uint64_t tag = 0u;
    if (ntok != 6u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3) ||
        !rampart_parse_u64(toks[5], &v4))
      return line_err(rc, line_no, "usage: kad_accept <recKey> <recVal> <recBytes> <sig> <eff>");
    rc->rep->wasm_calls++;
    aerr = abi_call_kad_accept(&rc->call, c->kad_cap, c->skew_secs, c->tps, c->kad_val_bytes,
                               c->kad_max_pending, c->kad_interval, c->kad_owners_mode,
                               c->kad_ret_cap, c->kad_own_key, st->tick, v0, v1, v2, v3, v4,
                               &st->kad_owners, &st->kad_store, &status, &tag, &scr->ks);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->kad_store = scr->ks;
    return finish_step(rc, line_no, ABI_ENTRY_KAD_ACCEPT, "kad_accept", status,
                       tag, abi_enum_name(ABI_ENUM_KAD_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "rx_request") == 0) {
    uint64_t allow = 0u;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: rx_request <peer>");
    rc->rep->wasm_calls++;
    aerr = abi_call_rx_request(&rc->call, c->kad_val_bytes, c->kad_max_pending, c->kad_interval,
                               st->tick, v0, &st->rx_pending, &st->rx_attempts,
                               &status, &allow, &scr->pids, &scr->att);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) {
      st->rx_pending = scr->pids;
      st->rx_attempts = scr->att;
    }
    return finish_step(rc, line_no, ABI_ENTRY_RX_REQUEST, "rx_request", status,
                       allow, allow != 0u ? "yes" : "no", allow);
  }

  /* ---- S10: Queues, Caches, Codecs, Gossip ---- */
  if (strcmp(cmd, "cmd_send") == 0) {
    uint64_t tag = 0u;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: cmd_send <item>");
    rc->rep->wasm_calls++;
    aerr = abi_call_cmd_send(&rc->call, c->max_rpc, c->cmd_cap, v0, &st->cmd_queue,
                             &status, &tag, &scr->cq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->cmd_queue = scr->cq;
    return finish_step(rc, line_no, ABI_ENTRY_CMD_SEND, "cmd_send", status,
                       tag, abi_enum_name(ABI_ENUM_CMD_SEND_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "cmd_pop") == 0) {
    if (ntok != 1u) return line_err(rc, line_no, "cmd_pop takes no arguments");
    rc->rep->wasm_calls++;
    aerr = abi_call_cmd_pop(&rc->call, &st->cmd_queue, &status, &scr->cq);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->cmd_queue = scr->cq;
    return finish_step(rc, line_no, ABI_ENTRY_CMD_POP, "cmd_pop", status,
                       0u, "ok", st->cmd_queue.len);
  }
  if (strcmp(cmd, "epoch_vote") == 0) {
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1))
      return line_err(rc, line_no, "usage: epoch_vote <author> <epoch>");
    rc->rep->wasm_calls++;
    aerr = abi_call_epoch_votes(&rc->call, c->epoch_votes_cap, v0, v1, &st->epoch_votes,
                                &status, &scr->ev);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->epoch_votes = scr->ev;
    return finish_step(rc, line_no, ABI_ENTRY_EPOCH_VOTES, "epoch_vote", status,
                       0u, "ok", st->epoch_votes.len);
  }
  if (strcmp(cmd, "cert_tally") == 0) {
    uint64_t tag = 0u;
    if (ntok != 4u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2))
      return line_err(rc, line_no, "usage: cert_tally <digest> <seq> <author>");
    rc->rep->wasm_calls++;
    aerr = abi_call_cert_tally(&rc->call, c->committee_n, v0, v1, v2, &st->cert_tallies,
                               &status, &tag, &scr->ct);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->cert_tallies = scr->ct;
    return finish_step(rc, line_no, ABI_ENTRY_CERT_TALLY, "cert_tally", status,
                       tag, abi_enum_name(ABI_ENUM_CERT_TALLY_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "rejected_batch") == 0) {
    if (ntok != 3u || !rampart_parse_u64(toks[1], &v0) || !parse_batch_fault(toks[2], &v1))
      return line_err(rc, line_no, "usage: rejected_batch <digest> <faultTag>");
    rc->rep->wasm_calls++;
    aerr = abi_call_rejected_batch(&rc->call, c->rejected_cap, v0, v1, &st->rejected_batches,
                                   &status, &scr->rb);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->rejected_batches = scr->rb;
    return finish_step(rc, line_no, ABI_ENTRY_REJECTED_BATCH, "rejected_batch", status,
                       0u, "ok", st->rejected_batches.len);
  }
  if (strcmp(cmd, "prefetch_admit") == 0) {
    uint64_t tag = 0u;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: prefetch_admit <digest>");
    rc->rep->wasm_calls++;
    aerr = abi_call_prefetch_admit(&rc->call, c->prefetch_cap, v0, &st->prefetch_pool,
                                   &status, &tag, &scr->pf);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->prefetch_pool = scr->pf;
    return finish_step(rc, line_no, ABI_ENTRY_PREFETCH_ADMIT, "prefetch_admit", status,
                       tag, abi_enum_name(ABI_ENUM_PREFETCH_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "prefetch_release") == 0) {
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: prefetch_release <digest>");
    rc->rep->wasm_calls++;
    aerr = abi_call_prefetch_release(&rc->call, v0, &st->prefetch_pool, &status, &scr->pf);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->prefetch_pool = scr->pf;
    return finish_step(rc, line_no, ABI_ENTRY_PREFETCH_RELEASE, "prefetch_release", status,
                       0u, "ok", st->prefetch_pool.len);
  }
  if (strcmp(cmd, "decode_frame") == 0) {
    AbiDecodeFrameOut out;
    memset(&out, 0, sizeof out);
    if (ntok != 5u || !rampart_parse_u64(toks[1], &v0) || !rampart_parse_u64(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !rampart_parse_u64(toks[4], &v3))
      return line_err(rc, line_no, "usage: decode_frame <rawLen> <bodyLen> <chunk> <actual>");
    rc->rep->wasm_calls++;
    aerr = abi_call_decode_frame(&rc->call, c->max_body, &st->decode_ledger, v0, v1, v2, v3,
                                 &status, &out);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    if (status == 0u) st->decode_ledger = out.ledger;
    return finish_step(rc, line_no, ABI_ENTRY_DECODE_FRAME, "decode_frame", status,
                       out.verdict_tag,
                       status == 0u ? abi_enum_name(ABI_ENUM_DECODE_VERDICT, out.verdict_tag) : "overflow",
                       out.verdict_tag);
  }
  if (strcmp(cmd, "encode_verdict") == 0) {
    uint64_t tag = 0u;
    if (ntok != 2u || !rampart_parse_u64(toks[1], &v0))
      return line_err(rc, line_no, "usage: encode_verdict <len>");
    rc->rep->wasm_calls++;
    aerr = abi_call_encode_verdict(&rc->call, c->max_rpc, v0, &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_ENCODE_VERDICT, "encode_verdict", status,
                       tag, abi_enum_name(ABI_ENUM_ENCODE_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "gossip_verify") == 0) {
    uint64_t tag = 0u;
    if (ntok != 5u || !rampart_parse_u64(toks[1], &v0) || !parse_gossip_source(toks[2], &v1) ||
        !rampart_parse_u64(toks[3], &v2) || !parse_topic_auth(toks[4], &v3))
      return line_err(rc, line_no, "usage: gossip_verify <len> <srcTag> <srcKey> <authTag>");
    rc->rep->wasm_calls++;
    aerr = abi_call_gossip_verify(&rc->call, c->gossip_max_bytes, v0, v1, v2, v3,
                                  &st->gossip_keys, &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_GOSSIP_VERIFY, "gossip_verify", status,
                       tag, abi_enum_name(ABI_ENUM_GOSSIP_ACCEPTANCE, tag), tag);
  }
  if (strcmp(cmd, "primary_gossip") == 0) {
    uint64_t tag = 0u;
    if (ntok != 10u || !parse_flag(toks[1], &v0) || !parse_primary_kind(toks[2], &v1) ||
        !parse_flag(toks[3], &v2) || !parse_flag(toks[4], &v3) || !parse_flag(toks[5], &v4) ||
        !parse_flag(toks[6], &v5) || !parse_flag(toks[7], &v6) || !parse_flag(toks[8], &v7) ||
        !parse_flag(toks[9], &v8))
      return line_err(rc, line_no,
                      "usage: primary_gossip <decOk> <kind> <f0> <f1> <f2> <f3> <f4> <f5> <f6>");
    rc->rep->wasm_calls++;
    aerr = abi_call_primary_gossip(&rc->call, v0, v1, v2, v3, v4, v5, v6, v7, v8, &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_PRIMARY_GOSSIP, "primary_gossip", status,
                       tag, abi_enum_name(ABI_ENUM_PRIMARY_GOSSIP_VERDICT, tag), tag);
  }
  if (strcmp(cmd, "worker_gossip") == 0) {
    uint64_t tag = 0u;
    if (ntok != 6u || !parse_flag(toks[1], &v0) || !parse_flag(toks[2], &v1) ||
        !parse_flag(toks[3], &v2) || !parse_flag(toks[4], &v3) || !parse_flag(toks[5], &v4))
      return line_err(rc, line_no,
                      "usage: worker_gossip <decOk> <topicOk> <epochOk> <inCache> <admitted>");
    rc->rep->wasm_calls++;
    aerr = abi_call_worker_gossip(&rc->call, v0, v1, v2, v3, v4, &status, &tag);
    if (aerr != ABI_OK) return abi_fail(rc, line_no, cmd, aerr);
    return finish_step(rc, line_no, ABI_ENTRY_WORKER_GOSSIP, "worker_gossip", status,
                       tag, abi_enum_name(ABI_ENUM_WORKER_GOSSIP_VERDICT, tag), tag);
  }
  return line_err(rc, line_no, "unknown trace directive");
}

/* ---- Top-level replay entry points and output writers ---- */

RampartReplayStatus rampart_replay_stream(WasmModule *m, WasmInstance *inst, FILE *in,
                                          const RampartReplayOpts *opts,
                                          RampartReplayReport *rep,
                                          char *errbuf, size_t errcap) {
  AbiExports exp;
  ReplayCtx rc;
  RampartLineErr lerr = REPLAY_LINE_OK;
  char *toks[REPLAY_TOKENS_MAX];
  char *line = NULL;
  uint64_t line_no = 0u;
  uint64_t limit = opts != NULL ? opts->step_limit : WASM_STEP_LIMIT_DEFAULT;
  AbiErr berr;
  RampartReplayStatus res = REPLAY_OK;

  if (rep == NULL || m == NULL || inst == NULL || in == NULL) {
    set_errf(errbuf, errcap, "invalid replay arguments");
    return REPLAY_ERROR;
  }
  memset(rep, 0, sizeof *rep);
  rep->status = REPLAY_OK;
  if (errbuf != NULL && errcap > 0u) errbuf[0] = '\0';

  berr = abi_bind(m, &exp, errbuf, errcap);
  if (berr != ABI_OK) {
    rep->status = REPLAY_ERROR;
    return REPLAY_ERROR;
  }

  memset(&rc, 0, sizeof rc);
  rampart_config_defaults(&rc.cfg);
  rc.st = calloc(1u, sizeof *rc.st);
  rc.scr = calloc(1u, sizeof *rc.scr);
  if (rc.st == NULL || rc.scr == NULL) {
    free(rc.st);
    free(rc.scr);
    set_errf(errbuf, errcap, "out of memory allocating replay state");
    rep->status = REPLAY_ERROR;
    return REPLAY_ERROR;
  }
  rampart_state_init(rc.st, &rc.cfg);
  abi_call_ctx_init(&rc.call, inst, &exp, limit);
  rc.rep = rep;
  rc.errbuf = errbuf;
  rc.errcap = errcap;
  update_measures(&rc);

  while (res == REPLAY_OK && (line = rampart_read_line(in, &lerr)) != NULL) {
    char *p = line;
    size_t ntok = 0u;
    line_no++;
    while (*p != '\0') {
      while (*p == ' ' || *p == '\t') p++;
      if (*p == '\0' || *p == '#') break;
      if (ntok == REPLAY_TOKENS_MAX) {
        res = line_err(&rc, line_no, "too many tokens on one line");
        break;
      }
      toks[ntok++] = p;
      while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '#') p++;
      if (*p == '#') { *p = '\0'; break; }
      if (*p != '\0') *p++ = '\0';
    }
    if (res == REPLAY_OK && ntok > 0u) res = dispatch_line(&rc, line_no, toks, ntok);
    free(line);
    line = NULL;
  }
  if (res == REPLAY_OK && lerr != REPLAY_LINE_OK) {
    set_errf(errbuf, errcap, "line %llu: %s",
             (unsigned long long)(line_no + 1u), rampart_line_err_str(lerr));
    rep->status = REPLAY_ERROR;
    res = REPLAY_ERROR;
  }
  free(rc.st);
  free(rc.scr);
  return res;
}

RampartReplayStatus rampart_replay_file(WasmModule *m, WasmInstance *inst,
                                        const char *trace_path,
                                        const RampartReplayOpts *opts,
                                        RampartReplayReport *rep,
                                        char *errbuf, size_t errcap) {
  FILE *f;
  RampartReplayStatus st;
  if (trace_path == NULL) {
    set_errf(errbuf, errcap, "null trace path");
    if (rep != NULL) { memset(rep, 0, sizeof *rep); rep->status = REPLAY_ERROR; }
    return REPLAY_ERROR;
  }
  if (strcmp(trace_path, "-") == 0)
    return rampart_replay_stream(m, inst, stdin, opts, rep, errbuf, errcap);
  f = fopen(trace_path, "rb");
  if (f == NULL) {
    set_errf(errbuf, errcap, "cannot read trace file: %s", trace_path);
    if (rep != NULL) { memset(rep, 0, sizeof *rep); rep->status = REPLAY_ERROR; }
    return REPLAY_ERROR;
  }
  st = rampart_replay_stream(m, inst, f, opts, rep, errbuf, errcap);
  fclose(f);
  return st;
}

void rampart_replay_report_free(RampartReplayReport *rep) {
  if (rep == NULL) return;
  free(rep->steps);
  memset(rep, 0, sizeof *rep);
}

int rampart_replay_write_verbose(FILE *out, const RampartReplayReport *rep) {
  size_t i;
  if (out == NULL || rep == NULL) return 0;
  for (i = 0u; i < rep->n_steps; i++) {
    const RampartStep *s = &rep->steps[i];
    if (fprintf(out, "step %llu line=%llu tick=%llu %s status=%llu verdict=%s val=%llu\n",
                (unsigned long long)s->step_idx, (unsigned long long)s->line_no,
                (unsigned long long)s->tick, s->cmd_name, (unsigned long long)s->wasm_status,
                s->verdict_str, (unsigned long long)s->scalar_val) < 0)
      return 0;
  }
  return 1;
}

int rampart_replay_write_summary(FILE *out, const RampartReplayReport *rep) {
  const RampartMeasures *m;
  if (out == NULL || rep == NULL) return 0;
  m = &rep->measures;
  if (rep->status == REPLAY_OK) {
    return fprintf(
      out,
      "ok steps=%llu calls=%llu asserts=%llu overflows=%llu peers=%llu/%llu held=%llu/%llu"
      " temp_bans=%llu/%llu kad=%llu/%llu cmd=%llu/%llu events=%llu banned=%llu\n",
      (unsigned long long)rep->steps_total, (unsigned long long)rep->wasm_calls,
      (unsigned long long)rep->asserts_passed, (unsigned long long)rep->overflows,
      (unsigned long long)m->peer_table.cur, (unsigned long long)m->peer_table.peak,
      (unsigned long long)m->held.cur, (unsigned long long)m->held.peak,
      (unsigned long long)m->temp_bans.cur, (unsigned long long)m->temp_bans.peak,
      (unsigned long long)m->kad_store.cur, (unsigned long long)m->kad_store.peak,
      (unsigned long long)m->cmd_queue.cur, (unsigned long long)m->cmd_queue.peak,
      (unsigned long long)m->event_queue.cur, (unsigned long long)m->banned_total) >= 0;
  }
  if (rep->status == REPLAY_FAIL) {
    return fprintf(out, "fail step=%llu line=%llu reason=%s\n",
                   (unsigned long long)rep->fail_step, (unsigned long long)rep->fail_line,
                   rep->fail_reason) >= 0;
  }
  return 0;
}
