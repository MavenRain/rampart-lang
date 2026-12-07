/* T2 JSON report writer and --properties reader for rampartd (S15).
 * See t2report.h. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "abi.h"
#include "jcs.h"
#include "schema.h"
#include "t2report.h"

enum {
  T2_PROPS_BYTES_MAX = 1 << 24 /* 16 MiB cap for one --properties file */
};

static int fail_diag(Diag *diag, const char *code, const char *def, const char *msg) {
  if (diag != NULL) return diag_fail(diag, code, def, "%s", msg);
  return 0;
}

static size_t bounded_len(const char *s, size_t cap) {
  size_t n = 0u;
  while (n < cap && s[n] != '\0') n++;
  return n;
}

static int out_u64_num(JsonOut *out, uint64_t v) {
  char buf[32];
  snprintf(buf, sizeof buf, "%llu", (unsigned long long)v);
  return out_text(out, buf);
}

static int out_i64_word(JsonOut *out, int64_t v) {
  char buf[32];
  snprintf(buf, sizeof buf, "\"%lld\"", (long long)v);
  return out_text(out, buf);
}

static int serialize_jcs(Arena *arena, Diag *diag, const char *def, const JsonValue *value,
                         JcsBuf *out_buf) {
  JcsBuf buf = {NULL, 0u, 0u};
  JcsResult res = JCS_FULL;
  size_t cap;
  for (cap = 4096u; res == JCS_FULL; cap *= 2u) {
    buf.bytes = arena_alloc(arena, cap);
    if (buf.bytes == NULL) return diag_fail(diag, "OOM", def, "out of memory");
    buf.cap = cap;
    buf.len = 0u;
    res = jcs_write(value, &buf);
    if (res == JCS_FULL && cap > SIZE_MAX / 2u)
      return diag_fail(diag, "OOM", def, "out of memory");
  }
  if (res != JCS_OK) return diag_fail(diag, "INTERNAL", def, "properties has no JCS form");
  *out_buf = buf;
  return 1;
}

static int write_peak(JsonOut *out, size_t idx, const char *name, const RampartPeak *p,
                      uint64_t cap) {
  return out_comma(out, idx) &&
         out_string(out, name) &&
         out_text(out, ":{\"cap\":") && out_u64_num(out, cap) &&
         out_text(out, ",\"cur\":") && out_u64_num(out, p->cur) &&
         out_text(out, ",\"peak\":") && out_u64_num(out, p->peak) &&
         out_text(out, "}");
}

static int write_resource_bound(JsonOut *out, const RampartMeasures *m) {
  size_t idx = 0u;
  return out_text(out, "\"resource_bound\":{") &&
         write_peak(out, idx++, "attempts", &m->attempts, ABI_CAP_ATTEMPTS) &&
         write_peak(out, idx++, "cert_tallies", &m->cert_tallies, ABI_CAP_CERT_TALLIES) &&
         write_peak(out, idx++, "cmd_queue", &m->cmd_queue, ABI_CAP_CMD_QUEUE) &&
         write_peak(out, idx++, "discovery", &m->discovery, ABI_CAP_DISCOVERY) &&
         write_peak(out, idx++, "epoch_votes", &m->epoch_votes, ABI_CAP_EPOCH_VOTES) &&
         write_peak(out, idx++, "event_queue", &m->event_queue, ABI_CAP_EVENT_QUEUE) &&
         write_peak(out, idx++, "held", &m->held, ABI_CAP_HELD) &&
         write_peak(out, idx++, "ip_counts", &m->ip_counts, ABI_CAP_IP_COUNTS) &&
         write_peak(out, idx++, "kad_store", &m->kad_store, ABI_CAP_KAD_STORE) &&
         write_peak(out, idx++, "occ_addrs", &m->occ_addrs, ABI_CAP_KEY_COUNTS) &&
         write_peak(out, idx++, "occ_peers", &m->occ_peers, ABI_CAP_KEY_COUNTS) &&
         write_peak(out, idx++, "occ_prefixes", &m->occ_prefixes, ABI_CAP_KEY_COUNTS) &&
         write_peak(out, idx++, "peer_table", &m->peer_table, ABI_CAP_PEER_TABLE) &&
         write_peak(out, idx++, "prefetch_pool", &m->prefetch_pool, ABI_CAP_PREFETCH_POOL) &&
         write_peak(out, idx++, "rejected_batches", &m->rejected_batches, ABI_CAP_REJECTED_BATCHES) &&
         write_peak(out, idx++, "reserves", &m->reserves, ABI_CAP_RESERVES) &&
         write_peak(out, idx++, "roles", &m->roles, ABI_CAP_ROLES) &&
         write_peak(out, idx++, "rx_pending", &m->rx_pending, ABI_CAP_PEER_IDS) &&
         write_peak(out, idx++, "temp_bans", &m->temp_bans, ABI_CAP_TEMP_BANS) &&
         out_text(out, "}");
}

static int write_measures(JsonOut *out, const RampartMeasures *m) {
  return out_text(out, "\"measures\":{\"amp_ok\":") && out_word(out, m->amp_ok) &&
         out_text(out, ",\"ban_evasion_blocks\":") && out_u64_num(out, m->ban_evasion_blocks) &&
         out_text(out, ",\"banned_total\":") && out_word(out, m->banned_total) &&
         out_text(out, ",\"committee_permits_granted\":") &&
         out_u64_num(out, m->committee_permits_granted) &&
         out_text(out, ",\"disconnected\":") && out_word(out, m->disconnected) &&
         out_text(out, ",\"public_permits_denied\":") &&
         out_u64_num(out, m->public_permits_denied) &&
         out_text(out, ",\"score_min_seen\":") && out_i64_word(out, m->score_min_seen) &&
         out_text(out, "}");
}

static int write_failure(JsonOut *out, const RampartReplayReport *rep) {
  size_t rlen;
  if (rep->status != REPLAY_FAIL) return out_text(out, "null");
  rlen = bounded_len(rep->fail_reason, sizeof rep->fail_reason);
  return out_text(out, "{\"line\":") && out_u64_num(out, rep->fail_line) &&
         out_text(out, ",\"reason\":\"") && out_bytes(out, rep->fail_reason, rlen) &&
         out_text(out, "\",\"step\":") && out_u64_num(out, rep->fail_step) &&
         out_text(out, "}");
}

static int write_records(JsonOut *out, const RampartReplayReport *rep, int with_records) {
  size_t i;
  if (!with_records) return out_text(out, "null");
  if (!out_text(out, "[")) return 0;
  for (i = 0u; i < rep->n_steps; i++) {
    const RampartStep *s = &rep->steps[i];
    if (!out_comma(out, i) ||
        !out_text(out, "{\"entry\":") || !out_string(out, s->cmd_name) ||
        !out_text(out, ",\"line\":") || !out_u64_num(out, s->line_no) ||
        !out_text(out, ",\"status\":") || !out_word(out, s->wasm_status) ||
        !out_text(out, ",\"step\":") || !out_u64_num(out, s->step_idx) ||
        !out_text(out, ",\"tick\":") || !out_word(out, s->tick) ||
        !out_text(out, ",\"val\":") || !out_word(out, s->scalar_val) ||
        !out_text(out, ",\"verdict\":") || !out_string(out, s->verdict_str) ||
        !out_text(out, "}"))
      return 0;
  }
  return out_text(out, "]");
}

static int write_trace(JsonOut *out, const RampartReplayReport *rep, int with_records) {
  const char *st = rep->status == REPLAY_OK ? "OK" : "FAIL";
  return out_text(out, "\"trace\":{\"asserts_failed\":") &&
         out_u64_num(out, rep->asserts_failed) &&
         out_text(out, ",\"asserts_passed\":") && out_u64_num(out, rep->asserts_passed) &&
         out_text(out, ",\"calls\":") && out_u64_num(out, rep->wasm_calls) &&
         out_text(out, ",\"failure\":") && write_failure(out, rep) &&
         out_text(out, ",\"overflows\":") && out_u64_num(out, rep->overflows) &&
         out_text(out, ",\"records\":") && write_records(out, rep, with_records) &&
         out_text(out, ",\"status\":") && out_string(out, st) &&
         out_text(out, ",\"steps\":") && out_u64_num(out, rep->steps_total) &&
         out_text(out, "}");
}

int t2_write_report(JsonOut *out, const RampartReplayReport *rep, int with_records,
                    const JsonValue *properties) {
  JcsBuf props_buf = {NULL, 0u, 0u};
  char ver[48];
  if (out == NULL || out->arena == NULL || out->diag == NULL || rep == NULL)
    return fail_diag(out != NULL ? out->diag : NULL, "INTERNAL",
                     out != NULL ? out->def : NULL, "invalid T2 report arguments");
  if (rep->status != REPLAY_OK && rep->status != REPLAY_FAIL)
    return diag_fail(out->diag, "INTERNAL", out->def,
                     "cannot write a T2 report for an error status");
  if (with_records && rep->n_steps > 0u && rep->steps == NULL)
    return diag_fail(out->diag, "INTERNAL", out->def, "missing step records");
  if (properties != NULL) {
    if (properties->kind != JSON_OBJECT)
      return diag_fail(out->diag, "INTERNAL", out->def, "properties must be a JSON object");
    if (!serialize_jcs(out->arena, out->diag, out->def, properties, &props_buf)) return 0;
  }
  snprintf(ver, sizeof ver, ",\"schema_version\":%d,", RAMPART_SCHEMA_VERSION);
  return out_text(out, "{\"findings\":[],") &&
         write_measures(out, &rep->measures) &&
         out_text(out, ",\"properties\":") &&
         (properties == NULL ? out_text(out, "null")
                             : out_put(out, (const char *)props_buf.bytes, props_buf.len)) &&
         out_text(out, ",") &&
         write_resource_bound(out, &rep->measures) &&
         out_text(out, ver) &&
         write_trace(out, rep, with_records) &&
         out_text(out, "}");
}

static char *read_props_file(const char *path, size_t *len_out, Diag *diag) {
  FILE *f = fopen(path, "rb");
  char *buf = NULL;
  size_t len = 0u, cap = 0u;
  if (f == NULL) {
    diag_fail(diag, "IO", NULL, "cannot read properties file: %s", path);
    return NULL;
  }
  for (;;) {
    size_t got;
    if (len == cap) {
      size_t nc;
      char *nb;
      if (cap > (size_t)T2_PROPS_BYTES_MAX) {
        free(buf);
        fclose(f);
        diag_fail(diag, "IO", NULL, "properties file is too large: %s", path);
        return NULL;
      }
      nc = cap == 0u ? 4096u : cap * 2u;
      if (nc > (size_t)T2_PROPS_BYTES_MAX + 1u) nc = (size_t)T2_PROPS_BYTES_MAX + 1u;
      nb = realloc(buf, nc);
      if (nb == NULL) {
        free(buf);
        fclose(f);
        diag_fail(diag, "OOM", NULL, "out of memory reading properties file");
        return NULL;
      }
      buf = nb;
      cap = nc;
    }
    got = fread(buf + len, 1u, cap - len, f);
    len += got;
    if (len > (size_t)T2_PROPS_BYTES_MAX) {
      free(buf);
      fclose(f);
      diag_fail(diag, "IO", NULL, "properties file is too large: %s", path);
      return NULL;
    }
    if (got == 0u) break;
  }
  if (ferror(f)) {
    free(buf);
    fclose(f);
    diag_fail(diag, "IO", NULL, "cannot read properties file: %s", path);
    return NULL;
  }
  fclose(f);
  *len_out = len;
  return buf;
}

int t2_read_properties(Arena *arena, const char *path, const JsonValue **out, Diag *diag) {
  char *raw;
  size_t len = 0u;
  JsonValue root;
  const JsonValue *sv;
  const JsonValue *props;
  char want_ver[32];
  size_t want_len;
  int ok;
  if (out != NULL) *out = NULL;
  if (arena == NULL || path == NULL || out == NULL || diag == NULL)
    return fail_diag(diag, "INTERNAL", NULL, "invalid properties arguments");
  raw = read_props_file(path, &len, diag);
  if (raw == NULL) return 0;
  ok = json_parse(arena, raw, len, &root, diag);
  free(raw);
  if (!ok) return 0;
  if (root.kind != JSON_OBJECT)
    return diag_fail(diag, "USAGE", NULL, "properties file must contain a JSON object");
  snprintf(want_ver, sizeof want_ver, "%d", RAMPART_SCHEMA_VERSION);
  want_len = strlen(want_ver);
  sv = json_member(&root, "schema_version");
  if (sv == NULL || sv->kind != JSON_NUMBER ||
      sv->len != want_len || memcmp(sv->text, want_ver, want_len) != 0)
    return diag_fail(diag, "USAGE", NULL, "properties file must have schema_version %d",
                     RAMPART_SCHEMA_VERSION);
  props = json_member(&root, "properties");
  if (props == NULL || props->kind != JSON_OBJECT)
    return diag_fail(diag, "USAGE", NULL, "properties file must have an object properties member");
  *out = props;
  return 1;
}
