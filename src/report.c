/* Shared property-report writer for `langc check --json` and S15 T2 reports.
   See report.h. */
#include <stdio.h>
#include <string.h>

#include "report.h"

/* PLAN.md section 6 fixed bucket counts (Q-S0-23 (a)):
   ASSUMED: S1, H1 (2); AT TARGET: C1, C2 (2); EXTERNAL: X1, X2, X3 (3). */
#define RAMPART_LAWS_ASSUMED 2
#define RAMPART_LAWS_AT_TARGET 2
#define RAMPART_LAWS_EXTERNAL 3

static int has_prefix(const char *s, const char *p) {
  return strncmp(s, p, strlen(p)) == 0;
}

/* Infers a Rampart law class ID (O1, D1, D2, D3, P1, A1, A2, E1, E2, E3) from
   a law definition name when it follows the corpus convention, else NULL. */
static const char *infer_law_class(const char *name) {
  if (name == NULL) return NULL;
  if (has_prefix(name, "retain") || has_prefix(name, "p1")) return "P1";
  if (has_prefix(name, "a1") || has_prefix(name, "scoreLaw") || has_prefix(name, "guardFloor")) return "A1";
  if (has_prefix(name, "e1") || has_prefix(name, "eclipse") || has_prefix(name, "shareLaw") || has_prefix(name, "connLaw")) return "E1";
  if (has_prefix(name, "e2") || has_prefix(name, "banLaw") || has_prefix(name, "forgiveLaw") || has_prefix(name, "peerLaw")) return "E2";
  if (has_prefix(name, "e3") || has_prefix(name, "fresh") || has_prefix(name, "stale") || has_prefix(name, "rxLaw")) return "E3";
  if (has_prefix(name, "d1") || has_prefix(name, "ampLaw") || has_prefix(name, "decodeLaw") || has_prefix(name, "encodeLaw") || has_prefix(name, "frameLaw")) return "D1";
  if (has_prefix(name, "d2") || has_prefix(name, "reserve") || has_prefix(name, "poolLaw") || has_prefix(name, "classLaw") || has_prefix(name, "permitLaw")) return "D2";
  if (has_prefix(name, "d3") || has_prefix(name, "boundLaw") || has_prefix(name, "syncLaw") || has_prefix(name, "holdLaw")) return "D3";
  if (has_prefix(name, "a2") || has_prefix(name, "gossipLaw") || has_prefix(name, "prefetchLaw") || has_prefix(name, "wgLaw")) return "A2";
  if (has_prefix(name, "o1") || has_prefix(name, "kadLaw") || has_prefix(name, "cmdLaw") || has_prefix(name, "evLaw") || has_prefix(name, "certLaw") || has_prefix(name, "rbLaw") || has_prefix(name, "tableLaw") || has_prefix(name, "discoveryLaw")) return "O1";
  return NULL;
}

static int write_one_property(JsonOut *out, size_t index, const char *name, const char *verdict) {
  return out_comma(out, index) &&
         out_text(out, "{\"class\":") && out_string(out, infer_law_class(name)) &&
         out_text(out, ",\"name\":") && out_string(out, name) &&
         out_text(out, ",\"resource_bound\":null,\"trace\":null,\"verdict\":") &&
         out_string(out, verdict) && out_text(out, "}");
}

static int write_cited_spans(JsonOut *out, const DeclList *decls, const PinTable *pins) {
  unsigned char cited[PINMAP_ROW_COUNT];
  size_t i;
  size_t emitted = 0;
  int ok = out_text(out, "\"cited_spans\":[");
  if (decls != NULL) {
    pinmap_collect_program(decls, cited);
    for (i = 0; ok && i < PINMAP_ROW_COUNT; i++) {
      const PinMeta *meta;
      PinStatus st;
      if (!cited[i]) continue;
      meta = pinmap_row(i);
      st = pins != NULL ? pins->status[i] : PIN_STATUS_UNCHECKED;
      ok = out_comma(out, emitted++) &&
           out_text(out, "{\"name\":") && out_string(out, meta->name) &&
           out_text(out, ",\"span\":") && out_string(out, meta->span) &&
           out_text(out, ",\"status\":") && out_string(out, pinmap_status_name(st)) &&
           out_text(out, "}");
    }
  }
  return ok && out_text(out, "]");
}

int report_write_properties(JsonOut *out, Machine *machine, const DeclList *decls,
                            const CheckProgress *progress, const PinTable *pins) {
  char counts[160];
  size_t emitted = 0;
  int ok;
  snprintf(counts, sizeof counts,
           ",\"law_counts\":{\"assumed\":%d,\"at_target\":%d,\"discharged\":%d,\"external\":%d}",
           RAMPART_LAWS_ASSUMED, RAMPART_LAWS_AT_TARGET,
           progress != NULL ? progress->laws_discharged : 0, RAMPART_LAWS_EXTERNAL);
  ok = out_text(out, "{") &&
       write_cited_spans(out, decls, pins) &&
       out_text(out, counts) &&
       out_text(out, ",\"properties\":[");
  if (ok && machine != NULL && progress != NULL) {
    Diag keep = *machine->diag;
    const char *def = machine->def;
    Span def_span = machine->def_span;
    uint64_t fuel = machine->fuel;
    uint32_t k;
    for (k = 0; ok && k < machine->def_count; k++) {
      if (machine->defs[k].origin != ORIGIN_PROGRAM || machine->defs[k].name == NULL)
        continue;
      machine->def = machine->defs[k].name;
      machine->fuel = EVAL_FUEL_STEPS;
      if (check_type_is_law(machine, machine->defs[k].type))
        ok = write_one_property(out, emitted++, machine->defs[k].name, "PROVED");
    }
    *machine->diag = keep;
    machine->def = def;
    machine->def_span = def_span;
    machine->fuel = fuel;
  }
  if (ok && decls != NULL) {
    size_t start = (machine != NULL && progress != NULL) ? progress->stop : 0u;
    size_t j;
    for (j = start; ok && j < decls->count; j++) {
      const Decl *d = &decls->items[j];
      if (d->origin == ORIGIN_PROGRAM && d->kind == DECL_DEF && check_syntax_is_law(d->type))
        ok = write_one_property(out, emitted++, d->name, "OPEN");
    }
  }
  if (ok) {
    char ver[48];
    snprintf(ver, sizeof ver, "],\"schema_version\":%d}", RAMPART_SCHEMA_VERSION);
    ok = out_text(out, ver);
  }
  return ok;
}
