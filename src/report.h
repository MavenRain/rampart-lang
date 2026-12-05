/* Shared property-report writer for `langc check --json` (S12) and the S15 T2
   JSON report (Q-S0-17 (a), Q-S0-23 (a), Q-S12-7 (a), DESIGN section 7). */
#ifndef RAMPART_REPORT_H
#define RAMPART_REPORT_H

#include "front/check.h"
#include "jsonout.h"
#include "pinmap.h"

#define RAMPART_SCHEMA_VERSION 1

/* Appends the self-contained T2 property report JSON object to OUT:
   {"schema_version":1,"law_counts":{...},"cited_spans":[...],"properties":[...]}.
   DECLS may be NULL (lex/parse error); MACHINE may be NULL when type-checking
   did not run (e.g., lex/parse or REFUSE_PIN failure). Returns 1, or 0 after
   an OOM diagnostic on OUT. */
int report_write_properties(JsonOut *out, Machine *machine, const DeclList *decls,
                            const CheckProgress *progress, const PinTable *pins);

#endif
