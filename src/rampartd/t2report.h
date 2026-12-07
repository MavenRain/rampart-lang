/* T2 JSON report writer and --properties reader for rampartd (S15).
 * Formats one RampartReplayReport into a JsonOut buffer for RFC 8785 (JCS)
 * output with schema_version 1 (Q-S15-1..8 (a)). */
#ifndef RAMPART_T2REPORT_H
#define RAMPART_T2REPORT_H

#include "jsonin.h"
#include "jsonout.h"
#include "replay.h"

/* Appends the T2 report JSON object for REP to OUT.
 * WITH_RECORDS non-zero writes trace.records as an array; 0 writes null.
 * PROPERTIES may be NULL (writes null) or a JSON object from t2_read_properties.
 * Refuses REPLAY_ERROR (returns 0 and writes nothing to OUT).
 * Returns 1 on success, or 0 after recording a diagnostic on OUT->diag. */
int t2_write_report(JsonOut *out, const RampartReplayReport *rep, int with_records,
                    const JsonValue *properties);

/* Reads one langc check --json output line from PATH into ARENA.
 * Checks that the root is a JSON object with integer schema_version matching
 * RAMPART_SCHEMA_VERSION and an object member named "properties".
 * Sets *OUT to that properties member (allocated in ARENA) and returns 1,
 * or sets *OUT to NULL, records a diagnostic on DIAG, and returns 0. */
int t2_read_properties(Arena *arena, const char *path, const JsonValue **out, Diag *diag);

#endif
