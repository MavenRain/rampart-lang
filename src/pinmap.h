/* Rampart base-symbol to pins/spans.tsv mapping and --pins verification
   (S12, Q-S12-4 (a), Q-S12-7 (a), DESIGN section 7 & 8). */
#ifndef RAMPART_PINMAP_H
#define RAMPART_PINMAP_H

#include <stddef.h>

#include "front/ast.h"
#include "front/base.h"

#define PINMAP_ROW_COUNT 54u

typedef enum {
  PIN_STATUS_UNCHECKED,
  PIN_STATUS_SAME,
  PIN_STATUS_CHANGED,
  PIN_STATUS_ABSENT
} PinStatus;

typedef struct {
  const char *name;
  const char *span;
} PinMeta;

typedef struct {
  int active; /* 1 when loaded via --pins FILE */
  PinStatus status[PINMAP_ROW_COUNT];
} PinTable;

/* Initializes TABLE with all 54 rows UNCHECKED and active = 0. */
void pinmap_table_init(PinTable *table);
/* Loads a pins/spans.tsv file (5-column standard or 6-column with trailing
   SAME/CHANGED status). Sets active = 1; rows missing from FILE get
   PIN_STATUS_ABSENT. Returns 1 on success, 0 after an IO/USAGE diag. */
int pinmap_load_file(const char *path, PinTable *table, Diag *diag);
/* Metadata for pin row INDEX (0..PINMAP_ROW_COUNT-1), or NULL. */
const PinMeta *pinmap_row(size_t index);
/* Printable status string: "SAME", "CHANGED", "ABSENT", or "UNCHECKED". */
const char *pinmap_status_name(PinStatus status);
/* Marks cited[r] = 1 for every pin row r referenced by an ORIGIN_PROGRAM
   declaration in DECLS. */
void pinmap_collect_program(const DeclList *decls, unsigned char cited[PINMAP_ROW_COUNT]);
/* When TABLE->active is 1, verifies that every pin row referenced by an
   ORIGIN_PROGRAM declaration in DECLS is PIN_STATUS_SAME. On the first
   CHANGED or ABSENT row, records REFUSE_PIN on DIAG, sets *STOP_DECL to the
   decl index, and returns 0. Returns 1 when clean or TABLE->active == 0. */
int pinmap_verify_program(const DeclList *decls, const PinTable *table, Diag *diag);

#endif
