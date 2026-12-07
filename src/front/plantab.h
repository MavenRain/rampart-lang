/* Base-span and law catalog tables for `langc base` and `langc law ID`
   (S16 U2a, Q-S16-4 (a)): the 54 base-span rows of docs/PLAN.md section 13
   and the 17 laws across the 4 buckets of docs/PLAN.md section 6 and
   design/DESIGN.md section 4. */
#ifndef LANG_FRONT_PLANTAB_H
#define LANG_FRONT_PLANTAB_H

#include <stddef.h>

/* One base-span row of docs/PLAN.md section 13: name, kind, cited Rust span
   (path:start-end), example ids and note. */
typedef struct {
  const char *name;
  const char *kind;
  const char *span;
  const char *examples;
  const char *note;
} BaseRow;

/* One law row of docs/PLAN.md section 6 and design/DESIGN.md section 4: id,
   bucket (DISCHARGED, ASSUMED, AT TARGET or EXTERNAL), law class and
   statement. */
typedef struct {
  const char *id;
  const char *bucket;
  const char *law_class;
  const char *statement;
} LawRow;

/* The number of base-span rows (54). */
size_t base_count(void);
/* Base-span row INDEX in table order, or NULL when INDEX >= base_count(). */
const BaseRow *base_at(size_t index);
/* Base-span row with exact NAME, or NULL when no row has that name. */
const BaseRow *base_find(const char *name);
/* The number of laws (17 across all 4 buckets). */
size_t law_count(void);
/* Law row INDEX in table order, or NULL when INDEX >= law_count(). */
const LawRow *law_at(size_t index);
/* Law row with exact ID, or NULL when no row has that id. */
const LawRow *law_find(const char *id);

#endif
