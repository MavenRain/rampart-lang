/* Refusal code catalog and fix hints (S12, Q-S0-24 (a), Q-S6-3 (a), PLAN
   section 7). Ported from permit-lang 279f3c2 src/front/codes.h and extended
   with concrete fix hints and section 7 classification for `check --json`. */
#ifndef LANG_FRONT_CODES_H
#define LANG_FRONT_CODES_H

#include <stddef.h>

/* One refusal code row: code name, documentation section, concise meaning,
   actionable fix hint for `langc check --json`, and whether it is one of
   the ten PLAN.md section 7 refusal codes. */
typedef struct {
  const char *code;
  const char *section;
  const char *meaning;
  const char *hint;
  int is_section7;
} CodeRow;

/* The number of rows: one for each REFUSE_ code emitted in src/. */
size_t code_count(void);
/* Row INDEX in table order, or NULL when INDEX >= code_count(). */
const CodeRow *code_at(size_t index);
/* The row of CODE, or NULL when no row has that code. */
const CodeRow *code_find(const char *code);
/* Maps an internal diagnostic CODE to its PLAN.md section 7 refusal code
   when one applies (Q-S12-2, Q-S12-6), or NULL otherwise. IN_BOUND_GOAL is
   1 when the failing def has a `Path Flag (natLe|wideLe|sgnLe ...) flagYes`
   type; IN_LAW_DEF is 1 when it has a `Path`/`PathP` codomain. */
const char *code_refusal_class(const char *code, int in_bound_goal, int in_law_def);
/* Returns a non-NULL actionable fix hint string for CODE (falling back to
   REFUSAL_CODE and then diagnostic category). */
const char *code_hint(const char *code, const char *refusal_code);

#endif
