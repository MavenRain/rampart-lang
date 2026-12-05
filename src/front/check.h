/* The type checker, the refusals R1-R4 and the eval command. SHARED by the
   tcc kits. */
#ifndef LANG_FRONT_CHECK_H
#define LANG_FRONT_CHECK_H

#include "front/core.h"

#define ENTRY_PARAMS_MAX 64u /* S13 (Q-S13-2 (a)): host-form Rampart entries up to 64 params */

/* An entry: a program definition of type Nat, Flag, or a function of Nat and
   Flag arguments to a Nat or Flag result. */
typedef struct {
  uint32_t param_count;
  int param_flag[ENTRY_PARAMS_MAX];
  int result_flag;
  int result_option;
} Entry;

/* The check mode (orbit-lang S3). In guest mode a program declaration
   cannot use a kit item (REFUSE_KIT). Kit mode is the trusted test scope of
   the kit gate (`langc --kit`). */
typedef enum {
  CHECK_GUEST,
  CHECK_KIT
} CheckMode;

/* Checks the domain declarations, then the program, into M, in mode MODE.
   Returns 1, or 0 after a diagnostic. */
/* The progress counts and refusal context of `langc check --json` (S12). */
typedef struct {
  int parsed;
  int typed;
  int laws_discharged;
  int laws_total;
  int fail_in_bound; /* failing def has Path Flag (natLe|wideLe|sgnLe ...) flagYes type */
  int fail_in_law;   /* failing def has Path/PathP codomain */
  size_t stop;       /* decl index where check stopped (decls->count on ok) */
} CheckProgress;

int check_program(Arena *arena, const DeclList *decls, Machine *m, Diag *diag, CheckMode mode);
/* check_program, then the progress counts of `langc check --json` (S12):
   parsed and typed count the program decls (a block counts each sort),
   laws_discharged the typed program defs whose type ends in a Path, and
   laws_total adds untyped program defs from the failing decl onward whose
   syntactic codomain head is Path or PathP. */
int check_program_progress(Arena *arena, const DeclList *decls, Machine *m, Diag *diag, CheckMode mode, CheckProgress *progress);
/* 1 when the checked type T evaluates to a Path/PathP codomain. */
int check_type_is_law(Machine *m, const Value *t);
/* 1 when the syntactic type T has a Path or PathP codomain head. */
int check_syntax_is_law(const Term *t);
/* Returns 1 when TYPE is the type of an entry. */
int entry_of(Machine *m, const Value *type, Entry *out);
/* Evaluates the definition NAME on ARGS and prints the result. Returns 0, 1
   after a diagnostic, or 2 after an EVAL_ARGS diagnostic. */
int eval_command(Machine *m, const char *name, char *const *args, int arg_count, FILE *out, FILE *err);

#endif
