/* The LIA proof emitter (S11b U3): Q-S11-8 (a), design W/s11b/u1-design.md
   sec 5.3 and W/s11b/u3-design.md. `langc lia FILE NAME` finds
   `def NAME : Type 0 := T` in FILE (domain/domain.lang is loaded first) with
   the front lexer and parser (no check), and prints one guest def
   `def NAMEProof : NAME := <term>` over the base rules R1..R10, the Flag and
   family elim, the cubical primitives and the helper lemmas in
   domain/domain.lang. The gate checks the emitted proof again
   with `langc --kit check`. */
#ifndef RAMPART_LIA_H
#define RAMPART_LIA_H

typedef enum {
  LIA_PROVED = 0,  /* the proof is on stdout */
  LIA_OUTSIDE = 1, /* not in the fragment: stderr names the first goal that has no proof */
  LIA_USAGE = 2    /* usage, IO or parse error, or no `def NAME : Type 0` in FILE */
} LiaStatus;

/* `langc lia FILE NAME`: ARGV[0] is "lia". Returns a LiaStatus. */
int lia_main(int argc, char **argv);
#endif
