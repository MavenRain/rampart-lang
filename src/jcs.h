/* RFC 8785 (JCS) canonical JSON writer (S12, ported from permit-lang 279f3c2
   host/jcs.h). */
#ifndef RAMPART_JCS_H
#define RAMPART_JCS_H

#include <stddef.h>

#include "jsonin.h"

#define JCS_NUMBER_MAX "9007199254740991"

typedef enum {
  JCS_OK,
  JCS_MALFORMED, /* a fraction, an exponent or a magnitude over 2^53 - 1 */
  JCS_FULL       /* the bytes do not fit in the buffer */
} JcsResult;

typedef struct {
  unsigned char *bytes;
  size_t cap;
  size_t len;
} JcsBuf;

/* Writes the RFC 8785 form of VALUE at the end of OUT. */
JcsResult jcs_write(const JsonValue *value, JcsBuf *out);

#endif
