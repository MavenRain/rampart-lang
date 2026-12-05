/* The JSON text writer of `langc check --json` and S15 T2 reports (S12,
   ported from permit-lang 279f3c2 src/jsonout.h). out_line parses the text
   with json_parse and emits its RFC 8785 (JCS) canonical form. */
#ifndef RAMPART_JSONOUT_H
#define RAMPART_JSONOUT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "front/base.h"

typedef struct {
  Arena *arena;
  Diag *diag;
  const char *def;
  char *data; /* NUL-terminated; NULL before the first put */
  size_t len;
  size_t cap;
} JsonOut;

int out_put(JsonOut *out, const char *text, size_t n);
int out_text(JsonOut *out, const char *text);
/* Adds the N bytes at TEXT inside a JSON string: '"', '\\' and each byte
   below 0x20 as a \u escape, each byte that does not start a UTF-8 scalar
   as U+FFFD (\ufffd), each other byte as it is. */
int out_bytes(JsonOut *out, const char *text, size_t n);
/* Adds TEXT as a JSON string, or null when TEXT is NULL. */
int out_string(JsonOut *out, const char *text);
/* Adds the 64-bit word W as a JSON string of decimal digits (JCS cap 2^53 - 1). */
int out_word(JsonOut *out, uint64_t w);
/* Adds ",", except before item 0. */
int out_comma(JsonOut *out, size_t i);
/* Reads the text of OUT with json_parse, then writes its RFC 8785 (JCS)
   form and '\n' to FILE. */
int out_line(JsonOut *out, FILE *file);
/* Writes the LEN bytes of TEXT to FILE as a JSON string (ready for S16 MCP). */
void json_string_n(const char *text, size_t len, FILE *file);

#endif
