/* A small RFC 8259 JSON reader (S12, ported from permit-lang 279f3c2
   host/jsonin.h). Fails on duplicate object keys, lone surrogates, and
   invalid UTF-8. */
#ifndef RAMPART_JSONIN_H
#define RAMPART_JSONIN_H

#include <stddef.h>

#include "front/base.h"

#define JSON_DEPTH_MAX 64

typedef enum {
  JSON_NULL,
  JSON_FALSE,
  JSON_TRUE,
  JSON_NUMBER,
  JSON_STRING,
  JSON_ARRAY,
  JSON_OBJECT
} JsonKind;

typedef struct JsonValue JsonValue;
struct JsonValue {
  JsonKind kind;
  const char *text;       /* STRING: decoded UTF-8 bytes; NUMBER: source text; NUL-terminated */
  size_t len;             /* byte count of TEXT without NUL */
  const JsonValue *first; /* ARRAY, OBJECT: first item or member, or NULL */
  size_t count;           /* ARRAY, OBJECT: count of items or members */
  const char *key;        /* OBJECT member: decoded key, NUL-terminated */
  size_t key_len;
  const JsonValue *next;  /* next item or member, or NULL */
};

int json_parse(Arena *arena, const char *text, size_t len, JsonValue *out, Diag *diag);
const JsonValue *json_member(const JsonValue *object, const char *key);
const char *json_get_string(const JsonValue *value);

#endif
