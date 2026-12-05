/* RFC 8785 (JCS) canonical JSON writer (S12, ported from permit-lang 279f3c2
   host/jcs.c). */
#include "jcs.h"

#include <string.h>

static JcsResult put(JcsBuf *b, const void *bytes, size_t n) {
  if (n > b->cap - b->len) return JCS_FULL;
  memcpy(b->bytes + b->len, bytes, n);
  b->len += n;
  return JCS_OK;
}

static JcsResult put_text(JcsBuf *b, const char *text) {
  return put(b, text, strlen(text));
}

static size_t decode(const unsigned char *s, size_t n, unsigned long *cp) {
  size_t width = s[0] < 0x80 ? 1 : s[0] < 0xE0 ? 2 : s[0] < 0xF0 ? 3 : 4;
  unsigned long v = width == 1 ? s[0] : s[0] & (0x7Fu >> width);
  width = width > n ? n : width;
  for (size_t i = 1; i < width; i++) v = (v << 6) | (s[i] & 0x3Fu);
  *cp = v;
  return width;
}

typedef struct {
  const unsigned char *s;
  size_t len;
  size_t pos;
  unsigned long low;
} Units;

static long next_unit(Units *u) {
  unsigned long cp, low = u->low;
  u->low = 0;
  if (low != 0) return (long)low;
  if (u->pos >= u->len) return -1;
  u->pos += decode(u->s + u->pos, u->len - u->pos, &cp);
  if (cp < 0x10000) return (long)cp;
  u->low = 0xDC00 + ((cp - 0x10000) & 0x3FF);
  return (long)(0xD800 + ((cp - 0x10000) >> 10));
}

static int key_cmp(const JsonValue *a, const JsonValue *b) {
  Units x = {(const unsigned char *)a->key, a->key_len, 0, 0};
  Units y = {(const unsigned char *)b->key, b->key_len, 0, 0};
  long p, q;
  do {
    p = next_unit(&x);
    q = next_unit(&y);
  } while (p == q && p >= 0);
  return (p > q) - (p < q);
}

static const JsonValue *next_member(const JsonValue *object, const JsonValue *after) {
  const JsonValue *best = NULL;
  for (const JsonValue *m = object->first; m != NULL; m = m->next)
    if ((after == NULL || key_cmp(m, after) > 0) && (best == NULL || key_cmp(m, best) < 0)) best = m;
  return best;
}

static JcsResult write_string(const char *text, size_t n, JcsBuf *b) {
  static const char hex[] = "0123456789abcdef";
  JcsResult res = put(b, "\"", 1);
  for (size_t i = 0; i < n && res == JCS_OK; i++) {
    unsigned char c = (unsigned char)text[i];
    const char *short_form = c == '"' ? "\\\"" : c == '\\' ? "\\\\" : c == '\b' ? "\\b" : c == '\t' ? "\\t"
                           : c == '\n' ? "\\n" : c == '\f' ? "\\f" : c == '\r' ? "\\r" : NULL;
    char u[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
    res = short_form != NULL ? put_text(b, short_form) : c < 0x20 ? put(b, u, 6) : put(b, &c, 1);
  }
  return res == JCS_OK ? put(b, "\"", 1) : res;
}

static JcsResult write_number(const JsonValue *v, JcsBuf *b) {
  size_t sign = v->text[0] == '-';
  const char *digits = v->text + sign;
  size_t n = v->len - sign;
  size_t max = strlen(JCS_NUMBER_MAX);
  if (strcspn(digits, ".eE") != n || n > max || (n == max && memcmp(digits, JCS_NUMBER_MAX, n) > 0))
    return JCS_MALFORMED;
  if (n == 1 && digits[0] == '0') return put(b, "0", 1);
  return put(b, v->text, v->len);
}

static JcsResult write_members(const JsonValue *object, JcsBuf *b) {
  JcsResult res = put(b, "{", 1);
  const JsonValue *m = next_member(object, NULL);
  for (size_t i = 0; m != NULL && res == JCS_OK; i++, m = next_member(object, m)) {
    res = i > 0 ? put(b, ",", 1) : JCS_OK;
    res = res == JCS_OK ? write_string(m->key, m->key_len, b) : res;
    res = res == JCS_OK ? put(b, ":", 1) : res;
    res = res == JCS_OK ? jcs_write(m, b) : res;
  }
  return res == JCS_OK ? put(b, "}", 1) : res;
}

static JcsResult write_items(const JsonValue *array, JcsBuf *b) {
  JcsResult res = put(b, "[", 1);
  const JsonValue *item = array->first;
  for (size_t i = 0; item != NULL && res == JCS_OK; i++, item = item->next) {
    res = i > 0 ? put(b, ",", 1) : JCS_OK;
    res = res == JCS_OK ? jcs_write(item, b) : res;
  }
  return res == JCS_OK ? put(b, "]", 1) : res;
}

JcsResult jcs_write(const JsonValue *value, JcsBuf *out) {
  switch (value->kind) {
    case JSON_NULL:
      return put_text(out, "null");
    case JSON_FALSE:
      return put_text(out, "false");
    case JSON_TRUE:
      return put_text(out, "true");
    case JSON_NUMBER:
      return write_number(value, out);
    case JSON_STRING:
      return write_string(value->text, value->len, out);
    case JSON_ARRAY:
      return write_items(value, out);
    case JSON_OBJECT:
      return write_members(value, out);
  }
  return JCS_MALFORMED;
}
