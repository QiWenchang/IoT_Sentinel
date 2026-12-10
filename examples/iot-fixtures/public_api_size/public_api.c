/* Compiled for static analysis only. No sample entry point is executed. */
#include "public_api.h"
#include <stdlib.h>
#include <string.h>

void *copy_packet(const unsigned char *source, size_t length) {
  void *dest = malloc(length + 1);
  if (dest) memcpy(dest, source, length); /* variable length */
  return dest;
}
void *copy_bounded(const unsigned char *source, size_t length) {
  if (length > 32) return NULL;
  void *dest = malloc(length + 1);
  if (dest) memcpy(dest, source, length); /* bounded length */
  return dest;
}
void *copy_fixed(const unsigned char *source, size_t ignored) {
  (void) ignored;
  void *dest = malloc(8);
  if (dest) memcpy(dest, source, 8); /* fixed length */
  return dest;
}
static void private_copy(void *dest, const void *source, size_t length) {
  memcpy(dest, source, length); /* private, uncalled */
}
void undeclared_copy(void *dest, const void *source, size_t length) {
  memcpy(dest, source, length); /* no header declaration */
}
