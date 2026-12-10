/* Fixture for static analysis; compile only, do not run. */
#include <stddef.h>
#include <stdio.h>

struct handler { int (*make_path)(const char *, char *, size_t); };
extern const char *iot_get_request_param(const char *name);

static void format_helper(const char *input, char *out, size_t n) {
  snprintf(out, n, "/tmp/%s", input);
}
static int callback_direct(const char *input, char *out, size_t n) {
  snprintf(out, n, "/tmp/%s", input);
  return 0;
}
static int callback_helper(const char *input, char *out, size_t n) {
  format_helper(input, out, n);
  return 0;
}
static int callback_fixed(const char *input, char *out, size_t n) {
  (void) input;
  snprintf(out, n, "%s", "/tmp/fixed");
  return 0;
}
static void use_direct(struct handler *h, const char *input) {
  char out[128];
  h->make_path(input, out, sizeof(out));
  (void) fopen(out, "r"); /* direct candidate */
}
static void use_helper(struct handler *h, const char *input) {
  char out[128];
  h->make_path(input, out, sizeof(out));
  (void) fopen(out, "r"); /* helper candidate */
}
static void use_fixed(struct handler *h, const char *input) {
  char out[128];
  h->make_path(input, out, sizeof(out));
  (void) fopen(out, "r"); /* fixed control */
}
static void use_late(struct handler *h, const char *input) {
  char out[128];
  h->make_path(input, out, sizeof(out));
  (void) fopen(out, "r"); /* later assignment control */
}
void run_direct(void) {
  struct handler h = {callback_direct};
  use_direct(&h, iot_get_request_param("direct"));
}
void run_helper(void) {
  struct handler h = {0};
  h.make_path = callback_helper;
  use_helper(&h, iot_get_request_param("helper"));
}
void run_fixed(void) {
  struct handler h = {callback_fixed};
  use_fixed(&h, iot_get_request_param("fixed"));
}
void run_late(void) {
  struct handler h = {0};
  use_late(&h, iot_get_request_param("late"));
  h.make_path = callback_direct;
}
