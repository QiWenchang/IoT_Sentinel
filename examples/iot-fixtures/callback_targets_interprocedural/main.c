/* Compile only: a cross-caller correlation counterexample. Do not execute. */
#include <stddef.h>
#include <stdio.h>
struct handler { int (*make_path)(const char *, char *, size_t); };
extern const char *iot_get_request_param(const char *);

static int copy_path(const char *input, char *out, size_t n) {
  snprintf(out, n, "/tmp/%s", input); return 0;
}
static int fixed_path(const char *input, char *out, size_t n) {
  (void)input; snprintf(out, n, "%s", "/tmp/fixed"); return 0;
}
static void dispatch(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_CROSS_CALLER */
}
static void wrapper(const char *input, int choose_copy) {
  struct handler h = {fixed_path};
  if (choose_copy) h.make_path = copy_path;
  dispatch(&h, input);
}
void cross_caller_case(void) {
  wrapper(iot_get_request_param("untrusted"), 0);
  wrapper("constant", 1);
}
