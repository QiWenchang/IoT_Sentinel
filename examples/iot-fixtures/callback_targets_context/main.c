/* Compile only: tests cross-call context mixing; do not run. */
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
static void shared_dispatch(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_CROSS_CONTEXT */
}
void cross_context_case(void) {
  struct handler fixed = {fixed_path};
  struct handler copying = {copy_path};
  struct handler *alias = &copying;
  shared_dispatch(&fixed, iot_get_request_param("untrusted"));
  shared_dispatch(alias, "constant");
}
