/* Compiled for static analysis only; never link or run. */
#include <stddef.h>
#include <stdio.h>

struct handler { int (*make_path)(const char *, char *, size_t); };
extern const char *iot_request(void);

int copy_callback(const char *input, char *output, size_t size) {
  snprintf(output, size, "/tmp/%s", input);
  return 1;
}
int constant_callback(const char *input, char *output, size_t size) {
  (void) input;
  snprintf(output, size, "%s", "/tmp/fixed");
  return 1;
}
static void dispatch(struct handler *h, const char *input) {
  char output[128];
  h->make_path = copy_callback;
  h->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}
void overwritten_then_mutated_case(void) {
  struct handler h = {0};
  h.make_path = copy_callback;
  h.make_path = constant_callback;
  dispatch(&h, iot_request());
}
