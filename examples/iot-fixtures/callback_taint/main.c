/* Static-analysis fixture: compile only; do not execute. */
#include <stddef.h>
#include <stdio.h>

struct handler { int (*make_path)(const char *input, char *output, size_t size); };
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

static void use_copy(struct handler *handler, const char *input) {
  char output[128];
  handler->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

static void use_constant(struct handler *handler, const char *input) {
  char output[128];
  handler->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

void copy_case(void) {
  struct handler handler = {copy_callback};
  use_copy(&handler, iot_request());
}

void constant_case(void) {
  struct handler handler = {constant_callback};
  use_constant(&handler, iot_request());
}
