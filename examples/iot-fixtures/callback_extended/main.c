/* Compiled for static analysis only; no program is linked or executed. */
#include <stddef.h>
#include <stdio.h>

struct handler { int (*make_path)(const char *, char *, size_t); };
extern const char *iot_request(void);

static void make_path_helper(const char *input, char *output, size_t size) {
  snprintf(output, size, "/tmp/%s", input);
}

int wrapped_copy(const char *input, char *output, size_t size) {
  make_path_helper(input, output, size);
  return 1;
}

int direct_copy(const char *input, char *output, size_t size) {
  snprintf(output, size, "/tmp/%s", input);
  return 1;
}

int fixed_path(const char *input, char *output, size_t size) {
  (void) input;
  snprintf(output, size, "%s", "/tmp/fixed");
  return 1;
}

static void dispatch_wrapped(struct handler *h, const char *input) {
  char output[128];
  h->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

static void dispatch_direct(struct handler *h, const char *input) {
  char output[128];
  h->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

static void dispatch_fixed(struct handler *h, const char *input) {
  char output[128];
  h->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

static void dispatch_before_assignment(struct handler *h, const char *input) {
  char output[128];
  h->make_path(input, output, sizeof(output));
  (void) fopen(output, "r");
}

void wrapped_case(void) {
  struct handler h = {0};
  h.make_path = wrapped_copy;
  dispatch_wrapped(&h, iot_request());
}

void direct_case(void) {
  struct handler h = {0};
  h.make_path = direct_copy;
  dispatch_direct(&h, iot_request());
}

void fixed_case(void) {
  struct handler h = {0};
  h.make_path = fixed_path;
  dispatch_fixed(&h, iot_request());
}

void later_assignment_case(void) {
  struct handler h = {0};
  dispatch_before_assignment(&h, iot_request());
  h.make_path = direct_copy;
}
