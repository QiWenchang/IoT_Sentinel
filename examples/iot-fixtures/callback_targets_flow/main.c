/* Compile only. These examples must not be run. */
#include <stddef.h>
#include <stdio.h>

struct handler { int (*make_path)(const char *, char *, size_t); };
extern const char *iot_get_request_param(const char *);

static int copy_path(const char *input, char *out, size_t n) {
  snprintf(out, n, "/tmp/%s", input);
  return 0;
}
static int fixed_path(const char *input, char *out, size_t n) {
  (void)input;
  snprintf(out, n, "%s", "/tmp/fixed");
  return 0;
}
static void dispatch_direct(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* EXPECT_DIRECT */
}
static void dispatch_alias(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* EXPECT_ALIAS */
}
static void dispatch_replaced(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* EXPECT_REPLACED */
}
static void dispatch_conditional(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* EXPECT_CONDITIONAL */
}
static void dispatch_callee(struct handler *h, const char *input) {
  char out[128]; h->make_path = copy_path; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* EXPECT_CALLEE */
}
static void dispatch_fixed(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_FIXED */
}
static void dispatch_late(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_LATE */
}
static void dispatch_constant(struct handler *h) {
  char out[128]; h->make_path("known", out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_CONSTANT */
}
static void dispatch_alias_overwritten(struct handler *h, const char *input) {
  char out[128]; h->make_path(input, out, sizeof(out));
  (void)fopen(out, "r"); /* CONTROL_ALIAS_OVERWRITTEN */
}

void direct_case(void) {
  struct handler h = {copy_path};
  dispatch_direct(&h, iot_get_request_param("direct"));
}
void alias_case(void) {
  struct handler h = {copy_path}; struct handler *alias = &h;
  dispatch_alias(alias, iot_get_request_param("alias"));
}
void replaced_case(void) {
  struct handler h = {fixed_path}; h.make_path = copy_path;
  dispatch_replaced(&h, iot_get_request_param("replacement"));
}
void conditional_case(int flag) {
  struct handler h = {fixed_path}; if (flag) h.make_path = copy_path;
  dispatch_conditional(&h, iot_get_request_param("conditional"));
}
void callee_case(void) {
  struct handler h = {fixed_path};
  dispatch_callee(&h, iot_get_request_param("callee"));
}
void fixed_case(void) {
  struct handler h = {fixed_path};
  dispatch_fixed(&h, iot_get_request_param("fixed"));
}
void late_case(void) {
  struct handler h = {fixed_path};
  dispatch_late(&h, iot_get_request_param("late"));
  h.make_path = copy_path;
}
void constant_case(void) {
  struct handler h = {copy_path}; dispatch_constant(&h);
}
void alias_overwritten_case(void) {
  struct handler old = {copy_path}; struct handler current = {fixed_path};
  struct handler *alias = &old; alias = &current;
  dispatch_alias_overwritten(alias, iot_get_request_param("overwritten alias"));
}
