/* Compile for static analysis only. Do not execute. */
#include "api.h"
#include <sys/socket.h>

void alias_write(char *buffer) { char *alias = buffer; *alias = 'x'; }
void alias_overwritten(char *buffer) { char other[4]; char *alias = buffer; alias = other; *alias = 'x'; }
void compound_update(char *buffer) { buffer[0] += 1; }

struct callbacks { int (*on_event)(const char *); };
static int connected_callback(const char *v) { return v[0]; }
static int constant_callback(const char *v) { return v[0]; }
static int original_callback(const char *v) { return v[0]; }
static int replacement_callback(const char *v) { return v[0]; }
static int alias_callback(const char *v) { return v[0]; }
static int shared_input_callback(const char *v) { return v[0]; }
static int shared_constant_callback(const char *v) { return v[0]; }
static int conditional_original(const char *v) { return v[0]; }
static int conditional_replacement(const char *v) { return v[0]; }
static int after_original(const char *v) { return v[0]; }
static int after_late(const char *v) { return v[0]; }
static int alias_old(const char *v) { return v[0]; }
static int alias_current(const char *v) { return v[0]; }
static int callee_initial(const char *v) { return v[0]; }
static int callee_replacement(const char *v) { return v[0]; }

static void dispatch_input(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_constant(struct callbacks *h) { h->on_event("fixed"); }
static void dispatch_overwritten(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_alias(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_shared(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_conditional(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_after(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_alias_reassigned(struct callbacks *h, const char *value) { h->on_event(value); }
static void dispatch_callee_mutation(struct callbacks *h, const char *value) {
    h->on_event = callee_replacement;
    h->on_event(value);
}

void source_case(int fd) {
    char buf[64];
    struct callbacks h = {connected_callback};
    recv(fd, buf, sizeof(buf), 0);
    dispatch_input(&h, buf);
}
void constant_case(void) {
    struct callbacks h = {constant_callback};
    dispatch_constant(&h);
}
void overwritten_case(int fd) {
    char buf[64];
    struct callbacks h = {original_callback};
    h.on_event = replacement_callback;
    recv(fd, buf, sizeof(buf), 0);
    dispatch_overwritten(&h, buf);
}
void alias_case(int fd) {
    char buf[64];
    struct callbacks h = {alias_callback};
    struct callbacks *alias = &h;
    recv(fd, buf, sizeof(buf), 0);
    dispatch_alias(alias, buf);
}
void shared_case(int fd) {
    char buf[64];
    struct callbacks input_hooks = {shared_input_callback};
    struct callbacks fixed_hooks = {shared_constant_callback};
    recv(fd, buf, sizeof(buf), 0);
    dispatch_shared(&input_hooks, buf);
    dispatch_shared(&fixed_hooks, "fixed");
}
void conditional_case(int fd, int condition) {
    char buf[64];
    struct callbacks h = {conditional_original};
    if (condition) h.on_event = conditional_replacement;
    recv(fd, buf, sizeof(buf), 0);
    dispatch_conditional(&h, buf);
}
void after_case(int fd) {
    char buf[64];
    struct callbacks h = {after_original};
    recv(fd, buf, sizeof(buf), 0);
    dispatch_after(&h, buf);
    h.on_event = after_late;
}
void alias_reassigned_case(int fd) {
    char buf[64];
    struct callbacks old = {alias_old};
    struct callbacks current = {alias_current};
    struct callbacks *alias = &old;
    alias = &current;
    recv(fd, buf, sizeof(buf), 0);
    dispatch_alias_reassigned(alias, buf);
}
void callee_mutation_case(int fd) {
    char buf[64];
    struct callbacks h = {callee_initial};
    recv(fd, buf, sizeof(buf), 0);
    dispatch_callee_mutation(&h, buf);
}
