/* Static-analysis fixture; compile only, never execute. */
#include "api.h"
extern void unknown_helper(char *);

int read_input(const char *input) { return input[0]; }
void write_output(char *output) { *output = 'x'; }
void update_inout(char *buffer) { buffer[0] = buffer[1]; }
void forward_unknown(char *buffer) { unknown_helper(buffer); }
void unused_buffer(char *buffer) { (void) buffer; }

struct callbacks { int (*on_event)(const char *); };
static int connected_callback(const char *value) { return value[0]; }
static int unrelated_callback(const char *value) { return value[0]; }
static void dispatch(struct callbacks *hooks, const char *message) {
    hooks->on_event(message);
}
static void observe(struct callbacks *hooks) { (void) hooks; }
void connected_case(const char *message) {
    struct callbacks hooks = {connected_callback};
    dispatch(&hooks, message);
}
void unrelated_case(void) {
    struct callbacks hooks = {unrelated_callback};
    observe(&hooks);
}
