/* Compile-only sample; never execute the callbacks. */
#include <stdio.h>
#include <stdlib.h>

struct handlers { void (*on_request)(const char *); };

static void open_request(const char *input) {
    (void) fopen(input, "r"); /* callback dynamic path */
}
static void run_request(const char *input) {
    (void) system(input); /* callback dynamic command */
}
static void use_constants(const char *input) {
    (void) input;
    (void) fopen("/etc/hostname", "r"); /* callback fixed path */
    (void) system("/bin/true"); /* callback fixed command */
}
static void direct_only(const char *input) {
    (void) fopen(input, "r"); /* direct-only path */
}
struct handlers path_ops = { open_request };
struct handlers command_ops = { run_request };
struct handlers fixed_ops = { use_constants };
void regular_call(const char *input) { direct_only(input); }
