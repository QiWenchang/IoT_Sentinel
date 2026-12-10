/* Compiled for analysis only; do not execute. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct callbacks { void (*write)(const void *, size_t); };

static void receive_length(const void *data, size_t length) {
    void *out = malloc(32);
    if (out) memcpy(out, data, length); /* callback variable length */
}
static void receive_bounded(const void *data, size_t length) {
    if (length > 32) return;
    void *out = malloc(32);
    if (out) memcpy(out, data, length); /* callback bounded length */
}
static void receive_fixed(const void *data, size_t length) {
    (void) length;
    void *out = malloc(32);
    if (out) memcpy(out, data, 8); /* callback fixed length */
}
static void direct_only(const void *data, size_t length) {
    void *out = malloc(32);
    if (out) memcpy(out, data, length); /* direct call only */
}
struct callbacks receive_ops = { receive_length };
struct callbacks bounded_ops = { receive_bounded };
struct callbacks fixed_ops = { receive_fixed };
void regular_function(const void *data, size_t length) { direct_only(data, length); }
