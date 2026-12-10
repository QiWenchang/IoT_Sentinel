/* Compiled for static analysis only; these functions must not be executed. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct bytes { size_t length; const unsigned char *data; };
struct packet { struct bytes payload; };
struct buffer { uint16_t length; void *data; void *other; };

void candidate(struct buffer *out, const struct packet *in) {
    out->length = in->payload.length;
    out->data = malloc(out->length);
    if (out->data) memcpy(out->data, in->payload.data, in->payload.length); /* unchecked */
}

void guarded(struct buffer *out, const struct packet *in) {
    if (in->payload.length > UINT16_MAX) return;
    out->length = in->payload.length;
    out->data = malloc(out->length);
    if (out->data) memcpy(out->data, in->payload.data, in->payload.length); /* bounded */
}

void fixed_copy(struct buffer *out, const struct packet *in) {
    out->length = in->payload.length;
    out->data = malloc(out->length);
    if (out->data) memcpy(out->data, in->payload.data, out->length); /* narrowed copy */
}

void other_length(struct buffer *out, const struct packet *in, const struct packet *other) {
    out->length = in->payload.length;
    out->data = malloc(out->length);
    if (out->data) memcpy(out->data, other->payload.data, other->payload.length); /* different object */
}

void other_destination(struct buffer *out, const struct packet *in) {
    out->length = in->payload.length;
    out->data = malloc(out->length);
    if (out->data) memcpy(out->other, in->payload.data, in->payload.length); /* different destination */
}
