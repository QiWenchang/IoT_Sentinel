#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Sources are deliberately designated for analysis; do not execute. */
void iot_set_cursor(unsigned char **out, unsigned char *new_cursor) {
    *out = new_cursor;
}

void iot_set_byte(unsigned char **out) {
    **out = 200;
}

void pointer_difference(unsigned char *packet, unsigned char *end) {
    unsigned char *cursor = packet;
    unsigned char *dest = malloc(8);
    if (!dest) return;
    iot_set_cursor(&cursor, packet + 1);
    size_t length = end - cursor;
    memcpy(dest, packet, length);
    free(dest);
}

void nested_byte(unsigned char *packet) {
    unsigned char *cursor = packet;
    unsigned char *dest = malloc(8);
    if (!dest) return;
    iot_set_byte(&cursor);
    size_t length = *cursor;
    memcpy(dest, packet, length);
    free(dest);
}

void constant_control(unsigned char *packet) {
    unsigned char *dest = malloc(8);
    if (!dest) return;
    memcpy(dest, packet, 4);
    free(dest);
}
