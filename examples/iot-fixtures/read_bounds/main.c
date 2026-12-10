/* Fixture for out-of-bounds read candidates. Every handler is called with a message and the
 * number of bytes received. Each shape has an unchecked form (expected: reported) and a checked
 * form (expected: not reported with barriers). Not a vulnerability benchmark. */
#include <ctype.h>
#include <stddef.h>
#include <string.h>

static unsigned char table[64];
static unsigned char flags[256];
unsigned char out[512];
int sink_value;

/* length field in the message used as a read length */
void length_unchecked(const unsigned char *msg, size_t len) {
    size_t n = msg[0];
    memcpy(out, msg + 1, n);                    /* expect: read length */
}
void length_checked(const unsigned char *msg, size_t len) {
    size_t n = msg[0];
    if (n > len - 1) return;
    memcpy(out, msg + 1, n);                    /* checked length */
}

/* index taken from the message */
void index_unchecked(const unsigned char *msg, size_t len) {
    unsigned int i = msg[2] * 4;
    sink_value = table[i];                      /* expect: read index */
}
void index_checked(const unsigned char *msg, size_t len) {
    unsigned int i = msg[2] * 4;
    if (i >= sizeof(table)) return;
    sink_value = table[i];                      /* checked index */
}
void index_in_range(const unsigned char *msg, size_t len) {
    sink_value = flags[msg[3]];                 /* byte index into 256 entries */
    sink_value += table[msg[3] & 63];           /* masked index */
}

/* pointer advanced by a length field */
void offset_unchecked(const unsigned char *msg, size_t len) {
    const unsigned char *p = msg + 2;
    unsigned int skip = p[0];
    p += skip;                                  /* expect: pointer offset */
    sink_value = *p;
}
void offset_checked(const unsigned char *msg, size_t len) {
    const unsigned char *p = msg + 2;
    unsigned int skip = p[0];
    if (skip + 2 >= len) return;
    p += skip;                                  /* checked offset */
    sink_value = *p;
}

/* count field bounds a reading loop */
void loop_unchecked(const unsigned char *msg, size_t len) {
    unsigned int count = msg[1], i, sum = 0;
    for (i = 0; i < count; i++)                 /* expect: loop bound */
        sum += msg[2 + i];
    sink_value = sum;
}
void loop_checked(const unsigned char *msg, size_t len) {
    unsigned int count = msg[1], i, sum = 0;
    if (count > len - 2) return;
    for (i = 0; i < count; i++)                 /* checked bound */
        sum += msg[2 + i];
    sink_value = sum;
}
void loop_over_received(const unsigned char *msg, size_t len) {
    size_t i; unsigned int sum = 0;
    for (i = 0; i < len; i++)                   /* received length: in bounds */
        sum += msg[i];
    sink_value = sum;
}

/* scan for a marker without a limit */
void scan_unlimited(const unsigned char *msg, size_t len) {
    const unsigned char *p = msg;
    unsigned int value = 0;
    while (*p & 0x80)                           /* expect: unlimited scan */
        value = (value << 7) | (*p++ & 0x7f);
    sink_value = value;
}
void scan_limited(const unsigned char *msg, size_t len) {
    const unsigned char *p = msg, *end = msg + len;
    unsigned int value = 0;
    while (p < end && (*p & 0x80))              /* limited scan */
        value = (value << 7) | (*p++ & 0x7f);
    sink_value = value;
}
void scan_string(const char *text, size_t len) {
    const char *p = text;
    while (*p && *p != ' ')                     /* terminated string scan */
        p++;
    sink_value = (int)(p - text);
}

/* received length minus a header, without a check on the length */
void short_unchecked(const unsigned char *msg, size_t len) {
    size_t body = len - 4;
    memcpy(out, msg + 4, body);                 /* expect: short message */
}
void short_checked(const unsigned char *msg, size_t len) {
    size_t body;
    if (len < 4) return;
    body = len - 4;
    memcpy(out, msg + 4, body);                 /* checked short message */
}
void short_decrement(const unsigned char *msg, size_t len) {
    len -= 2;
    memcpy(out, msg + 2, len);                  /* expect: short message, decrement */
}

/* a protocol maximum does not say how many bytes arrived */
void loop_constant_max(const unsigned char *msg, size_t len) {
    unsigned int count = msg[1], i, sum = 0;
    if (count > 100) return;
    for (i = 0; i < count; i++)                 /* expect: loop bound, constant maximum only */
        sum += msg[2 + i];
    sink_value = sum;
}

/* the computed position, or the amount, is checked after the move */
void end_checked(const unsigned char *msg, size_t len) {
    unsigned int n = msg[0];
    const unsigned char *end = msg + 1 + n;     /* position compared below */
    if (end > msg + len) return;
    sink_value = end[-1];
}
void amount_checked_after(const unsigned char *msg, size_t len) {
    unsigned int n = msg[0];
    const unsigned char *q = msg + 1 + n;       /* amount compared below */
    if (n >= len - 1) return;
    sink_value = *q;
}

/* character-class tables of the C library */
void class_lookup(const unsigned char *msg, size_t len) {
    sink_value = isdigit(msg[0]) + tolower(msg[1]);
}

/* a buffer object held by a connection: its length member is how many bytes arrived */
struct inbuf { unsigned char *buf; size_t len; };
struct conn { int fd; struct inbuf recv; };
static void parse_box(struct inbuf *io) {
    size_t i; unsigned int sum = 0, n;
    for (i = 0; i < io->len; i++)               /* length member of the buffer object: in bounds */
        sum += io->buf[i];
    n = io->buf[0];
    memcpy(out, io->buf + 1, n);                /* expect: read length taken from the buffer object's data */
    sink_value = sum;
}
void on_readable(struct conn *c) {
    parse_box(&c->recv);
}

/* stores are not reads */
void store_only(const unsigned char *msg, size_t len) {
    unsigned int i = msg[0];
    out[i] = 1;                                 /* a write, not a read */
}

typedef void (*handler)(const unsigned char *, size_t);
handler handlers[] = {length_unchecked, length_checked, index_unchecked, index_checked, index_in_range,
                      offset_unchecked, offset_checked, loop_unchecked, loop_checked, loop_over_received,
                      scan_unlimited, scan_limited, (handler)scan_string, short_unchecked, short_checked,
                      short_decrement, loop_constant_max, end_checked, amount_checked_after, class_lookup, store_only};

int main(int argc, char **argv) {
    unsigned char buffer[128];
    size_t got = (size_t)argc;
    memset(buffer, 0, sizeof buffer);
    struct conn c = {0, {buffer, got}};
    on_readable(&c);
    handlers[got % (sizeof handlers / sizeof handlers[0])](buffer, got);
    return sink_value;
}
