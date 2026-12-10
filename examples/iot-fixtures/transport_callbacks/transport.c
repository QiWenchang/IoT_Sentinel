/* Transport receive callbacks: a client library reads its peer through a function-pointer field.
   Analysed only, never run. */
#include <string.h>

typedef struct Network Network;
struct Network {
    int (*mqttread)(Network *network, unsigned char *buffer, int length, int timeout_ms);
    int (*mqttwrite)(Network *network, unsigned char *buffer, int length, int timeout_ms);
    void (*on_event)(Network *network, const unsigned char *data, int length);
};

typedef struct { Network *ipstack; unsigned char *readbuf; int readbuf_size; } Client;

/* A variable-length integer read byte by byte, as in the MQTT remaining-length field. */
static int decode_length(Client *c, int *value) {
    unsigned char byte;
    int multiplier = 1, count = 0;
    *value = 0;
    do {
        if (++count > 4) return -1;
        if (c->ipstack->mqttread(c->ipstack, &byte, 1, 100) != 1) return -1;   /* constant bound */
        *value += (byte & 127) * multiplier;
        multiplier *= 128;
    } while (byte & 128);
    return count;
}

int read_packet(Client *c) {
    int remaining = 0;
    if (c->ipstack->mqttread(c->ipstack, c->readbuf, 1, 100) != 1) return -1;
    decode_length(c, &remaining);
    return c->ipstack->mqttread(c->ipstack, c->readbuf + 1, remaining, 100);   /* expected: reported */
}

int read_packet_checked(Client *c) {
    int remaining = 0;
    if (c->ipstack->mqttread(c->ipstack, c->readbuf, 1, 100) != 1) return -1;
    decode_length(c, &remaining);
    if (remaining > c->readbuf_size - 1) return -1;
    return c->ipstack->mqttread(c->ipstack, c->readbuf + 1, remaining, 100);   /* guarded */
}

void copy_topic(Client *c, char *topic) {
    c->ipstack->mqttread(c->ipstack, c->readbuf, c->readbuf_size, 100);
    memcpy(topic, c->readbuf + 2, c->readbuf[1]);                              /* expected: reported */
}

void send_packet(Client *c, int length) {
    c->ipstack->mqttwrite(c->ipstack, c->readbuf, length, 100);                /* write side: not selected */
    c->ipstack->on_event(c->ipstack, c->readbuf, length);                      /* handler: not selected */
}
