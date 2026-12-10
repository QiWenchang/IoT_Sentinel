/* Fixture for the sources, flow steps and sinks that need no model selection: bytes a receive call
 * fills, a struct member used as a receive buffer, the length of external text, text passed through
 * variable arguments, a copy loop that runs until the source ends, and text written to a started
 * process. A trailing comment that starts with "expect-write" marks a line the memory-write query
 * reports, one that starts with "expect-command" a line the command query reports; every other
 * line is a form that must stay silent.
 * Analysed only, never run. Not a vulnerability benchmark. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

struct conn {
    int fd;
    char *buf;
    int used;
    char scratch[128];
};

static unsigned char table[64];
static char banner[128];

/* 1. the buffer a receive call fills */
void received_length(int fd) {
    unsigned char msg[256];
    char name[32];
    if (recv(fd, msg, sizeof(msg), 0) < 2) return;
    memcpy(name, msg + 1, msg[0]);                  /* expect-write: length taken from received bytes */
}
void received_length_checked(int fd) {
    unsigned char msg[256];
    char name[32];
    unsigned int n;
    if (recv(fd, msg, sizeof(msg), 0) < 2) return;
    n = msg[0];
    if (n > sizeof(name)) return;
    memcpy(name, msg + 1, n);                       /* checked length */
}

/* 2. a member filled through a project wrapper around the receive call */
static int read_some(int fd, char *into, int room) {
    return (int)recv(fd, into, (size_t)room, 0);
}
void fill(struct conn *c) {
    c->used = read_some(c->fd, c->buf, 4096);
}
void parse(struct conn *c) {
    char *data = c->buf;
    unsigned char kind = (unsigned char)data[0];
    table[kind] = 1;                                /* expect-write: index read from the receive buffer member */
}

/* a helper for both directions is not a receive wrapper: its call sites cannot be told apart */
static int transfer(int fd, char *bytes, int count, int receive) {
    if (receive) return (int)read(fd, bytes, (size_t)count);
    return (int)write(fd, bytes, (size_t)count);
}
void send_scratch(struct conn *c) {
    transfer(c->fd, c->scratch, 16, 0);
}
void use_scratch(struct conn *c) {
    unsigned char kind = (unsigned char)c->scratch[0];
    table[kind] = 1;                                /* scratch is only sent */
}

/* 3. the length of external text is external */
void text_length(int fd) {
    char text[256];
    char small[32];
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    memcpy(small, text, strlen(text) + 1);          /* expect-write: copy sized by the length of received text */
}
void text_length_own_allocation(int fd) {
    char text[256];
    char *copy;
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    copy = malloc(strlen(text) + 1);
    if (!copy) return;
    memcpy(copy, text, strlen(text) + 1);           /* destination allocated for this text */
    free(copy);
}
void text_length_of_destination(int fd) {
    char text[256];
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 1) return;
    text[n] = 0;
    text[strlen(text) - 1] = 0;                     /* position inside the text itself */
    memmove(text, text + 1, strlen(text + 1) + 1);  /* moved within its own buffer */
    strncat(banner, "!", sizeof(banner) - strlen(banner) - 1);  /* room left in the destination */
}

/* 4. text passed through variable arguments */
static void add_record(char *dest, int count, ...) {
    va_list ap;
    char *name;
    va_start(ap, count);
    name = va_arg(ap, char *);
    strcpy(dest, name);                             /* expect-write: external text taken from the argument list */
    va_end(ap);
}
void build_answer(int fd) {
    char text[256];
    char reply[64];
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    add_record(reply, 1, text);
}

/* 5. a hand-written copy that runs until the source ends */
static void copy_label(char *to, const char *from) {
    while (*from && *from != '.')                   /* expect-write: copies until the source says stop */
        *to++ = *from++;
    *to = 0;
}
static void copy_label_limited(char *to, const char *from, int room) {
    char *end = to + room - 1;
    while (*from && to < end)                       /* the written position has a limit */
        *to++ = *from++;
    *to = 0;
}
static void copy_label_to_end(char *to, const char *from, char *end) {
    while (*from && to != end)                      /* stops at the end of the destination */
        *to++ = *from++;
    *to = 0;
}
static int copy_words(char **to, char **from) {
    int count = 0;
    while (*from) {                                 /* a list of pointers, not text */
        *to++ = *from++;
        count++;
    }
    return count;
}
static void upper_in_place(char *text) {
    char *at = text;
    while (*at) {                                   /* rewrites its own buffer */
        if (*at >= 'a' && *at <= 'z') *at = (char)(*at - 32);
        at++;
    }
}
void labels(int fd) {
    char text[256];
    char label[16];
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    copy_label(label, text);
    copy_label_limited(label, text, sizeof(label));
    copy_label_to_end(label, text, label + sizeof(label) - 1);
    upper_in_place(text);
}

void words(int fd, char **list) {
    char text[64];
    char *parts[4];
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    list[0] = text;
    copy_words(parts, list);
}

/* 6. text written to the input of a started process */
void feed_helper(int fd) {
    char text[128];
    FILE *helper;
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    helper = popen("/usr/sbin/helper -q", "w");
    if (!helper) return;
    fprintf(helper, "add %s\n", text);              /* expect-command: received text becomes input of the helper */
    pclose(helper);
}
void keep_log(int fd) {
    char text[128];
    FILE *log;
    ssize_t n = recv(fd, text, sizeof(text) - 1, 0);
    if (n < 0) return;
    text[n] = 0;
    log = fopen("/tmp/requests.log", "a");
    if (!log) return;
    fprintf(log, "%s\n", text);                     /* a file, not a process */
    fclose(log);
}
