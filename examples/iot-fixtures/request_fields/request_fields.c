/* Request-struct field sources; analysed only, never run. */
#include <stdio.h>
#include <string.h>

struct request {
    const char *query;        /* points into the received buffer */
    char host[64];            /* copied from a request header */
    const char *document_root; /* configuration, not request data */
};

static void parse(struct request *r, char *received) {
    r->query = strchr(received, '?');   /* a store, not a read */
}

void redirect(const struct request *r) {
    char target[128] = "/index";
    strcat(target, r->query);            /* expected: reported */
}

void log_host(const struct request *r) {
    char line[32];
    strcpy(line, r->host);               /* expected: reported */
}

void open_root(const struct request *r) {
    char path[256];
    strcpy(path, r->document_root);      /* configuration field: not selected */
}

void redirect_checked(const struct request *r) {
    char target[128] = "/index";
    if (strlen(r->query) > 100) return;
    strcat(target, r->query);            /* guarded by a strlen comparison */
}

void handle(struct request *r, char *received) {
    char copy[16];
    parse(r, received);
    memcpy(copy, received, 4);
    redirect(r); log_host(r); open_root(r); redirect_checked(r);
}

/* Servers often keep request strings in their own string type. */
typedef struct { char *ptr; unsigned long used; unsigned long size; } text_t;
struct exchange { text_t *authority; text_t path; text_t *document_root; };

static void append_text(char *out, const text_t *text) {
    strcat(out, text->ptr);              /* expected: reported, through the helper */
}

void build_root(const struct exchange *x) {
    char root[128] = "/srv/";
    append_text(root, x->authority);
    strcat(root, x->path.ptr);           /* expected: reported */
    strcat(root, x->document_root->ptr); /* configuration field: not selected */
}

/* Generated message code carries binary fields as a length and a pointer; the length is external too. */
typedef struct { unsigned long len; unsigned char *data; } binary_t;
struct command { binary_t username; };
void store_username(const struct command *in, char *session_name) {
    if (in->username.len <= 0) return;                          /* not an upper bound */
    memcpy(session_name, in->username.data, in->username.len);  /* expected: reported */
}
