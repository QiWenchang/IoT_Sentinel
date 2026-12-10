/* Entry parameters, memory-write sinks and their guards; analysed only, never run. */
#include <string.h>

#define TABLE_SIZE 16
static unsigned short table[TABLE_SIZE];
struct handler { void (*on_packet)(void *context, const unsigned char *data, int length); };

static void copy_name_unbounded(const char *name) {
    char local[32];
    strcpy(local, name);                      /* expected: reported */
}

static void copy_name_checked(const char *name) {
    char local[32];
    if (strlen(name) >= sizeof(local)) return;
    strcpy(local, name);                      /* guarded by a strlen comparison */
}

static void write_register(const unsigned char *data) {
    int address = (data[0] << 8) + data[1];
    table[address] = 1;                       /* expected: reported */
}

static void write_register_checked(const unsigned char *data) {
    int address = (data[0] << 8) + data[1];
    if (address < 0 || address >= TABLE_SIZE) return;
    table[address] = 1;                       /* guarded */
}

/* The loop condition bounds i only relative to the external start, so it is not validation. */
static void write_range(const unsigned char *data) {
    int start = (data[0] << 8) + data[1];
    int count = data[2];
    int i;
    if (count > TABLE_SIZE) return;
    for (i = start; i < start + count; i++)
        table[i] = 2;                         /* expected: reported */
}

static void write_range_checked(const unsigned char *data) {
    int start = (data[0] << 8) + data[1];
    int count = data[2];
    int i;
    if (start < 0 || start + count > TABLE_SIZE) return;
    for (i = start; i < start + count; i++)
        table[i] = 2;                         /* guarded: start itself is compared */
}

static void copy_payload(const unsigned char *data, int length) {
    unsigned char local[64];
    memcpy(local, data, length);              /* expected: reported */
}

static void copy_payload_checked(const unsigned char *data, int length) {
    unsigned char local[64];
    if (length > (int) sizeof(local)) return;
    memcpy(local, data, length);              /* guarded */
}

static void constant_writes(void) {
    char local[32];
    strcpy(local, "fixed");                   /* constant text */
    table[3] = 4;                             /* constant index */
}

static void on_packet(void *context, const unsigned char *data, int length) {
    (void) context;
    copy_name_unbounded((const char *) data);
    copy_name_checked((const char *) data);
    write_register(data);
    write_register_checked(data);
    write_range(data);
    write_range_checked(data);
    copy_payload(data, length);
    copy_payload_checked(data, length);
    constant_writes();
}

/* Address-taken, but nothing external reaches its parameters in this fixture. */
static void on_timer(void *context, const unsigned char *unused, int ticks) {
    (void) context; (void) unused;
    table[ticks % TABLE_SIZE] = 0;
}

void register_handlers(struct handler *packet, struct handler *timer) {
    packet->on_packet = on_packet;
    timer->on_packet = on_timer;
}

/* A check on the value the loop variable holds in another loop must not count for this one. */
static void write_two_ranges(const unsigned char *data) {
    int read_start = data[0];
    int write_start = (data[1] << 8) + data[2];
    int i;
    if (read_start < 0 || read_start > 4) return;
    for (i = write_start; i < write_start + 2; i++)
        table[i] = 3;                         /* expected: reported */
    for (i = read_start; i < read_start + 2; i++)
        table[i] = 5;                         /* guarded: read_start is compared */
}

void second_entry(struct handler *h) { h->on_packet = (void (*)(void *, const unsigned char *, int)) write_two_ranges; }

/* A length-prefixed field copied element by element: only the loop bound is external. */
extern int sprintf(char *out, const char *format, ...); static char text[64];
static void format_address(char *out, const unsigned char *address, int count) {
    char *cursor = out;
    int i;
    for (i = 0; i < count; i++)
        cursor += sprintf(cursor, "%.2x:", address[i]);   /* expected: reported (bound at the loop) */
}

static void copy_elements(const unsigned char *data) {
    unsigned char local[16];
    int count = data[0];
    int i;
    for (i = 0; i < count; i++)
        local[i] = data[1 + i];                           /* expected: reported */
    format_address(text, data + 1, data[0]);
}

static void copy_elements_checked(const unsigned char *data) {
    unsigned char local[16];
    int count = data[0];
    int i;
    if (count > (int) sizeof(local)) return;
    for (i = 0; i < count; i++)
        local[i] = data[1 + i];                           /* guarded: the bound is compared */
}

static void copy_elements_limited(const unsigned char *data) {
    unsigned char local[16];
    int count = data[0];
    int i;
    for (i = 0; i < count && i < (int) sizeof(local); i++)
        local[i] = data[1 + i];                           /* second limit on the counter */
}

static unsigned sum_elements(const unsigned char *data) {
    unsigned total = 0;
    int i;
    for (i = 0; i < data[0]; i++)
        total += data[1 + i];                             /* reads only */
    return total;
}

void third_entry(struct handler *h) {
    h->on_packet = (void (*)(void *, const unsigned char *, int)) copy_elements;
    h->on_packet = (void (*)(void *, const unsigned char *, int)) copy_elements_checked;
    h->on_packet = (void (*)(void *, const unsigned char *, int)) copy_elements_limited;
    h->on_packet = (void (*)(void *, const unsigned char *, int)) sum_elements;
}

/* Firmware sources often reach the copy routine under another spelling. */
extern void bcopy(const void *source, void *destination, unsigned long count);
static void copy_legacy(const unsigned char *data) {
    unsigned char local[16];
    bcopy(data + 1, local, data[0]);                      /* expected: reported */
}
void fourth_entry(struct handler *h) { h->on_packet = (void (*)(void *, const unsigned char *, int)) copy_legacy; }

/* A check that the length is positive says nothing about how large it is. */
static void copy_payload_positive(void *context, const unsigned char *data, int length) {
    unsigned char local[64];
    (void) context;
    if (length > 0)
        memcpy(local, data, length);          /* expected: reported */
}
void fifth_entry(struct handler *h) { h->on_packet = copy_payload_positive; }

/* A mapped address is a difference: checking only its upper end leaves negative addresses in range. */
static void write_mapped(const unsigned char *data) {
    int start = ((data[0] << 8) + data[1]) - 100;
    int count = data[2];
    int i;
    if (count < 1 || count > 4 || start + count > TABLE_SIZE) return;
    for (i = start; i < start + count; i++)
        table[i] = 6;                         /* expected: reported */
}
static void write_mapped_checked(const unsigned char *data) {
    int start = ((data[0] << 8) + data[1]) - 100;
    int count = data[2];
    int i;
    if (count < 1 || count > 4 || start < 0 || start + count > TABLE_SIZE) return;
    for (i = start; i < start + count; i++)
        table[i] = 6;                         /* guarded at both ends */
}
void sixth_entry(struct handler *h) {
    h->on_packet = (void (*)(void *, const unsigned char *, int)) write_mapped;
    h->on_packet = (void (*)(void *, const unsigned char *, int)) write_mapped_checked;
}
