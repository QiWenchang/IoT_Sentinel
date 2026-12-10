/* IoT attack-surface models: stack packet buffers, a web management getter and the
   configuration store as a second-order channel. Analysed only, never run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* lwIP-style packet buffer */
struct pbuf { struct pbuf *next; void *payload; unsigned short tot_len; unsigned short len; };
/* uIP-style global packet buffer */
unsigned char uip_buf[256];
unsigned short uip_len;
/* firmware interfaces, provided by vendor libraries */
extern char *websGetVar(void *wp, const char *name, const char *fallback);
extern char *nvram_get(const char *key);
extern int nvram_set(const char *key, const char *value);

void udp_input(struct pbuf *p) {
    char frame[64];
    memcpy(frame, p->payload, p->len);           /* expected: network.packet */
}

void udp_input_checked(struct pbuf *p) {
    char frame[64];
    if (p->len > sizeof(frame)) return;
    memcpy(frame, p->payload, p->len);           /* guarded */
}

void uip_process(void) {
    char frame[64];
    memcpy(frame, uip_buf, uip_len);             /* expected: network.packet */
}

/* The management page stores a host name ... */
void apply_ntp_settings(void *wp) {
    nvram_set("ntp_server", websGetVar(wp, "ntp_server", ""));
    nvram_set("lan_proto", "dhcp");
}

/* ... and a service started later, possibly by another process, uses it in a command. */
void start_ntp_client(void) {
    char command[128];
    snprintf(command, sizeof(command), "ntpclient -h %s", nvram_get("ntp_server"));
    system(command);                             /* expected: web.management via the store, and config.store */
}

void start_lan(void) {
    char command[128];
    snprintf(command, sizeof(command), "udhcpc -p %s", nvram_get("lan_proto"));
    system(command);                             /* expected: config.store only */
}

void fixed_command(void) {
    system("ifconfig lo up");                    /* constant */
}

/* Embedded code usually names a struct only through a typedef. */
typedef struct { unsigned char *payload; unsigned short payload_len; } coap_pkt_t;

void on_coap_response(coap_pkt_t *pdu) {
    char body[32];
    memcpy(body, pdu->payload, pdu->payload_len);  /* expected: network.service */
}

/* Stack buffers usually expose their data as void *, which protocol code casts to a header. */
struct frag_header { unsigned char dispatch; unsigned short frag_size; };

static unsigned short header_frag_size(const struct frag_header *header) {
    return header->frag_size;
}

void on_fragment(struct pbuf *p, char *reassembly) {
    const struct frag_header *header = p->payload;
    memcpy(reassembly, header + 1, header->frag_size);          /* expected: network.packet */
}

void on_fragment_helper(struct pbuf *p, char *reassembly) {
    memcpy(reassembly, "data", header_frag_size(p->payload));   /* expected: network.packet */
}

/* Length fields arrive in network byte order; without optimisation the conversion is an external call. */
extern unsigned int ntohl(unsigned int value);
struct msg_header { unsigned int len; unsigned char data[4]; };
static char parameter[64];

void on_message(struct pbuf *p) {
    struct msg_header *message = p->payload;
    int len = ntohl(message->len) - sizeof(struct msg_header);
    if (len > 64)                         /* signed check: a negative difference passes */
        return;
    memcpy(parameter, message->data, len);            /* expected: network.packet */
}

void on_message_nonnegative(struct pbuf *p) {
    struct msg_header *message = p->payload;
    int len = ntohl(message->len) - sizeof(struct msg_header);
    if (len < 0 || len > 64)
        return;
    memcpy(parameter, message->data, len);            /* checked: not reported with barriers */
}

void on_message_unsigned(struct pbuf *p) {
    struct msg_header *message = p->payload;
    unsigned int len = ntohl(message->len);
    if (len > 64)
        return;
    memcpy(parameter, message->data, len);            /* checked: not reported with barriers */
}

/* Handlers step from one protocol layer to the next by taking the address of a nested member. */
struct inner_number { unsigned char len; unsigned char data[4]; };
struct outer_message { unsigned int type; union { struct inner_number number; } body[1]; };
struct frame { unsigned char mac[6]; struct outer_message message; };

void on_frame(struct pbuf *p) {
    struct frame *frame = p->payload;
    struct outer_message *message = &frame->message;
    struct inner_number *number = &message->body[0].number;
    memcpy(parameter, number->data, number->len);     /* expected: network.packet */
}

/* Scatter input: recvmsg names only the message header, the bytes are read through the iovec. */
struct iovec { void *iov_base; unsigned long iov_len; };
struct msghdr { void *msg_name; unsigned msg_namelen; struct iovec *msg_iov; unsigned long msg_iovlen; };
extern long recvmsg(int fd, struct msghdr *message, int flags);
static struct iovec in_packet, out_packet;

void on_advertisement(int fd, char *name) {
    struct msghdr message;
    unsigned char *packet;
    message.msg_iov = &in_packet;
    message.msg_iovlen = 1;
    if (recvmsg(fd, &message, 0) < 8) return;
    packet = (unsigned char *) in_packet.iov_base;
    memcpy(name, &packet[10], packet[9] * 8 - 2);       /* expected: network.service */
    packet = (unsigned char *) out_packet.iov_base;
    memcpy(name, &packet[10], packet[9]);               /* an output vector: not a source */
}

/* An RTOS has its own file API and its own snprintf; both are part of the firmware image. */
struct fs_file_t { void *handle; };
extern int fs_open(struct fs_file_t *file, const char *name, int flags);
extern int snprintk(char *out, unsigned long size, const char *format, ...);

void serve_file(void *wp) {
    char name[64], fixed[64];
    struct fs_file_t file;
    fclose(fopen("/www/index.html", "r"));
    snprintk(name, sizeof(name), "/www/%s", websGetVar(wp, "file", ""));
    fs_open(&file, name, 0);                            /* expected (path): web.management */
    snprintk(fixed, sizeof(fixed), "/www/%s", "fixed.html");
    fs_open(&file, fixed, 0);                           /* constant name */
}
