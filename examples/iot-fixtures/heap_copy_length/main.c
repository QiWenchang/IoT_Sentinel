#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* The source is deliberately designated by this fixture; never execute it. */
size_t iot_get_request_length(const unsigned char *packet) {
    return packet[0];
}

void candidate_length(const unsigned char *packet) {
    unsigned char *output = malloc(8);
    if (!output) return;
    size_t length = iot_get_request_length(packet);
    memcpy(output, packet + 1, length);
    free(output);
}

void constant_length_control(const unsigned char *packet) {
    unsigned char *output = malloc(8);
    if (!output) return;
    memcpy(output, packet + 1, 4);
    free(output);
}

void network_length(int socket_fd) {
    unsigned char packet[256] = {0};
    unsigned char *output = malloc(8);
    if (!output) return;
    recv(socket_fd, packet, sizeof(packet), 0);
    size_t length = packet[0];
    memcpy(output, packet + 1, length);
    free(output);
}
