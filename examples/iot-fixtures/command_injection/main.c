#include <stdlib.h>
#include <stdio.h>
#include <sys/socket.h>

/* A stand-in for an IoT request API; this program is only analyzed, never run. */
const char *iot_get_request_param(const char *request) {
    return request;
}

void vulnerable(const char *request) {
    const char *command = iot_get_request_param(request);
    system(command);
}

void safe(void) {
    system("/bin/true");
}

/* Network data is written into argument 1; the return value is a byte count. */
void network_command(int socket_fd) {
    char buffer[128] = {0};
    recv(socket_fd, buffer, sizeof(buffer) - 1, 0);
    system(buffer);
}

void byte_count_is_not_input(int socket_fd) {
    char buffer[128] = {0};
    char count[32];
    ssize_t received = recv(socket_fd, buffer, sizeof(buffer) - 1, 0);
    snprintf(count, sizeof(count), "%zd", received);
    system(count);
}

int main(int argc, char **argv) {
    if (argc > 1) vulnerable(argv[1]);
    safe();
    return 0;
}
