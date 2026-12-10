#include <stdlib.h>
#include <string.h>

/* Stand-in for data supplied by an outside client; compile only, never run. */
const char *iot_get_request_param(const char *request) {
    return request;
}

void vulnerable_command(const char *request) {
    const char *command = iot_get_request_param(request);
    system(command);
}

void allowlisted_command(const char *request) {
    const char *command = iot_get_request_param(request);
    if (command != NULL && strcmp(command, "/bin/true") == 0) {
        system(command);
    }
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vulnerable_command(argv[1]);
        allowlisted_command(argv[1]);
    }
    return 0;
}
