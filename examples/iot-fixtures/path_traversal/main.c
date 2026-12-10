#include <stdio.h>

/* Stand-in for a web request parameter; analyzed, never executed. */
const char *iot_get_request_param(const char *request) {
    return request;
}

void vulnerable_path(const char *request) {
    const char *path = iot_get_request_param(request);
    FILE *file = fopen(path, "r");
    if (file) fclose(file);
}

void safe_constant_path(void) {
    FILE *file = fopen("/etc/hostname", "r");
    if (file) fclose(file);
}

int main(int argc, char **argv) {
    if (argc > 1) vulnerable_path(argv[1]);
    safe_constant_path();
    return 0;
}
