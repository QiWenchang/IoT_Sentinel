/* Compile-only data-flow controls; do not run the executable. */
#include <unistd.h>

static void shell_command(const char *input) {
    execl("/bin/sh", "sh", "-c", input, (char *)0); /* shell input */
}

static void ordinary_program(const char *input) {
    execl("/usr/bin/printf", "printf", "%s", input, (char *)0); /* ordinary argument */
}

static void fixed_command(void) {
    execl("/bin/sh", "sh", "-c", "true", (char *)0); /* fixed shell command */
}

int main(int argc, char **argv) {
    if (argc > 1) {
        shell_command(argv[1]);
        ordinary_program(argv[1]);
        fixed_command();
    }
    return 0;
}
