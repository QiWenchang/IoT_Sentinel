/* Compile-only data-flow controls; do not execute the example. */
#include "api.h"
#include <unistd.h>

void api_shell(const char *input) {
    execl("/bin/sh", "sh", "-c", input, (char *)0); /* API shell input */
}
void api_ordinary(const char *input) {
    execl("/usr/bin/printf", "printf", "%s", input, (char *)0); /* API ordinary argument */
}
void api_fixed(const char *input) {
    (void) input;
    execl("/bin/sh", "sh", "-c", "true", (char *)0); /* API fixed command */
}
static void internal_shell(const char *input) {
    execl("/bin/sh", "sh", "-c", input, (char *)0); /* internal-only shell */
}
void internal_caller(void) { internal_shell("constant"); }
