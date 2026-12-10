/* Compiled for static analysis only; do not run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void open_requested(const char *name) {
  (void) fopen(name, "r"); /* path sink */
}
static void run_requested(const char *command) {
  (void) system(command); /* command sink */
}
static void fixed_controls(void) {
  (void) fopen("/etc/hostname", "r"); /* fixed path */
  (void) system("/bin/true"); /* fixed command */
}
int main(int argc, char **argv) {
  if (argc > 1) {
    open_requested(argv[1]);
    run_requested(argv[1]);
  }
  fixed_controls();
  return 0;
}
