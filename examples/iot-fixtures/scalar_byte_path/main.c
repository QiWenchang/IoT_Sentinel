#include <stdio.h>

/* Fixture-only input boundary: callers decide whether input is untrusted. */
int iot_read_byte(const char *input) { return (unsigned char) *input; }

void copy_from_byte(const char *input) {
  char path[2];
  path[0] = (char) iot_read_byte(input);
  path[1] = '\0';
  FILE *file = fopen(path, "r");
  if (file) fclose(file);
}

void constant_path(void) {
  FILE *file = fopen("fixed.txt", "r");
  if (file) fclose(file);
}

int main(int argc, char **argv) {
  if (argc > 1) copy_from_byte(argv[1]);
  constant_path();
  return 0;
}
