#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* A deliberately small project-specific formatter for this controlled case. */
static int fixture_format(char *out, size_t size, const char *fmt, ...) {
  va_list args;
  const char *value = "fixed";
  int limit = 64;
  va_start(args, fmt);
  if (strcmp(fmt, "%s") == 0) {
    value = va_arg(args, const char *);
  } else if (strcmp(fmt, "%.*s%s") == 0) {
    limit = va_arg(args, int);
    value = va_arg(args, const char *);
    (void) va_arg(args, const char *);
  }
  size_t n = 0;
  while (n + 1 < size && n < (size_t) limit && value[n]) {
    out[n] = value[n];
    n++;
  }
  if (size) out[n] = '\0';
  va_end(args);
  return (int) n;
}

static const char *fixture_input(const char *value) { return value; }

static void inspect(const char *value) {
  const char *input = fixture_input(value);
  char one[64], two[64], literal[64], pointer_only[64];
  fixture_format(one, sizeof(one), "%s", input);
  fixture_format(two, sizeof(two), "%.*s%s", 8, input, "suffix");
  fixture_format(literal, sizeof(literal), "fixed", input);
  fixture_format(pointer_only, sizeof(pointer_only), "%p", input);
  FILE *f1 = fopen(one, "r");
  FILE *f2 = fopen(two, "r");
  FILE *f3 = fopen(literal, "r");
  FILE *f4 = fopen(pointer_only, "r");
  if (f1) fclose(f1);
  if (f2) fclose(f2);
  if (f3) fclose(f3);
  if (f4) fclose(f4);
}

int main(int argc, char **argv) {
  if (argc > 1) inspect(argv[1]);
  return 0;
}
