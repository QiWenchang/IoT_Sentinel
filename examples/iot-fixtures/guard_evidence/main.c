#include <stdio.h>
#include <string.h>

struct path_view { const char *ptr; };
static struct path_view wrap_path(const char *path) {
  struct path_view v = {path}; return v;
}
static int check_view(struct path_view view) { return strstr(view.ptr, "..") == NULL; }
static int check_path(const char *path) { return strstr(path, "..") == NULL; }
static int always_true(const char *path) { (void) path; return 1; }
static const char *fixture_input(const char *value) { return value; }
static void consume(const char *path) { FILE *f = fopen(path, "r"); if (f) fclose(f); }

static void cases(const char *input, const char *other) {
  if (check_path(input)) consume(input);                  /* true branch */
  if (!check_path(input)) consume(input);                 /* false branch */
  (void) check_path(input); consume(input);              /* no controlling guard */
  if (check_path(other)) consume(input);                  /* different variable */
  if (always_true(input)) consume(input);                 /* controlling call, not a validator */
  if (check_view(wrap_path(input))) consume(input);       /* wrapped argument */
  const char *changing = input;
  if (check_path(changing)) { changing = other; consume(changing); } /* changed after check */
}

int main(int argc, char **argv) {
  if (argc > 2) cases(fixture_input(argv[1]), argv[2]);
  return 0;
}
