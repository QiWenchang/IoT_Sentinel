#include <stdio.h>
#include <string.h>

static int check_path(const char *p) { return strstr(p, "..") == NULL; }
static void consume(const char *p) { FILE *f = fopen(p, "r"); if (f) fclose(f); }
static void modify(char *p) { p[0] = 'x'; }

void direct_reassignment(char *p, char *other) {
  if (check_path(p)) { p = other; consume(p); }
}
void direct_element_write(char *p) {
  if (check_path(p)) { p[0] = 'x'; consume(p); }
}
void direct_pointer_write(char *p) {
  if (check_path(p)) { *p = 'x'; consume(p); }
}
void no_write(char *p) {
  if (check_path(p)) { consume(p); }
}
void disjoint_branch(char *p, char *other, int flag) {
  if (check_path(p)) { if (flag) p = other; else consume(p); }
}
void after_use(char *p, char *other) {
  if (check_path(p)) { consume(p); p = other; }
}
void alias_write(char *p) {
  if (check_path(p)) { char *alias = p; alias[0] = 'x'; consume(p); }
}
void helper_write(char *p) {
  if (check_path(p)) { modify(p); consume(p); }
}
static char *fixture_input(char *value) { return value; }
int main(int argc, char **argv) {
  if (argc > 1) {
    char *p = fixture_input(argv[1]);
    direct_reassignment(p, p + 1);
    direct_element_write(p);
    direct_pointer_write(p);
    no_write(p);
    disjoint_branch(p, p + 1, argc > 2);
    after_use(p, p + 1);
    alias_write(p);
    helper_write(p);
  }
  return 0;
}
