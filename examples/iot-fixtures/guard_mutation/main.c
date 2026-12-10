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
int main(void) { return 0; }
