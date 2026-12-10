#include <stdio.h>
#include <string.h>
static int check_path(const char *p) { return strstr(p, "..") == NULL; }
static void consume(const char *p) { FILE *f = fopen(p, "r"); if (f) fclose(f); }
static void modify(char *p) { p[0] = 'x'; }

void false_branch_write(char *p) {
  if (!check_path(p)) { p[0] = 'x'; consume(p); }
}
void checked_then_return(char *p) {
  if (!check_path(p)) return;
  modify(p);
  consume(p);
}
void disjoint_false_branch(char *p, int flag) {
  if (!check_path(p)) { if (flag) modify(p); else consume(p); }
}
int main(void) { return 0; }
