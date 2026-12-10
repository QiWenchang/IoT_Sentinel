/* Format-string fixture (CWE-134). Lines marked BAD pass peer data as a format; GOOD lines do not. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>

/* A project log wrapper: forwards its own format parameter to vfprintf. */
static void dev_log(int level, const char *fmt, ...) {
  va_list ap;
  (void)level;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
}

/* Declared elsewhere in the firmware; only the attribute says it takes a format. */
extern void trace_out(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

void direct_format(int fd) {
  char line[128];
  if (recv(fd, line, sizeof(line) - 1, 0) <= 0) return;
  printf(line);                         /* BAD */
  printf("%s", line);                   /* GOOD: constant format */
}

void built_then_logged(int fd) {
  char name[64], message[160];
  if (recv(fd, name, sizeof(name) - 1, 0) <= 0) return;
  snprintf(message, sizeof(message), "login from %s", name);
  syslog(LOG_INFO, message);            /* BAD: the built text is used as the format */
  syslog(LOG_INFO, "%s", message);      /* GOOD */
}

void through_wrappers(int fd) {
  char request[96];
  if (recv(fd, request, sizeof(request) - 1, 0) <= 0) return;
  dev_log(1, request);                  /* BAD: project wrapper */
  trace_out(request);                   /* BAD: attribute-declared formatter */
  dev_log(1, "request: %s", request);   /* GOOD */
  trace_out("%s\n", request);           /* GOOD */
}

/* A third-party client library: printf-style, no attribute, body not in the build. */
struct db_link;
int db_command(struct db_link *link, void *reply, const char *format, ...);

void library_format(struct db_link *link, int fd) {
  char key[64], command[128];
  if (recv(fd, key, sizeof(key) - 1, 0) <= 0) return;
  snprintf(command, sizeof(command), "SET %s 1", key);
  db_command(link, 0, command);         /* BAD: library call that takes a format */
  db_command(link, 0, "SET %s 1", key); /* GOOD */
}

void constant_only(void) {
  const char *banner = "device ready\n";
  printf(banner);                       /* GOOD: not external */
  dev_log(0, banner);                   /* GOOD */
}
