/* Compiled for static analysis only; no binary is linked or executed. */
struct callbacks { int (*on_event)(const char *); };

int connected_callback(const char *value) { return value != 0; }
int unrelated_callback(const char *value) { return value == 0; }

void dispatch(struct callbacks *callbacks) {
  callbacks->on_event("example");
}

void observe(struct callbacks *callbacks) { (void) callbacks; }

void connected(void) {
  struct callbacks hooks = {connected_callback};
  dispatch(&hooks);
}

void unrelated(void) {
  struct callbacks hooks = {unrelated_callback};
  observe(&hooks);
}
