# Callback set in callee

The caller registers only a fixed-path callback; the callee explicitly replaces that field on the same pointer with a copying callback before invoking it. The old registration-only analysis misses this candidate. Compile for static analysis only; do not link or run.
