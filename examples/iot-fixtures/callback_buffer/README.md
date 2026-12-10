# Conditional callback character buffers

This compile-only fixture contains two address-taken functions that pass a character-buffer parameter to a file-path or command sink. An address-taken function using fixed strings and a function called directly provide negative controls. Nothing in this fixture establishes that the callbacks execute or accept untrusted input. Do not execute the sample callbacks.

Build a database with `scripts/build_iot_codeql_db.py`, compiling `callbacks.c` to an object, then analyze it separately for CWE-22 and CWE-78 with `--spec-mode mock --callback-buffer-source`. The expected candidate sinks are the dynamic path and dynamic command respectively; the fixed-string and direct-only controls should not be reported by this conditional input model. This small example does not evaluate sanitization or establish general recall or precision.
