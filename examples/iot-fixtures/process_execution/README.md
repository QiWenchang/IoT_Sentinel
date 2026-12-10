# Process-execution context control

Compile this file only; do not run it. It contrasts input passed as the command string of `/bin/sh -c`, input passed as an ordinary argument to a non-shell program, and a fixed shell command. The calls all use `execl` with the same argument index. A function-name-and-index-only sink cannot distinguish the first two, so a candidate on the ordinary-argument line is an expected precision limitation rather than a confirmed command injection. The example does not establish remote input control.
