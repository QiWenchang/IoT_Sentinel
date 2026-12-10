# Program-entry input fixture

`main.c` is compiled for static analysis and should not be executed. It sends the second `argv` element through two helpers to `fopen` and `system`, with fixed string calls as controls. The program and CodeQL database are used only to check data-flow modeling; they do not represent a remotely exploitable service.

For a recorded local run, `.cache/codeql/iot-entry-parameters-v1` was built from this source. Using mock function specifications and `--argv-source`, the CWE-22 query reported the input-dependent `fopen`, and the CWE-78 query reported the input-dependent `system`; the respective fixed-string calls were absent. A separate database without a matching `main` produced an explicit failure before model classification. `tests/iot_entry/test_entry_fixture.py` checks the recorded results against the archived source when those local artifacts exist.

The option only covers the supported `main` signature; it establishes a possible flow from a program argument, not who controls it or whether it is unsafe.
