# Generated callback flow fixture

This compiled-only fixture passes a designated request value through a callback and opens the resulting path. The direct callback and a helper-calling callback both copy input to output. The fixed-path callback ignores input; the late-assignment case installs the callback only after the dispatch. The fixture is a controlled data-flow experiment, not a model of exploitability.

```bash
python3 scripts/build_iot_codeql_db.py \
  --source-root examples/iot-fixtures/callback_generated \
  --database .cache/codeql/callback-generated-example \
  --build-command 'cc -std=c11 -c main.c -o /tmp/iot-callback-generated-example.o'
python3 src/iris_iot.py \
  --source-root examples/iot-fixtures/callback_generated \
  --database .cache/codeql/callback-generated-example \
  --output .cache/callback-generated-example-plain --cwe CWE-22 --spec-mode mock
python3 src/iris_iot.py \
  --source-root examples/iot-fixtures/callback_generated \
  --database .cache/codeql/callback-generated-example \
  --output .cache/callback-generated-example-aware --cwe CWE-22 --spec-mode mock --callback-evidence
```

The recorded local run `.cache/callback-generated-base-v1/` returned no results; `.cache/callback-generated-aware-v1/` returned one result at each of the two copying sinks. Neither the fixed-path sink nor the late-assignment sink appeared. The callback model is a may-flow approximation, not a sanitizer or proof that the other sinks are safe. `python3 -m unittest discover -s tests/iot_callback_generated -v` checks the recorded run and skips if the local artifacts are absent.
