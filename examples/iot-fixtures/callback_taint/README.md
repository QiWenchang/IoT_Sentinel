# Callback taint fixture

Both cases pass external input to an application callback and then open the callback's output path. `copy_callback` copies the input into the output path; `constant_callback` ignores the input and supplies a fixed path. The fixture is compiled for static analysis only. The cases are controlled data-flow tests, not a claim of runtime exploitability or general sanitizer recognition.

From the project root, using the sibling CodeQL bundle and a fresh database/output directory:

```bash
mkdir -p .cache/callback-taint-eval-v1
python3 scripts/build_iot_codeql_db.py --source-root examples/iot-fixtures/callback_taint \
  --database .cache/codeql/iot-callback-taint-eval-v1 \
  --build-command 'cc -std=c11 -c main.c -o ../../../.cache/callback-taint-eval-v1/callback.o'
../codeql/codeql query run --database .cache/codeql/iot-callback-taint-eval-v1 --additional-packs ../codeql/qlpacks \
  --output .cache/callback-taint-eval-v1/fixture-summaries.bqrs src/queries_cpp/fetch_callback_taint_summaries.ql
../codeql/codeql bqrs decode --format=csv --output .cache/callback-taint-eval-v1/fixture-summaries.csv .cache/callback-taint-eval-v1/fixture-summaries.bqrs
../codeql/codeql query run --database .cache/codeql/iot-callback-taint-eval-v1 --additional-packs ../codeql/qlpacks \
  --output .cache/callback-taint-eval-v1/fixture-edges.bqrs src/cwe-queries-cpp/cwe-022/callback_evidenced_edges.ql
../codeql/codeql bqrs decode --format=csv --output .cache/callback-taint-eval-v1/fixture-edges.csv .cache/callback-taint-eval-v1/fixture-edges.bqrs
../codeql/codeql database analyze --additional-packs ../codeql/qlpacks --format=sarifv2.1.0 \
  --output .cache/callback-taint-eval-v1/fixture-unmodeled.sarif .cache/codeql/iot-callback-taint-eval-v1 \
  src/cwe-queries-cpp/cwe-022/callback_taint_fixture_unmodeled.ql
../codeql/codeql database analyze --additional-packs ../codeql/qlpacks --format=sarifv2.1.0 \
  --output .cache/callback-taint-eval-v1/fixture-evidenced.sarif .cache/codeql/iot-callback-taint-eval-v1 \
  src/cwe-queries-cpp/cwe-022/callback_taint_fixture_evidenced.ql
python3 -m unittest discover -s tests/iot_callback_taint -v
```

When reusing an existing database, choose a new path or deliberately pass the builder's `--overwrite`; its overwrite replaces that database. The first query compilation may take several minutes.
