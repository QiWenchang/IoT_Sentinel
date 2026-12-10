# Extending IoT_Sentinel

Where to add a product, a protocol stack, a weakness class, a rule or a test case. Run the unit tests after any change:

```bash
python3 -m unittest discover -s tests/iot
```

## A new product or repository

Nothing to add. Point the tool at it:

```bash
python3 src/iot_sentinel.py analyze <GitHub address or directory> --model <model> --api-base https://<host>/v1
```

If the project needs a special build, pass it with `--build-command`; if it cannot be built on this machine, `--build-mode none`.
The model selects the entries of external data in that code base, so no per-project rule is written by hand.

## A new protocol stack or device interface

Built-in knowledge lives in `src/iot/domain.py`.

- **`MODELS`**: one line per place where external data appears without a `recv` call. Four kinds:

  ```python
  {'kind': 'field',    'struct': 'pbuf', 'field': 'payload', 'role': 'data',   'surface': 'network.packet', 'stack': 'lwIP'}
  {'kind': 'global',   'name': 'uip_buf',                     'role': 'data',   'surface': 'network.packet', 'stack': 'uIP'}
  {'kind': 'return',   'function': 'nvram_safe_get',          'role': 'data',   'surface': 'config.store',   'stack': 'nvram'}
  {'kind': 'argument', ...}   # a function that fills one of its arguments; see the existing entries
  ```

  `role` is `data` or `length`; `surface` is one of the keys of `SURFACES`. Take struct, field and function names from the
  upstream headers of the stack. A model whose names do not occur in a project matches nothing, so adding one is safe for
  other projects.
- **`SURFACES`**: the attack surfaces and the attacker position of each. Add one only when a new way of reaching a device
  does not fit the existing ten.
- **`CONFIG_STORES`**: setter and getter pairs of key-value stores (`nvram_set`/`nvram_get`, `uci`). A value written under
  a key and read back under the same key becomes a flow.
- File-system interfaces used as path sinks: `FILE_SINKS` in the same file.

Add a small C fixture under `examples/iot-fixtures/<name>/` and a test in `tests/iot/test_domain.py` that the model appears
in the generated query.

## A new dangerous operation (sink) in an existing class

- Memory writes and reads: `LENGTH_WRITERS` and `LENGTH_READERS` in `src/iot/query_generator.py`, and the sink predicates
  generated there (string copies, index writes, copy loops).
- Formatting routines of a firmware: `src/iot/format_models.py`.
- Functions that pass taint on (byte-order conversion, string length, variadic wrappers): the `render_*_step` functions in
  `src/iot/domain.py`.

Project-specific sinks need no code: the model selects them from the candidate list of the analysed project.

## A new weakness class

1. Add the class to `--cwe` in `src/iris_iot.py` and to `CLASSES` in `src/iot_sentinel.py`.
2. Taint-shaped class: add the query template (see `src/cwe-queries-cpp/` and `generate()` in `src/iot/query_generator.py`)
   and the description the model reads in `src/iot/prompts.py`.
   Constant-shaped class (a fixed value where a secret or a check should be): follow `src/iot/secure_constants.py`.
3. Add the class to `GROUP` in `scripts/iot_eval.py` so that reports count it.
4. Add a fixture and a test, then at least one benchmark case.

## A new benchmark case

1. Write the candidate record (project, advisory, commits before and after the fix, changed functions) into a file under
   `benchmarks/v0/candidates/`, following the shape of the existing files there.
2. `python3 scripts/iot_bench.py validate-candidates benchmarks/v0/candidates/<file>.json`
3. `python3 scripts/iot_bench.py promote <candidate id>` creates `benchmarks/v0/cases/<id>/` with `case.json` and an empty `build.sh`.
4. Fill in `build.sh` (it runs in the source root under CodeQL tracing), then
   `python3 scripts/iot_bench.py build --case <id>`; this also resolves the line ranges of the labelled functions.
5. `python3 scripts/iot_bench.py validate`

Rules that keep the benchmark honest: the label is the set of functions the fix changed, taken from the fix commit and never
from tool output; a case whose labelled function is not in the database is not counted.

## Another model

Any OpenAI-compatible endpoint works: `--model`, `--api-base`, and the key in `IOT_LLM_API_KEY` or `--api-key-file`.
A local server (for example Ollama) keeps all code on the machine. `--api-extra` merges a JSON object into each request
(for example to switch reasoning off). The model client is `src/iot/llm.py`.

## Another baseline tool

Any tool that writes SARIF can be scored on the same cases:

```bash
python3 scripts/iot_bench.py import-run --method <name> --case <id> --version before --sarif <file>
python3 scripts/iot_bench.py score --output .cache/v0/reports/<name>
```
