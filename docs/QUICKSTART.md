# IoT_Sentinel: C/C++ initial slice

> The automatic configuration, the supported weakness classes and the evaluation results are described in [the overview](OVERVIEW.md). This page documents the earlier, more manual modes.

This independent backend checks controlled C fixtures for hand-designated source-to-sink paths. A reported path is a **candidate**, not proof of an exploitable vulnerability. Java IRIS remains unchanged.

The experimental CWE-122 copy-length pipeline, including its separate positive and constant-length fixture controls, is described in [heap-copy fixture](../examples/iot-fixtures/heap_copy_length/README.md). It reports input-dependent lengths only; it does not independently establish heap allocation, bounds or exploitation.

The [pointer-depth fixture](../examples/iot-fixtures/pointer_depth/README.md) records exact one- and two-level source nodes, pointer-difference propagation, and a control where downstream taint results overlap despite different source depths.

## Requirements

- Linux, Python 3.10+, `make` and a C compiler.
- CodeQL 2.23.2 bundle with the bundled `codeql/cpp-all` pack version 5.6.1. In this workspace the sibling bundle is found automatically; elsewhere pass `--codeql-path /path/to/codeql/codeql` or set `CODEQL_PATH`. The `qlpacks` directory must be beside the executable.
- No LLM, API key, network, or Python third-party dependencies are required for the checks.

Run the complete offline fixture workflow (both manual baselines and mock-generated comparisons):

```bash
scripts/run_iot_all.sh
```

To run the baseline checks separately:

```bash
scripts/run_iot_smoke.sh
```

The script rebuilds both fixtures and databases, runs candidate extraction and the CWE-78/CWE-22 seed queries, and checks the positive paths, negative controls and SARIF. It overwrites its own generated files under `.cache/`. Results are in `.cache/iot-smoke/` and `.cache/iot-path-smoke/`; each directory contains `results.sarif`, `results.json`, `functions.csv` and `calls.csv`. Initial query compilation can take several minutes.

Then run the offline mock classification and generated-query comparison:

```bash
scripts/run_iot_mock_smoke.sh
```

It expects the baseline command above to have completed successfully. The mock uses explicit rules for the fixture functions; it is not an LLM or a general API classifier. It validates source/sink roles, call targets, argument indices, direction and pointer indirection, writes `.cache/iot-mock-smoke/specifications.json` and `generated/mapping.json`, runs generated queries for both CWEs, then compares actual path endpoints against the manual queries. A deterministic content-addressed cache and bounded retry logic are included.

For individual commands:

```bash
python3 scripts/build_iot_codeql_db.py \
  --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --build-command 'make clean all' --overwrite
python3 src/iris_iot.py \
  --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --cwe CWE-78 --spec-mode seed \
  --output .cache/iot-smoke --overwrite
python3 -m unittest discover -s tests/iot -v
```

Only run builds from trusted source trees: the builder executes the requested build command directly, without network, CPU or memory isolation. Its timeout is not a sandbox. `--source-root` identifies the source used for reporting; the current CLI does not independently verify that it matches an existing database.

The seed and mock recognize fixture-specific request APIs and selected libc functions; they are not general IoT vulnerability detectors. Candidate extraction reports direct calls with one or more arguments, marking direction as unknown. Model integration and contextual review are experimental, and general sanitizer handling is not implemented. See the [overview](OVERVIEW.md) for the current, automatic configuration's results and limitations.

## DeepSeek model classification

`--spec-mode deepseek` uses the hosted DeepSeek API and defaults to `deepseek-flash` with thinking disabled. The request includes observed function names, argument indices and bounded C/C++ source excerpts. Use it only with source code you are authorized to disclose to DeepSeek. This mode is independent of the offline seed and mock modes.

To inspect the exact JSON body before sending it, without reading a key or using the network:

```bash
python3 scripts/preview_deepseek_request.py \
  --source-root examples/iot-fixtures/command_injection --candidate-output .cache/iot-smoke \
  --cwe CWE-78 --output .cache/deepseek-preview-cwe78.json
```

After approving the disclosure, supply a key through `DEEPSEEK_API_KEY` or an existing key file; keys are not written to generated reports or caches:

```bash
python3 src/iris_iot.py --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --cwe CWE-78 --spec-mode deepseek \
  --api-key-file /home/codex/IoT/DeepSeek_API.md --output .cache/iot-deepseek-command
```

A valid response is checked against observed candidates and the supported schema before query generation. The classifier may omit a source or sink; in that case the pipeline fails explicitly rather than silently substituting a seed. Cache identity includes model, prompt and source-context hashes; cache metadata contains model and token counts, not the key. The live API path was verified against both controlled fixtures; see the progress log. A candidate path is not proof of exploitability.

For CWE-22 model output, the validator rejects `system` and `popen` as direct file-path sinks: their command strings are not themselves pathname arguments. The model may retry after this feedback. This is deliberately name-based and can reject a custom function with the same name; an explicitly reviewed manual specification remains available for such a case. It does not check the correctness of other model-selected source or sink roles.

For CWE-78, model-generated `execl` and `execlp` command sinks require `call_condition: "shell_execl_dash_c"` and argument index 3. The generated query then matches only the listed literal shell executable paths and a literal `-c` at argument index 2. This avoids treating ordinary same-index arguments as shell commands in the [controlled example](../examples/iot-fixtures/process_execution/README.md). Dynamic shell paths, aliases, other shells, other argument layouts and `execv` arrays are outside this condition and can be missed. A caller-provided manual specification without the condition is broader and may report non-shell calls. The condition does not establish input control, actual execution, or a missing sanitizer.

Source-context excerpts are subject to a serialized-byte budget. Selection favors distinct called functions and distributes space among their sites; the request records how many sites and files were omitted and marks incomplete context. The candidate function inventory remains complete and is not covered by that byte budget, so the total request is not guaranteed to stay below it. Missing excerpts can change model choices or cause missed findings; see [the development comparison](../benchmarks/BOUNDED_CONTEXT_EVALUATION.md).

As an opt-in experiment, `--candidate-batch-size 128 --max-model-batches 32` partitions the complete inventory by sorted call target and sends one smaller request per batch, with context selected from that batch's call sites. Use the same options with `scripts/preview_deepseek_request.py` to inspect the initial request for each batch; later retry requests also include validation feedback that is not available at preview time. The batch limit is checked before sending; `--batch-attempts` defaults to 2 and may be set from 1 to 3, so the default maximum of 32 batches can produce up to 64 API requests. Every batch must succeed and the combined result must still pass the complete source/sink validation before a query is generated. `batch-progress.json` and `model-attempts.json` retain failures and actual attempts; batch IDs are namespaced when combining specifications. A cached successful batch can be reused on a later run. Fewer candidates per request do not guarantee better accuracy, lower total tokens, or full context coverage; review all generated specifications and measure total costs. The single-request mode remains the default.

## Experimental program-entry source

For CWE-22 or CWE-78 generated queries, `--argv-source` treats the strings in a compiled `main(int, char **)` argument vector as possible input in addition to any model-selected sources. It is off by default and must be supplied to the preview as well as the analysis when both are used. Before contacting the model, the pipeline checks that the database contains a source-defined `main` with a two-level `char` pointer for its second parameter; otherwise this mode fails explicitly. With this built-in source enabled, a valid model response may contain sinks without a separate model-selected source, but a sink is still required.

```bash
python3 src/iris_iot.py --source-root /path/to/source --database /path/to/database \
  --cwe CWE-78 --spec-mode deepseek --argv-source \
  --api-key-file /path/to/key --output .cache/iot-argv-analysis
```

This option recognizes only the specified `main` signature, not arbitrary application callbacks or other entry points. Command-line data can be trusted or controlled by a local user; the model does not establish remote reachability, runtime execution, or a vulnerability. Generated rules are marked low precision and `argv-model.json` describes the assumption. [The entry fixture](../examples/iot-fixtures/entry_parameters/README.md) records positive and constant-input controls.

For CWE-122, `--public-api-size-source` optionally treats integral parameters of defined, non-static, non-member functions with a header declaration as conditional sources. The database is checked for matching entries before model classification; `public-api-entries.csv` records them. Use the same flag in a request preview and analysis. A header declaration does not establish exported visibility or attacker control, and many parameters may be trusted or bounded. The generated copy-length query does **not** establish heap allocation, arithmetic overflow, or a bounds violation. It can report safe bounded copies; see [the library fixture](../examples/iot-fixtures/public_api_size/README.md). This mode is off by default and does not model nested structure fields or callbacks.

`--callback-size-source` is a separate, opt-in CWE-122 mode for integral parameters of source-defined functions whose address is taken. It records matches in `callback-size-entries.csv`, and may be used with `mock`, `manual` or `deepseek` specifications; the request preview must use the same flag. Address-taking does not prove callback registration, dispatch, attacker control, a heap buffer, or a bounds violation. The query can report correctly guarded copies and has incomplete coverage; see [the callback fixture](../examples/iot-fixtures/callback_size/README.md). It cannot be combined with `--public-api-size-source` or `--argv-source` in the same run.

For CWE-22 and CWE-78, the separate opt-in `--callback-buffer-source` uses one-level `char`, `signed char`, or `unsigned char` pointer parameters of source-defined address-taken functions as conditional inputs. The database is checked for matching parameters before model classification, and `callback-buffer-entries.csv` records them. Use the same flag in a DeepSeek request preview and analysis. A model-selected sink is still required; an extra model-selected source is optional. Address-taking alone does not prove registration, dispatch, input control, reachability or absence of sanitization, so findings require review. It is low precision and incomplete; see [the controlled fixture](../examples/iot-fixtures/callback_buffer/README.md). This option cannot be combined with another conditional input source, but can be combined with the separate CWE-22 `--callback-evidence` propagation option.

The separate `--public-api-buffer-source` option uses one-level character-pointer parameters of source-defined, non-static, non-member functions declared in headers as conditional inputs for CWE-22/78. It checks the database before requesting the model and records matching parameters in `public-api-buffer-entries.csv`. Header declarations include internal APIs and do not prove exported visibility, caller control, reachability, or absence of sanitization. This is an opt-in, low-precision approximation, not a vulnerability verdict; use the same flag in request previews, and select only one conditional input model per run. See [the controlled API fixture](../examples/iot-fixtures/public_api_buffer/README.md).

## Experimental narrowed allocation evidence

For CWE-122, `--spec-mode heap-narrowing` runs an offline structural query that looks for a wider integral value assigned to a narrower value, allocation with the narrow value, and copying to the same syntactically matched destination using the original value. It records the assignment, allocation, copy, and both value declarations as related locations. For example:

```bash
python3 src/iris_iot.py --source-root /path/to/source --database /path/to/database \
  --cwe CWE-122 --spec-mode heap-narrowing --output .cache/iot-narrowed
python3 scripts/review_iot_paths.py --sarif .cache/iot-narrowed/results.sarif \
  --source-root /path/to/source --database /path/to/database --cwe CWE-122 \
  --structural-evidence --preview --output .cache/iot-narrowed-preview.json
```

The SARIF locations are structural anchors, **not a source-to-sink path**. The rule does not prove matching runtime objects, absence of mutations, allocation bounds, external input control or exploitability; it intentionally retains guarded copies. It only handles a narrow set of direct assignments and calls. Optional DeepSeek review receives bounded, database-verified source excerpts and stays advisory: original findings are never suppressed. See [the ESP-IDF development comparison](../benchmarks/ESP_IDF_CVE_2026_45542_DEVELOPMENT.md).

For a single command that builds a trusted fixture and runs DeepSeek analysis:

```bash
python3 scripts/run_iot_deepseek.py \
  --source-root examples/iot-fixtures/path_traversal \
  --database .cache/codeql/iot-path-traversal --build-command 'make clean all' \
  --cwe CWE-22 --api-key-file /home/codex/IoT/DeepSeek_API.md \
  --output .cache/iot-deepseek-path --overwrite
```

The actual model-derived fixture outputs may be compared with the earlier manual baselines using `python3 -m unittest discover -s tests/iot_deepseek -v`. The tests depend on those previously generated output files. Cached model classifications avoid repeat API calls when model, prompt, candidate set and source context are unchanged.

## Context review (advisory only)

`review_iot_paths.py` extracts a bounded excerpt around each SARIF path, checks that source files match the supplied CodeQL database source archive, and preserves every original finding. It produces advisory `vulnerable`, `not_vulnerable` or `uncertain` judgments with quoted evidence; a valid quote does not make the model's reasoning infallible. Model suggestions are stored separately; the effective verdict remains `uncertain` pending independent review and no result is automatically suppressed. The database snapshot check confirms file bytes match that database, but SARIF itself does not cryptographically prove which database produced it.

First inspect the generated request bodies before sending source excerpts to DeepSeek:

```bash
python3 scripts/review_iot_paths.py --sarif .cache/iot-context-seed/results.sarif \
  --database .cache/codeql/iot-context-review --source-root examples/iot-fixtures/context_review \
  --cwe CWE-78 --output .cache/context-review-preview.json --preview --overwrite
```

After reviewing and authorizing the preview, run:

```bash
python3 scripts/review_iot_paths.py --sarif .cache/iot-context-seed/results.sarif \
  --database .cache/codeql/iot-context-review --source-root examples/iot-fixtures/context_review \
  --cwe CWE-78 --api-key-file /home/codex/IoT/DeepSeek_API.md \
  --approved-preview .cache/context-review-preview.json --output .cache/context-review-result.json
```

If the SARIF, database archive, source context, request or model changes after the preview, the script refuses to send. A missing or invalid source snapshot, an API error, or an invalid cited quote is retained as an uncertain review and produces a nonzero exit status; the original SARIF is not overwritten. Use `scripts/run_iot_context_smoke.sh` to build the local fixture and run the offline replay checks.

For a helper implementation outside the path windows, add an explicit relative `--context-location FILE:LINE` (up to three). Those extra lines are included in the preview, checked against the database snapshot, and sent to the model only after the exact preview is supplied. Selecting a helper using a known fix is an oracle-guided experiment, not blind detection. Existing pre-policy reports can be normalized without another model request using `scripts/apply_iot_review_policy.py`; it preserves the original report.

To discover nearby direct callees automatically, generate a call-site index from the same CodeQL database and include it in both commands above:

```bash
../codeql/codeql query run --database .cache/codeql/iot-context-review \
  --additional-packs ../codeql/qlpacks --output .cache/context-callees.bqrs \
  src/queries_cpp/fetch_direct_callees.ql
../codeql/codeql bqrs decode --format=csv --output .cache/context-callees.csv .cache/context-callees.bqrs
```

Add `--direct-callee-index .cache/context-callees.csv` when creating the preview and again when reviewing it. For each path, the tool considers direct calls within two lines of a path node, selects at most eight distinct definitions, and skips functions longer than 80 lines or exceeding the 12,000-character total budget. Complete selected function bodies are added to the request and checked against the database source archive. The index is only a navigation aid: the script does not prove that a supplied CSV was generated from the database, the call was resolved correctly, or that a selected function is relevant to security. Indirect calls, macros, longer functions, distant checks and checks beyond the budget can be missed. Review the preview before disclosure; an unchanged preview also binds the exact selected context.

Optional `--callee-distance` (0–12), `--callee-max-lines` (1–200) and `--callee-max-chars` (1,000–24,000 per index and path) can widen this search. When widening it, inspect the preview for extra disclosure and omitted functions. The defaults above are unchanged.

For possible function-pointer targets, run and decode either `src/queries_cpp/fetch_indirect_callees_pointsto.ql` or `src/queries_cpp/fetch_indirect_callees.ql` using the same query/decode commands and pass its CSV as `--indirect-callee-index`. These analyses can disagree or return no targets. An additional field-assignment index from `src/queries_cpp/fetch_field_callback_candidates.ql` can be supplied as `--field-callback-index`; this includes bounded source lines around the assignment along with each candidate definition. Each index may add up to eight candidates and, by default, 12,000 characters per path. **All such targets are possibilities:** field-based matching is not instance-sensitive, registration may occur in an unrelated execution context, and targets may be missing. Each source excerpt is checked against the database archive; the CSV itself and runtime reachability are not authenticated by that check. Pass the same indices and bounds during preview and review.

For an additional static association, run `src/queries_cpp/fetch_callback_object_flow.ql`, decode its result to CSV, and provide `--callback-object-index`. This query looks for a local struct initializer containing a callback and follows the struct object's address to a call through that field. The supplied excerpts include the initialization and address-passing call. It handles only that initializer/address pattern and reports possible static flows; it does not prove runtime execution, a specific branch, unchanged callback contents, or completeness. `src/queries_cpp/trace_callback_instances.ql` produces a separate SARIF visualization of those object flows; use it as supporting evidence, not as a finding of the original CWE.

To add type information for fields near path nodes, run and decode `src/queries_cpp/fetch_field_declarations.ql` against the same database, then pass the CSV as `--field-declaration-index` during both preview and review. At most eight nearby declarations are included per path and omissions are recorded. Source bytes must match the database archive. The index is navigation evidence only: it does not establish runtime values, aliasing or whether a guard is effective.

Add `--second-hop` with `--direct-callee-index` to collect direct callees of selected complete first-hop definitions once. It adds at most eight complete functions per path and obeys the same per-index character and function-length bounds; it does not recursively explore further. The preview labels possible caller functions for each selected second-hop definition. Discovery is bounded and order-dependent, and indirect calls or definitions outside the index can be missed. This option and the resulting source excerpts must appear in both preview and review commands.

## Experimental callback taint evidence

`src/cwe-queries-cpp/cwe-022/CallbackEvidence.qll` combines a possible callback target inferred from local aggregate initialization and static object-address flow with CodeQL's local taint from one callback input buffer to a different output buffer. `callback_evidenced_edges.ql` lists the call, possible target and argument indices; `callback_taint_fixture_evidenced.ql` and `civetweb_upload_evidenced.ql` use those candidate edges in path queries. The separate `fetch_callback_taint_summaries.ql` lists possible input/output taint for address-taken functions without proving registration.

This is an experimental query slice, not an automatically selected `iris_iot.py` mode. It assumes one-level buffer semantics, relies on CodeQL's local models, and recognizes only a subset of callback registrations. The source and sink in the CivetWeb query are still manually selected. Local taint is a may-flow result, not proof of runtime execution or vulnerability; absence of a summary is not a safe verdict. Sanitizers and intervening callback reassignment are not modeled. See [the CivetWeb experiment](../benchmarks/CIVETWEB_CVE_2020_27304.md) for recorded runs and exact limitations.

An additional experimental query family in [the callback registration experiments](../benchmarks/CALLBACK_REGISTRATION_EXPERIMENTS.md) considers direct local field assignments, taint through helper functions, and a narrow case where a callee assigns the callback field on the same pointer. It remains a may-flow approximation and has incomplete registration and mutation coverage. The separate overwrite-pruning experiment is known to miss callbacks changed inside a callee and **must not be used to suppress findings or declare a path safe**; it is retained only as a documented counterexample and is not wired into the CLI.

When a query depends on assumptions or has known limitations, pass the same `--analysis-note '...'` in both preview and review commands. The note is sent as untrusted data in the request and bound to the exact preview; it is not independently validated and cannot make an assumed flow factual. Source snippets in included `.inl` implementation files are supported and undergo the same root and database-snapshot checks as `.c` and `.h` files.

## Guard and potential-write evidence

For a SARIF report already produced against the matching database and source tree, generate a separate local evidence report:

```bash
python3 scripts/report_iot_guards.py \
  --sarif .cache/mongoose-format-flow-v2/after.sarif \
  --source-root .cache/benchmarks/mongoose-7.22 \
  --database .cache/codeql/mongoose-7.22 \
  --output .cache/mongoose-guard-evidence-example --check-writes
```

The output directory must not already exist. Its `report.md` and `report.json` retain the original paths and distinguish broad reachability from the more restrictive same-branch view. The optional write check can identify direct assignments and intervening calls that receive the variable's pointer or address; such a call may only read data. Neither an empty result nor a discovered check proves safety, and aliases, calls without direct pointer arguments, concurrency, and other operations may be missed. No model request is made. See [the write-evidence experiment](../benchmarks/GUARD_WRITE_EVIDENCE.md) for the controlled cases and limits.

## Experimental callback-aware generated paths

For CWE-22 with `mock`, `manual`, or `deepseek` specifications, `--callback-evidence` includes an approximate callback flow model in the generated query. The model looks for selected local struct initializers or field assignments that dominate registration, tracks the object to an indirect field call, and checks whether the possible target may propagate an input buffer to an output buffer across calls. See [the controlled fixture](../examples/iot-fixtures/callback_generated/README.md).

The generated query receives a distinct low-precision rule ID and a self-contained `CallbackEvidenceExtended.qll`; `callback-model.json` records its SHA-256. Optional formatter assumptions and callback evidence can be combined, with both approximation labels in the rule ID. Existing findings are not suppressed. Registration is incomplete, callback fields can be overwritten or changed through aliases, pointer depth is fixed at one, and cross-function may-flow does not prove actual dispatch or execution. No observed flow is not evidence of safety; a new candidate is not proof of a vulnerability. The feature is off by default and does not model sanitizers. The CLI exposes `--threads` (default 2) and `--ram` (default 2048 MB) for CodeQL resource limits.

For a wider experimental comparison, add `--callback-expanded` alongside `--callback-evidence`. This separately labeled mode adds local object aliases, conditionally reachable field assignments, and selected same-pointer assignments in dispatch functions. It preserves the existing mode when the new flag is absent, and records `expanded_may_flow_v1` plus the copied library hash. In a controlled shared-dispatch example it reports a candidate created by combining input and callback behavior from different calls; this is a known false association, not a confirmed vulnerability. Review all candidates and do not infer safety from their absence. See [the comparison](../benchmarks/CALLBACK_TARGET_FLOW_DEVELOPMENT.md).
