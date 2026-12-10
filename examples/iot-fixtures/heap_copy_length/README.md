# Copy-length candidate fixture

This deliberately unsafe fixture is compiled for static analysis only; do not run it. It contains an eight-byte heap destination with (1) a fixture-designated scalar length, (2) a constant-length control, and (3) a length read from a `recv` output buffer. The source bytes and copy length are illustrative, not an end-to-end network exploit.

The experimental CWE-122 seed and generated queries find flows to the scalar third argument of `memcpy`. A tainted copy length by itself does **not** establish a heap allocation, insufficient capacity, missing checks, input reachability or an exploitable overflow. The analysis does not prove that an unreported control is safe. The mock classifier knows these fixture functions by name and is not a general API classifier. The DeepSeek classifier may omit real sources or sinks; absence of a model-selected flow is not a negative security result.

An example local run from the project root (use new output/database names):

```bash
python3 scripts/build_iot_codeql_db.py \
  --source-root examples/iot-fixtures/heap_copy_length \
  --database .cache/codeql/iot-heap-example \
  --build-command 'cc -std=c11 -O0 -fno-builtin -c main.c -o /tmp/iot-heap-example.o'
python3 src/iris_iot.py --source-root examples/iot-fixtures/heap_copy_length \
  --database .cache/codeql/iot-heap-example --cwe CWE-122 --spec-mode seed \
  --output .cache/iot-heap-example-seed --timeout 900
python3 src/iris_iot.py --source-root examples/iot-fixtures/heap_copy_length \
  --database .cache/codeql/iot-heap-example --cwe CWE-122 --spec-mode mock \
  --output .cache/iot-heap-example-mock --timeout 900
```

Run the analyses sequentially: CodeQL may lock a database during a query. `seed` is a hand-selected fixture baseline; `mock` validates deterministic fixture specifications and renders a separate query. `deepseek` sends bounded source snippets to the external API and depends on credentials and network access. All result paths remain candidates.

## Recorded evaluation and limits

In `.cache/iot-heap-seed-v1/` and `.cache/iot-heap-mock-v1/`, the baseline and mock-generated rules each found the scalar-length and network-buffer flows, while the constant-length call was absent. On the same fixture, the recorded DeepSeek Flash classification selected the scalar-return source and the `memcpy` length sink but omitted the `recv` source. The forced rerun of its generated query found one candidate, not the network-buffer candidate. Its classification request used 1,154 tokens and the model result was cached for the subsequent query execution. A recorded model response is not a guarantee that later calls will choose the same specifications.

In the partially compiled pre-patch dnsmasq database, the fixture seed returned no candidates. DeepSeek classification failed validation twice with the initial source excerpt selection and twice again after the context budget was divided between source files: no attempt supplied the required combination of source and sink. No invalid specifications were cached and no model-generated query ran for that project. This does not establish that dnsmasq is safe: the separately targeted case found candidates. At that stage, the generic classifier could not designate the relevant pointer-difference expression as a source or model two levels of indirection. It now supports two-level access, but still cannot designate an arbitrary pointer-difference expression as a source. Context selection remains bounded and can omit essential code.

During this comparison, the first model-generated fixture execution reused a previous generated query's results because both packs had the same logical identity. The pipeline now always passes `--rerun` to CodeQL. That first stale result was replaced and its original SARIF was not retained. Earlier generated-query results from before this fix may likewise need rerunning; the multi-CVE benchmark runner already forced reruns.
