# Pointer-depth and pointer-difference fixture

This fixture is compiled for static analysis only. A manually designated function updates a cursor through `unsigned char **`; another writes a byte through the same type. Both are treated as experimental sources, not as proven network input. The sink is the scalar length argument of `memcpy` into an eight-byte heap allocation. A fixed-length call is included as a control.

The specification now maps indirection 1 and 2 to CodeQL's exact `asDefiningArgument(1)` and `asDefiningArgument(2)` nodes. The former generated query used `asDefiningArgument()` with no depth, which CodeQL interprets as any supported depth. Return and sink expressions are also rendered with an explicit depth. For CWE-122, the schema accepts 0, 1 or 2 as appropriate; a source output argument cannot use 0. C types and the model's semantic claims are not independently validated.

| Designated source | Depth | Recorded result | Meaning in this fixture |
| --- | ---: | ---: | --- |
| `iot_set_cursor` output argument | 1 | 1 result, 1 path | Updated pointer reaches `end - cursor`, then copy length |
| `iot_set_cursor` output argument | 2 | 0 | No path recorded by this query |
| `iot_set_byte` output argument | 1 | 1 result, 1 path | Byte-length call also reported |
| `iot_set_byte` output argument | 2 | 1 result, 1 path | Byte-length call reported |

The fixed-length control was absent in all four outputs. **Exact source-node depth does not make all downstream taint paths mutually exclusive:** the byte example appears for both depths. The analysis is a may-flow approximation; these observations do not prove which runtime memory is attacker-controlled, a buffer overflows, or an unreported path is safe.

The results are `.cache/iot-pointer-depth-queries-v2/{cursor-depth1,cursor-depth2,byte-depth1,byte-depth2}.sarif`. For parallel evaluation, four copies of one CodeQL database were used; each copied `src.zip` had SHA-256 `f7fe72ec8922042c0b161fe93b21cf7f61f14d393eabcd42efc3bda248047633`. These are copies, not independent builds. The queries were forced to rerun, and their rule IDs were made distinct to avoid query-cache collisions.

To repeat sequentially from the project root with new paths:

```bash
python3 scripts/build_iot_codeql_db.py --source-root examples/iot-fixtures/pointer_depth \
  --database .cache/codeql/iot-pointer-example \
  --build-command 'cc -std=c11 -O0 -fno-builtin -c main.c -o /tmp/iot-pointer-example.o'
python3 examples/iot-fixtures/pointer_depth/generate_queries.py .cache/iot-pointer-example-queries
for name in cursor-depth1 cursor-depth2 byte-depth1 byte-depth2; do
  ../codeql/codeql database analyze --additional-packs ../codeql/qlpacks --threads=2 --ram=2048 \
    --rerun --format=sarifv2.1.0 --output ".cache/iot-pointer-example-queries/${name}.sarif" \
    .cache/codeql/iot-pointer-example ".cache/iot-pointer-example-queries/suite/${name}.ql"
done
```

The separate dnsmasq experiment uses the same explicit one-level output semantics for `extract_name` argument 2, meaning the updated pointer value `*pp`, not two-level pointed-to data. See [the dnsmasq case](../../../benchmarks/DNSMASQ_CVE_2020_25683.md) for its manually selected source, results and limits.
