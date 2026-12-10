# Reproducing the evaluation

This page says how to obtain the benchmark, run the baseline and the tool, and count the results the way the paper does.
Everything here uses two scripts: `scripts/iot_bench.py` (cases, builds, baseline; never calls a model) and
`scripts/iot_eval.py` (runs the tool with a model, counts detection).

## What is in the repository and what is not

| Item | Where | In the repository |
| --- | --- | --- |
| The 100 cases: project, advisory, CWE, commits before and after the fix, changed functions, build script | `benchmarks/v0/cases/<id>/` | yes |
| Candidates considered, and `benchmarks/v0/excluded.json` for the ones rejected and why | `benchmarks/v0/candidates/`, `benchmarks/v0/excluded/` | yes |
| Recorded results per case, all four methods | `benchmarks/v0/results/RESULTS.md`, `results.json` | yes |
| One complete finding: SARIF before and after the fix, and what the model selected | `examples/findings/paho-mqtt-cve-2021-41036/` | yes |
| Sources, CodeQL databases, full run output | `.cache/v0/` | no: several GB, rebuilt by the commands below |

87 of the 100 cases have a build script and are rebuilt from the public repository and the commits in `case.json`.
The other 13 (`build.status: legacy_unscripted`) were built by hand early in the project; their sources are public and the
commits are recorded, but there is no script, so on another machine they are rebuilt without a build
(`codeql database create --build-mode=none`) or left out. Leaving them out changes the totals; say so when reporting.

## Requirements

Linux, Python 3.10 or later, `git`, the CodeQL bundle 2.23.2, and the build tools of the projects (CMake, make, autotools;
the packages a case needs are named in the comments of its `build.sh`). About 6 GB of memory per CodeQL process.

```bash
export CODEQL_PATH=/path/to/codeql/codeql
```

## 1. Check the cases and build the databases

```bash
python3 scripts/iot_bench.py validate
```

```bash
python3 scripts/iot_bench.py --codeql "$CODEQL_PATH" build --case paho-mqtt-embedded-c-cve-2021-41036
```

`build` clones the repository, checks out both commits, runs `build.sh` under CodeQL tracing and confirms that the labelled
functions are in the database. Without `--case` it builds every scripted case (many hours).

## 2. Baseline: CodeQL's own security queries

```bash
python3 scripts/iot_bench.py --codeql "$CODEQL_PATH" run --method native --case paho-mqtt-embedded-c-cve-2021-41036
```

This runs the fixed suite `cpp-security-extended` on the same databases the tool uses. No model is involved.

## 3. The tool with a model

```bash
export IOT_LLM_API_KEY=...
python3 scripts/iot_eval.py run my-run --model <model name> --api-base https://<host>/v1 \
    --case paho-mqtt-embedded-c-cve-2021-41036
```

Without `--case` all cases with a database are run. The model is called once per case, on the vulnerable version; the fixed
version is analysed with the same selections. An interrupted run continues where it stopped. The recorded runs used reasoning
switched off (`--api-extra '{"reasoning": {"effort": "none"}}'` on gateways that accept it).

Cost of the recorded runs on 100 cases: Claude Haiku 5.5 10.3 M tokens, about 1.73 USD; GPT-6 Luna 7.2 M tokens, about 0.97 USD;
DeepSeek Flash 7.9 M tokens, 11.98 CNY by the account balance (about 1.7 USD).

## 4. Count

```bash
python3 scripts/iot_eval.py report my-run --baseline --cases
```

The report gives, per method: cases with a result, **detected** (a reported path passes through a function the fix changed;
the measure of the IRIS paper), **alert in fixed function**, **fix told apart** (detected before the fix and no such path
after it), alerts before and after, tokens; then detection per weakness class and the table of cases.

## What to expect

Recorded numbers on all 100 cases (`benchmarks/v0/results/RESULTS.md`):

| Method | Detected | Alert in fixed function | Fix told apart | Alerts |
| --- | --- | --- | --- | --- |
| CodeQL security queries | 20 | 17 | 11 | 2,983 |
| IoT_Sentinel, DeepSeek Flash | 67 | 56 | 18 | 3,568 |
| IoT_Sentinel, Claude Haiku 5.5 | 65 | 55 | 16 | 3,996 |
| IoT_Sentinel, GPT-6 Luna | 60 | 50 | 17 | 2,787 |

A model run is not deterministic: a second run with the same model selects slightly different sources, and a few cases move in
either direction. The baseline row is deterministic for a given CodeQL version.

## The representative finding without any setup

```bash
python3 src/iot_sentinel.py compare examples/findings/paho-mqtt-cve-2021-41036/before.sarif \
    examples/findings/paho-mqtt-cve-2021-41036/after.sarif
```

prints the one alert the fix of CVE-2021-41036 removes (`MQTTClient.c:121`, source at `MQTTClient.c:93`).
The SARIF files open in any SARIF viewer; `specifications.json`, `entry-specifications.json` and
`transport-specifications.json` in the same directory are what the model selected, each with its reason.

## Honest limits of this evaluation

- The cases were visible while the detector was developed; there is no untouched test set in the final numbers.
- Each model was run once on the full set.
- Ground truth is the set of functions the fix changed. "Detected" is a position match; it does not prove exploitability.
- No hand-labelled false-positive rate exists for the final version; alert counts are reported instead.
- The models may have seen these public vulnerabilities in training.
