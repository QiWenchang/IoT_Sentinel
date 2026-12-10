# Using IoT_Sentinel in a continuous pipeline

IoT_Sentinel is built to run without a person: one command per repository and version, machine-readable output, and a second
command that compares two versions. This is what a continuous evaluation pipeline such as SafeIoT needs from a
vulnerability-detection stage.

## The stage

Input: a repository address (or a checked-out directory) and a version. Output: SARIF per weakness class, and `analysis.json`.

```bash
python3 src/iot_sentinel.py analyze https://github.com/<owner>/<project>@<tag or commit> \
    --name <project>-<version> --cwe all --model <model> --api-base https://<host>/v1 --workspace out
```

- **No build environment needed.** `--build-mode auto` tries a real build and falls back to reading the sources without
  building; `--build-mode none` skips the build, which suits firmware that only cross-compiles. The mode used is recorded.
- **Any model.** A hosted model, or a local server so that no code leaves the pipeline host.
- **Exit status.** 0 when the analysis ran, also when it found alerts; non-zero when it could not run.
- **Output.** `out/analyses/<name>/<CWE>/barrier/before/results.sarif` (standard SARIF 2.1.0, with full paths), and
  `out/analyses/<name>/analysis.json` (classes, alert counts, how the database was created, model used).

## Continuous evaluation: compare a version with the previous one

```bash
python3 src/iot_sentinel.py compare <project>-<old version> <project>-<new version> --workspace out --fail-on-new
```

prints the alerts that disappeared, the alerts that are new, and the number unchanged; with `--fail-on-new` the exit status
is 1 when the new version has an alert the old one did not. Alerts are matched by the text of their source and sink lines, so
moved lines do not count as changes. `--json` gives the same as JSON.

The web interface shows the same comparison for two analyses started from the page. Two separate analyses each ask the model
for its selections, so a difference can also come from a different selection; in the benchmark the fixed version reuses the
selections made on the vulnerable version.

This is the same comparison the benchmark uses: on the 100 cases the "old version" is the vulnerable commit and the "new
version" the fixed one. For example, the fix of CVE-2021-41036 in Paho MQTT Embedded C removes exactly one alert:

```bash
python3 src/iot_sentinel.py compare examples/findings/paho-mqtt-cve-2021-41036/before.sarif \
    examples/findings/paho-mqtt-cve-2021-41036/after.sarif
```

Two uses in a pipeline:

- **A new release of a product**: new alerts are what a reviewer looks at first; alerts that disappeared document what a fix removed.
- **A new version of the tool or the model**: re-run `scripts/iot_eval.py` on the benchmark and compare detection with the
  recorded table, so that a change that loses known vulnerabilities is noticed (`docs/REPRODUCING.md`).

## Example job

`examples/ci/iot-sentinel.yml` is a GitHub Actions workflow that analyses the repository it is placed in on every push to the
main branch and every pull request, uploads the SARIF to the code-scanning view and keeps the results as an artifact.
The same three steps work in any CI system: install the CodeQL bundle, check out IoT_Sentinel, run `analyze`.

## Cost and time

One analysis of one class calls the model a handful of times on function lists and short code snippets, not on the whole
code base. On the benchmark the average is about 100,000 tokens and one to two cents per case with a small hosted model;
most of the time goes to CodeQL (minutes for a library, longer for a full firmware tree).

## What the stage does not do

It does not confirm exploitability, does not analyse binaries, and does not cover the cloud or mobile side of a product.
Every alert is a candidate for review: see `docs/FINDINGS.md`.
