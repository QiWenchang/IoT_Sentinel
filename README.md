# IoT_Sentinel

**Vulnerability detection for the C and C++ source code of IoT devices, with a language model and CodeQL.**

IoT_Sentinel takes a repository (a GitHub address or a local directory), creates its CodeQL database, lets a language model
select where external data enters *this* code base, and lets CodeQL search for data-flow paths from those entry points to
dangerous operations. Every alert comes with its full path and its attack surface, so a reviewer reads evidence, not a verdict.

It is an adaptation of [IRIS](https://arxiv.org/abs/2405.17238) (ICLR 2025, Java) to device software. What is specific to IoT:

- **Built-in device knowledge.** Packet buffers of lwIP, Zephyr, FreeRTOS-Plus-TCP and NetX Duo, messages of MQTT, CoAP and
  Modbus, the configuration store (`nvram`, OpenWrt `uci`), embedded file systems (FatFs, LittleFS, SPIFFS).
- **Entry points that a generic analyzer does not see.** Handlers the network stack calls, request fields stored in structs,
  transport callbacks behind function pointers: static analysis lists the candidates, the model picks the ones that carry external data.
- **Attack surface on every alert.** Raw packet, network service, wireless link, management web interface, IPC, peripheral.
- **A benchmark of 100 real device vulnerabilities**, each built before and after its fix (`benchmarks/v0`).

## Requirements

- Linux, Python 3.10 or later (standard library only), `git`.
- The [CodeQL bundle](https://github.com/github/codeql-action/releases) (tested with 2.23.2). Put `codeql` on `PATH`, set `CODEQL_PATH`, or pass `--codeql-path`.
- A model behind an OpenAI-compatible API: a hosted service or a local server (for example Ollama). The key is read from
  `IOT_LLM_API_KEY` or from `--api-key-file`.
- To build a project for an exact database: its own build tools. Without them the tool still works (see below).

## Quick start: one command

```bash
git clone https://github.com/QiWenchang/IoT_Sentinel.git
cd IoT_Sentinel
```

### In the browser

```bash
python3 src/iot_sentinel.py gui --codeql-path /path/to/codeql/codeql
```

This is the only command. It starts a local page (`http://localhost:8765`) and opens it in the browser; everything else is done
there:

1. **Analyse a repository.** The form has four steps: the repository (a GitHub address, `<url>@<ref>` for a branch, tag or
   commit, or a local directory), what to look for (the weakness classes, each with a one-line meaning), the model (the base
   URL of any OpenAI-compatible API, the model name and the key; buttons fill in common services), and start. *Fill in an
   example* enters a small public library at the commit before a known fix, so that only the model is left. How the database
   is created, an existing database and the CodeQL path are under *Advanced options*. The key is handed to the local
   analysis process only; it is not written to disk.
2. **Progress.** The page shows the current step and the end of the log while the repository is fetched, the database is created
   and each class is analysed.
3. **Results.** The alerts, the selected path step by step with the code, the attack surface, and what the model selected and why.
   For benchmark runs, the vulnerable and the fixed version side by side.
4. **Compare two versions.** Analyse a second version of the same repository, open it, and choose the earlier analysis under
   *Comparison of two versions*: the page lists the alerts that are gone, the new ones and the number unchanged.

5. **Benchmark results.** The page opens with your own analyses only (none at first). The *Benchmark results* button shows the
   recorded results on the 100 benchmark cases: the summary per method and, per case, which method detected it. A click on
   a row opens the case with one card per method (the CodeQL baseline and each model); selecting a card shows what that
   method reported: its alerts and paths and, for a model, what the model selected. The repository carries the summary of
   every case; the alerts and paths appear once the runs are on the machine (see [docs/REPRODUCING.md](docs/REPRODUCING.md)).

The page runs on your machine; only the requests to the model you chose leave it. `--no-browser` starts it
without opening a browser, `--port` changes the port. Analyses started from the command line appear under *My analyses* too.

### On the command line (for scripts and CI)

```bash
export CODEQL_PATH=/path/to/codeql/codeql
export IOT_LLM_API_KEY=...

# a GitHub repository
python3 src/iot_sentinel.py analyze https://github.com/eclipse-paho/paho.mqtt.embedded-c \
    --model <model name> --api-base https://<host>/v1

# a local directory
python3 src/iot_sentinel.py analyze /path/to/firmware --model <model name> --api-base https://<host>/v1
```

The command fetches the repository when it is remote, creates the CodeQL database, analyses each weakness class and prints the
number of alerts and the SARIF files. `--cwe` selects the classes (default `CWE-122 CWE-78`; `--cwe all` for every class).
A GitHub address may name a branch, tag or commit: `.../tree/<ref>` or `<url>@<ref>`; `owner/project` is short for GitHub.

### How the database is created

| Mode (`--build-mode`) | What happens |
| --- | --- |
| `auto` (default) | A real build is tried first: your `--build-command`, or CodeQL's own build detection (CMake, configure, make). If no build works, the sources are read **without building**. |
| `build` | Only the real build; an error if it fails. |
| `none` | No build at all. Works for any C or C++ tree, also firmware that only cross-compiles. |

A database from a real build is exact. Without a build, macros and include paths are guessed, so some paths are missed; the
tool says which mode it used and records it in `analysis.json`. `--database` uses a database you already have.

## Weakness classes

| Class | CWE | Dangerous operation |
| --- | --- | --- |
| Memory write | CWE-120, 121, 122, 787 | copy lengths, unbounded string copies, index writes, hand-written copy loops |
| Out-of-bounds read | CWE-125 | read lengths and offsets taken from external data |
| Command injection | CWE-78 | `system`, `popen`, `exec` arguments, standard input of a child process |
| Path traversal | CWE-22 | libc file calls; FatFs, LittleFS and SPIFFS interfaces |
| Format string | CWE-134 | `printf` family and the firmware's own formatting routines |
| Hard-coded secrets, TLS check off | CWE-798, 321, 295 | constant credentials and keys; verification switched off |

## Results

On the 100 benchmark cases; a case is *detected* when a reported path passes through a function the fix changed (the measure of the IRIS paper).

| | Detected | Alert in the fixed function | Fix told apart | Alerts |
| --- | --- | --- | --- | --- |
| CodeQL, its own security queries | 20 | 17 | 11 | 2,983 |
| IoT_Sentinel, DeepSeek Flash | 67 | 56 | 18 | 3,568 |
| IoT_Sentinel, Claude Haiku 5.5 | 65 | 55 | 16 | 3,996 |
| IoT_Sentinel, GPT-6 Luna | 60 | 50 | 17 | 2,787 |

The three models were run on the same version of the detector with the same prompts. The benchmark cases were visible during
development, and each model was run once. Per-case results: [benchmarks/v0/results/RESULTS.md](benchmarks/v0/results/RESULTS.md). How to reproduce them,
including the CodeQL baseline: [docs/REPRODUCING.md](docs/REPRODUCING.md). More: [overview](docs/OVERVIEW.md).

## Comparing two versions, and continuous use

```bash
python3 src/iot_sentinel.py compare <earlier analysis> <later analysis> --fail-on-new
```

lists the alerts a newer version removed and added; with `--fail-on-new` the exit status is 1 when there is a new alert. The web
interface shows the same comparison. Each analysis has its own model selections, so a difference between two analyses can also come
from a different selection, not only from the code.
A recorded example, the fix of CVE-2021-41036 in the Paho MQTT client, needs no set-up:

```bash
python3 src/iot_sentinel.py compare examples/findings/paho-mqtt-cve-2021-41036/before.sarif \
    examples/findings/paho-mqtt-cve-2021-41036/after.sarif
```

How the tool fits a continuous evaluation pipeline, with an example CI job: [docs/SAFEIOT_PIPELINE.md](docs/SAFEIOT_PIPELINE.md).

## What a finding means

Three states that are never merged: **confirmed against a known fix** (benchmark cases only), **candidate that needs manual
review** (every alert on your own code), and **unsupported or not verifiable** (binaries, other languages, weakness classes
outside the table above, code that is not in the database). Details: [docs/FINDINGS.md](docs/FINDINGS.md).

## Extending

A new product needs no rule. Adding a protocol stack, a dangerous operation, a weakness class, a benchmark case, another
model or another baseline tool: [docs/EXTENDING.md](docs/EXTENDING.md).

## Limits

- Every alert is a **candidate**. Whether the input is attacker-controlled and the bound is really missing needs review; there are many alerts per project.
- Results depend on what the model selects; two models do not report the same alerts.
- Source snippets are sent to the model's API. Use a hosted model only for code that may be disclosed, or a local model.
- Without a build the database is less exact.

## Repository layout

| Path | Content |
| --- | --- |
| `src/iot_sentinel.py` | the entry point: `analyze`, `compare`, `gui` |
| `src/iris_iot.py`, `src/iot/` | the detector: candidates, model selection, query generation |
| `src/iot_gui.py`, `src/iot/gui/` | the local web interface |
| `benchmarks/v0/` | the 100 benchmark cases, and the recorded results per case (`results/`) |
| `scripts/iot_bench.py`, `scripts/iot_eval.py` | benchmark builds and the CodeQL baseline; runs with a model and the detection counts |
| `examples/findings/`, `examples/ci/` | a complete recorded finding; an example CI job |
| `examples/iot-fixtures/` | small synthetic C programs used by the tests |
| `tests/iot/` | unit tests: `python3 -m unittest discover -s tests/iot` |
| `docs/` | reproduction, extension, meaning of findings, pipeline use, overview |

## Credits and license

Built on IRIS by Ziyang Li, Saikat Dutta and Mayur Naik ([paper](https://arxiv.org/abs/2405.17238), [upstream repository](https://github.com/iris-sast/iris)). See [LICENSE](LICENSE).
