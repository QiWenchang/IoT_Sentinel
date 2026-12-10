# IoT_Sentinel: automatic configuration, weakness classes and results

This page describes the automatic detector as it stands, what makes it specific to device software, how
it was evaluated and what it does not do. The older [quickstart](QUICKSTART.md) page documents an
earlier, more manual mode.

Every result of the tool is a **candidate for review**. A model selection is an assumption, a reported
path is a possible flow, and the absence of a result is not evidence of safety.

## Running it

The shortest way is one command that takes a GitHub address or a local directory, creates the CodeQL database and analyses it:

```bash
python3 src/iot_sentinel.py analyze https://github.com/owner/project --model <model name> --api-base https://<host>/v1
python3 src/iot_sentinel.py analyze /path/to/firmware --build-command "make -j4"
```

The database is created by a real build when one works (the given `--build-command`, otherwise CodeQL's build detection) and
without building otherwise (`--build-mode auto`, the default; `build` and `none` force one of the two). A database made without a
build is less exact, and the mode used is recorded in `analysis.json`. Checked end to end on Paho MQTT Embedded C: fetched from
GitHub and built automatically (9 alerts for CWE-122), and from a local copy without building (4 alerts; the path of
CVE-2021-41036 was reported with the built database in the benchmark run, not in this run without a build). The rest of this
section describes the underlying detector command, which the one-command entry point calls.

Input-driven weaknesses (memory writes, command injection, path traversal, format strings) use one fixed
configuration. The model selects on the vulnerable snapshot; a second snapshot of the same project can
reuse the selections so that the two runs are comparable.

```bash
python3 src/iris_iot.py --cwe CWE-122 \
  --source-root <source tree> --database <CodeQL database> --output <new directory> \
  --spec-mode llm --api-key-file <key file> \
  --model-entries --model-fields --model-transports --iot-models --barriers --memory-sinks
```

`--cwe` is `CWE-122` for every memory-write class (CWE-120/121/122/787; add `--memory-sinks`),
`CWE-78`, `CWE-22` or `CWE-134` (leave `--memory-sinks` out).

| Option | What it adds |
| --- | --- |
| `--model-entries` | The model chooses which callback, API and `main` parameters carry external data. |
| `--model-fields` | The model chooses struct fields that hold request or message data; every read of one is a source. |
| `--model-transports` | The model chooses transport receive callbacks: function-pointer fields through which a library reads its peer. |
| `--iot-models` | Built-in device knowledge: packet buffers of RTOS and network stacks, device-protocol messages, the configuration store as a second-order path, embedded file-system interfaces as path sinks, firmware formatting routines, and an attack-surface label on every result. |
| `--memory-sinks` | Unbounded string copies, array-index writes and loop-bounded writes, besides copy lengths. |
| `--barriers` | Drops a candidate behind a recognised length guard (memory) or a model-designated in-place sanitiser (paths, commands). A wrong guard removes a real candidate. |
| `--reuse-specifications` | With `--spec-mode manual`: the selections come from another snapshot; those that do not exist here are dropped and recorded. |

Reuse on a second snapshot: `--spec-mode manual --reuse-specifications --specifications <first>/specifications.json`
plus `--entry-specifications`, `--field-specifications` and `--transport-specifications` pointing at the
files of the first run.

### Choosing the model

Any model behind an OpenAI-compatible chat-completions API can be used; nothing in the method depends on
one provider. Without further options the DeepSeek API and `deepseek-flash` are used.

| Option | Meaning |
| --- | --- |
| `--model <name>` | The model name as the API expects it. |
| `--api-base <url>` | Base URL of the API, for example `https://host/v1`, or `http://localhost:11434/v1` for a model served on the same machine. |
| `--api-key-file <file>` | A file holding the key (or set `IOT_LLM_API_KEY`). A local server may need none. |
| `--api-timeout <seconds>` | Time allowed for one answer (default 90); slow or local models need more. |
| `--api-extra <json>` | Fields added to every request, for a switch only one provider knows, for example `'{"enable_thinking": false}'`. |

Servers differ in which request fields they accept and models differ in how strictly they answer with JSON
only. The request layer (`src/iot/llm.py`) absorbs this: a request the server rejects is sent again in a
plainer form (no reasoning switch, other name for the output limit, no fixed temperature, no JSON response mode), an answer cut
at the output limit is asked for again with more room (models that reason before answering need it), and
JSON wrapped in a code fence, a reasoning block or prose is unwrapped. Every request asks for an answer without
reasoning, in the spelling of the DeepSeek API; a provider with another switch for it needs `--api-extra`.
The prompts were written against
`deepseek-flash` and are sent unchanged to every model. The source excerpts in the requests go to whoever
runs the API: use a hosted model only with code you may disclose to it. `--spec-mode deepseek` is the older
name of `--spec-mode llm`.

Constant-driven weaknesses have no external input; the options above do not apply:

```bash
python3 src/iris_iot.py --cwe CWE-798 --source-root <tree> --database <db> --output <dir> \
  --spec-mode llm --api-key-file <key file>     # or the default seed mode: built-in catalogue only
```

`--cwe` is `CWE-798` (hard-coded credential), `CWE-321` (hard-coded key) or `CWE-295` (verification
switched off). Reuse on a second snapshot: `--spec-mode manual --reuse-specifications --specifications <first>/constant-specifications.json`.

### Web interface

```bash
python3 src/iot_gui.py
```

Then open `http://127.0.0.1:8765`. The page needs nothing beyond the Python standard library and a browser.

- **Recorded runs** (`--results`, default `.cache/v0`): one table per run with, for every case, whether a
  reported path passes through a function the fix changed, whether an alert lies in such a function and the
  alert counts before and after the fix. Filters by project, weakness class and outcome.
- **One case**: its alerts on either snapshot; for an alert, each reported path step by step from the source
  to the sink with the source lines around every step, steps inside a fix-changed function marked. Two more
  tabs show what the model selected (library functions, entry parameters, fields, transports, with its
  reasons) and the attack-surface labels.
- **New analysis**: a source directory, optionally a build command or an existing CodeQL database, the
  weakness classes, and the model (name, API base URL, key, extra request fields). The page builds the
  database when none is given, runs `iris_iot.py` once per class with the configuration above and shows
  the log; the finished analysis appears in the run list (stored under `--workspace`, default `.cache/gui`).

The page is in Chinese or English: it follows the browser's language, the button beside "Analyse a
repository" switches, and `?lang=en` forces one. The address keeps the place (`#run`, `#run/case/version`,
`#run/case/version/alert`), so a view can be reopened or linked.

The server listens on the loopback interface only. The key typed into the page is passed to the analysis
process through its environment and is not written to disk or to the log. A request that starts work must
carry a token served with the page, so another site open in the same browser cannot start one. One analysis
runs at a time. As on the command line, source excerpts go to whoever runs the model's API.

## Weakness classes

| Class | Origin | Destination |
| --- | --- | --- |
| CWE-120/121/122/787 | external data | copy length, unbounded string copy, written index, bound of a writing loop |
| CWE-125 | a value taken from external data; the received length minus something, when the length was not checked first | read length, index of an element that is read, amount a pointer is moved by, integer bound of a reading loop, a scan that ends only at a marker in the data |
| CWE-78 | external data | shell command string |
| CWE-22 | external data | file path, including embedded file systems (Zephyr `fs_*`, FatFs, LittleFS, SPIFFS, FreeRTOS+FAT) |
| CWE-134 | external data | format argument of any formatting call: printf and syslog families, functions with a format attribute, project wrappers that forward their format, variadic library functions with a `format`/`fmt` parameter |
| CWE-798 / CWE-321 | compile-time constant (string literal, constant byte table, C++ string built from a literal) | credential or key slot |
| CWE-295 | compile-time constant | a slot that switches peer verification off or weakens it |

A "slot" is an argument of a function, a struct field, the variable a constant is compared with, or the
value a function returns. A catalogue names the slots of Mbed TLS, wolfSSL/wolfCrypt, TinyCrypt,
OpenSSL, libcurl, libmosquitto, Paho MQTT, ESP-IDF and libcoap, checked against their public headers.
For the project's own wrappers a query lists slots by a broad lexical pre-selection and the model chooses
among them from names and types. Constant values of secrets are never sent to the model.

### Out-of-bounds reads (CWE-125)

A parser of a device protocol reads at offsets and for lengths that the message itself states, so a read
past the received bytes is the most common memory error in such code. The read class (`--cwe CWE-125
--memory-sinks`) uses the same sources, flow steps and guards as the write class and differs in two ways.

- **Sinks are where a value decides how far or where memory is read**: the length argument of the
  standard reading functions (`memcpy`, `memcmp`, `memchr`, `send`, `write`, `fwrite` and their
  variants), the index of an array element that is read, the integer added to or subtracted from a
  pointer, the integer bound of a loop that reads through its counter or cursor, and a loop that reads
  until it meets a marker (a continuation bit, a delimiter) without any limit on its cursor. The model
  adds the project's and libraries' own length-taking readers (checksum, hash, send wrappers, functions
  that advance a buffer cursor); a selected sink must be an integer argument. A read of a fixed-size
  array whose index is proved in range by range analysis or a constant mask is left out, and so are
  lookups in the character-class tables of the C library (`isdigit`, `tolower`).
- **A comparison with a constant is not a bound for a read from a message.** The number of bytes
  available is a runtime quantity, so `n > MAX_ITEMS` does not limit the read; the guard must compare
  with another runtime value. A pointer move also counts as checked when the position it computes, or
  its amount, is compared afterwards.
- **The number of bytes received is not a source as it stands.** Reading as many bytes as arrived is in
  bounds by definition. It becomes a source where something is subtracted from it and nothing compared it
  first (`len - 4`, `len -= header`): a message shorter than the parser assumes makes the difference wrap.
  The integer members of a buffer object (pointer plus length) are treated the same way.

Not covered: a fixed-size field read from a message that is too short when neither a value from the
message nor a subtraction is involved (`get_u16(p)` with no check of the bytes left), and string
functions applied to data that is not terminated.

## What is specific to device software

- Sources are where a device stack hands data to application code, not only libc receive calls: packet
  buffers, protocol message structures, transport callbacks registered by the application, scatter
  buffers of `recvmsg`, length members of length-plus-pointer fields produced by protocol compilers.
- Bytes filled by a receive call are a source whether or not the model selects the function: `recv`,
  `recvfrom`, `read` and their counterparts in OpenSSL, mbedTLS, wolfSSL, GnuTLS, lwIP, Zephyr and
  FreeRTOS-Plus-TCP, and project functions that pass a parameter straight on to one of them. A struct
  member that is used as such a receive buffer is a source at every read of the bytes it points to
  (`src/queries_cpp/Receive.qll`). A helper that both receives into and sends from the same parameter is
  not treated as a receive wrapper, and the pointer stored in the member is not itself external.
- Every source carries an attack surface (network service, raw packet, wireless link, management web
  interface, IPC bus, peripheral, configuration store, local command line) and the attacker position it
  implies; results are ordered by exposure.
- Values written to the configuration store and read back later are followed as a second-order path.
- Firmware idioms are modelled: byte-order conversion, formatting routines the firmware brings itself,
  nested members reached through pointers, file-system interfaces compiled into the image, the length
  of an external string (`strlen`, for memory writes only) and text passed through variable arguments.
- Memory-write sinks include the hand-written string copy (`while (*s) *d++ = *s++`, also up to a
  delimiter) when neither position has a limit: loops over characters or bytes only, one result per
  loop, and not when the written position is compared with an end pointer or the loop rewrites its own
  buffer. Two safe uses of `strlen` are excluded with barriers: a
  destination allocated in the same function from the length of the same string, and a length measured
  on the destination itself (`strncat(d, s, size - strlen(d))`, `d[strlen(d) - 1] = 0`).
- Command sinks include text written to the standard input of a started program (`fprintf`, `fputs`,
  `fwrite` on a stream opened with `popen(…, "w")`).
- Entry candidates are shown to the model most entry-like signature first: a byte buffer together with
  an integer, then other pointers, integer-only functions last; within a group callbacks and `main`
  before API functions. Earlier selections on 85 projects show that the signature shape predicts a
  selection (about one in five for a byte buffer with an integer, whatever the kind of function) and the
  kind of function does not. Programs a build system generates to probe the compiler are not candidates.
- The constant-driven classes target what is shared by every unit built from one image.

## Evaluation

Benchmark v0 ([format](../benchmarks/v0/README.md)) holds 100 cases (81 until 2026-12-07, when three out-of-bounds read cases and then sixteen more cases were added), each a public fix with a built
vulnerable and fixed snapshot. Families are assigned to development or test by a rule fixed before any
case was analysed; a family that was looked at during development is a development case whatever the rule
says. The detector was frozen at commit `80d6bce` and then run **once** on the 34 test cases that existed
at that time.

Two ways of counting are used. *IRIS counting* follows the IRIS paper: a case is detected when a
reported path passes through a function the fix changed; false discovery rate is the share of reported
paths that do not, averaged over cases. *Statement counting* is stricter: the vulnerable statement itself
is reported, and "told apart" means the alert is gone in the fixed snapshot.

### Frozen detector on the 34 test cases

| | Detected (IRIS counting) | Avg. FDR | Avg. F1 | Paths before the fix |
| --- | --- | --- | --- | --- |
| IoT_Sentinel, DeepSeek | 17 / 34 (50.0%) | 90.9% | 0.114 | 3098 |
| CodeQL `cpp-security-extended`, any rule | 4 / 34 (11.8%) | 95.0% | 0.058 | 2271 |
| IRIS + GPT-4, CWE-Bench-Java (paper) | 55 / 120 (45.8%) | 84.8% | 0.177 | — |
| CodeQL, CWE-Bench-Java (paper) | 27 / 120 (22.5%) | 90.0% | 0.076 | — |

The paper rows are another language, benchmark and model; they show the order of magnitude only.

Statement counting on the same run: the vulnerable statement is reported in 13 of 34 cases and the alert
is gone after the fix in 7. By class: memory 13 of 26 (7 told apart), command injection 0 of 7, format
string 0 of 1 (not supported at the time). Three cases gave no result because one invalid model
selection failed the whole classification; that defect is fixed in `351a2fc` and the cases were not
rerun. The run used about 3.67 million tokens and 2.7 hours.

A random sample of 50 of the 940 alerts was reviewed by five model reviewers, not by people: 4 looked
like real out-of-bounds writes, 26 were external data controlling the operation behind an adequate or
unclear bound, 20 were false. That is 30 of 50 with an attack surface, against 27 of 50 that the IRIS
paper reports from manual review.

### Two models (the same 34 test cases)

The detector was run with `deepseek-flash` and with the larger `deepseek-v4-pro`; nothing but the model
differs, reasoning is switched off for both, and the prompts, which were written against the small model,
were not adapted. Version `5ba8c45` was used, which is the frozen detector plus the weakness classes added
since, the choice of model, and two fixes for runs that ended without a result (`351a2fc`, `1a8ef51`). The
test cases had been used before (once for the frozen result above, once for a first comparison of the two
models that the missing results distorted), so these are not first-time numbers.

| | Detected (IRIS counting) | Avg. FDR | Avg. F1 | Paths | Alerts | No result | Tokens |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `deepseek-flash` | 19 / 34 (55.9%) | 88.3% | 0.141 | 3315 | 988 | 0 | 3.78 million |
| `deepseek-v4-pro` | 19 / 34 (55.9%) | 88.8% | 0.130 | 3994 | 1205 | 0 | 4.06 million |

The two models detect the same 19 cases. In both runs an alert lies inside a function changed by the fix in
18 cases, and none is left there after the fix in 6. (This is counted automatically and is looser than the
statement counting above, which was checked by hand.) The larger model selects more entries (5042 against
3115) and reports about a fifth more alerts and paths without detecting more, at slightly more tokens.

Against the frozen run, two more cases are detected by both models. Both had ended without a result:
netatalk CVE-2022-43634, and cups-filters CVE-2023-24805, the first command injection case detected. In the
first comparison the larger model had six cases without a result, among them both lwIP cases, because every
library call it selected was rejected by the validation and the run stopped although entries, fields and
built-in device sources were available. With that fixed no run of either model ends without a result.

### The model without static analysis (the same 34 test cases)

Each function the fix changed is shown to the same model alone, in its vulnerable and in its fixed form,
with no hint which is which. The model is told where to look; the detector searches the whole project.

| 34 test cases, statement counting | Detected | Told apart |
| --- | --- | --- |
| IoT_Sentinel (whole project) | 13 | 7 |
| Model alone, patched function given | 32 | 16 |

By class the model alone has memory 24 of 26 detected and 10 told apart, command injection 7 of 7 and 5,
format string 1 of 1 and 1. It also calls 20 of the 46 fixed functions vulnerable, so a verdict of
"vulnerable" on a function says little by itself: it answers yes for 32 of 34 vulnerable cases and for
16 of 34 fixed ones. With the location given, the model separates vulnerable from fixed code in more
cases than the detector does while searching; the comparison does not show how it would do without the
location, where every function of the project would have to be asked. About 238 thousand tokens.

### Contribution of the device-specific parts (development cases)

28 development cases, vulnerable snapshot, earlier model selections reused. These parts were developed on
these cases, so the differences are an upper estimate.

| Configuration | Detected (IRIS counting) | Avg. FDR |
| --- | --- | --- |
| Full | 24 | 59.5% |
| Without transport callbacks | 23 | 59.5% |
| Without built-in device models | 21 | 64.5% |
| Without either | 20 | 64.5% |
| Direct port of IRIS (external-API specifications and entry parameters only) | 15 | 68.6% |

### The model without static analysis (development cases)

Each function the fix changed is shown to the same model alone, in its vulnerable and in its fixed form,
with no hint which is which. The model is told where to look; the detector is not.

| 36 development cases | Detected | Told apart |
| --- | --- | --- |
| Model alone, function given | 23 | 13 |

Of the fixed functions it was shown, it still called about one in four vulnerable. On the 32 cases that
existed when the detector was last run across the development set, the detector had 22 detected and 15
told apart by statement counting, summed over three earlier runs rather than one rerun.

### New weakness classes (development cases only)

Six development cases, all used while the detectors were written; not a detection rate.

| Case | Class | IoT_Sentinel | CodeQL | Flawfinder / detect-secrets | Model alone |
| --- | --- | --- | --- | --- | --- |
| sslh CVE-2022-4639 | CWE-134 | found, gone after fix | found, gone after fix | not at the statement | missed |
| coturn CVE-2026-68553 | CWE-134 | found, gone after fix | missed | another line, unchanged after fix | found, gone after fix |
| MMDVMHost `fa4c54a` | CWE-134 | found, gone after fix | missed | missed | missed |
| multimon-ng `82a0bd8` | CWE-134 | missed | missed | missed | found, gone after fix |
| core-moos CVE-2026-85451 | CWE-798 | found, gone after fix | no rule | none | found, gone after fix |
| ustream-ssl `c6b4c48` | CWE-295 | found; the statement is gone after the fix, a server-side setting remains | none | not applicable | found, still flagged after fix |

openfortivpn CVE-2020-7041 (a verification result used wrongly) is a development case the detector does
not find.

### New weakness classes (held-out cases)

Ten test-split cases of these classes were built and labelled without being analysed. The detector was
frozen at commit `ea22dfe` and run on them **once**. "Found" means the vulnerable statement is reported
and the alert is gone in the fixed snapshot.

| Case | Class | IoT_Sentinel | CodeQL | Flawfinder / detect-secrets | Model alone |
| --- | --- | --- | --- | --- | --- |
| mvrpd `7f92ba3` | CWE-134 | found | found | found | found |
| ike-scan `f8dfa4c` | CWE-134 | missed | found | found | found |
| netopeer2 CVE-2026-63201 | CWE-134 | missed | missed | missed | missed |
| net-snmp `0f87b18` | CWE-134 | missed (one alert elsewhere, unchanged) | missed | missed | missed; flags the fixed code |
| NuttX apps `c02683e` | CWE-798 | found | no rule | none | found |
| tpm2-tools CVE-2021-3565 | CWE-321 | missed | no rule | none | found |
| inadyn `8e790b8` | CWE-295 | missed | found | not applicable | flagged before and after |
| axel CVE-2020-13614 | CWE-295 | missed (one alert elsewhere, unchanged) | missed | not applicable | flagged before and after |
| paho.mqtt.c `695563f` | CWE-295 | missed | missed | not applicable | missed; flags the fixed code |
| pjproject CVE-2026-42225 | CWE-295 | missed | missed | not applicable | flagged before and after |
| **Found** | | **2 of 10** | **3 of 10** | **2 of 6** | **4 of 10** |

On these classes the detector does not improve on CodeQL: the advantage seen on the six development cases
does not carry over. The format-string detector reports only formats that come from an input it has
modelled, whereas CodeQL's `cpp/non-constant-format` and Flawfinder report any non-literal format, which
is what the two simple cases needed. All four certificate cases are omitted or wrong checks rather than a
switched-off setting, which the detector does not cover by design. The model alone is shown the patched
function, which the detector is not; it flags five of the ten fixed functions as well. Ten cases are too
few for a rate.

### Review of alerts by the model (development cases, not adopted)

`src/iot/alert_review.py` shows the model every alert together with the function that contains the reported
statement, where the data enters and the statements it passes through, and asks for a verdict: vulnerable,
safe or unknown. It was tried on the stored results of the 28 development cases of the taint classes; the
detector was not rerun. "Found" is the vulnerable statement being reported, "told apart" is that alert being
gone in the fixed snapshot.

| Alerts kept | IRIS detected | AvgFDR | AvgF1 | Alerts | Found | Told apart |
| --- | --- | --- | --- | --- | --- | --- |
| all (no review) | 24 | 59.5% | 0.457 | 687 | 18 | 11 |
| all but "safe" | 21 | 62.3% | 0.407 | 383 | 15 | 10 |
| only "vulnerable" | 17 | 54.6% | 0.413 | 147 | 12 | 9 |

The review removes 44% to 79% of the alerts, but it removes true ones at about the same rate as false ones:
three to six of the 18 found vulnerabilities are lost and the false discovery rate does not improve. The
true statements judged "safe" have a length computation that is wrong in a way the function alone does not
show. Letting the model reason before answering was tried on nine of the cases: no better (6 found and 3 told
apart of 9 when dropping "safe", the same as without reasoning), a quarter of the requests did not produce a
valid answer within the output limit, and it cost as many tokens for nine cases (1.55 million) as the plain
review for all 28 (1.52 million).

The stage is therefore not part of the pipeline and was not applied to the test cases. The module is kept
for further experiments. Had it been applied, the result would not have been a held-out one in the strict
sense: the 34 test cases have already been used once.

### Out-of-bounds reads: the first three cases

Three candidates that had been set aside or rejected only because the bug was a read were accepted when
the class was added (libmodbus CVE-2019-14462, uhttpd CVE-2019-19945, Mongoose CVE-2019-12951); two others
stay rejected for reasons unrelated to the class. The detector was run on them once before any change
(`943969c`) and twice after changes made for classes of causes seen in that run (`59b296c`, `14c1e33`).
Three cases are too few for a rate; the table is a record. DeepSeek Flash, reasoning off, about 0.14 M
tokens per run of the three.

| | first run `943969c` | `59b296c` | `14c1e33` | CodeQL |
| --- | ---: | ---: | ---: | ---: |
| detected, IRIS counting (a path through a fixed function) | 2/3 | 3/3 | 3/3 | 0/3 |
| alert on the vulnerable statement | 0/3 | 0/3 | 1/3 | 0/3 |
| fix told apart | 0/3 | 0/3 | 0/3 | 0/3 |
| alerts / paths, vulnerable versions | 38 / 124 | 78 / 234 | 51 / 145 | 13 alerts, none of the class |

What the three cases show:

- uhttpd: the first run was counted as detected only because of false alerts on `isupper`/`tolower`
  table lookups inside the fixed function. After the changes the alert is on `ustream_consume(cl->us,
  cur_len)` with the chunk length parsed from the request, which is the vulnerable statement. The fix
  rejects a negative length; the detector does not see that and still reports it.
- libmodbus: without guards the reading loop bounded by the request's count field is reported. With
  guards it is dropped, because the count is compared with the size of the register table, a runtime
  quantity but the wrong one; the fix adds the comparison with the byte count of the request. Paths
  through the fixed function remain, so IRIS counting records a detection.
- Mongoose: the bug is a two-byte read with no check of the bytes left, a shape the class does not
  cover. Paths pass through the fixed function on the way to alerts elsewhere, so IRIS counting records
  a detection that has nothing to do with the bug. The model also selects far too many functions as
  read sinks on this single-file code base (over 100).

### Sixteen new cases: first run

Sixteen more candidates were accepted on 2026-12-07 to bring the benchmark to 100 cases: eleven
out-of-bounds writes, four out-of-bounds reads and one command injection. Acceptance followed the
candidate protocol only (public identifier, located fix, device software, taint shape, complete build),
not whether the detector finds the case. All sixteen build before and after the fix with every labelled
function present.

The detector was at `14c1e33` and was not changed for these cases; each was run once. DeepSeek Flash,
reasoning off, about 1.27 M tokens and 105 minutes for the sixteen. The cases will be seen during later
development, so only this run is a first result.

| | IoT_Sentinel (`14c1e33`, with guards) | CodeQL |
| --- | ---: | ---: |
| detected, IRIS counting (a path through a fixed function) | 10/16 | 1/16 |
| an alert inside a fixed function | 8/16 | not checked one by one |
| alert on the vulnerable statement | 3/16 | not checked one by one |
| fix told apart (no path through a fixed function after the fix) | 2/16 | 1/16 |
| alerts / paths, vulnerable versions, all sixteen | 900 / 3238 | 713 alerts |

| case | class | alerts / paths | paths through the function | alerts in the function | on the vulnerable statement | alerts in the function after the fix | CodeQL, same class |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| libmodbus-cve-2024-10918 | CWE-121 | 10 / 31 | 15 | 3 | yes | 3 | no |
| pupnp-cve-2016-8863 | CWE-122 | 56 / 176 | 8 | 2 | no | 2 | no |
| dropbear-cve-2016-3116 | CWE-78 | 0 / 0 | 0 | 0 | no | 0 | no |
| lighttpd-cve-2022-22707 | CWE-121 | 126 / 432 | 8 | 0 | no | 0 | no |
| civetweb-cve-2026-29035 | CWE-787 | 28 / 102 | 0 | 0 | no | 0 | yes, and tells the fix apart |
| opennds-cve-2023-41101 | CWE-122 | 0 / 0 | 0 | 0 | no | 0 | no |
| linuxptp-cve-2021-3570 | CWE-125 | 35 / 114 | 15 | 1 | no | 1 | no |
| wakaama-cve-2021-41040 | CWE-125 | 25 / 89 | 24 | 4 | yes | 4 | no |
| freertos-plus-tcp-cve-2025-5688 | CWE-787 | 17 / 58 | 4 | 0 | no | 0 | no |
| ubus-cve-2025-62526 | CWE-122 | 8 / 16 | 4 | 1 | no | 0 | no |
| netxduo-cve-2026-102721 | CWE-125 | 158 / 583 | 0 | 0 | no | 0 | no |
| odhcpd-cve-2026-53921 | CWE-121 | 12 / 44 | 12 | 1 | no | 1 | no |
| dnsmasq-cve-2017-14491 | CWE-122 | 88 / 348 | 0 | 0 | no | 0 | no |
| nanomq-cve-2023-33660 | CWE-125 | 59 / 207 | 0 | 0 | no | 0 | no |
| netatalk-cve-2022-23125 | CWE-121 | 68 / 257 | 2 | 1 | yes | 0 | no |
| busybox-cve-2016-2148 | CWE-122 | 210 / 781 | 58 | 2 | no | 2 | no |

- Three alerts are on the bug itself: the three `memcpy(rsp, req, req_length)` in libmodbus's
  `modbus_reply`, the `memcpy` calls sized by fields of the datagram in Wakaama's `coap_parse_message`,
  and `read(sa.sdt_fd, p, len)` in Netatalk. The other seven detections under IRIS counting have their
  alerts on other statements of the same function, or only a path that passes through it.
- Of the two cases where the fix is told apart only Netatalk is sound (the fix bounds `len`). In ubus the
  alert is on a `strcpy` that is not the vulnerable statement, and it disappears because the added
  `len <= 0` check is taken for a length guard.
- Six cases are missed. Each was looked into by checking what the model selected, by re-running the
  query with every variable of the fixed function as a source, and by adding the suspected missing piece
  to the generated query by hand (the detector itself was not changed):
  - Dropbear: sink. The data is written with `fprintf` to the standard input of a program opened with
    `popen(…, "w")`; with that sink added the vulnerable statement is reported.
  - NanoNNG: source. The parser entry `conn_handler` was never shown to the model: 2672 entry candidates,
    at most 1200 shown, and 28 of the 34 selected entries are `main` functions of CMake's configure probes.
    With that parameter as a source the vulnerable statement is reported, so the statement itself is
    covered by the external-offset shape.
  - CivetWeb: source. The receive buffer of the connection object (`mg_connection.buf`) was not selected
    and `recv`/`read` were selected only as sinks. With the field as a source all four vulnerable
    statements are reported; `recv` as a source alone is not enough, because the parser reads the buffer
    through a pointer computed before the receive call.
  - NetX Duo: source and sink. The stack's packet structure `NX_PACKET` is not among the built-in models
    and was not selected, and the copying loop stops at a NUL or a constant count but never at the end
    of the packet, a loop shape that is deliberately left out. With both added the loops are reported.
  - openNDS: propagation. The length is a sum of `strlen` of external strings, and taint does not pass
    through `strlen`; the strings are collected by a library callback into a context object the caller
    reads afterwards. With the first added inside the function the statement is reported; the second was
    not verified end to end.
  - dnsmasq: propagation and sink. The name is passed through variadic arguments (taint reaches the call,
    verified, and stops at `va_arg`), and the overflow is in a hand-written copy loop bounded by the
    source string's terminator, which no sink shape covers (read from the code, not verified end to end).
- The causes fall into three groups. Sources depend on the model and its selections are unstable: in 5
  of the 14 projects here that call `recv`/`recvfrom`/`read`, and in 13 of 31 in the earlier 34-case test
  run, none of them was selected as a source; entry candidates beyond the cap are cut off, more than half
  of the functions in large code bases. Three sink shapes are missing (input of a spawned program,
  hand-written string copy loops, reads bounded by a terminator or a constant). Propagation stops at
  `strlen`, at library callbacks with a context object, at variadic arguments and where a buffer is read
  through another pointer. `strlen` appears in the fixed functions of 17 of the 62 memory cases that have
  sources and labels on disk; whether it decides the faulty length there was not checked.
- CodeQL finds CivetWeb, which IoT_Sentinel misses, and its alert disappears after the fix.

### After the changes that followed from the missed cases

The detector was changed for the classes of causes above (built-in receive sources and receive-buffer
fields, the NetX Duo packet structure, filtering and ranking of entry candidates, taint through `strlen`
and through variadic arguments, the standard input of a child process as a command sink, hand-written
string-copy loops as a write sink, three matching barriers). The cases were then run again with the
selections the model had made in the earlier runs, without calling a model, so the difference comes from
the detector alone.

| | Sixteen new cases, before | after | Fifteen earlier cases, before | after |
| --- | --- | --- | --- | --- |
| Detected | 10 | 13 | 13 | 13 |
| Alert in a fixed function | 8 | 11 | 10 | 10 |
| Fix told apart | 2 | 1 | 4 | 4 |
| Alerts on the vulnerable snapshot | 900 | 1295 | 433 | 586 |

- Newly detected: CivetWeb (receive-buffer field), dnsmasq (variadic arguments and the copy loop) and
  Dropbear (standard input of the child process).
- Still missed: NanoNNG (its entry is now among the candidates shown, but the reused selections predate
  that), NetX Duo (the read loop bounded by a terminator is still not a sink) and openNDS (data stored
  by a library callback into the caller's context object).
- ubus is no longer told apart; the earlier result was accidental, as noted above.
- No earlier case changed its detection result. Alerts grew by 44 % and 35 %; the added alerts were not
  sampled and judged, so there is no new false-alarm rate.

### All 100 cases with two models

The detector at commit `1101cde` (plus the request-layer correction `9da3e2c`) was run once on all 100
cases with Claude Haiku 5.5 and once with GPT-6 Luna, both through the OpenAI-compatible interface of the
Vercel AI Gateway, reasoning switched off, prompts unchanged. **All 100 cases were visible during
development**, and the changes of the previous section were made after looking into six of them; there is
no development/test split here and the numbers are not first-run results on unseen projects.

| | Haiku 5.5 | GPT-6 Luna |
| --- | --- | --- |
| Cases with a result | 100 / 100 | 100 / 100 |
| Detected (a reported path passes through a function the fix changed) | 65 | 60 |
| Alert in a fixed function | 55 | 50 |
| Fix told apart | 16 | 17 |
| Alerts, vulnerable / fixed snapshot | 3996 / 3950 | 2787 / 2756 |
| Cases without any alert | 11 | 21 |
| Tokens | 10.3 M | 7.2 M |
| Cost (USD) | about 1.73 | 0.97 |

Detected / alert in a fixed function / fix told apart, by class:

| Class | Cases | Haiku 5.5 | GPT-6 Luna |
| --- | --- | --- | --- |
| Memory write (CWE-120/121/122/787) | 55 | 45 / 39 / 7 | 42 / 35 / 8 |
| Memory read (CWE-125) | 7 | 4 / 2 / 0 | 5 / 3 / 1 |
| Command injection (CWE-78) | 11 | 5 / 3 / 2 | 3 / 2 / 2 |
| Path traversal (CWE-22) | 9 | 4 / 4 / 1 | 3 / 3 / 0 |
| Format string (CWE-134) | 9 | 4 / 4 / 4 | 4 / 4 / 4 |
| Constant-driven (CWE-798/321/295) | 9 | 3 / 3 / 2 | 3 / 3 / 2 |

- Of the 91 input-driven cases Haiku detects 62 (68 %) and Luna 57 (63 %). The IRIS paper reports 45.8 %
  for IRIS with GPT-4 on its own benchmark, language and model; with the cases visible during development
  this supports "not below", not "above".
- The models agree on 59 cases; six are detected only with Haiku, one (NetX Duo) only with Luna.
- Haiku selects more: 43 % more alerts, half as many cases without an alert, five more detections.
- Of the six cases missed in the first run, Dropbear, CivetWeb, dnsmasq and NanoNNG are detected with both
  models, NetX Duo with Luna only and outside the fixed function, openNDS with neither.
- Unchanged weaknesses: the fix is told apart in about a quarter of the detected cases; command injection,
  path traversal and the constant-driven classes stay below one half; the alerts were not sampled and
  judged, so there is no false-alarm rate for this version.
- Two path-traversal cases detected earlier with DeepSeek (BACnet Stack CVE-2026-21878, Mongoose
  CVE-2026-73255) are detected with neither model. Run again on the current detector with DeepSeek's saved
  selections both are still detected, so the loss comes from what the models selected (for Mongoose,
  Haiku chose `fread` as the only sink and Luna chose no entry), not from the detector.
- Update of 2026-12-09: DeepSeek Flash has since been run once on all 100 cases with this version: detected 67,
  alert in a fixed function 56, fix told apart 18, 3,568 alerts. 57 cases are detected with all three models and
  71 with at least one; the two path-traversal cases of the previous point are detected again. Per case:
  `benchmarks/v0/results/RESULTS.md`. The rest of this point was written before that run.
- At that time DeepSeek had not been run on all 100 cases with this version. On the 31 cases of the previous section, where
  DeepSeek Flash's saved selections were run on the same detector rules, the three models are close:
  detected 26 (DeepSeek Flash), 25 (Haiku), 26 (Luna); alert in a fixed function 21 each; fix told apart
  5, 2, 5; alerts 1881, 2100, 1537. The 31 cases are not a random sample, and DeepSeek's selections were
  made before the entry candidates were ranked.
- Haiku sometimes appends prose after its JSON answer, which lost one batch in each of two cases; the
  request layer now keeps the first complete JSON document, and both cases were run again (still not
  detected). Each model was run once; run-to-run variation was not measured.

The gateway charged about 2.70 USD in total, pilot runs included. Per-case results can be browsed, path by
path, in the web interface, or read from the recorded run data under `benchmarks/v0/results/`.

## Known limits

- Out-of-bounds reads: a fixed-size read from a message that is too short is not covered; a check
  against the wrong runtime quantity removes the alert; a length stored in a connection object by one
  callback and used by another is followed only when the selection or the flow happens to connect them.

- Apart from the built-in "input of a started program" shape, command sinks are chosen among library
  functions only; a project's own execution wrapper is not seen. No command-injection test case was
  detected.
- Data a library hands to an application callback one item at a time, stored by the callback in a
  context object the caller passed in and read by the caller afterwards, is not connected (openNDS
  CVE-2023-41101 is still missed for this reason).
- A loop that reads a packet until a terminator or a fixed count, where the packet guarantees no
  terminator, is not a read sink (NetX Duo CVE-2026-102721 is still missed). Servers commonly terminate
  received data and then treat it as a string, so reporting every such loop would bury other results.
- A helper that both receives and sends through the same parameter is not treated as a receive
  function. Entry candidates beyond 1200 are still cut off, now after ordering by signature shape;
  entries that take only integers (a task function with one thread argument) come last.
- A fix that adds a numeric range check or corrects a length computation often leaves the alert in place.
- An unknown function is never assumed to overwrite a buffer, so a buffer written first with external
  data and then with a constant is still reported.
- Data that reaches the sink only through a bit-level decoder or state machine is lost (multimon-ng).
- CWE-295 covers verification that is explicitly switched off. A missing host-name check, an ignored
  verification result or a callback that always accepts are not detected, and a server that does not
  verify clients is reported like a client that does not verify servers.
- CWE-321 finds literal keys; a key produced by filling a buffer with a constant byte is not found.
  Open-source cases with a fix commit are scarce for CWE-798 and CWE-321 (three usable ones were found),
  so no detection rate is reported for them.
- A constant that is a default replaced at deployment, a test vector or an example is reported like any
  other; results in test and example files are marked as such.
