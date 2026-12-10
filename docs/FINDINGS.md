# What a finding means

IoT_Sentinel reports data-flow paths. It does not decide that a device is exploitable. This page fixes the words the tool,
the documents and the paper use, so that nobody reads more into a result than it supports.

## Three states

| State | Meaning | How a result gets there |
| --- | --- | --- |
| **Confirmed (known vulnerability)** | The reported path passes through the code that the fix of a published vulnerability changed. | Only on benchmark cases, by comparing the path with the functions recorded in `case.json`. The strongest form, *fix told apart*, also requires that the path is gone after the fix. |
| **Candidate (needs manual review)** | A path from a selected entry of external data to a dangerous operation, with no check the tool recognises in between. | Every alert on a project that is not a benchmark case. This is the normal output of the tool. |
| **Unsupported / not verifiable** | The tool cannot say anything. | See the list below. Absence of alerts in these situations is not evidence of safety. |

The tool never moves an alert from *candidate* to *confirmed* by itself. No vulnerability that was unknown before is claimed
anywhere in this repository.

## What a reviewer checks on a candidate

Each alert carries what the review needs: the source and why the model selected it, the attack surface and attacker position
(remote, radio range, authenticated, second-order through the configuration store, local, physical), every step of the path
with its code, and the sink.

1. Is the source really attacker-controlled in this product? A model of a packet buffer says where data enters, not who can send it.
2. Is there a bound or a sanitising step on the path that the tool did not recognise (a custom check function, a length
   limited by protocol, a size fixed by the caller)?
3. Is the destination large enough in every configuration?

## Unsupported and unverifiable

- No source code: binary firmware images, encrypted or vendor-only components.
- Languages other than C and C++; the cloud and the mobile application of a product.
- Weakness classes outside the eleven CWEs in the README (for example authentication logic, race conditions, use after free).
- Code excluded from the CodeQL database: files the build did not compile, or, without a build, code behind macros and
  include paths that could not be resolved. `analysis.json` records which way the database was created.
- Entry points the model did not select. The selections and reasons are saved (`specifications.json` and the three
  `*-specifications.json` files) so that a reviewer can see what was and was not considered.

## In the output

- Command line: the last line of `analyze` states that every alert is a candidate.
- SARIF: each alert message says that input control and bounds require review, and names the attack surface.
- Web interface: benchmark runs show the comparison with the fix; analyses of your own repository show candidates only.
- Benchmark tables: *detected*, *alert in fixed function* and *fix told apart* are the confirmed-against-a-known-fix counts.
