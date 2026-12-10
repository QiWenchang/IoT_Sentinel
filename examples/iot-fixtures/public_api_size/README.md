# Header-declared API length fixture

This library-only fixture is compiled for static analysis and is not executed. It contains a variable-length copy, a copy with an explicit small upper bound, a constant-length copy, a static uncalled function, and an externally linked function without a header declaration. It tests entry identification and data flow, not actual exploitability.

With the experimental `--public-api-size-source` option and mock `memcpy` specification, the recorded CodeQL run reports the variable-length and bounded-length copies; it does not report the constant, static uncalled, or undeclared controls. The bounded copy is intentionally retained as a candidate: the current query does not verify allocation bounds or use the explicit upper bound to make a safety decision. The option assumes header-declared non-static C-style functions' integral parameters may be inputs; neither exported visibility nor external control is proved.

`tests/iot_public_api/test_public_api_fixture.py` checks the locally recorded CodeQL run and source archive when available. It separately checks a live DeepSeek run if recorded; a missing live result is skipped rather than treated as success.
