# Callback integer parameter fixture

The fixture is compiled only for static analysis. Three address-taken functions receive a length: one copies that length, another checks an upper bound before copying, and the third uses a fixed copy length. A separate function is called directly without its address being taken.

With the experimental `--callback-size-source` and the mock `memcpy` sink, the recorded query reports the first two copies, including the guarded one. It does not report the fixed-length copy or the direct-only function. Taking a function's address is not proof of callback registration, dispatch, external control, or overflow; the source mode treats every integral parameter of an address-taken source function as conditional. Check the results and tests locally; absence of a model result is not proof of safety.
