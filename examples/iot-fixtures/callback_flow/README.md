# Callback object-flow fixture

The first initialized callback object is passed to `dispatch`, which makes an indirect call through its field. The second callback object is passed only to `observe`; a useful object-flow result must not associate it with `dispatch`. This fixture is compiled to a CodeQL database, not linked or executed. The absence of the unrelated callback in this small fixture does not establish complete instance sensitivity for arbitrary C programs.
