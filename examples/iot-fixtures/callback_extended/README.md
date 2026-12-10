# Extended callback fixture

Compile only; never execute. It includes callback registration through local struct field assignment, direct input copying, copying through a helper, a fixed-path callback and an assignment that happens only after the object was passed to a caller. The latter two are controls for this static analysis experiment. Their absence from the output would not establish general security or soundness.
