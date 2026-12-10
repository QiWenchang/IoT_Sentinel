# Callback updated after registration

The caller overwrites a copying callback with a fixed-path callback, but the callee replaces the field with the copying callback before invoking it. The experimental model must not treat a value at the object-passing call as the callback's permanent runtime value. Compile only; never link or execute.
