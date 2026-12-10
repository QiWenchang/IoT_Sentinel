# Context review fixture

Both functions contain a data-flow path from a designated request value to `system`.
`vulnerable_command` passes it through. `allowlisted_command` calls `system` only
when the input is exactly `/bin/true` according to `strcmp`, a deliberate safety
control for this fixture. The binary is built for static extraction only and must
not be executed. The prefilter must retain the original paths for audit.
