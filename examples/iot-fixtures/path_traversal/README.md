# Path traversal fixture

The designated request API returns an externally supplied path, passed to `fopen`. A constant-path call is a negative control. These calls are analyzed statically and the fixture must not be executed. A taint path indicates a candidate only; exploitability and path restrictions require further validation.
