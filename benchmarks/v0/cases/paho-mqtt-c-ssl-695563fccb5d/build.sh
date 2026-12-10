#!/usr/bin/env bash
set -euo pipefail
# Run from the snapshot source root (CodeQL invokes this with the source root as cwd).
ROOT="$(pwd)"
BUILD="$ROOT/build-codeql"
rm -rf "$BUILD"
mkdir -p "$BUILD"
cd "$BUILD"
cmake .. \
  -DPAHO_WITH_SSL=TRUE \
  -DPAHO_BUILD_SAMPLES=FALSE \
  -DPAHO_BUILD_DOCUMENTATION=FALSE \
  -DPAHO_ENABLE_TESTING=FALSE \
  -DCMAKE_C_FLAGS="-Wno-error -Wno-deprecated-declarations"
# Build the library sources; keep going so that a final link failure does not stop the compile.
make -k -j"$(nproc)" || true
# Confirm the project's own objects compiled (the case's files must exist).
test -f src/CMakeFiles/paho-mqtt3c.dir/SSLSocket.c.o || test -f src/CMakeFiles/paho-mqtt3cs.dir/SSLSocket.c.o || { echo "SSLSocket object missing" >&2; exit 1; }
