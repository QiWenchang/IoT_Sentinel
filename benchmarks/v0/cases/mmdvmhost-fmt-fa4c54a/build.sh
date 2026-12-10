#!/usr/bin/env bash
# Runs in the source root of one snapshot under CodeQL tracing.
set -euo pipefail
root="${IOT_BENCH_SYSROOT:-}"
extra_inc=""; extra_lib=""
if [ -n "$root" ] && [ -d "$root/usr/include" ]; then extra_inc="-I$root/usr/include"; extra_lib="-L$root/usr/lib/x86_64-linux-gnu"; fi
make clean || true
make -k -j"${IOT_BENCH_JOBS:-2}" \
  CFLAGS="-g -O3 -Wall -std=c++17 -Wno-psabi -pthread -MMD -MD -I/usr/local/include $extra_inc" \
  LDFLAGS="-g -L/usr/local/lib $extra_lib" || true
for src in *.cpp; do [ -f "${src%.cpp}.o" ] || { echo "missing object for $src" >&2; exit 1; }; done
