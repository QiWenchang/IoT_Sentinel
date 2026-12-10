#!/usr/bin/env bash
# Runs in the source root of one snapshot under CodeQL tracing.
set -euo pipefail
root="${IOT_BENCH_SYSROOT:?needs the dependency prefix}"
ubox="$root/ustream-deps"; wolf="$root/wolfssl/usr"; lib="$wolf/lib/x86_64-linux-gnu"
rm -rf _build
cmake -S . -B _build -DWOLFSSL=on -DCMAKE_PREFIX_PATH="$ubox" \
  -DCMAKE_INCLUDE_PATH="$wolf/include;$ubox/include" \
  -DCMAKE_C_FLAGS="-I$wolf/include -I$ubox/include -DASN_NTRU_KEY_E=-9999" \
  -DCMAKE_LIBRARY_PATH="$lib;$ubox/lib" \
  -DCMAKE_EXE_LINKER_FLAGS="-Wl,-rpath-link,$lib:$ubox/lib" -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-rpath-link,$lib:$ubox/lib"
make -C _build -k -j"${IOT_BENCH_JOBS:-2}" || true
for obj in ustream-openssl ustream-ssl ustream-io-wolfssl; do find _build -name "$obj.c.o" | grep -q . || { echo "missing object for $obj.c" >&2; exit 1; }; done
