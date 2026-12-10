#!/usr/bin/env bash
# Runs in the source root of one snapshot under CodeQL tracing.
set -euo pipefail
rm -rf _build
cmake -S . -B _build -DX11_SUPPORT=OFF -DPULSE_AUDIO_SUPPORT=OFF
cmake --build _build -j"${IOT_BENCH_JOBS:-2}"
