#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
codeql_bin="$(python3 -c 'from scripts.build_iot_codeql_db import find_codeql; print(find_codeql())')"
packs="$(dirname "$codeql_bin")/qlpacks"
mkdir -p .cache/iot-callback-flow
python3 scripts/build_iot_codeql_db.py --source-root examples/iot-fixtures/callback_flow \
  --database .cache/codeql/iot-callback-flow --build-command 'cc -std=c11 -c main.c -o ../../../.cache/iot-callback-flow/callback.o' --overwrite
"$codeql_bin" query run --database .cache/codeql/iot-callback-flow --additional-packs "$packs" \
  --threads=2 --ram=2048 --output .cache/iot-callback-flow/callback-object.bqrs src/queries_cpp/fetch_callback_object_flow.ql
"$codeql_bin" bqrs decode --format=csv --output .cache/iot-callback-flow/callback-object.csv .cache/iot-callback-flow/callback-object.bqrs
python3 -m unittest discover -s tests/iot_callback_flow -v
