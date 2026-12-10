#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/build_iot_codeql_db.py \
  --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --build-command 'make clean all' --overwrite
python3 src/iris_iot.py --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --cwe CWE-78 --spec-mode seed \
  --output .cache/iot-smoke --overwrite
python3 scripts/build_iot_codeql_db.py \
  --source-root examples/iot-fixtures/path_traversal \
  --database .cache/codeql/iot-path-traversal --build-command 'make clean all' --overwrite
python3 src/iris_iot.py --source-root examples/iot-fixtures/path_traversal \
  --database .cache/codeql/iot-path-traversal --cwe CWE-22 --spec-mode seed \
  --output .cache/iot-path-smoke --overwrite
python3 -m unittest discover -s tests/iot -v
