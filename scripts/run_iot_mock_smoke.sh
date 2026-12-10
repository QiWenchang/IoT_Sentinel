#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -f .cache/iot-smoke/results.json || ! -f .cache/iot-path-smoke/results.json || ! -f .cache/codeql/iot-command-injection/codeql-database.yml || ! -f .cache/codeql/iot-path-traversal/codeql-database.yml ]]; then
  echo 'Run scripts/run_iot_smoke.sh first to create the seed baselines and databases.' >&2
  exit 1
fi
python3 src/iris_iot.py --source-root examples/iot-fixtures/command_injection \
  --database .cache/codeql/iot-command-injection --cwe CWE-78 --spec-mode mock \
  --output .cache/iot-mock-smoke --overwrite
python3 src/iris_iot.py --source-root examples/iot-fixtures/path_traversal \
  --database .cache/codeql/iot-path-traversal --cwe CWE-22 --spec-mode mock \
  --output .cache/iot-path-mock-smoke --overwrite
python3 -m unittest discover -s tests/iot_mock -v
