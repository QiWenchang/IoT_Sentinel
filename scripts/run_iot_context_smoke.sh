#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/build_iot_codeql_db.py --source-root examples/iot-fixtures/context_review \
  --database .cache/codeql/iot-context-review --build-command 'make clean all' --overwrite
python3 src/iris_iot.py --source-root examples/iot-fixtures/context_review \
  --database .cache/codeql/iot-context-review --cwe CWE-78 --spec-mode seed \
  --output .cache/iot-context-seed --overwrite
python3 scripts/review_iot_paths.py --sarif .cache/iot-context-seed/results.sarif --database .cache/codeql/iot-context-review \
  --source-root examples/iot-fixtures/context_review --cwe CWE-78 \
  --output .cache/context-review-preview.json --preview --overwrite
python3 -m unittest discover -s tests/iot_context -v
