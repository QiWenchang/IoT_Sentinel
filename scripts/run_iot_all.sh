#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/run_iot_smoke.sh
scripts/run_iot_mock_smoke.sh
