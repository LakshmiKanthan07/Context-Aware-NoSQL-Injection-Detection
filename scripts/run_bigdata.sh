#!/usr/bin/env bash
# Experiment 9. Run inside WSL from the project root:  bash scripts/run_bigdata.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/spark_env.sh
# numpy (needed by pyspark.ml) is unpacked inside the project, see docs/setup.md.
export PYTHONPATH="$PWD:$PWD/tools/wsl-pylib:$PYTHONPATH"
export PYTHONDONTWRITEBYTECODE=1
exec python3 -m src.bigdata.pipeline "$@"
