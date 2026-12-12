#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "$EUID" -eq 0 ]] || { echo '需要 sudo/root 加载自有探针' >&2; exit 1; }
mkdir -p output
exec 9>output/sparse-runq-check.lock
flock -n 9 || { echo '稀疏调度复验已在运行' >&2; exit 1; }
python3 -m unittest discover -s tests -p 'test_*.py'
make quality-tools
set +e
python3 tests/run-reference-cases.py --reference-root /home/mao/osmedic-reference-20261125 --rounds 1 --duration 30
reference_exit=$?
python3 tests/quality-evaluate.py --profile smoke --phases accuracy,diagnosis --alerts CPU_HOG,SCHED_DELAY --require-accuracy
quality_exit=$?
set -e
printf 'REFERENCE_EXIT=%s QUALITY_EXIT=%s\n' "$reference_exit" "$quality_exit" | tee output/sparse-runq-check.exit
[[ "$reference_exit" -eq 0 && "$quality_exit" -eq 0 ]]
