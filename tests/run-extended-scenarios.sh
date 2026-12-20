#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "$EUID" -eq 0 ]] || { echo '需要 sudo/root 加载自有探针' >&2; exit 1; }
mkdir -p output
exec 9>output/extended-scenarios.lock
flock -n 9 || { echo '新增场景测试已在运行' >&2; exit 1; }
make quality-tools
python3 -m unittest discover -s tests -p 'test_*.py'
set +e
python3 tests/run-reference-cases.py --reference-root /home/mao/osmedic-reference-20261125 --rounds 1 --duration 30
reference_exit=$?
python3 tests/quality-evaluate.py --profile smoke --phases count,accuracy,diagnosis --require-accuracy
quality_exit=$?
if [[ "$reference_exit" -eq 0 && "$quality_exit" -eq 0 ]]; then
  python3 tests/compare-reference-workloads.py --reference-root /home/mao/osmedic-reference-20261125 --pairs 3
  performance_exit=$?
else
  performance_exit=99
  echo '性能对照因功能/准确度门禁未通过而跳过'
fi
set -e
printf 'REFERENCE_EXIT=%s QUALITY_EXIT=%s PERFORMANCE_EXIT=%s\n' "$reference_exit" "$quality_exit" "$performance_exit" | tee output/extended-scenarios.exit
[[ "$reference_exit" -eq 0 && "$quality_exit" -eq 0 && "$performance_exit" -eq 0 ]]
