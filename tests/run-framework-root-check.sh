#!/usr/bin/env bash
# Keep raw records from the post-framework verification separate from old baselines.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "$EUID" -eq 0 ]] || { echo '需要 sudo/root 加载自有 eBPF 探针' >&2; exit 1; }
mkdir -p output
exec 9>output/framework-check.lock
flock -n 9 || { echo '本轮验证已经运行' >&2; exit 1; }
python3 -m unittest discover -s tests -p 'test_*.py'
bash tests/stage2-two-scenarios.sh
python3 report/compare_syscall_cpu.py --input output/stage2/syscall.jsonl --no-llm --output output/stage2/syscall-root-report.json
python3 report/compare_syscall_cpu.py --input output/stage2/cpu.jsonl --no-llm --output output/stage2/cpu-root-report.json
python3 report/compare_syscall_cpu.py --input output/stage2/cpu-delay.jsonl --no-llm --output output/stage2/cpu-delay-root-report.json
python3 tests/compare-reference-workloads.py --reference-root /home/mao/osmedic-reference-20261125 --pairs 1
echo FRAMEWORK_ROOT_CHECK_COMPLETED
