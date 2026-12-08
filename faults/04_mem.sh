#!/usr/bin/env bash
# 场景4：默认仅64MiB工作集，反复分配/触页；不诱发全机OOM。
# 2026-12-06 合并调整（dev/yu 617582c 版基础上）：--vm-hang 0 → 1。
# 原因：本机 stress-ng 的 hang=0 触页一次后映射常驻（首秒 16k 缺页后归零，
# 注入不持续）；hang=1 每秒重映射，实测每窗 ~15000 缺页/s 稳定超阈（基线×5=5000）。
set -euo pipefail
DUR="${1:-60}"
[[ $# -le 1 && "$DUR" =~ ^[0-9]+$ && ${#DUR} -le 5 ]] && ((10#$DUR > 0 && 10#$DUR <= 86400)) || { echo '时长须为1..86400秒' >&2; exit 1; }
command -v stress-ng >/dev/null || { echo '缺少 stress-ng：sudo dnf install -y stress-ng' >&2; exit 1; }
printf '[注入] stress-ng --vm 1 --vm-bytes 64m --vm-hang 1，%ss\n' "$DUR"
stress-ng --vm 1 --vm-bytes 64m --vm-hang 1 --timeout "${DUR}s"
