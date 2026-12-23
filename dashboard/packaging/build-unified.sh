#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
test "$(uname -m)" = x86_64
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{SOURCES,BUILD,BUILDROOT,RPMS,SRPMS} output/packages
# 发布时重新编译，避免复用含有开发机绝对路径的调试信息。
make -B CLANG="clang -ffile-prefix-map=$PWD=." CC="gcc -ffile-prefix-map=$PWD=." build/{syscall_hotspot,cpu_hog,io_latency,mem_pressure,lock_contention,net_latency} \
     build/{io_latency,mem_pressure,lock_contention,net_latency}.bpf.o
tar czf "$work/SOURCES/runtime.tar.gz" dashboard/*.py dashboard/static/*.js dashboard/static/*.html \
    dashboard/static/*.css dashboard/static/osmedic.svg dashboard/team-link/prepare.sh analysis/*.py analysis/rules/*.conf report/*.py \
    build/{syscall_hotspot,cpu_hog,io_latency,mem_pressure,lock_contention,net_latency} \
    build/{io_latency,mem_pressure,lock_contention,net_latency}.bpf.o
"${RPMBUILD:-rpmbuild}" -bb --define "_buildhost osmedic" --define "_topdir $work" dashboard/packaging/osmedic-unified.spec
cp "$work"/RPMS/x86_64/osmedic-unified-*.rpm output/packages/
