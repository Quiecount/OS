#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."

rpm_build=${RPMBUILD:-rpmbuild}
command -v "$rpm_build" >/dev/null
test "$(uname -m)" = x86_64
spec=dashboard/packaging/osmedic-agent.spec
version=$(awk '/^Version:/ {print $2}' "$spec")
name="osmedic-agent-$version"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{SOURCES,BUILD,BUILDROOT,RPMS,SRPMS} "$work/$name"/{build,dashboard,report}
mkdir -p output/packages
make build/{syscall_hotspot,cpu_hog,io_latency,mem_pressure,lock_contention,net_latency} \
     build/{io_latency,mem_pressure,lock_contention,net_latency}.bpf.o
cp build/{syscall_hotspot,cpu_hog,io_latency,mem_pressure,lock_contention,net_latency} \
   build/{io_latency,mem_pressure,lock_contention,net_latency}.bpf.o "$work/$name/build/"
cp dashboard/*.py "$work/$name/dashboard/"
cp -R dashboard/static "$work/$name/dashboard/"
cp -R dashboard/packaging "$work/$name/dashboard/"
cp report/*.py "$work/$name/report/"
tar -czf "$work/SOURCES/$name.tar.gz" -C "$work" "$name"
"$rpm_build" -bb --define "_topdir $work" --define "_unitdir /usr/lib/systemd/system" "$spec"
cp "$work"/RPMS/x86_64/*.rpm output/packages/
printf '\nRPM 已写入 %s/output/packages/\n' "$PWD"
