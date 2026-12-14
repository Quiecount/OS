#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $(id -u) == 0 ]] || { echo '请运行 sudo bash join.sh'; exit 1; }
[[ $(uname -m) == x86_64 && -r /sys/kernel/btf/vmlinux ]] || { echo '要求 x86_64 和内核 BTF。'; exit 1; }
files=(osmedic-agent-*.x86_64.rpm)
[[ ${#files[@]} == 1 && -f "${files[0]}" ]] || { echo '请将 ZIP 解压到空目录。'; exit 1; }
rpmfile=${files[0]}
echo "@RPM_SHA256@  $rpmfile" | sha256sum -c -
if systemctl is-active --quiet osmedic-agent; then
    echo '已有采集服务运行中，请使用独立的测试虚拟机。'
    exit 1
fi
target=/etc/osmedic-team
if [[ -e "$target/ca.crt" ]] && ! cmp -s team-ca.crt "$target/ca.crt"; then
    echo '中心证书与之前不同，已取消安装。请先向中心管理员核实。'
    exit 1
fi
if ! rpm -q osmedic-agent >/dev/null; then
    dnf install "./$rpmfile"
elif [[ $(rpm -q osmedic-agent) != "$(rpm -qp "./$rpmfile")" ]]; then
    echo '已安装其他版本的采集端，未覆盖。'
    exit 1
fi
umask 077
install -d -m 0700 "$target" /var/lib/osmedic-team-test
install -m 0644 team-ca.crt "$target/ca.crt"
install -m 0755 connect.py /usr/local/bin/osmedic-connect
exec /usr/local/bin/osmedic-connect
