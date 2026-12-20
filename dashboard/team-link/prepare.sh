#!/bin/bash
# Runs on the center via SSH. A dedicated CA is pinned only by this team's collector.
set -euo pipefail
umask 077
ip=$1
state=$2
pin=$3
rpm_path=$4
test -f dashboard/__main__.py
pack="$PWD/dashboard/team-link/build_kit.py"
python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$ip"
[[ "$state" == /* ]]
mkdir -p "$state/authority" "$state/issued"
cd "$state/authority"
exec 8>issue.lock
flock -w 10 8
if [[ ! -f ca.crt && ! -f ca.key && ! -e "$state/authority.sha256" && "$pin" == new ]]; then
    openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 -subj /CN=OSMedic-Team-CA \
      -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -keyout ca.key -out ca.crt
fi
digest=$(sha256sum ca.crt | cut -d' ' -f1)
if [[ ! -s ca.key || ( $pin != new && $pin != "$digest" ) ||
      ( -f "$state/authority.sha256" && $(cat "$state/authority.sha256") != "$digest" ) ]]; then
    echo 'Unexpected CA. Restore original authority before starting.' >&2
    exit 1
fi
openssl x509 -in ca.crt -checkend 86400 -noout >/dev/null
echo "$digest" > "$state/authority.sha256"
dir="$state/issued/$ip"
mkdir -p "$dir"
if [[ ! -s "$dir/center.key" ]] ||
   ! openssl verify -CAfile ca.crt -verify_ip "$ip" -purpose sslserver "$dir/center.crt" >/dev/null 2>&1 ||
   ! openssl x509 -in "$dir/center.crt" -checkend 604800 -noout >/dev/null; then
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=osmedic-center \
        -keyout "$dir/new.key" -out "$dir/request.csr"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' "subjectAltName=IP:$ip" > "$dir/extensions"
    openssl x509 -req -in "$dir/request.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -days 365 -sha256 -extfile "$dir/extensions" -out "$dir/new.crt"
    openssl verify -CAfile ca.crt -verify_ip "$ip" -purpose sslserver "$dir/new.crt"
    mv "$dir/new.key" "$dir/center.key"
    mv "$dir/new.crt" "$dir/center.crt"
fi
openssl x509 -in "$dir/center.crt" -noout -enddate -ext subjectAltName
if [[ $rpm_path != cert-only ]]; then
    python3 -I "$pack" "$state" "$rpm_path"
fi
