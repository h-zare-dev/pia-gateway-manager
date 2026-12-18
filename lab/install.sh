#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD == /opt/pia-ss-lab/lab ]] || { echo 'Run as root from /opt/pia-ss-lab/lab'; exit 1; }
for tool in python3 docker wg curl nsenter systemctl; do command -v "$tool" >/dev/null; done
docker compose version
if [[ ! -e runtime/active.json ]]; then
    existing=$(docker ps -aq --filter label=com.docker.compose.project=pia-ss-lab)
    [[ -z "$existing" ]] || { echo "Existing lab detected"; exit 1; }
fi
test -c /dev/net/tun
test -x ./xray || { echo 'Provide a trusted standalone Xray binary as lab/xray'; exit 1; }
if [[ ! -f .env ]]; then
    read -rp "PIA user: " user
    read -rsp "PIA password: " pass
    echo
    [[ -n $user && -n $pass ]]
    printf 'PIA_USER=%s\nPIA_PASS=%s\n' "$user" "$pass" > .env
    unset user pass
fi
chmod 600 .env
python3 gateway.py validate
install -m 644 pia-ss-lab.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pia-ss-lab.timer
echo 'Ready. No new tunnels automatically enrolled.'
