#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD == /opt/pia-ss-lab/lab ]] || { echo 'Run as root from /opt/pia-ss-lab/lab'; exit 1; }
for tool in python3 docker wg curl nsenter systemctl; do command -v "$tool" >/dev/null; done
docker compose version
python3 -c "import sys; assert sys.version_info >= (3,10)"
[[ -z "${LAB_XRAY:-}" ]] || { echo "Use XRAY_SOURCE for installation"; exit 1; }
if [[ ! -e runtime/active.json ]]; then
    existing=$(docker ps -aq --filter label=com.docker.compose.project=pia-ss-lab)
    [[ -z "$existing" ]] || { echo "Existing lab detected"; exit 1; }
fi
test -c /dev/net/tun
[[ -e config.local.json ]] || install -m 600 config.direct.example.json config.local.json
if python3 -c "from layout import load_config; import sys; sys.exit(load_config().get('network',{}).get('mode')!='kernel')"; then
    for tool in nft ip; do command -v "$tool" >/dev/null; done
fi
if python3 -c "from layout import load_config; import sys; sys.exit(not load_config().get('direct'))"; then
    command -v ss-local >/dev/null || { echo 'Missing ss-local (shadowsocks-libev)'; exit 1; }
fi
python3 gateway.py plan
python3 bootstrap.py
if [[ ! -f .env ]]; then
    read -rp "PIA user: " user
    read -rsp "PIA password: " pass
    echo
    [[ -n $user && -n $pass ]]
    printf 'PIA_USER=%s\nPIA_PASS=%s\n' "$user" "$pass" > .env
    unset user pass
fi
chmod 600 .env
python3 gateway.py apply
install -m 644 pia-ss-lab.{service,timer} pia-ss-lab-forward.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pia-ss-lab-forward.service
systemctl enable --now pia-ss-lab.timer
echo 'Ready. No new tunnels automatically enrolled.'
