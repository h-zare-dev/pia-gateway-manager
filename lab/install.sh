#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD == /opt/pia-ss-lab/lab ]] || { echo 'Run as root from /opt/pia-ss-lab/lab'; exit 1; }
spec="${PIA_CONFIG_SPEC:-}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --spec)
            [[ $# -ge 2 ]] || { echo 'Missing value for --spec'; exit 2; }
            spec="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1 (usage: bash install.sh [--spec <file>])"
            exit 2
            ;;
    esac
done
for tool in python3 wg curl systemctl nft ip; do command -v "$tool" >/dev/null; done
python3 -c "import sys; assert sys.version_info >= (3,10)"
[[ -z "${LAB_XRAY:-}" ]] || { echo "Use XRAY_SOURCE for installation"; exit 1; }
if [[ ! -e config.local.json ]]; then
    if [[ -n "$spec" ]]; then
        python3 configure.py --spec "$spec"
    elif [[ -t 0 ]]; then
        python3 configure.py
    else
        echo 'Missing config.local.json and no interactive TTY.'
        echo 'Human: run "python3 configure.py" interactively.'
        echo 'Agent/automation: run "python3 configure.py --print-schema" then "bash install.sh --spec <file>".'
        exit 1
    fi
fi
chmod 600 config.local.json
mode=$(python3 -c "import json; print((json.load(open('config.local.json')).get('network') or {}).get('mode', 'kernel'))")
if [[ "$mode" == "kernel" ]]; then
    for tool in docker nsenter; do command -v "$tool" >/dev/null; done
    command -v ss-local >/dev/null || { echo 'Missing ss-local (shadowsocks-libev)'; exit 1; }
    docker compose version
    if [[ ! -e runtime/active.json ]]; then
        existing=$(docker ps -aq --filter label=com.docker.compose.project=pia-ss-lab)
        [[ -z "$existing" ]] || { echo "Existing lab detected"; exit 1; }
    fi
    test -c /dev/net/tun
elif [[ "$mode" != "host_wg" ]]; then
    echo "Unsupported network.mode: $mode"
    exit 1
fi
python3 gateway.py plan
python3 bootstrap.py
if [[ ! -f .env ]]; then
    [[ -t 0 ]] || { echo 'Missing .env (PIA_USER/PIA_PASS, mode 0600) and no interactive TTY.'; exit 1; }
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
