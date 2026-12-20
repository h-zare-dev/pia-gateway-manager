#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD == /opt/pia-ss-lab/lab ]]
systemctl disable --now pia-ss-lab.timer
systemctl stop pia-ss-lab.service
systemctl disable --now pia-ss-lab-forward.service
python3 gateway.py remove
rm -f /etc/systemd/system/pia-ss-lab.{service,timer} /etc/systemd/system/pia-ss-lab-forward.service
systemctl daemon-reload
echo 'Lab removed. Local credentials and history retained.'

