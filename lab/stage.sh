#!/bin/bash
set -euo pipefail
[[ $# == 0 || ( $# == 1 && $1 == --first ) ]] || exit 2
cd "$(dirname "$0")"
[[ $EUID == 0 && $PWD == /opt/pia-ss-lab/lab ]]
node_id=$(docker inspect -f '{{.Id}}/{{.State.Pid}}/{{.RestartCount}}/{{.State.Running}}' node)
[[ "$node_id" == */true ]]
check_host() {
    [[ "$(docker inspect -f '{{.Id}}/{{.State.Pid}}/{{.RestartCount}}/{{.State.Running}}' node)" == "$node_id" ]]
    python3 - <<'PY'
from metrics import cpu
import time
a=cpu()
time.sleep(5)
b=cpu()
mem=int(open('/proc/meminfo').read().split('MemAvailable:')[1].split()[0])
if mem<2097152 or (b[1]-a[1])<.25*(b[0]-a[0]):
    raise SystemExit('Resource guard stopped expansion')
PY
}
list=$(python3 -c 'from layout import slots,load_config,ROOT; print(*[s.tag for s in sorted(slots(load_config(ROOT/"runtime"/"applied.json")),key=lambda s:s.cc!="dk")],sep="\n")')
mapfile -t tags <<< "$list"
for tag in "${tags[@]}"; do
    check_host
    python3 gateway.py start "$tag"
    check_host
    [[ "${1:-}" != --first ]] || break
done
