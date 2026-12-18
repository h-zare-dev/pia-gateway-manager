"""Read-only checks. Public profile ports are never bound by the installer."""
import json
import socket
import subprocess
from layout import PROJECT


def owners():
    ids = subprocess.check_output(['docker','ps','-q'],text=True).split()
    if not ids:
        return {}
    fmt = ('{{index .Config.Labels "com.docker.compose.project"}}|'
           '{{index .Config.Labels "com.docker.compose.service"}}|{{json .NetworkSettings.Ports}}')
    rows = subprocess.check_output(['docker','inspect','-f',fmt,*ids],text=True)
    found = {}
    for row in rows.splitlines():
        project, service, ports = row.split('|',2)
        for key, bindings in (json.loads(ports) or {}).items():
            if key.endswith('/tcp'):
                for b in bindings or []:
                    found[int(b['HostPort'])] = (project,service,b['HostIp'])
    return found


def free(port):
    with socket.socket() as sock:
        try:
            sock.bind(('127.0.0.1',port))
        except OSError:
            return False
    return True


def check_ports(items, active):
    bound = owners()
    issues = []
    public = set()
    for s in items:
        public.update((s.test,s.balance))
        for port in (s.ss,s.probe):
            if port==s.ss and s.tag in active and bound.get(port)==(PROJECT,s.tag,'127.0.0.1'):
                continue
            if port in bound or not free(port):
                issues.append(port)
    busy = sorted(p for p in public if p in bound or not free(p))
    if busy:
        print('Profile-only ports in use. Do not start test.json or import:',busy)
    if issues:
        raise RuntimeError('Occupied internal ports: '+str(sorted(issues)))


def changes(old, new, active):
    before, after = old['services'],new['services']
    return (sorted(t for t in active if t not in after),
            sorted(t for t in active if t in after and before.get(t)!=after[t]),
            sorted(t for t in after if t not in active))
