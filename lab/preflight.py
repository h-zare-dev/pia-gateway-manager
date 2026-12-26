"""Read-only checks. Public profile ports are never bound by the installer."""
from pathlib import Path
import json
import socket
import subprocess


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


def listening_ports():
    """Return loopback/wildcard TCP ports in LISTEN state (None if ss is unavailable)."""
    try:
        out = subprocess.check_output(['ss', '-lntH'], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    ports = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        if ':' in local:
            host, port = local.rsplit(':', 1)
            if port.isdigit() and host in ('127.0.0.1', '0.0.0.0', '*', '[::]', '[::1]'):
                ports.add(int(port))
    return ports


def ephemeral_range():
    try:
        low, high = Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()[:2]
        return int(low), int(high)
    except (OSError, ValueError):
        return None


def warn_ephemeral_overlap(items):
    bounds = ephemeral_range()
    if not bounds:
        return []
    low, high = bounds
    overlap = sorted({p for s in items for p in (s.ss, s.probe) if low <= p <= high})
    if overlap:
        print(f'Warning: internal SS/probe ports overlap ip_local_port_range ({low}-{high}): {overlap}')
    return overlap


def check_ports(items, active):
    bound = owners()
    listeners = listening_ports()
    issues = []
    public = set()
    for s in items:
        public.update((s.test,s.balance))
        for port in (s.ss,s.probe):
            if port in bound:
                issues.append(port)
                continue
            # Active kernel-DNAT SS ports carry ESTAB/TIME_WAIT traffic; only LISTEN is a conflict.
            if port == s.ss and s.tag in active and listeners is not None:
                if port in listeners:
                    issues.append(port)
                continue
            if not free(port):
                issues.append(port)
    busy = sorted(p for p in public if p in bound or not free(p))
    if busy:
        print('Profile-only ports in use. Do not start test.json or import:',busy)
    warn_ephemeral_overlap(items)
    if issues:
        raise RuntimeError('Occupied internal ports: '+str(sorted(issues)))


def check_host_wg_ports(items):
    """Warn if public profile ports are already bound; host_wg has no internal SS/probe ports."""
    public = {p for s in items for p in (s.test, s.balance)}
    busy = sorted(p for p in public if not free(p))
    if busy:
        print('Profile-only ports in use. Do not start test.json or import:', busy)
    return busy


def changes(old, new, active):
    before, after = old['services'],new['services']
    return (sorted(t for t in active if t not in after),
            sorted(t for t in active if t in after and before.get(t)!=after[t]),
            sorted(t for t in after if t not in active))
