"""Shared PIA API, WireGuard config, atomic file, and HTTPS probe helpers."""
import base64
import ipaddress
import json
import random
import re
import stat
import subprocess
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LIST = 'https://serverlist.piaservers.net/vpninfo/servers/v6'
TOKEN = 'https://www.privateinternetaccess.com/api/client/v2/token'
CA_URL = 'https://raw.githubusercontent.com/pia-foss/manual-connections/master/ca.rsa.4096.crt'
CHECKS = ('https://www.gstatic.com/generate_204', 'https://cp.cloudflare.com/generate_204')


def run(args, data=None, timeout=40):
    p = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{args[0]} exited {p.returncode}')
    return p.stdout


def curl(args, data=None):
    return run(
        ['curl', '-q', '-fsS', '--noproxy', '*', '--proto', '=https',
         '--connect-timeout', '8', '--max-time', '20', *args],
        data,
    )


def atomic(p, data):
    tmp = p.with_suffix(p.suffix + '.tmp')
    with tmp.open('w') as f:
        f.write(data)
    tmp.chmod(0o600)
    tmp.replace(p)


def env_read(p):
    return dict(
        line.split('=', 1)
        for line in p.read_text().splitlines()
        if '=' in line and not line.startswith('#')
    )


def auth():
    p = ROOT / '.env'
    if stat.S_IMODE(p.stat().st_mode) & 0o077:
        raise RuntimeError('.env permissions must be 600')
    e = env_read(p)
    user = e.get('PIA_USER', '')
    password = e.get('PIA_PASS', '')
    if not user or not password:
        raise RuntimeError('Set PIA_USER and PIA_PASS')
    # curl multipart via stdin config keeps login out of process arguments.
    boundary = uuid.uuid4().hex
    body = (
        b''.join(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
            for k, v in [('username', user), ('password', password)]
        )
        + f'--{boundary}--\r\n'.encode()
    )
    t = json.loads(
        curl(
            ['--header', f'Content-Type: multipart/form-data; boundary={boundary}',
             '--data-binary', '@-', TOKEN],
            body,
        )
    ).get('token')
    if not isinstance(t, str) or not t:
        raise RuntimeError('No PIA token')
    return t


def candidates(data, country):
    result = []
    seen = set()
    for r in data['regions']:
        if r.get('country', '').upper() != country or 'stream' in (r.get('name', '') + r.get('id', '')).lower():
            continue
        for s in r.get('servers', {}).get('wg', []):
            try:
                ip = str(ipaddress.IPv4Address(s['ip']))
                cn = s['cn']
                if not ipaddress.ip_address(ip).is_global or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', cn) or ip in seen:
                    continue
                seen.add(ip)
                result.append((ip, cn, r.get('geo') is not False, r.get('name', '')))
            except (KeyError, ValueError, TypeError):
                continue
    random.shuffle(result)
    return sorted(result, key=lambda x: x[2])  # prefer physical; allow virtual if needed


def config(ip, private, response):
    if response.get('status') != 'OK':
        raise RuntimeError('Registration rejected')
    for key in (private, response['server_key']):
        if len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError('Invalid key')
    addr = ipaddress.IPv4Interface(response['peer_ip'])
    port = int(response['server_port'])
    if not 1 <= port <= 65535:
        raise ValueError('Invalid port')
    return '\n'.join([
        f'WIREGUARD_PRIVATE_KEY={private}',
        f'WIREGUARD_ADDRESSES={addr}',
        f'WIREGUARD_PUBLIC_KEY={response["server_key"]}',
        f'WIREGUARD_ENDPOINT_IP={ip}',
        f'WIREGUARD_ENDPOINT_PORT={port}',
    ]) + '\n'


def probe():
    for url in CHECKS:
        args = ['curl', '-q', '-fsS', '--noproxy', '*', '--connect-timeout', '5',
                '--max-time', '8', '-o', '/dev/null', '-w', '%{http_code}', url]
        try:
            if run(args, timeout=10).strip() == b'204':
                return True
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
    return False
