"""Direct host kernel WireGuard backend (no Gluetun, no Shadowsocks, no veth).

Each slot owns a real host kernel interface `wg-pia-<cc>-<nn>`, a unique fwmark,
and a dedicated routing table with a blackhole default + `prohibit` rule and an
`inet pia_host_wg` nftables kill-switch (IPv4+IPv6 fail-closed).
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import subprocess as sp

TABLE = 'pia_host_wg'
PRIO_MARK = 10000
PRIO_OIF = 10010
PRIO_PROHIBIT = 11000
IFACE_RE = re.compile(r'wg-pia-[a-z]{2}-[0-9]{2}')
FINGERPRINT_RE = re.compile(r'pia-hostwg-[0-9a-f]{64}')


def run(args, data=None, timeout=30):
    p = sp.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{args[0]} failed ({p.returncode})')
    return p.stdout


def _validate_env(env_data):
    priv = env_data['WIREGUARD_PRIVATE_KEY']
    pub = env_data['WIREGUARD_PUBLIC_KEY']
    for key in (priv, pub):
        if len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError('Invalid WireGuard key')
    addr = ipaddress.IPv4Interface(env_data['WIREGUARD_ADDRESSES'])
    endpoint_ip = ipaddress.IPv4Address(env_data['WIREGUARD_ENDPOINT_IP'])
    if not endpoint_ip.is_global:
        raise ValueError('WireGuard endpoint must be a global IPv4 address')
    port = int(env_data['WIREGUARD_ENDPOINT_PORT'])
    if not 1 <= port <= 65535:
        raise ValueError('Invalid WireGuard endpoint port')
    return priv, pub, f'{addr.ip}/32', str(endpoint_ip), port


def rules(net, items):
    """Build atomic `inet pia_host_wg` ruleset with fail-closed per-mark kill-switch."""
    slots_meta = sorted((s.iface, s.mark, s.table) for s in items)
    fingerprint = hashlib.sha256(
        json.dumps(['host_wg_v1', net, slots_meta], sort_keys=True).encode()
    ).hexdigest()
    guard = []
    nat = []
    for iface, mark, _ in slots_meta:
        guard.append(f'  meta mark {mark} oifname != "{iface}" counter drop')
        guard.append(f'  oifname "{iface}" meta nfproto ipv6 counter drop')
        nat.append(f'  oifname "{iface}" masquerade')
    guard_block = '\n'.join(guard)
    nat_block = '\n'.join(nat)
    return fingerprint, f'''add table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
 comment "pia-hostwg-{fingerprint}"
 chain guard_output {{
  type filter hook output priority -5; policy accept;
{guard_block}
 }}
 chain wg_nat {{
  type nat hook postrouting priority 90; policy accept;
{nat_block}
 }}
 chain wg_mss {{
  type filter hook postrouting priority mangle; policy accept;
  oifname "wg-pia-*" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
 }}
}}
'''


def current_comment():
    tables = json.loads(run(['nft', '-j', 'list', 'tables']))['nftables']
    if not any(t.get('table', {}).get('name') == TABLE and t['table'].get('family') == 'inet' for t in tables):
        return None
    data = json.loads(run(['nft', '-j', 'list', 'table', 'inet', TABLE]))['nftables']
    table = next(x['table'] for x in data if 'table' in x)
    comment = table.get('comment', '')
    if not FINGERPRINT_RE.fullmatch(comment):
        raise RuntimeError('refusing to overwrite an unmanaged nftables table')
    return comment


def ensure_rules(net, items):
    tables = json.loads(run(['nft', '-j', 'list', 'tables']))['nftables']
    if any(t.get('table', {}).get('name') == 'pia_lab_forward' for t in tables):
        raise RuntimeError('existing custom forwarding detected; use a reviewed migration')
    existing = current_comment()
    fingerprint, source = rules(net, items)
    if existing != 'pia-hostwg-' + fingerprint:
        run(['nft', '-c', '-f', '-'], source)
        run(['nft', '-f', '-'], source)


def _clear_slot_rules(slot):
    for cmd in (
        ['ip', 'rule', 'del', 'fwmark', str(slot.mark), 'priority', str(PRIO_MARK)],
        ['ip', 'rule', 'del', 'oif', slot.iface, 'priority', str(PRIO_OIF)],
        ['ip', 'rule', 'del', 'fwmark', str(slot.mark), 'priority', str(PRIO_PROHIBIT)],
        ['ip', '-6', 'rule', 'del', 'fwmark', str(slot.mark), 'priority', str(PRIO_PROHIBIT)],
    ):
        while True:
            p = sp.run(cmd, capture_output=True, text=True, timeout=10)
            if p.returncode != 0:
                break


def _ensure_routing(slot):
    run(['ip', 'route', 'replace', 'default', 'dev', slot.iface, 'table', str(slot.table)])
    run(['ip', 'route', 'replace', 'blackhole', 'default', 'metric', '32767', 'table', str(slot.table)])
    _clear_slot_rules(slot)
    run(['ip', 'rule', 'add', 'fwmark', str(slot.mark), 'table', str(slot.table), 'priority', str(PRIO_MARK)])
    run(['ip', 'rule', 'add', 'oif', slot.iface, 'table', str(slot.table), 'priority', str(PRIO_OIF)])
    run(['ip', 'rule', 'add', 'fwmark', str(slot.mark), 'prohibit', 'priority', str(PRIO_PROHIBIT)])
    # Fail fast on IPv6 fwmark sockets so apps fall back to IPv4 immediately (no SYN retry lag).
    if sp.run(['ip', '-6', 'rule', 'show'], capture_output=True, timeout=10).returncode == 0:
        sp.run(
            ['ip', '-6', 'rule', 'add', 'fwmark', str(slot.mark), 'prohibit', 'priority', str(PRIO_PROHIBIT)],
            capture_output=True, timeout=10,
        )


def interface_exists(iface):
    return sp.run(['ip', 'link', 'show', 'dev', iface], capture_output=True, timeout=10).returncode == 0


def ensure_interface(slot, env_data, mtu=1280, keepalive=25):
    """Create or atomically update a host kernel WireGuard interface with zero key leakage."""
    if not IFACE_RE.fullmatch(slot.iface):
        raise ValueError('invalid host WireGuard interface name')
    if not 1280 <= mtu <= 1420:
        raise ValueError('unsupported MTU')
    if not 1 <= keepalive <= 65535:
        raise ValueError('unsupported keepalive')
    priv, pub, peer_ip, endpoint_ip, endpoint_port = _validate_env(env_data)
    if not interface_exists(slot.iface):
        run(['ip', 'link', 'add', 'dev', slot.iface, 'type', 'wireguard'])
    # Feed private key on stdin so it never appears in process arguments or files.
    run(
        [
            'wg', 'set', slot.iface,
            'private-key', '/dev/stdin',
            'peer', pub,
            'allowed-ips', '0.0.0.0/0,::/0',
            'endpoint', f'{endpoint_ip}:{endpoint_port}',
            'persistent-keepalive', str(keepalive),
        ],
        data=priv + '\n',
    )
    # Remove any prior peer public keys left behind after rotation so transfer/handshake stay 1-line.
    peers = run(['wg', 'show', slot.iface, 'peers']).split()
    for old_pub in peers:
        if old_pub != pub:
            run(['wg', 'set', slot.iface, 'peer', old_pub, 'remove'])
    run(['ip', 'link', 'set', 'dev', slot.iface, 'mtu', str(mtu)])
    run(['ip', 'addr', 'flush', 'dev', slot.iface, 'scope', 'global'])
    run(['ip', 'addr', 'add', peer_ip, 'dev', slot.iface])
    run(['ip', 'link', 'set', 'dev', slot.iface, 'up'])
    _ensure_routing(slot)


def remove_interface(slot):
    _clear_slot_rules(slot)
    sp.run(['ip', 'route', 'flush', 'table', str(slot.table)], capture_output=True, timeout=10)
    if interface_exists(slot.iface):
        run(['ip', 'link', 'del', 'dev', slot.iface])


def remove_all(items):
    for slot in items:
        remove_interface(slot)
    if current_comment() is not None:
        run(['nft', 'delete', 'table', 'inet', TABLE])


def ifindex(iface):
    try:
        with open(f'/sys/class/net/{iface}/ifindex') as fh:
            return fh.read().strip()
    except OSError:
        return ''


def fetch(slot, url, doh_url='https://1.1.1.1/dns-query'):
    """Probe directly through the slot's kernel interface using DoH (zero host DNS leak)."""
    if doh_url and not doh_url.startswith('https://'):
        raise ValueError('DoH URL must use https://')
    clean = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    args = [
        'curl', '-q', '-fsS', '--noproxy', '*',
        '--interface', slot.iface,
        '--proto', '=https',
        '--connect-timeout', '4', '--max-time', '7',
        '-w', '\n%{http_code}',
    ]
    if doh_url and not re.match(r'https://[0-9.]+/', url):
        args += ['--doh-url', doh_url]
    result = sp.run([*args, url], env=clean, capture_output=True, timeout=9)
    if result.returncode:
        raise RuntimeError('host_wg probe failed')
    return result.stdout.decode().rsplit('\n', 1)


def transfer(iface):
    """Read (rx_bytes, tx_bytes) directly from host kernel WireGuard."""
    try:
        p = sp.run(['wg', 'show', iface, 'transfer'], capture_output=True, text=True, timeout=5)
        raw = p.stdout.strip().split() if p.returncode == 0 else []
        if len(raw) == 3 and all(v.isdigit() for v in raw[1:]):
            return int(raw[1]), int(raw[2])
    except (OSError, sp.SubprocessError):
        pass
    return None


def handshake_age(iface, now):
    try:
        p = sp.run(['wg', 'show', iface, 'latest-handshakes'], capture_output=True, text=True, timeout=5)
        raw = p.stdout.strip().split() if p.returncode == 0 else []
        if len(raw) == 2 and raw[1].isdigit() and int(raw[1]):
            return now - int(raw[1])
    except (OSError, sp.SubprocessError):
        pass
    return None
