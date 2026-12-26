#!/usr/bin/env python3
"""Dual human-interactive and agent-scriptable configurator for pia-ss-lab.

Produces lab/config.local.json (mode 0600) with zero hardcoded countries, ports,
or private subnets. Uses Python 3.10+ standard library only.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import sys

import kernel_forward
from layout import CIPHERS, LOCAL, METHOD, ROOT, is_host_wg, routing_settings, slots
import pia
import preflight
import quality

HOST_WG_SCHEMA_TEMPLATE = {
    'wireguard': {'mtu': 1280, 'keepalive': 25},
    'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
    'countries': [
        {
            'country': '<ISO2_CODE>',
            'enabled': True,
            'replicas': 1,
            'balancer_port': '<PRODUCTION_TCP_PORT>',
            'test_port_start': '<TEST_PORT_START>',
            'mark_start': '<FWMARK_START>',
            'table_start': '<ROUTE_TABLE_START>',
            'slots': [1],
        }
    ],
    'network': {
        'mode': 'host_wg',
        'udp': True,
        'dns_servers': ['https://1.1.1.1/dns-query'],
    },
    'routing': {
        'strategy': 'direct | leastLoad | roundRobin',
        'include_test_ports': True,
    },
    'quality': {
        'enabled': False,
        'download_mbps': quality.DEFAULTS['download_mbps'],
        'upload_mbps': quality.DEFAULTS['upload_mbps'],
        'interval': quality.DEFAULTS['interval'],
        'retry_interval': quality.DEFAULTS['retry_interval'],
        'failures': quality.DEFAULTS['failures'],
        'cooldown': quality.DEFAULTS['cooldown'],
        'latency_floor_ms': quality.DEFAULTS['latency_floor_ms'],
        'jitter_ms': quality.DEFAULTS['jitter_ms'],
        'countries': {},
        'slots': {},
    },
}

SCHEMA_TEMPLATE = {
    'wireguard': {'mtu': 1280, 'keepalive': 25},
    'shadowsocks': {'cipher': METHOD},
    'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
    'countries': [
        {
            'country': '<ISO2_CODE>',
            'enabled': True,
            'replicas': 1,
            'balancer_port': '<PRODUCTION_TCP_PORT>',
            'test_port_start': '<TEST_PORT_START>',
            'shadowsocks_port_start': '<SS_PORT_START>',
            'probe_port_start': '<PROBE_PORT_START>',
            'slots': [1],
        }
    ],
    'network': {
        'mode': 'kernel',
        'subnet': '<RFC1918_CIDR>',
        'gateway': '<GATEWAY_IP>',
        'addresses': {'pia-<cc>-01': '<SLOT_IP>'},
        'udp': False,
    },
    'direct': True,
    'routing': {
        'strategy': 'direct | leastLoad | roundRobin',
        'include_test_ports': True,
        'shadowsocks_format': 'legacy | flat',
    },
    'interface_names': False,
    'quality': {
        'enabled': False,
        'download_mbps': quality.DEFAULTS['download_mbps'],
        'upload_mbps': quality.DEFAULTS['upload_mbps'],
        'interval': quality.DEFAULTS['interval'],
        'retry_interval': quality.DEFAULTS['retry_interval'],
        'failures': quality.DEFAULTS['failures'],
        'cooldown': quality.DEFAULTS['cooldown'],
        'latency_floor_ms': quality.DEFAULTS['latency_floor_ms'],
        'jitter_ms': quality.DEFAULTS['jitter_ms'],
        'countries': {
            '<cc>': {
                'download_mbps': '<OPTIONAL_INT>',
                'upload_mbps': '<OPTIONAL_INT>',
                'latency_floor_ms': '<OPTIONAL_INT>',
                'jitter_ms': '<OPTIONAL_INT>',
            }
        },
        'slots': {
            'pia-<cc>-01': {
                'download_mbps': '<OPTIONAL_INT>',
                'upload_mbps': '<OPTIONAL_INT>',
                'latency_floor_ms': '<OPTIONAL_INT>',
                'jitter_ms': '<OPTIONAL_INT>',
            }
        },
    },
}


def live_inventory():
    data = json.loads(pia.curl([pia.LIST]).splitlines()[0])
    codes = {r.get('country', '').upper() for r in data['regions']}
    return {cc: len(pia.candidates(data, cc)) for cc in sorted(codes) if len(cc) == 2}


def check_subnet_free(subnet):
    """Best-effort overlap check against local Docker networks and host routes."""
    try:
        for name in kernel_forward.names():
            if name == kernel_forward.NETWORK:
                continue
            for pool in ((kernel_forward.inspect_network(name).get('IPAM') or {}).get('Config') or []):
                if pool.get('Subnet'):
                    other = ipaddress.ip_network(pool['Subnet'])
                    if other.version == 4 and subnet.overlaps(other):
                        raise ValueError(f'subnet {subnet} overlaps Docker network {name} ({other})')
        for row in json.loads(kernel_forward.run(['ip', '-j', '-4', 'route', 'show', 'table', 'all'])):
            dst = row.get('dst', 'default')
            if dst != 'default' and subnet.overlaps(ipaddress.IPv4Network(dst, strict=False)):
                raise ValueError(f'subnet {subnet} overlaps host route {dst}')
    except (OSError, RuntimeError, FileNotFoundError):
        pass


def allocate_addresses(subnet_str, gateway_str, tags, existing=None):
    subnet = ipaddress.IPv4Network(subnet_str, strict=True)
    if not any(subnet.subnet_of(ipaddress.IPv4Network(r)) for r in ('192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12')):
        raise ValueError('subnet must be an RFC1918 IPv4 network')
    gateway = ipaddress.IPv4Address(gateway_str)
    if gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address):
        raise ValueError('gateway must be a usable host address inside subnet')
    if existing:
        if set(existing) != set(tags):
            raise ValueError('network.addresses must match every enabled slot tag')
        return {tag: existing[tag] for tag in tags}
    candidates = [str(ip) for ip in subnet.hosts() if ip != gateway]
    if len(candidates) < len(tags):
        raise ValueError(f'subnet {subnet} has only {len(candidates)} usable slot IPs for {len(tags)} slots')
    return dict(zip(tags, candidates))


def parse_country_arg(raw, host_mode=False):
    """kernel: CODE:REPLICAS:BALANCER:TEST_START:SS_START:PROBE_START[:SLOTS]
    host_wg: CODE:REPLICAS:BALANCER:TEST_START:MARK_START:TABLE_START[:SLOTS]
    """
    parts = raw.split(':')
    if len(parts) not in (6, 7):
        fmt = ('CODE:REPLICAS:BALANCER:TEST_START:MARK_START:TABLE_START[:SLOTS]'
               if host_mode else
               'CODE:REPLICAS:BALANCER:TEST_START:SS_START:PROBE_START[:SLOTS]')
        raise ValueError('expected ' + fmt)
    code = parts[0].strip().upper()
    row = dict(
        country=code,
        enabled=True,
        replicas=int(parts[1]),
        balancer_port=int(parts[2]),
        test_port_start=int(parts[3]),
    )
    if host_mode:
        row['mark_start'] = int(parts[4])
        row['table_start'] = int(parts[5])
    else:
        row['shadowsocks_port_start'] = int(parts[4])
        row['probe_port_start'] = int(parts[5])
    if len(parts) == 7 and parts[6].strip():
        row['slots'] = [int(x) for x in parts[6].split(',') if x.strip()]
    return row


def build_config(raw_spec, available=None, check_routes=False):
    """Validate and normalize a user/agent spec into a complete config.local.json dict."""
    if not isinstance(raw_spec, dict):
        raise ValueError('spec must be a JSON object')
    countries = raw_spec.get('countries')
    if not isinstance(countries, list) or not countries:
        raise ValueError('countries must be a non-empty list')
    net = raw_spec.get('network')
    host_mode = isinstance(net, dict) and net.get('mode') == 'host_wg'
    strategy = (raw_spec.get('routing') or {}).get('strategy', 'direct')
    include_test = (raw_spec.get('routing') or {}).get('include_test_ports', True)
    if host_mode:
        host_net = {'mode': 'host_wg', 'udp': bool(net.get('udp', True))}
        if 'dns_servers' in net:
            host_net['dns_servers'] = net['dns_servers']
        cfg = {
            'wireguard': raw_spec.get('wireguard', {'mtu': 1280, 'keepalive': 25}),
            'healthcheck': raw_spec.get('healthcheck', {'interval': 60, 'failure_threshold': 3, 'cooldown': 900}),
            'countries': countries,
            'network': host_net,
            'routing': {
                'strategy': strategy,
                'include_test_ports': include_test,
            },
        }
        if 'quality' in raw_spec:
            cfg['quality'] = raw_spec['quality']
        items = slots(cfg)
        quality.settings(cfg)
        routing_settings(cfg)
        if available is not None:
            for cc in sorted({s.cc for s in items}):
                needed = sum(1 for s in items if s.cc == cc)
                found = available.get(cc.upper(), 0)
                if found < needed:
                    raise ValueError(f'country {cc.upper()}: requested {needed} slot(s), only {found} eligible PIA endpoints')
        return cfg, items
    ss_format = (raw_spec.get('routing') or {}).get('shadowsocks_format', 'legacy')
    cfg = {
        'wireguard': raw_spec.get('wireguard', {'mtu': 1280, 'keepalive': 25}),
        'shadowsocks': raw_spec.get('shadowsocks', {'cipher': METHOD}),
        'healthcheck': raw_spec.get('healthcheck', {'interval': 60, 'failure_threshold': 3, 'cooldown': 900}),
        'countries': countries,
        'direct': True,
        'routing': {
            'strategy': strategy,
            'include_test_ports': include_test,
            'shadowsocks_format': ss_format,
        },
        'interface_names': bool(raw_spec.get('interface_names', False)),
    }
    if 'quality' in raw_spec:
        cfg['quality'] = raw_spec['quality']
    if not isinstance(net, dict) or not net.get('subnet') or not net.get('gateway'):
        raise ValueError('network.subnet and network.gateway are required')
    # Build preliminary slot list using a temporary valid address map after port checks.
    temp_net = {'mode': 'kernel', 'subnet': net['subnet'], 'gateway': net['gateway'], 'addresses': {}, 'udp': bool(net.get('udp', False))}
    subnet = ipaddress.IPv4Network(net['subnet'], strict=True)
    if check_routes:
        check_subnet_free(subnet)
    gateway = ipaddress.IPv4Address(net['gateway'])
    hosts = [str(ip) for ip in subnet.hosts() if ip != gateway]
    # Compute expected tags deterministically from enabled rows.
    tags = []
    for row in countries:
        if row.get('enabled', True):
            cc = str(row['country']).lower()
            count = int(row['replicas'])
            indices = sorted(row.get('slots', list(range(1, count + 1))))
            tags.extend(f'pia-{cc}-{n:02}' for n in indices)
    if len(hosts) < len(tags):
        raise ValueError(f'subnet {subnet} cannot fit {len(tags)} slot(s) plus gateway')
    temp_net['addresses'] = allocate_addresses(net['subnet'], net['gateway'], tags, net.get('addresses'))
    cfg['network'] = temp_net
    items = slots(cfg)
    quality.settings(cfg)
    routing_settings(cfg)
    if available is not None:
        for cc in sorted({s.cc for s in items}):
            needed = sum(1 for s in items if s.cc == cc)
            found = available.get(cc.upper(), 0)
            if found < needed:
                raise ValueError(f'country {cc.upper()}: requested {needed} slot(s), only {found} eligible PIA endpoints')
    return cfg, items


def prompt_int(label, low, high, default=None):
    suffix = f' [{default}]' if default is not None else ''
    while True:
        raw = input(f'{label}{suffix}: ').strip()
        if not raw and default is not None:
            return default
        try:
            value = int(raw)
            if low <= value <= high:
                return value
        except ValueError:
            pass
        print(f'Enter an integer in {low}..{high}.')


def prompt_choice(label, options, default):
    opts = '/'.join(options)
    while True:
        raw = input(f'{label} ({opts}) [{default}]: ').strip()
        if not raw:
            return default
        if raw in options:
            return raw
        print(f'Choose one of: {opts}')


def prompt_bool(label, default):
    hint = 'Y/n' if default else 'y/N'
    while True:
        raw = input(f'{label} [{hint}]: ').strip().lower()
        if not raw:
            return default
        if raw in ('y', 'yes'):
            return True
        if raw in ('n', 'no'):
            return False
        print('Enter y or n.')


def interactive_spec(available=None):
    print('=== PIA Gateway Manager interactive setup ===')
    if available:
        listing = ', '.join(f'{cc}({count})' for cc, count in sorted(available.items()) if count)
        print(f'Available PIA countries: {listing}')
    else:
        print('Offline mode: enter valid 2-letter ISO country codes supported by PIA.')
    mode = prompt_choice('Network mode (kernel=Gluetun bridge, host_wg=direct kernel WireGuard)', ('kernel', 'host_wg'), 'kernel')
    host_mode = mode == 'host_wg'
    strategy = prompt_choice('Routing strategy', ('direct', 'leastLoad', 'roundRobin'), 'direct')
    countries = []
    seen = set()
    used_ports = set()
    used_marks = set()
    used_tables = set()
    while True:
        code = input('Country code (2 letters, leave blank when done): ').strip().upper()
        if not code:
            if countries:
                break
            print('Add at least one country.')
            continue
        if len(code) != 2 or not code.isascii() or not code.isalpha() or code in seen:
            print('Enter a unique 2-letter ASCII country code.')
            continue
        if available is not None and available.get(code, 0) < 1:
            print(f'{code} has no eligible PIA WireGuard endpoints.')
            continue
        replicas = 1 if strategy == 'direct' else prompt_int(f'Replicas for {code}', 1, 99, 2)
        if available is not None and available.get(code, 0) < replicas:
            print(f'{code} only has {available.get(code, 0)} eligible endpoint(s).')
            continue
        raw_slots = input(f'Slot indices for {code} (comma-separated, blank for 1..{replicas}): ').strip()
        if raw_slots:
            try:
                indices = [int(x.strip()) for x in raw_slots.split(',') if x.strip()]
                if len(indices) != replicas or len(set(indices)) != replicas or any(not 1 <= n <= 99 for n in indices):
                    raise ValueError
            except ValueError:
                print(f'Enter {replicas} unique integers in 1..99.')
                continue
        else:
            indices = list(range(1, replicas + 1))
        bal = prompt_int(f'Production/country port for {code} (balancer_port)', 1, 65535)
        test_start = prompt_int(f'Per-slot test port start for {code} (test_port_start)', 1, 65536 - max(indices))
        if host_mode:
            mark_start = prompt_int(f'WireGuard fwmark start for {code} (mark_start)', 1, 2_147_483_647 - max(indices))
            table_start = prompt_int(f'Routing table start for {code} (table_start)', 100, 65535 - max(indices))
            needed = {bal}
            marks = set()
            tables = set()
            for n in indices:
                i = n - 1
                needed.add(test_start + i)
                marks.add(mark_start + i)
                tables.add(table_start + i)
            if len(needed) != 1 + len(indices) or needed & used_ports:
                print('Port collision detected inside or across countries. Re-enter this country.')
                continue
            if marks & used_marks or tables & used_tables or tables & {253, 254, 255}:
                print('fwmark/table collision or reserved table (253-255). Re-enter this country.')
                continue
            used_ports.update(needed)
            used_marks.update(marks)
            used_tables.update(tables)
            seen.add(code)
            row = dict(
                country=code, enabled=True, replicas=replicas,
                balancer_port=bal, test_port_start=test_start,
                mark_start=mark_start, table_start=table_start,
            )
        else:
            ss_start = prompt_int(f'Private Shadowsocks port start for {code} (shadowsocks_port_start)', 1, 65536 - max(indices))
            probe_start = prompt_int(f'Private ss-local probe port start for {code} (probe_port_start)', 1, 65536 - max(indices))
            needed = {bal}
            for n in indices:
                i = n - 1
                needed.update((test_start + i, ss_start + i, probe_start + i))
            if len(needed) != 1 + 3 * len(indices) or needed & used_ports:
                print('Port collision detected inside or across countries. Re-enter this country.')
                continue
            used_ports.update(needed)
            seen.add(code)
            row = dict(
                country=code, enabled=True, replicas=replicas,
                balancer_port=bal, test_port_start=test_start,
                shadowsocks_port_start=ss_start, probe_port_start=probe_start,
            )
        if raw_slots:
            row['slots'] = sorted(indices)
        countries.append(row)
    mtu = prompt_int('WireGuard MTU', 1280, 1420, 1280)
    keepalive = prompt_int('WireGuard keepalive seconds', 1, 65535, 25)
    include_test = prompt_bool('Export per-slot test_port rules in panel.json?', True)
    if host_mode:
        udp_enabled = prompt_bool('Forward UDP alongside TCP through host WireGuard?', True)
        doh = input('DoH DNS URL routed over PIA [https://1.1.1.1/dns-query]: ').strip() or 'https://1.1.1.1/dns-query'
        spec = {
            'wireguard': {'mtu': mtu, 'keepalive': keepalive},
            'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
            'countries': countries,
            'network': {'mode': 'host_wg', 'udp': udp_enabled, 'dns_servers': [doh]},
            'routing': {'strategy': strategy, 'include_test_ports': include_test},
        }
    else:
        while True:
            subnet_str = input('Private RFC1918 subnet CIDR (e.g. an unused /27 in 10.0.0.0/8 or 192.168.0.0/16): ').strip()
            gateway_str = input('Bridge gateway IP inside that subnet: ').strip()
            try:
                net = ipaddress.IPv4Network(subnet_str, strict=True)
                gw = ipaddress.IPv4Address(gateway_str)
                if not any(net.subnet_of(ipaddress.IPv4Network(r)) for r in ('192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12')):
                    raise ValueError('must be RFC1918')
                if gw not in net or gw in (net.network_address, net.broadcast_address):
                    raise ValueError('gateway must be a usable host IP')
                break
            except ValueError as exc:
                print(f'Invalid subnet/gateway: {exc}')
        cipher = prompt_choice('Shadowsocks cipher', CIPHERS, METHOD)
        ss_format = prompt_choice('Xray Shadowsocks outbound format (legacy=26.11.9, flat=26.12.22)', ('legacy', 'flat'), 'legacy')
        udp_enabled = prompt_bool('Forward UDP alongside TCP through Shadowsocks?', False)
        if_names = prompt_bool('Enable experimental host veth naming (veth-<cc>-<nn>)?', False)
        spec = {
            'wireguard': {'mtu': mtu, 'keepalive': keepalive},
            'shadowsocks': {'cipher': cipher},
            'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
            'countries': countries,
            'network': {'mode': 'kernel', 'subnet': subnet_str, 'gateway': gateway_str, 'udp': udp_enabled},
            'direct': True,
            'routing': {
                'strategy': strategy,
                'include_test_ports': include_test,
                'shadowsocks_format': ss_format,
            },
            'interface_names': if_names,
        }
    q_enabled = prompt_bool('Enable opt-in traffic-aware quality recovery?', False)
    if q_enabled:
        base_dl = prompt_int('Quality default download Mbps', 1, 10000, quality.DEFAULTS['download_mbps'])
        base_ul = prompt_int('Quality default upload Mbps', 1, 10000, quality.DEFAULTS['upload_mbps'])
        q_interval = prompt_int('Quality test interval seconds', 60, 86400, quality.DEFAULTS['interval'])
        q_retry = prompt_int('Quality retry interval seconds', 30, min(3600, q_interval), min(quality.DEFAULTS['retry_interval'], q_interval))
        q_failures = prompt_int('Quality consecutive failures before rotation', 2, 10, quality.DEFAULTS['failures'])
        q_cooldown = prompt_int('Quality base cooldown seconds', 60, 86400, quality.DEFAULTS['cooldown'])
        q_jitter = prompt_int('Quality minimum jitter threshold (ms)', 10, 2000, quality.DEFAULTS['jitter_ms'])
        q_floor = prompt_int('Quality minimum latency floor (ms)', 50, 5000, quality.DEFAULTS['latency_floor_ms'])
        q_countries = {}
        if prompt_bool('Set per-country quality overrides?', False):
            for row in countries:
                cc = row['country'].lower()
                raw_dl = input(f'  {row["country"]} download Mbps [default {base_dl}]: ').strip()
                raw_ul = input(f'  {row["country"]} upload Mbps [default {base_ul}]: ').strip()
                raw_fl = input(f'  {row["country"]} latency floor ms [default {q_floor}]: ').strip()
                raw_jt = input(f'  {row["country"]} jitter ms [default {q_jitter}]: ').strip()
                ov = {}
                if raw_dl:
                    ov['download_mbps'] = int(raw_dl)
                if raw_ul:
                    ov['upload_mbps'] = int(raw_ul)
                if raw_fl:
                    ov['latency_floor_ms'] = int(raw_fl)
                if raw_jt:
                    ov['jitter_ms'] = int(raw_jt)
                if ov:
                    q_countries[cc] = ov
        spec['quality'] = {
            'enabled': True,
            'download_mbps': base_dl,
            'upload_mbps': base_ul,
            'interval': q_interval,
            'retry_interval': q_retry,
            'failures': q_failures,
            'cooldown': q_cooldown,
            'latency_floor_ms': q_floor,
            'jitter_ms': q_jitter,
            'countries': q_countries,
            'slots': {},
        }
    return spec


def summarize(cfg, items, output_path=None):
    if is_host_wg(cfg):
        return {
            'ok': True,
            'mode': 'host_wg',
            'path': str(output_path) if output_path else None,
            'strategy': routing_settings(cfg),
            'include_test_ports': (cfg.get('routing') or {}).get('include_test_ports', True),
            'udp': bool(cfg['network'].get('udp', True)),
            'dns_servers': cfg['network'].get('dns_servers', ['https://1.1.1.1/dns-query']),
            'slot_count': len(items),
            'slots': [
                {
                    'tag': s.tag,
                    'country': s.cc.upper(),
                    'iface': s.iface,
                    'balancer_port': s.balance,
                    'test_port': s.test,
                    'mark': s.mark,
                    'table': s.table,
                }
                for s in items
            ],
        }
    return {
        'ok': True,
        'mode': 'kernel',
        'path': str(output_path) if output_path else None,
        'strategy': routing_settings(cfg),
        'shadowsocks_format': (cfg.get('routing') or {}).get('shadowsocks_format', 'legacy'),
        'include_test_ports': (cfg.get('routing') or {}).get('include_test_ports', True),
        'udp': bool(cfg['network'].get('udp', False)),
        'interface_names': bool(cfg.get('interface_names', False)),
        'subnet': cfg['network']['subnet'],
        'gateway': cfg['network']['gateway'],
        'slot_count': len(items),
        'slots': [
            {
                'tag': s.tag,
                'country': s.cc.upper(),
                'ip': cfg['network']['addresses'][s.tag],
                'balancer_port': s.balance,
                'test_port': s.test,
                'ss_port': s.ss,
                'probe_port': s.probe,
            }
            for s in items
        ],
    }


def print_human_summary(summary):
    if summary.get('mode') == 'host_wg':
        print(f"\nMode: host_wg | Strategy: {summary['strategy']} | UDP: {summary['udp']} | DNS: {','.join(summary['dns_servers'])}")
        print(f"Slots ({summary['slot_count']}):")
        for row in summary['slots']:
            print(f"  {row['tag']} ({row['country']}): iface={row['iface']} prod={row['balancer_port']} test={row['test_port']} mark={row['mark']} table={row['table']}")
        return
    print(f"\nMode: kernel | Strategy: {summary['strategy']} | SS format: {summary['shadowsocks_format']} | Subnet: {summary['subnet']} (gw {summary['gateway']})")
    print(f"Slots ({summary['slot_count']}):")
    for row in summary['slots']:
        print(f"  {row['tag']} ({row['country']}): ip={row['ip']} prod={row['balancer_port']} test={row['test_port']} ss={row['ss_port']} probe={row['probe_port']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description='Configure pia-ss-lab interactively (humans) or via --spec / flags (agents).')
    ap.add_argument('--mode', choices=('kernel', 'host_wg'), default='kernel', help='Network mode: Gluetun bridge (kernel) or direct host kernel WireGuard (host_wg).')
    ap.add_argument('--print-schema', action='store_true', help='Print placeholder JSON schema for --spec and exit.')
    ap.add_argument('--countries', action='store_true', help='List live eligible PIA country codes and exit.')
    ap.add_argument('--spec', help='JSON spec file path, or "-" for stdin (non-interactive mode).')
    ap.add_argument('--country', action='append', default=[], help='kernel: CC:REP:BAL:TEST:SS:PROBE[:SLOTS] | host_wg: CC:REP:BAL:TEST:MARK:TABLE[:SLOTS]')
    ap.add_argument('--strategy', choices=('direct', 'leastLoad', 'roundRobin'), default='direct')
    ap.add_argument('--subnet', help='RFC1918 IPv4 CIDR for the shared bridge (kernel mode).')
    ap.add_argument('--gateway', help='Usable gateway IPv4 inside --subnet (kernel mode).')
    ap.add_argument('--dns-server', action='append', default=[], help='DoH https:// URL routed over PIA (host_wg mode; repeatable).')
    ap.add_argument('--mtu', type=int, default=1280)
    ap.add_argument('--keepalive', type=int, default=25)
    ap.add_argument('--cipher', choices=CIPHERS, default=METHOD)
    ap.add_argument('--ss-format', choices=('legacy', 'flat'), default='legacy')
    ap.add_argument('--include-test-ports', action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument('--udp', action=argparse.BooleanOptionalAction, default=None, help='Forward UDP alongside TCP (default: true for host_wg, false for kernel).')
    ap.add_argument('--interface-names', action='store_true')
    ap.add_argument('--offline', action='store_true', help='Skip live PIA endpoint check and host route overlap check.')
    ap.add_argument('--output', default=str(LOCAL), help='Output path (default: lab/config.local.json).')
    ap.add_argument('--force', action='store_true', help='Overwrite an existing output file.')
    ap.add_argument('--check-only', action='store_true', help='Validate without writing output.')
    ap.add_argument('--json', action='store_true', help='Print machine-readable JSON output.')
    args = ap.parse_args(argv)

    os.umask(0o077)
    if args.print_schema:
        print(json.dumps(HOST_WG_SCHEMA_TEMPLATE if args.mode == 'host_wg' else SCHEMA_TEMPLATE, indent=2))
        return 0

    available = None
    if args.countries or not args.offline:
        try:
            available = live_inventory()
        except Exception as exc:
            if args.countries:
                raise RuntimeError(f'Failed to fetch live PIA country list: {exc}')
            print(f'Warning: could not fetch live PIA list ({type(exc).__name__}); continuing offline.', file=sys.stderr)

    if args.countries:
        counts = {cc: n for cc, n in (available or {}).items() if n}
        if args.json:
            print(json.dumps(counts, indent=2))
        else:
            for cc, n in counts.items():
                print(cc, n)
        return 0

    non_interactive = bool(args.spec or args.country)
    if args.spec and args.country:
        ap.error('use either --spec or --country flags, not both')
    if args.spec:
        raw = sys.stdin.read() if args.spec == '-' else Path(args.spec).read_text()
        spec = json.loads(raw)
    elif args.country:
        host_mode = args.mode == 'host_wg'
        if host_mode:
            host_net = {'mode': 'host_wg', 'udp': True if args.udp is None else args.udp}
            if args.dns_server:
                host_net['dns_servers'] = args.dns_server
            spec = {
                'wireguard': {'mtu': args.mtu, 'keepalive': args.keepalive},
                'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
                'countries': [parse_country_arg(item, host_mode=True) for item in args.country],
                'network': host_net,
                'routing': {'strategy': args.strategy, 'include_test_ports': args.include_test_ports},
            }
        else:
            if not args.subnet or not args.gateway:
                ap.error('--subnet and --gateway are required with --country in kernel mode')
            spec = {
                'wireguard': {'mtu': args.mtu, 'keepalive': args.keepalive},
                'shadowsocks': {'cipher': args.cipher},
                'healthcheck': {'interval': 60, 'failure_threshold': 3, 'cooldown': 900},
                'countries': [parse_country_arg(item, host_mode=False) for item in args.country],
                'network': {'mode': 'kernel', 'subnet': args.subnet, 'gateway': args.gateway, 'udp': bool(args.udp)},
                'direct': True,
                'routing': {
                    'strategy': args.strategy,
                    'include_test_ports': args.include_test_ports,
                    'shadowsocks_format': args.ss_format,
                },
                'interface_names': args.interface_names,
            }
    else:
        if not sys.stdin.isatty():
            raise RuntimeError('No TTY for interactive setup. Pass --spec <file> or --country flags (see --print-schema).')
        spec = interactive_spec(available=available)

    out_path = Path(args.output)
    cfg, items = build_config(spec, available=available, check_routes=not args.offline)
    warnings = []
    if not args.offline and not is_host_wg(cfg):
        bounds = preflight.ephemeral_range()
        if bounds:
            low, high = bounds
            overlap = sorted({p for s in items for p in (s.ss, s.probe) if low <= p <= high})
            if overlap:
                warnings.append(f'Internal SS/probe ports overlap ip_local_port_range ({low}-{high}): {overlap}')
    summary = summarize(cfg, items, None if args.check_only else out_path)
    if warnings:
        summary['warnings'] = warnings

    if not args.check_only:
        if out_path.exists() and not args.force:
            raise RuntimeError(f'{out_path} already exists; pass --force to overwrite')
        if not non_interactive and not args.json:
            print_human_summary(summary)
            if not prompt_bool(f'Write {out_path}?', True):
                print('Aborted; no file written.')
                return 1
        pia.atomic(out_path, json.dumps(cfg, indent=2) + '\n')

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print_human_summary(summary)
        for msg in warnings:
            print(f'Warning: {msg}')
        print('Validated only.' if args.check_only else f'Wrote {out_path} (mode 0600).')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f'Configuration failed: {exc}', file=sys.stderr)
        sys.exit(1)
