"""Validated local settings and deterministic Xray and Compose generation."""
import re
import ipaddress
import json
from pathlib import Path
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parent
METHOD = 'aes-128-gcm'
PROJECT = 'pia-ss-lab'
IMAGE = 'qmcgaw/gluetun:v3.41.3'


@dataclass(frozen=True)
class Slot:
    cc: str
    n: int
    ss: int
    test: int
    balance: int
    probe: int
    mark: int = 0
    table: int = 0

    @property
    def tag(self):
        return f'pia-{self.cc}-{self.n:02}'

    @property
    def iface(self):
        return f'wg-pia-{self.cc}-{self.n:02}'

LOCAL = ROOT/'config.local.json'
CIPHERS = (METHOD, 'aes-256-gcm', 'chacha20-ietf-poly1305')


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate configuration key')
    return result


def load_config(path=None):
    if path is None:
        path = LOCAL
        if not path.exists():
            raise RuntimeError('Missing config.local.json; run: python3 configure.py')
    return json.loads(path.read_text(), object_pairs_hook=unique)


def number(value, low, high, field):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{field} must be an integer in {low}..{high}')
    return value


def fields(obj, required):
    if not isinstance(obj, dict) or set(obj) != set(required.split()):
        raise ValueError('expected fields: '+required)


def is_host_wg(spec):
    return isinstance(spec, dict) and (spec.get('network') or {}).get('mode') == 'host_wg'


def slots(spec=None):
    if spec is None:
        spec = load_config()
    host_mode = is_host_wg(spec)
    allowed_extra = {'network', 'direct', 'routing', 'quality', 'interface_names'}
    if host_mode:
        required_top = 'countries wireguard healthcheck'
        allowed_extra.add('shadowsocks')
    else:
        required_top = 'countries wireguard healthcheck shadowsocks'
    fields({k: v for k, v in spec.items() if k not in allowed_extra}, required_top)
    wg, health = spec['wireguard'], spec['healthcheck']
    if not host_mode:
        if type(spec.get('direct', True)) is not bool or not spec.get('direct', True):
            raise ValueError('direct must be true')
        if spec.get('network', {}).get('mode') != 'kernel':
            raise ValueError('kernel network mode is required')
        fields(spec['shadowsocks'], 'cipher')
        if spec['shadowsocks']['cipher'] not in CIPHERS:
            raise ValueError('unknown cipher')
    else:
        if spec.get('interface_names', False):
            raise ValueError('interface_names is not used in host_wg mode')
    routing_settings(spec)
    from quality import settings as quality_settings
    quality_settings(spec)
    if type(spec.get('interface_names', False)) is not bool:
        raise ValueError('interface_names must be boolean')
    if spec.get('interface_names') and spec.get('network', {}).get('mode') != 'kernel':
        raise ValueError('interface_names requires managed kernel bridge')
    fields(wg, 'mtu keepalive')
    fields(health, 'interval failure_threshold cooldown')
    number(wg['mtu'], 1280, 1420, 'mtu')
    number(wg['keepalive'], 1, 65535, 'keepalive')
    number(health['interval'], 15, 3600, 'interval')
    number(health['failure_threshold'], 1, 100, 'failure_threshold')
    number(health['cooldown'], 0, 86400, 'cooldown')
    result, used, used_marks, used_tables, countries = [], set(), set(), set(), set()
    if not isinstance(spec['countries'], list):
        raise ValueError('countries must be a list')
    for row in spec['countries']:
        if host_mode:
            fields({k: v for k, v in row.items() if k != 'slots'},
                   'country enabled replicas balancer_port test_port_start mark_start table_start')
        else:
            fields({k: v for k, v in row.items() if k != 'slots'},
                   'country enabled replicas balancer_port test_port_start shadowsocks_port_start probe_port_start')
        code = row['country']
        if not isinstance(code, str) or not re.fullmatch('[A-Za-z]{2}', code):
            raise ValueError('expected two ASCII letters')
        cc = code.lower()
        if cc in countries or type(row['enabled']) is not bool:
            raise ValueError('duplicate country or invalid enabled flag')
        countries.add(cc)
        count = number(row['replicas'], 1, 99, 'replicas')
        indices = row.get('slots', list(range(1, count + 1)))
        if not isinstance(indices, list) or len(indices) != count or any(
                type(n) is not int or not 1 <= n <= 99 for n in indices) or len(set(indices)) != count:
            raise ValueError('slots must list unique indices matching replicas')
        bal = number(row['balancer_port'], 1, 65535, 'balancer_port')
        test = number(row['test_port_start'], 1, 65536 - max(indices), 'test_port_start')
        if host_mode:
            mark_start = number(row['mark_start'], 1, 2_147_483_647 - max(indices), 'mark_start')
            table_start = number(row['table_start'], 100, 65535 - max(indices), 'table_start')
            if not row['enabled']:
                continue
            if routing_settings(spec) == 'direct' and count != 1:
                raise ValueError('direct profile requires one slot per enabled country')
            for position, n in enumerate(sorted(indices)):
                i = n - 1
                mark, table = mark_start + i, table_start + i
                if table in (253, 254, 255) or table in used_tables:
                    raise ValueError(f'invalid or duplicate routing table {table}')
                if mark in used_marks:
                    raise ValueError(f'duplicate fwmark {mark}')
                used_tables.add(table)
                used_marks.add(mark)
                s = Slot(cc, n, 0, test + i, bal, 0, mark=mark, table=table)
                for port in [s.test] + ([bal] if position == 0 else []):
                    if port in used:
                        raise ValueError(f'duplicate port {port}')
                    used.add(port)
                result.append(s)
        else:
            ss, probe = [number(row[k], 1, 65536 - max(indices), k) for k in
                         ('shadowsocks_port_start', 'probe_port_start')]
            if not row['enabled']:
                continue
            if routing_settings(spec) == 'direct' and count != 1:
                raise ValueError('direct profile requires one slot per enabled country')
            for position, n in enumerate(sorted(indices)):
                i = n - 1
                s = Slot(cc, n, ss + i, test + i, bal, probe + i)
                for port in [s.ss, s.probe, s.test] + ([bal] if position == 0 else []):
                    if port in used:
                        raise ValueError(f'duplicate port {port}')
                    used.add(port)
                result.append(s)
    if not result:
        raise ValueError('keep at least one enabled country')
    network_settings(spec, result)
    return result


def network_settings(spec, items):
    """Supported modes: managed kernel bridge (`kernel`) or direct host WireGuard (`host_wg`)."""
    net = spec.get('network')
    if not isinstance(net, dict):
        raise ValueError('network configuration is required')
    mode = net.get('mode')
    if mode == 'host_wg':
        fields({k: v for k, v in net.items() if k not in ('udp', 'dns_servers')}, 'mode')
        if type(net.get('udp', True)) is not bool:
            raise ValueError('network.udp must be a boolean')
        dns_servers = net.get('dns_servers', ['https://1.1.1.1/dns-query'])
        if not isinstance(dns_servers, list) or not dns_servers or any(
                not isinstance(x, str) or not x.startswith('https://') for x in dns_servers):
            raise ValueError('network.dns_servers must be a non-empty list of https:// DoH URLs')
        return net
    fields({k: v for k, v in net.items() if k != 'udp'}, 'mode subnet gateway addresses')
    if mode != 'kernel':
        raise ValueError('only kernel or host_wg network modes are supported')
    if type(net.get('udp', False)) is not bool:
        raise ValueError('network.udp must be a boolean')
    if not isinstance(net['subnet'],str) or not isinstance(net['gateway'],str):
        raise ValueError('subnet and gateway must be IPv4 strings')
    subnet=ipaddress.IPv4Network(net['subnet'],strict=True)
    gateway=ipaddress.IPv4Address(net['gateway'])
    if not any(subnet.subnet_of(ipaddress.IPv4Network(r)) for r in ('192.168.0.0/16','10.0.0.0/8','172.16.0.0/12')):
        raise ValueError('kernel subnet must be RFC1918')
    def usable(ip):
        return ip in subnet and ip not in (subnet.network_address,subnet.broadcast_address)
    addresses=net['addresses']
    if not usable(gateway) or not isinstance(addresses,dict) or set(addresses)!={s.tag for s in items}:
        raise ValueError('kernel network requires one address per enabled slot')
    if any(not isinstance(ip,str) for ip in addresses.values()):
        raise ValueError('slot addresses must be IPv4 strings')
    ips=[ipaddress.IPv4Address(ip) for ip in addresses.values()]
    if any(not usable(ip) or ip==gateway for ip in ips) or len(set(ips))!=len(ips):
        raise ValueError('invalid or duplicate slot address')
    return net


def compose(items, mtu=1280, keepalive=25, cipher=METHOD, network=None):
    if not 1280 <= mtu <= 1420:
        raise ValueError('unsupported MTU')
    if not network or network.get('mode')!='kernel':
        raise ValueError('only kernel network mode is supported')
    services = {}
    for s in items:
        services[s.tag] = dict(
            image=IMAGE, restart='unless-stopped', cap_add=['NET_ADMIN'],
            devices=['/dev/net/tun:/dev/net/tun'],
            networks={'shared':{'ipv4_address':network['addresses'][s.tag]}},
            env_file=[f'./{s.tag}.env'],
            logging=dict(driver='json-file',options={'max-size':'5m','max-file':'2'}),
            environment=dict(VPN_SERVICE_PROVIDER='custom',VPN_TYPE='wireguard',
                WIREGUARD_IMPLEMENTATION='kernelspace',WIREGUARD_MTU=str(mtu),
                WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL=f'{keepalive}s',
                WIREGUARD_ALLOWED_IPS='0.0.0.0/0',FIREWALL='on',
                FIREWALL_INPUT_PORTS='8388,8888',HTTPPROXY='on',
                HTTPPROXY_LISTENING_ADDRESS=':8888',SHADOWSOCKS='on',
                SHADOWSOCKS_CIPHER=cipher,SHADOWSOCKS_LISTENING_ADDRESS=':8388'))
    return dict(name=PROJECT,services=services,
                networks={'shared':{'external':True,'name':PROJECT+'_shared'}})


def routing_settings(spec):
    routing = spec.get('routing')
    if routing is None:
        return 'direct'
    if (not isinstance(routing,dict) or 'strategy' not in routing or
            set(routing)-{'strategy','include_test_ports','shadowsocks_format'} or
            type(routing.get('include_test_ports',True)) is not bool):
        raise ValueError('invalid routing settings')
    if routing.get('shadowsocks_format','legacy') not in ('legacy','flat'):
        raise ValueError('unknown Shadowsocks outbound format')
    if routing['strategy'] not in ('direct', 'roundRobin', 'leastLoad'):
        raise ValueError('unknown routing strategy')
    return routing['strategy']


def export(items, passwords, mode='test', cipher=METHOD, strategy='direct', panel_tests=True, ss_format='legacy', udp=False):
    """test = private loopback SOCKS, panel = merge fragment."""
    if mode not in ('test','panel') or not items:
        raise ValueError('invalid export')
    cfg = dict(log={'loglevel':'warning'},inbounds=[],
               outbounds=[dict(tag='BLOCK',protocol='blackhole')],
               routing={'rules':[], 'balancers':[]})
    if strategy not in ('direct', 'leastLoad', 'roundRobin'):
        raise ValueError('unknown routing strategy')
    if ss_format not in ('legacy','flat'):
        raise ValueError('unknown Shadowsocks outbound format')
    route = cfg['routing']

    def bind(port, target, balanced=False):
        tag = f'local-{port}'
        rule = dict(type='field', network=('tcp,udp' if (mode=='panel' and udp) else 'tcp'))
        if mode == 'panel':
            rule.update(inboundTag=['VLESS_TCP_NOTLS_WIRE'],localPort=str(port))
        else:
            cfg['inbounds'].append(dict(tag=tag,listen='127.0.0.1',port=port,
                protocol='socks',settings=dict(auth='noauth',udp=False)))
            rule['inboundTag']=[tag]
        rule['balancerTag' if balanced else 'outboundTag']=target
        route['rules'].append(rule)

    for s in items:
        server = dict(address='127.0.0.1',port=s.ss,method=cipher,password=passwords[s.tag])
        cfg['outbounds'].append(dict(tag=s.tag,protocol='shadowsocks',
                                     settings={'servers':[server]} if ss_format=='legacy' else server))
        if mode!='panel' or panel_tests:
            bind(s.test,s.tag)
    if strategy=='direct':
        if len({s.cc for s in items})!=len(items):
            raise ValueError('ambiguous direct route')
        del route['balancers']
        for s in items:
            bind(s.balance,s.tag)
    else:
        for cc in dict.fromkeys(s.cc for s in items):
            group = [s for s in items if s.cc==cc]
            tag = 'balancer-pia-'+cc
            route['balancers'].append(dict(tag=tag,selector=[s.tag for s in group],
                fallbackTag='BLOCK',strategy=(dict(type='roundRobin') if strategy=='roundRobin'
                    else dict(type='leastLoad',settings=dict(expected=min(2,len(group)),maxRTT='2s',tolerance=0.3)))))
            bind(group[0].balance,tag,True)
        if strategy=='roundRobin':
            cfg['observatory']=dict(subjectSelector=[s.tag for s in items],
                probeURL='https://www.gstatic.com/generate_204',probeInterval='10s',
                enableConcurrency=True)
        else:
            cfg['burstObservatory']=dict(subjectSelector=[s.tag for s in items],
                pingConfig=dict(destination='https://www.gstatic.com/generate_204',
                                interval='1m',sampling=4,timeout='5s',httpMethod='GET'))
    if mode=='panel':
        del cfg['inbounds'],cfg['log']
        if not udp:
            ports=sorted({s.balance for s in items} | ({s.test for s in items} if panel_tests else set()))
            route['rules'].insert(0,dict(type='field',inboundTag=['VLESS_TCP_NOTLS_WIRE'],
                network='udp',localPort=','.join(map(str,ports)),outboundTag='BLOCK'))
    return cfg


def export_host_wg(items, mode='test', strategy='direct', panel_tests=True, udp=True, dns_servers=None):
    """Generate Xray config using direct host kernel WireGuard (freedom + sockopt.mark + DoH over PIA)."""
    if mode not in ('test', 'panel') or not items:
        raise ValueError('invalid export')
    if strategy not in ('direct', 'leastLoad', 'roundRobin'):
        raise ValueError('unknown routing strategy')
    servers = dns_servers or ['https://1.1.1.1/dns-query']
    dns_cfg = {
        'servers': [{'tag': 'pia-dns', 'address': addr, 'queryStrategy': 'UseIPv4'} for addr in servers],
        'queryStrategy': 'UseIPv4',
        'disableFallback': True,
        'disableFallbackIfMatch': True,
    }
    private_ips = (['geoip:private', '169.254.169.254/32'] if mode == 'panel' else
                   ['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
                    '::1/128', 'fc00::/7', 'fe80::/10'])
    balancers = [{
        'tag': 'balancer-pia-dns',
        'selector': [s.tag for s in items],
        'fallbackTag': 'BLOCK',
        'strategy': {'type': 'roundRobin'},
    }]
    rules = [
        {'type': 'field', 'ip': private_ips, 'outboundTag': 'BLOCK'},
        {'type': 'field', 'inboundTag': ['pia-dns'], 'balancerTag': 'balancer-pia-dns'},
    ]
    cfg = {
        'log': {'loglevel': 'warning'},
        'dns': dns_cfg,
        'inbounds': [],
        'outbounds': [{'tag': 'BLOCK', 'protocol': 'blackhole'}],
        'routing': {'rules': rules, 'balancers': balancers},
    }

    def bind(port, target, balanced=False):
        tag = f'local-{port}'
        rule = {'type': 'field', 'network': 'tcp,udp' if (mode == 'panel' and udp) else 'tcp'}
        if mode == 'panel':
            rule.update(inboundTag=['VLESS_TCP_NOTLS_WIRE'], localPort=str(port))
        else:
            cfg['inbounds'].append({
                'tag': tag, 'listen': '127.0.0.1', 'port': port,
                'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False},
            })
            rule['inboundTag'] = [tag]
        rule['balancerTag' if balanced else 'outboundTag'] = target
        rules.append(rule)

    for s in items:
        cfg['outbounds'].append({
            'tag': s.tag,
            'protocol': 'freedom',
            'settings': {'domainStrategy': 'UseIPv4'},
            'streamSettings': {'sockopt': {'mark': s.mark}},
        })
        if mode != 'panel' or panel_tests:
            bind(s.test, s.tag)

    if strategy == 'direct':
        if len({s.cc for s in items}) != len(items):
            raise ValueError('ambiguous direct route')
        for s in items:
            bind(s.balance, s.tag)
    else:
        for cc in dict.fromkeys(s.cc for s in items):
            group = [s for s in items if s.cc == cc]
            tag = 'balancer-pia-' + cc
            balancers.append({
                'tag': tag,
                'selector': [s.tag for s in group],
                'fallbackTag': 'BLOCK',
                'strategy': (
                    {'type': 'roundRobin'} if strategy == 'roundRobin'
                    else {'type': 'leastLoad', 'settings': {'expected': min(2, len(group)), 'maxRTT': '2s', 'tolerance': 0.3}}
                ),
            })
            bind(group[0].balance, tag, True)

    if strategy == 'leastLoad':
        cfg['burstObservatory'] = {
            'subjectSelector': [s.tag for s in items],
            'pingConfig': {
                'destination': 'https://1.1.1.1/cdn-cgi/trace',
                'interval': '1m', 'sampling': 4, 'timeout': '5s', 'httpMethod': 'GET',
            },
        }
    else:
        cfg['observatory'] = {
            'subjectSelector': [s.tag for s in items],
            'probeURL': 'https://1.1.1.1/cdn-cgi/trace',
            'probeInterval': '10s',
            'enableConcurrency': True,
        }

    if mode == 'panel':
        del cfg['inbounds'], cfg['log']
        if not udp:
            ports = sorted({s.balance for s in items} | ({s.test for s in items} if panel_tests else set()))
            rules.insert(1, {
                'type': 'field', 'inboundTag': ['VLESS_TCP_NOTLS_WIRE'],
                'network': 'udp', 'localPort': ','.join(map(str, ports)), 'outboundTag': 'BLOCK',
            })
    return cfg
