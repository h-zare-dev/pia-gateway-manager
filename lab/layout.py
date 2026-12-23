"""Validated local settings and deterministic Xray and Compose generation."""
import re
import ipaddress
import json
from pathlib import Path
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parent
NAMES = dict(it='italy', be='belgium', dk='denmark', at='austria', ch='switzerland')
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

    @property
    def tag(self):
        return f'pia-{self.cc}-{self.n:02}'

LOCAL = ROOT/'config.local.json'
EXAMPLE = ROOT/'config.example.json'
CIPHERS = (METHOD, 'aes-256-gcm', 'chacha20-ietf-poly1305')


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate configuration key')
    return result


def load_config(path=None):
    if path is None:
        path = LOCAL if LOCAL.exists() else EXAMPLE
    return json.loads(path.read_text(), object_pairs_hook=unique)


def number(value, low, high, field):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{field} must be an integer in {low}..{high}')
    return value


def fields(obj, required):
    if not isinstance(obj, dict) or set(obj) != set(required.split()):
        raise ValueError('expected fields: '+required)


def slots(spec=None):
    if spec is None:
        spec = load_config()
    fields({k:v for k,v in spec.items() if k not in ('network','direct','routing','quality','interface_names')},'countries wireguard healthcheck shadowsocks')
    wg, health = spec['wireguard'], spec['healthcheck']
    if type(spec.get('direct',False)) is not bool:
        raise ValueError('direct must be a boolean')
    if spec.get('direct') and spec.get('network',{}).get('mode')!='kernel':
        raise ValueError('direct profile requires kernel forwarding')
    routing_settings(spec)
    from quality import settings as quality_settings
    quality_settings(spec)
    if type(spec.get('interface_names', False)) is not bool:
        raise ValueError('interface_names must be boolean')
    if spec.get('interface_names') and spec.get('network', {}).get('mode') != 'kernel':
        raise ValueError('interface_names requires managed kernel bridge')
    fields(wg,'mtu keepalive')
    fields(health,'interval failure_threshold cooldown')
    fields(spec['shadowsocks'],'cipher')
    number(wg['mtu'],1280,1420,'mtu')
    number(wg['keepalive'],1,65535,'keepalive')
    number(health['interval'],15,3600,'interval')
    number(health['failure_threshold'],1,100,'failure_threshold')
    number(health['cooldown'],0,86400,'cooldown')
    if spec['shadowsocks']['cipher'] not in CIPHERS:
        raise ValueError('unknown cipher')
    result, used, countries = [], set(), set()
    if not isinstance(spec['countries'],list):
        raise ValueError('countries must be a list')
    for row in spec['countries']:
        fields({k:v for k,v in row.items() if k!='slots'},'country enabled replicas balancer_port test_port_start shadowsocks_port_start probe_port_start')
        code = row['country']
        if not isinstance(code,str) or not re.fullmatch('[A-Za-z]{2}',code):
            raise ValueError('expected two ASCII letters')
        cc = code.lower()
        if cc in countries or type(row['enabled']) is not bool:
            raise ValueError('duplicate country or invalid enabled flag')
        countries.add(cc)
        count = number(row['replicas'],1,99,'replicas')
        indices = row.get('slots',list(range(1,count+1)))
        if not isinstance(indices,list) or len(indices)!=count or any(
                type(n) is not int or not 1<=n<=99 for n in indices) or len(set(indices))!=count:
            raise ValueError('slots must list unique indices matching replicas')
        bal = number(row['balancer_port'],1,65535,'balancer_port')
        ss, test, probe = [number(row[k],1,65536-max(indices),k) for k in
                           ('shadowsocks_port_start','test_port_start','probe_port_start')]
        if not row['enabled']:
            continue
        if routing_settings(spec)=='direct' and count!=1:
            raise ValueError('direct profile requires one slot per enabled country')
        for position,n in enumerate(sorted(indices)):
            i=n-1
            s = Slot(cc,n,ss+i,test+i,bal,probe+i)
            for port in [s.ss,s.probe,s.test]+([bal] if position==0 else []):
                if port in used:
                    raise ValueError(f'duplicate port {port}')
                used.add(port)
            result.append(s)
    if not result:
        raise ValueError('keep at least one enabled country')
    network_settings(spec,result)
    return result


def network_settings(spec,items):
    """Old configs remain published. Kernel mode requires explicit stable addresses."""
    net=spec.get('network',{'mode':'published'})
    if net=={'mode':'published'}:
        return net
    fields(net,'mode subnet gateway addresses')
    if net['mode']!='kernel':
        raise ValueError('unknown network mode')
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


def compose(items, mtu=1280, keepalive=25, cipher=METHOD, network=None, direct=False):
    if not 1280 <= mtu <= 1420:
        raise ValueError('unsupported MTU')
    services = {}
    for s in items:
        services[s.tag] = dict(
            image=IMAGE, restart='unless-stopped', cap_add=['NET_ADMIN'],
            devices=['/dev/net/tun:/dev/net/tun'], networks=[s.tag],
            env_file=[f'./{s.tag}.env'],
            ports=[f'127.0.0.1:{s.ss}:8388/tcp'],
            logging=dict(driver='json-file',options={'max-size':'5m','max-file':'2'}),
            environment=dict(VPN_SERVICE_PROVIDER='custom',VPN_TYPE='wireguard',
                WIREGUARD_IMPLEMENTATION='kernelspace',WIREGUARD_MTU=str(mtu),
                WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL=f'{keepalive}s',
                WIREGUARD_ALLOWED_IPS='0.0.0.0/0',FIREWALL='on',
                FIREWALL_INPUT_PORTS='8388',HTTPPROXY='off',SHADOWSOCKS='on',
                SHADOWSOCKS_CIPHER=cipher,SHADOWSOCKS_LISTENING_ADDRESS=':8388'))
    if network and network['mode']=='kernel':
        for s in items:
            services[s.tag].pop('ports')
            if direct:
                services[s.tag]['environment'].update(
                    HTTPPROXY='on', HTTPPROXY_LISTENING_ADDRESS=':8888',
                    FIREWALL_INPUT_PORTS='8388,8888')
            services[s.tag]['networks']={'shared':{'ipv4_address':network['addresses'][s.tag]}}
        return dict(name=PROJECT,services=services,
                    networks={'shared':{'external':True,'name':PROJECT+'_shared'}})
    return dict(name=PROJECT,services=services,networks={s.tag:{} for s in items})


def routing_settings(spec):
    routing = spec.get('routing')
    if routing is None:
        return 'direct' if spec.get('direct') else 'leastLoad'
    if (not isinstance(routing,dict) or 'strategy' not in routing or
            set(routing)-{'strategy','include_test_ports','shadowsocks_format'} or
            type(routing.get('include_test_ports',True)) is not bool):
        raise ValueError('invalid routing settings')
    if routing.get('shadowsocks_format','legacy') not in ('legacy','flat'):
        raise ValueError('unknown Shadowsocks outbound format')
    if routing['strategy'] not in ('direct', 'roundRobin', 'leastLoad'):
        raise ValueError('unknown routing strategy')
    return routing['strategy']


def export(items, passwords, mode='test', cipher=METHOD, direct=False, strategy=None, panel_tests=True, ss_format='legacy'):
    """test = private loopback SOCKS, probe = individual only, panel = merge fragment."""
    if mode not in ('test','probe','panel') or not items:
        raise ValueError('invalid export')
    cfg = dict(log={'loglevel':'warning'},inbounds=[],
               outbounds=[dict(tag='BLOCK',protocol='blackhole')],
               routing={'rules':[], 'balancers':[]})
    strategy = strategy or ('direct' if direct else 'leastLoad')
    if strategy not in ('direct', 'leastLoad', 'roundRobin'):
        raise ValueError('unknown routing strategy')
    if ss_format not in ('legacy','flat'):
        raise ValueError('unknown Shadowsocks outbound format')
    route = cfg['routing']

    def bind(port, target, balanced=False):
        tag = f'local-{port}'
        rule = dict(type='field', network='tcp')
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
            bind(s.probe if mode=='probe' else s.test,s.tag)
    if strategy=='direct':
        if len({s.cc for s in items})!=len(items):
            raise ValueError('ambiguous direct route')
        del route['balancers']
        for s in items:
            bind(s.balance,s.tag)
    elif mode!='probe':
        for cc in dict.fromkeys(s.cc for s in items):
            group = [s for s in items if s.cc==cc]
            tag = 'balancer-pia-'+NAMES.get(cc,cc)
            route['balancers'].append(dict(tag=tag,selector=[s.tag for s in group],
                fallbackTag='BLOCK',strategy=(dict(type='roundRobin') if strategy=='roundRobin'
                    else dict(type='leastLoad',settings=dict(expected=min(2,len(group)),maxRTT='2s',tolerance=0.3)))))
            bind(group[0].balance,tag,True)
        if strategy=='roundRobin':
            cfg['observatory']=dict(subjectSelector=[s.tag for s in items],
                probeUrl='https://www.gstatic.com/generate_204',probeInterval='10s',
                enableConcurrency=True)
        else:
            cfg['burstObservatory']=dict(subjectSelector=[s.tag for s in items],
                pingConfig=dict(destination='https://www.gstatic.com/generate_204',
                                interval='1m',sampling=4,timeout='5s',httpMethod='GET'))
    if mode=='panel':
        del cfg['inbounds'],cfg['log']
        ports=sorted({s.balance for s in items} | ({s.test for s in items} if panel_tests else set()))
        route['rules'].insert(0,dict(type='field',inboundTag=['VLESS_TCP_NOTLS_WIRE'],
            network='udp',localPort=','.join(map(str,ports)),outboundTag='BLOCK'))
    return cfg
