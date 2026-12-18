"""Pure generation: the second field of each country is its replica count."""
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

    @property
    def tag(self):
        return f'pia-{self.cc}-{self.n:02}'

    @property
    def probe(self):
        return 39000 + self.ss - 19000


def slots(spec=None):
    if spec is None:
        spec = json.loads((ROOT/'layout.json').read_text())
    result = []
    used = set()
    for cc, (group, count, base) in spec.items():
        if cc not in NAMES or not all(type(v) is int for v in (group,count,base)):
            raise ValueError('bad country or port')
        if not (1 <= group <= 5 and 1 <= count <= 9 and 19000 <= base <= 19990):
            raise ValueError('out of range')
        for n in range(1, count+1):
            s = Slot(cc,n,base+n-1,20000+group*1000+n,2000+group)
            for port in [s.ss,s.probe,s.test]+([s.balance] if n==1 else []):
                if port in used:
                    raise ValueError('duplicate port')
                used.add(port)
            result.append(s)
    if not result:
        raise ValueError('empty layout')
    return result


def compose(items, mtu=1280):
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
                WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL='25s',
                WIREGUARD_ALLOWED_IPS='0.0.0.0/0',FIREWALL='on',
                FIREWALL_INPUT_PORTS='8388',HTTPPROXY='off',SHADOWSOCKS='on',
                SHADOWSOCKS_CIPHER=METHOD,SHADOWSOCKS_LISTENING_ADDRESS=':8388'))
    return dict(name=PROJECT,services=services,networks={s.tag:{} for s in items})


def export(items, passwords, mode='test'):
    """test = private loopback SOCKS, probe = individual only, panel = merge fragment."""
    if mode not in ('test','probe','panel') or not items:
        raise ValueError('invalid export')
    cfg = dict(log={'loglevel':'warning'},inbounds=[],
               outbounds=[dict(tag='BLOCK',protocol='blackhole')],
               routing={'rules':[], 'balancers':[]})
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
        server = dict(address='127.0.0.1',port=s.ss,method=METHOD,password=passwords[s.tag])
        cfg['outbounds'].append(dict(tag=s.tag,protocol='shadowsocks',
                                     settings={'servers':[server]}))
        bind(s.probe if mode=='probe' else s.test,s.tag)
    if mode!='probe':
        for cc in dict.fromkeys(s.cc for s in items):
            group = [s for s in items if s.cc==cc]
            tag = 'balancer-pia-'+NAMES[cc]
            route['balancers'].append(dict(tag=tag,selector=[s.tag for s in group],
                fallbackTag='BLOCK',strategy=dict(type='leastLoad',
                    settings=dict(expected=min(2,len(group)),maxRTT='2s',tolerance=0.3))))
            bind(group[0].balance,tag,True)
        cfg['burstObservatory']=dict(subjectSelector=[s.tag for s in items],
            pingConfig=dict(destination='https://www.gstatic.com/generate_204',
                            interval='1m',sampling=4,timeout='5s',httpMethod='GET'))
    if mode=='panel':
        del cfg['inbounds'],cfg['log']
        ports=sorted({p for s in items for p in (s.test,s.balance)})
        route['rules'].insert(0,dict(type='field',inboundTag=['VLESS_TCP_NOTLS_WIRE'],
            network='udp',localPort=','.join(map(str,ports)),outboundTag='BLOCK'))
    return cfg
