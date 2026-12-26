"""Scoped host-only forwarding for an unpublished, isolated Docker bridge."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess as sp

from layout import PROJECT, network_settings

NETWORK=PROJECT+'_shared'
TABLE='pia_gateway_kernel'
LABEL='io.pia-gateway-manager.kernel'


def run(args,data=None):
    p=sp.run(args,input=data,text=True,capture_output=True,timeout=30)
    if p.returncode:
        raise RuntimeError(f'{args[0]} failed ({p.returncode})')
    return p.stdout


def inspect_network(name):
    return json.loads(run(['docker','network','inspect',name]))[0]


def names():
    return run(['docker','network','ls','--format','{{.Name}}']).splitlines()


def validate_network(info,net):
    pools=((info.get('IPAM') or {}).get('Config') or [])
    opts=info.get('Options',{})
    if (info.get('Driver')!='bridge' or info.get('EnableIPv6') or
        info.get('Labels',{}).get(LABEL)!='1' or
        opts.get('com.docker.network.bridge.enable_icc')!='false' or
        len(pools)!=1 or pools[0].get('Subnet')!=net['subnet'] or
        pools[0].get('Gateway')!=net['gateway']):
        raise RuntimeError('existing shared network is not the expected managed network')
    bridge=opts.get('com.docker.network.bridge.name') or 'br-'+info['Id'][:12]
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',bridge):
        raise RuntimeError('invalid bridge interface')
    return bridge


def ensure_network(net,create=False):
    existing=names()
    if NETWORK not in existing:
        if not create:
            raise RuntimeError('managed shared network missing; do not recover tunnels')
        target=ipaddress.IPv4Network(net['subnet'])
        for name in existing:
            for pool in ((inspect_network(name).get('IPAM') or {}).get('Config') or []):
                if pool.get('Subnet'):
                    other=ipaddress.ip_network(pool['Subnet'])
                    if other.version==4 and target.overlaps(other):
                        raise RuntimeError('shared subnet overlaps a Docker network')
        for row in json.loads(run(['ip','-j','-4','route','show','table','all'])):
            dst=row.get('dst','default')
            if dst!='default' and target.overlaps(ipaddress.IPv4Network(dst,strict=False)):
                raise RuntimeError('shared subnet overlaps a host route')
        run(['docker','network','create','--driver','bridge','--subnet',net['subnet'],
             '--gateway',net['gateway'],'--label',LABEL+'=1',
             '--opt','com.docker.network.bridge.enable_icc=false',NETWORK])
    return validate_network(inspect_network(NETWORK),net)


def rules(net,items,bridge):
    """Only loopback traffic is translated; routed ingress and spoofed/bridge loopback are blocked."""
    pairs=sorted((s.ss,net['addresses'][s.tag]) for s in items)
    udp=bool(net.get('udp',False))
    ss_set=', '.join(str(port) for port,_ in pairs)
    guard_lines=[
        f'  iifname "{bridge}" ip saddr 127.0.0.0/8 drop',
        f'  iifname "{bridge}" ip daddr 127.0.0.0/8 drop',
        f'  iifname != "lo" ip daddr 127.0.0.1 tcp dport {{ {ss_set} }} drop',
    ]
    if udp:
        guard_lines.append(f'  iifname != "lo" ip daddr 127.0.0.1 udp dport {{ {ss_set} }} drop')
    guard='\n'.join(guard_lines)
    fingerprint=hashlib.sha256(json.dumps(['v2',net,pairs,bridge],sort_keys=True).encode()).hexdigest()
    dnat_lines=[f'  ip daddr 127.0.0.1 tcp dport {port} counter dnat to {ip}:8388' for port,ip in pairs]
    if udp:
        dnat_lines+=[f'  ip daddr 127.0.0.1 udp dport {port} counter dnat to {ip}:8388' for port,ip in pairs]
    dnat='\n'.join(dnat_lines)
    subnet=net['subnet']
    snat_lines=[f'  oifname "{bridge}" ip saddr 127.0.0.1 ip daddr {subnet} tcp dport 8388 ct original ip daddr 127.0.0.1 snat to {net["gateway"]}']
    if udp:
        snat_lines.append(f'  oifname "{bridge}" ip saddr 127.0.0.1 ip daddr {subnet} udp dport 8388 ct original ip daddr 127.0.0.1 snat to {net["gateway"]}')
    snat='\n'.join(snat_lines)
    return fingerprint,f'''add table ip {TABLE}
delete table ip {TABLE}
table ip {TABLE} {{
 comment "pia-managed-{fingerprint}"
 chain guard_loopback {{
  type filter hook prerouting priority -300; policy accept;
{guard}
 }}
 chain guard_forward {{
  type filter hook forward priority -5; policy accept;
  ip daddr {subnet} ct state != {{ established, related }} drop
 }}
 chain local_dnat {{
  type nat hook output priority -110; policy accept;
{dnat}
 }}
 chain local_snat {{
  type nat hook postrouting priority 90; policy accept;
{snat}
 }}
}}
'''


def current():
    tables=json.loads(run(['nft','-j','list','tables']))['nftables']
    if not any(t.get('table',{}).get('name')==TABLE and t['table'].get('family')=='ip' for t in tables):
        return None
    content=run(['nft','-j','list','table','ip',TABLE])
    data=json.loads(content)['nftables']
    table=next(x['table'] for x in data if 'table' in x)
    comment=table.get('comment','')
    if not re.fullmatch('pia-managed-[0-9a-f]{64}',comment):
        raise RuntimeError('refusing to overwrite an unmanaged nftables table')
    return comment


def ensure(spec,items,create=False):
    net=network_settings(spec,items)
    if net['mode']!='kernel':
        return
    # Never coexist with the ad-hoc production migration table.
    tables=json.loads(run(['nft','-j','list','tables']))['nftables']
    if any(t.get('table',{}).get('name')=='pia_lab_forward' for t in tables):
        raise RuntimeError('existing custom forwarding detected; use a reviewed migration')
    existing=current()
    bridge=ensure_network(net,create)
    fingerprint,source=rules(net,items,bridge)
    if existing!='pia-managed-'+fingerprint:
        run(['nft','-c','-f','-'],source)
        run(['nft','-f','-'],source)
    knob=Path('/proc/sys/net/ipv4/conf')/bridge/'route_localnet'
    if knob.read_text().strip()!='1':
        knob.write_text('1\n')


def remove():
    if current() is not None:
        run(['nft','delete','table','ip',TABLE])
    if NETWORK in names():
        info=inspect_network(NETWORK)
        if info.get('Labels',{}).get(LABEL)=='1' and not info.get('Containers'):
            run(['docker','network','rm',NETWORK])
