"""Experimental, opt-in host veth naming. Docker owns the link lifecycle.

Never rename physical links, bridges or container-side eth0/tun0. Restore the
Docker-generated name before manager-controlled lifecycle operations.
"""
import json
from pathlib import Path
import re
import subprocess as sp
import tempfile

from layout import PROJECT
from kernel_forward import NETWORK, LABEL, inspect_network

TAG=re.compile(r'pia-[a-z]{2}-[0-9]{2}')
IFACE=re.compile(r'[A-Za-z0-9_.-]{1,15}')


def run(*args):
    p=sp.run(args,capture_output=True,text=True,timeout=10)
    if p.returncode:
        raise RuntimeError(f'{args[0]} interface operation failed ({p.returncode})')
    return p.stdout.strip()


def desired(tag):
    if not TAG.fullmatch(tag):
        raise ValueError('invalid slot tag')
    return 'veth-'+tag[4:]


def mapping(tag):
    desired(tag)
    ids=run('docker','ps','-q','--filter','label=com.docker.compose.project='+PROJECT,
            '--filter','label=com.docker.compose.service='+tag).split()
    if not ids:
        return None
    if len(ids)!=1:
        raise RuntimeError('ambiguous container ownership')
    fmt='{{.Id}} {{.State.Pid}} {{json .NetworkSettings.Networks}}'
    cid,pid,net=run('docker','inspect','-f',fmt,ids[0]).split(' ',2)
    if not pid.isdigit() or int(pid)<2:
        return None
    attachment=json.loads(net).get(NETWORK)
    info=inspect_network(NETWORK)
    if (not attachment or attachment.get('NetworkID')!=info['Id'] or
            info.get('Driver')!='bridge' or info.get('Labels',{}).get(LABEL)!='1'):
        raise RuntimeError('not an owned shared bridge endpoint')
    bridge=(info.get('Options') or {}).get('com.docker.network.bridge.name') or 'br-'+info['Id'][:12]
    child=json.loads(run('nsenter','-t',pid,'-n','--','ip','-j','link','show','dev','eth0'))[0]
    matches=[r for r in json.loads(run('ip','-j','-d','link','show'))
             if r.get('ifindex')==child.get('link_index')]
    if len(matches)!=1:
        raise RuntimeError('host veth peer not found')
    host=matches[0]
    if (host.get('master')!=bridge or host.get('link_index')!=child.get('ifindex') or
            host.get('linkinfo',{}).get('info_kind')!='veth' or
            not IFACE.fullmatch(host.get('ifname',''))):
        raise RuntimeError('host peer ownership not verified')
    return dict(cid=cid,index=host['ifindex'],name=host['ifname'],
                up='UP' in host.get('flags',[]))


def path(folder,tag):
    desired(tag)
    return folder/'interfaces'/(tag+'.json')


def same(a,b):
    return a and b and a['cid']==b['cid'] and a['index']==b['index']


def change(old,new,was_up,tag,expected):
    """One owned link only. Restore name and link state if a rename step fails."""
    if not IFACE.fullmatch(old) or not IFACE.fullmatch(new):
        raise RuntimeError('invalid interface name')
    if any(r.get('ifname')==new for r in json.loads(run('ip','-j','link','show'))):
        raise RuntimeError('interface name already in use')
    live=mapping(tag)
    if not same(live,expected) or live['name']!=old:
        raise RuntimeError('veth changed before rename')
    renamed=False
    try:
        if was_up:
            run('ip','link','set','dev',old,'down')
        run('ip','link','set','dev',old,'name',new)
        renamed=True
        if was_up:
            run('ip','link','set','dev',new,'up')
        actual=mapping(tag)
        if not same(actual,expected) or actual['name']!=new or actual['up']!=was_up:
            raise RuntimeError('rename verification failed')
    except Exception:
        actual=mapping(tag)
        if not same(actual,expected):
            raise RuntimeError('cannot safely restore changed veth')
        if actual['name']==new and renamed:
            if actual['up']:
                run('ip','link','set','dev',new,'down')
            run('ip','link','set','dev',new,'name',old)
        elif actual['name']!=old:
            raise RuntimeError('unexpected veth name during rollback')
        run('ip','link','set','dev',old,'up' if was_up else 'down')
        raise


def assign(folder,tag):
    live=mapping(tag)
    if not live:
        raise RuntimeError('container is not running')
    target=desired(tag)
    p=path(folder,tag)
    p.parent.mkdir(mode=0o700,exist_ok=True)
    old=json.loads(p.read_text()) if p.exists() else None
    if live['name']==target:
        if not same(live,old) or old.get('target')!=target:
            raise RuntimeError('unmanaged canonical interface; refusing adoption')
        return target
    if not live['name'].startswith('veth') or live['name'].startswith('veth-'):
        raise RuntimeError('unexpected original interface name')
    record=dict(live,target=target)
    # Durable original name before mutation; never store credentials.
    with tempfile.NamedTemporaryFile(mode='w',dir=p.parent,delete=False) as f:
        json.dump(record,f); temp=Path(f.name)
    temp.replace(p)
    change(live['name'],target,live['up'],tag,live)
    return target


def restore(folder,tag):
    p=path(folder,tag)
    if not p.exists():
        return
    record=json.loads(p.read_text())
    live=mapping(tag)
    if not live or not same(record,live):
        if (live and live['name']==desired(tag)) or any(
                r.get('ifname')==record['target'] for r in json.loads(run('ip','-j','link','show'))):
            raise RuntimeError('stale interface ownership record')
        p.unlink()
        return
    if live['name']==record['target']:
        change(live['name'],record['name'],live['up'],tag,live)
    elif live['name']!=record['name']:
        raise RuntimeError('unexpected interface name; refusing lifecycle mutation')
    p.unlink()


def restore_all(folder):
    for p in sorted((folder/'interfaces').glob('*.json')):
        restore(folder,p.stem)
