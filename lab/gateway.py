#!/usr/bin/env python3
"""Isolated PIA lab controller. Python 3.10+, Linux, no pip dependencies."""
import argparse
import tempfile
from preflight import changes, check_ports
from layout import load_config
import concurrent.futures
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time

from layout import ROOT, PROJECT, slots, compose, export, network_settings
import kernel_forward
import direct_check
sys.path.insert(0,str(ROOT.parent))
import manager as pia

D = ROOT/'runtime'
pia.ROOT = ROOT
run = pia.run
read = pia.env_read
write = pia.atomic
XRAY = os.getenv('LAB_XRAY',str(ROOT/'xray'))
SETTINGS = load_config(ROOT/"config.example.json")
ALL = slots(SETTINGS)


def save(path, data):
    write(path,json.dumps(data,indent=2)+'\n')


def dc(*args,folder=D):
    return run(['docker','compose','--env-file','/dev/null','-p',PROJECT,
                '-f',str(folder/'compose.json'),*args],timeout=150).decode().strip()


def env(s):
    return D/(s.tag+'.env')


def direct():
    return SETTINGS.get('direct',False)


def model(items):
    return compose(items,**SETTINGS['wireguard'],cipher=SETTINGS['shadowsocks']['cipher'],
                   network=network_settings(SETTINGS,items),direct=direct())


def render(items,folder=None):
    folder=folder or D
    passwords={}
    for s in items:
        if not (folder/env(s).name).exists():
            write((folder/env(s).name),'SHADOWSOCKS_PASSWORD='+secrets.token_hex(24)+'\n')
        passwords[s.tag]=read((folder/env(s).name))['SHADOWSOCKS_PASSWORD']
    save(folder/'compose.json',model(items))
    for mode in (('test','panel') if direct() else ('test','panel','probe')):
        save(folder/(mode+'.json'),export(items,passwords,mode,SETTINGS['shadowsocks']['cipher'],direct=direct()))
    write(folder/'ports.csv','country,balancer,test,ss,tag\n'+''.join(
        f'{s.cc},{s.balance},{s.test},{s.ss},{s.tag}\n' for s in items))


def validate(folder=D):
    dc('config','-q',folder=folder)
    for name in (('test',) if direct() else ('test','probe')):
        run([XRAY,'run','-test','-c',str(folder/(name+'.json'))])


@contextlib.contextmanager
def checker(folder=D, selected=None):
    if direct():
        with direct_check.clients(selected or ALL,folder,SETTINGS['shadowsocks']['cipher'],read) as clients:
            yield clients
        return
    with sp.Popen([XRAY,'run','-c',str(folder/'probe.json')],stdout=sp.DEVNULL,
                  stderr=sp.DEVNULL) as child:
        try:
            time.sleep(.6)
            if child.poll() is not None:
                raise RuntimeError('probe bind failed')
            yield child
        finally:
            child.terminate()
            try:
                child.wait(4)
            except sp.TimeoutExpired:
                child.kill()


def fetch(s,url):
    if direct():
        return direct_check.fetch(s,SETTINGS['network']['addresses'][s.tag],url)
    return run(['curl','-q','-fsS','--noproxy','','--socks5-hostname',
        '127.0.0.1:'+str(s.probe),'--connect-timeout','4','--max-time','7',
        '-w','\n%{http_code}',url],timeout=9).decode().rsplit('\n',1)


def probe(s):
    for url in pia.CHECKS:
        started=time.monotonic()
        try:
            if fetch(s,url)[1]=='204':
                return round((time.monotonic()-started)*1000,1)
        except (RuntimeError,sp.TimeoutExpired,ValueError):
            pass
    return None


def exit_info(s):
    try:
        body,code=fetch(s,'https://1.1.1.1/cdn-cgi/trace')
        data=dict(x.split('=',1) for x in body.splitlines() if '=' in x)
        if code=='200':
            return data['ip'],data['loc']
    except (RuntimeError,sp.TimeoutExpired,KeyError,ValueError):
        pass
    return None,None


def choices(s, pool, current, others):
    return sorted([row for row in pool if row[0] not in others],
                  key=lambda row:(row[0]!=current,row[2]))[:3]


def register(s):
    existing=read(env(s))
    current=existing.get('WIREGUARD_ENDPOINT_IP')
    used={read(env(t)).get('WIREGUARD_ENDPOINT_IP') for t in ALL
          if t.cc==s.cc and t!=s and env(t).exists()}
    data=json.loads(pia.curl([pia.LIST]).splitlines()[0])
    pool=choices(s,pia.candidates(data,s.cc.upper()),current,used)
    if not pool:
        raise RuntimeError('no unused endpoint')
    ca=D/'pia-ca.crt'
    if not ca.exists():
        write(ca,pia.curl([pia.CA_URL]).decode('ascii'))
    token=pia.auth()
    original=env(s).read_text()
    changed=False
    for ip,cn,_,region in pool:
        try:
            private=existing.get('WIREGUARD_PRIVATE_KEY') if ip==current else None
            private=private or run(['wg','genkey']).decode().strip()
            pub=run(['wg','pubkey'],(private+'\n').encode()).decode().strip()
            reply=json.loads(pia.curl(['--connect-to',f'{cn}:1337:{ip}:1337',
                '--cacert',str(ca),'--get','--data-urlencode','pt@-',
                '--data-urlencode','pubkey='+pub,f'https://{cn}:1337/addKey'],token.encode()))
            fresh=pia.config(ip,private,reply)
            write(env(s),fresh+'SHADOWSOCKS_PASSWORD='+existing['SHADOWSOCKS_PASSWORD']+'\n')
            changed=True
            dc('up','-d','--no-deps','--force-recreate',s.tag)
            if ready(s):
                print(s.tag,'registered',region,ip,flush=True)
                return True
        except (RuntimeError,KeyError,ValueError,sp.TimeoutExpired):
            print(s.tag,'candidate failed',ip,flush=True)
    if changed:
        write(env(s),original)
        if current and current not in used:
            dc('up','-d','--no-deps','--force-recreate',s.tag)
        else:
            dc('rm','-sf',s.tag)
    return False


def ready(s):
    # A successful request alone does not mean Docker has finished startup.
    deadline=time.monotonic()+60
    while time.monotonic()<deadline:
        time.sleep(4)
        cid=dc('ps','-q',s.tag)
        if cid and run(['docker','inspect','-f','{{.State.Health.Status}}',cid]).decode().strip()=='healthy':
            if probe(s) is not None:
                return True
    return False


def state(s):
    p=D/(s.tag+'.state')
    return json.loads(p.read_text()) if p.exists() else {'fails':0,'next':0,'recoveries':0}


def update(st,healthy,now):
    if healthy:
        st.update(fails=0,next=0)
        return False
    st['fails']+=1
    return st['fails']>=SETTINGS['healthcheck']['failure_threshold'] and now>=st['next']


def recover(s):
    if read(env(s)).get('WIREGUARD_ENDPOINT_IP'):
        try:
            dc('restart',s.tag)
            if ready(s):
                return True
        except (RuntimeError,sp.TimeoutExpired):
            pass
    return register(s)


def cycle(selected,action,child):
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        latency=dict(zip(selected,pool.map(probe,selected)))
    if child.poll() is not None:
        raise RuntimeError('probe exited')
    failed=False
    due=[]
    for s,ms in latency.items():
        st=state(s)
        if action=='status':
            ip,cc=exit_info(s) if ms is not None else (None,None)
            print(s.tag,ms,'ms' if ms is not None else 'DOWN',ip,cc)
            failed |= ms is None or cc!=s.cc.upper()
            continue
        if update(st,ms is not None,time.time()):
            due.append(s)
        if ms is not None and time.time()-st.get('observed',0)>900:
            ip,cc=exit_info(s)
            if ip and cc:
                st.update(ip=ip,country=cc,observed=int(time.time()))
            if cc!=s.cc.upper():
                print(s.tag,'verify exit country',cc)
        save(D/(s.tag+'.state'),st)
        print(s.tag,'OK' if ms is not None else 'DOWN',ms,st.get('ip'),st.get('country'))
    if action=='status':
        return int(failed)
    import metrics
    metrics.record(D,selected,latency,state,read,env)
    if due and pia.probe():
        # One recovery per check, fair ordering by cooldown.
        s=min(due,key=lambda x:state(x)['next'])
        st=state(s)
        start=time.time()
        st['next']=int(start)+SETTINGS['healthcheck']['cooldown']
        save(D/(s.tag+'.state'),st)
        if child.poll() is not None:
            raise RuntimeError('probe exited')
        if not recover(s):
            return 1
        st.update(fails=0,next=0,observed=0,recoveries=st['recoveries']+1,
                  duration=round(time.time()-start,1))
        save(D/(s.tag+'.state'),st)
    return 0


def configure(cfg):
    global ALL, SETTINGS
    ALL = slots(cfg)
    SETTINGS = cfg


def inventory():
    data = json.loads(pia.curl([pia.LIST]).splitlines()[0])
    codes = {r.get('country','').upper() for r in data['regions']}
    return {cc:len(pia.candidates(data,cc)) for cc in sorted(codes) if len(cc)==2}


def reconcile(tags, action, confirm):
    """Validate a candidate separately, then change only affected lab services."""
    previous = D/'compose.json'
    old = json.loads(previous.read_text()) if previous.exists() else {'services':{}}
    if set(tags)-old['services'].keys():
        raise RuntimeError('Missing prior Compose state. Restore runtime backup.')
    prior=load_config(D/'applied.json') if (D/'applied.json').exists() else None
    net=network_settings(SETTINGS,ALL)
    previous_net=network_settings(prior,slots(prior)) if prior else {'mode':'published'}
    if tags:
        if prior is None and net['mode']=='kernel':
            raise RuntimeError('active deployment lacks applied state')
        if net['mode']!=previous_net['mode']:
            raise RuntimeError('live network mode migration requires a separately reviewed rollout')
        if net['mode']=='kernel':
            if any(net[k]!=previous_net[k] for k in ('subnet','gateway')):
                raise RuntimeError('live subnet changes require a separate migration')
            old_slots={s.tag:s for s in slots(prior)}
            for s in ALL:
                if s.tag in tags and (s.ss!=old_slots[s.tag].ss or
                   net['addresses'][s.tag]!=previous_net['addresses'][s.tag]):
                    raise RuntimeError('retain active kernel slot IP and SS port')
    new = model(ALL)
    removed, changed, added = changes(old,new,tags)
    print('Retire:',removed,'Recreate:',changed,'Pending enrollment:',added)
    check_ports(ALL,tags)
    available = inventory()
    for cc in sorted({s.cc for s in ALL}):
        count = available.get(cc.upper(),0)
        if count < sum(s.cc==cc for s in ALL):
            raise RuntimeError(f'{cc}: only {count} eligible PIA endpoints')
    if action=='plan':
        return
    if (removed or changed) and not confirm:
        raise RuntimeError('Review plan and pass --confirm-changes to retire/recreate listed slots')
    for s in ALL:
        if s.tag in tags and (not env(s).is_file() or env(s).is_symlink()):
            raise RuntimeError('Missing active secrets. Restore runtime backup.')
    with tempfile.TemporaryDirectory(dir=D) as tmp:
        tmp=Path(tmp)
        for s in ALL:
            if env(s).exists():
                (tmp/env(s).name).symlink_to(env(s))
        render(ALL,tmp)
        validate(tmp)
        # Keep the previous manifest for rollback during rolling updates.
        attempted=[]
        try:
            if net['mode']=='kernel':
                kernel_forward.ensure(SETTINGS,ALL,create=True)
            if changed:
                with checker(tmp) as child:
                    for tag in changed:
                        if child.poll() is not None:
                            raise RuntimeError('candidate probe exited')
                        if net['mode']=='kernel':
                            slot=next(s for s in ALL if s.tag==tag)
                            peers=[s for s in ALL if s.cc==slot.cc and s.tag!=tag and s.tag in tags]
                            if not peers or not any(probe(s) is not None for s in peers):
                                raise RuntimeError('no verified healthy peer: '+tag)
                        attempted.append(tag)
                        dc('up','-d','--no-deps','--force-recreate',tag,folder=tmp)
                        if not ready(next(s for s in ALL if s.tag==tag)):
                            raise RuntimeError('failed health check: '+tag)
        except Exception:
            if net['mode']=='kernel' and prior and previous_net['mode']=='kernel':
                kernel_forward.ensure(prior,slots(prior))
            for tag in reversed(attempted):
                dc('up','-d','--no-deps','--force-recreate',tag)
            raise
        for tag in removed:
            dc('rm','-sf',tag)
            tags.remove(tag)
            save(D/'active.json',tags)
        for p in tmp.iterdir():
            if not p.is_symlink():
                p.replace(D/p.name)
        if direct():
            (D/'probe.json').unlink(missing_ok=True)
        save(D/'applied.json',SETTINGS)
        (D/'pasarguard.json').unlink(missing_ok=True)
    print('Configuration applied. Enroll pending slots using stage.sh.')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['render','validate','start','status','refresh',
                    'check','report','remove','plan','apply','countries','forward'])
    parser.add_argument('tags',nargs='*')
    parser.add_argument('--confirm-changes',action='store_true')
    args=parser.parse_args()
    if args.action=='countries':
        for code,count in inventory().items():
            if count: print(code,count)
        return 0
    os.umask(0o077)
    D.mkdir(mode=0o700,exist_ok=True)
    if D.is_symlink() or D.stat().st_mode & 0o077:
        raise RuntimeError('unsafe runtime permissions')
    with (D/'lock').open('w') as lock:
        if args.action=='check':
            try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: return 0
        else:
            fcntl.flock(lock,fcntl.LOCK_EX)
        return execute(args,parser)


def execute(args,parser):
    active=D/'active.json'
    applied=D/'applied.json'
    tags=json.loads(active.read_text()) if active.exists() else []
    action=args.action
    if args.tags and action not in ('status','start','refresh'):
        parser.error('unexpected tags')
    if action=='remove':
        if (D/'compose.json').exists():
            dc('down')
        if applied.exists():
            old_cfg=load_config(applied)
            if network_settings(old_cfg,slots(old_cfg))['mode']=='kernel':
                kernel_forward.remove()
        save(active,[])
        return 0
    if action=='report':
        import metrics
        return metrics.report(D)
    if action in ('plan','apply'):
        if action=='apply' and not (ROOT/'config.local.json').is_file():
            raise RuntimeError('Missing config.local.json; refusing implicit defaults')
        configure(load_config())
        reconcile(tags,action,args.confirm_changes)
        return 0
    if action in ('render','validate'):
        if tags or applied.exists():
            raise RuntimeError('Installed lab: use plan and apply')
        configure(load_config())
        render(ALL)
        if action=='validate':validate()
        return 0
    if not applied.exists():
        raise RuntimeError('Run apply before managing slots')
    configure(load_config(applied))
    if action=='forward':
        kernel_forward.ensure(SETTINGS,ALL)
        return 0
    if network_settings(SETTINGS,ALL)['mode']=='kernel':
        kernel_forward.ensure(SETTINGS,ALL)
    known={s.tag:s for s in ALL}
    if set(tags+args.tags)-known.keys():
        parser.error('unknown or removed slot')
    if action=='refresh' and len(args.tags)!=1:
        parser.error('refresh requires exactly one tag')
    if action=='start' and not args.tags:
        parser.error('start requires explicit tags')
    if action!='start' and set(args.tags)-set(tags):
        parser.error('inactive slot')
    selected=[known[t] for t in (args.tags or tags)]
    if not selected:return 0
    if action=='start':
        check_ports(ALL,tags)
        selected=[s for s in selected if s.tag not in tags]
        if not selected:return 0
    if action=='check':
        tick=D/'last-check'
        if tick.exists() and time.time()-tick.stat().st_mtime < SETTINGS['healthcheck']['interval']:
            return 0
        tick.touch()
    with checker(selected=selected) as child:
        if action in ('check','status'):
            return cycle(selected,action,child)
        if not pia.probe():raise RuntimeError('direct probe failed')
        for s in selected:
            if child.poll() is not None:return 1
            if action=='refresh':
                if not register(s):return 1
            else:
                current=read(env(s)).get('WIREGUARD_ENDPOINT_IP')
                reserved={read(env(t)).get('WIREGUARD_ENDPOINT_IP') for t in ALL
                          if t.cc==s.cc and t.tag in tags}
                if current and current not in reserved:
                    dc('up','-d','--no-deps',s.tag)
                    ok=ready(s)
                else:
                    ok=False
                if not ok and not register(s):return 1
                tags.append(s.tag)
                save(active,tags)
            ip,cc=exit_info(s)
            print(s.tag,'ready',ip,cc,flush=True)
            if cc!=s.cc.upper():
                raise RuntimeError('exit country unverified, pause expansion: '+s.tag)
    return 0


if __name__=='__main__':
    try:
        sys.exit(main())
    except (OSError,ValueError,RuntimeError,KeyError,sp.TimeoutExpired) as exc:
        print('Lab stopped:',type(exc).__name__,str(exc) if isinstance(exc,(RuntimeError,ValueError)) else '')
        sys.exit(1)
