#!/usr/bin/env python3
"""Isolated PIA lab controller. Python 3.10+, Linux, no pip dependencies."""
import argparse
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

from layout import ROOT, PROJECT, slots, compose, export
sys.path.insert(0,str(ROOT.parent))
import manager as pia

D = ROOT/'runtime'
pia.ROOT = ROOT
run = pia.run
read = pia.env_read
write = pia.atomic
XRAY = os.getenv('LAB_XRAY',str(ROOT/'xray'))
ALL = slots()


def save(path, data):
    write(path,json.dumps(data,indent=2)+'\n')


def dc(*args):
    return run(['docker','compose','--env-file','/dev/null','-p',PROJECT,
                '-f',str(D/'compose.json'),*args],timeout=150).decode().strip()


def env(s):
    return D/(s.tag+'.env')


def render(items):
    passwords={}
    for s in items:
        if not env(s).exists():
            write(env(s),'SHADOWSOCKS_PASSWORD='+secrets.token_hex(24)+'\n')
        passwords[s.tag]=read(env(s))['SHADOWSOCKS_PASSWORD']
    save(D/'compose.json',compose(items,int(os.getenv('LAB_MTU','1280'))))
    for mode in ('test','panel','probe'):
        save(D/(mode+'.json'),export(items,passwords,mode))
    write(D/'ports.csv','country,balancer,test,ss,tag\n'+''.join(
        f'{s.cc},{s.balance},{s.test},{s.ss},{s.tag}\n' for s in items))


def validate():
    dc('config','-q')
    for name in ('test','probe'):
        run([XRAY,'run','-test','-c',str(D/(name+'.json'))])


@contextlib.contextmanager
def checker():
    with sp.Popen([XRAY,'run','-c',str(D/'probe.json')],stdout=sp.DEVNULL,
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
        if current:
            dc('up','-d','--no-deps','--force-recreate',s.tag)
        else:
            dc('rm','-sf',s.tag)
    return False


def ready(s):
    for _ in range(5):
        time.sleep(4)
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
    return st['fails']>=3 and now>=st['next']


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
            print(s.tag,ms,'ms' if ms is not None else 'DOWN')
            failed |= ms is None
            continue
        if update(st,ms is not None,time.time()):
            due.append(s)
        if ms is not None and time.time()-st.get('observed',0)>900:
            ip,cc=exit_info(s)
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
        st['next']=int(start)+900
        save(D/(s.tag+'.state'),st)
        if child.poll() is not None:
            raise RuntimeError('probe exited')
        if not recover(s):
            return 1
        st.update(fails=0,next=0,observed=0,recoveries=st['recoveries']+1,
                  duration=round(time.time()-start,1))
        save(D/(s.tag+'.state'),st)
    return 0


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['render','validate','start','status','refresh',
                                         'check','report','remove'])
    parser.add_argument('tags',nargs='*')
    args=parser.parse_args()
    os.umask(0o077)
    D.mkdir(mode=0o700,exist_ok=True)
    if D.is_symlink() or D.stat().st_mode & 0o077:
        raise RuntimeError('unsafe runtime permissions')
    with (D/'lock').open('w') as lock:
        if args.action=="check":
            try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: return 0
        else:
            fcntl.flock(lock,fcntl.LOCK_EX)
        active=D/'active.json'
        tags=json.loads(active.read_text()) if active.exists() else []
        known={s.tag:s for s in ALL}
        if set(tags+args.tags)-known.keys():
            parser.error('unknown or removed slot')
        if args.action=='remove':
            if args.tags: parser.error('remove is lab-wide')
            if (D/'compose.json').exists():
                dc('down')
            save(active,[])
            return 0
        if args.action=='report':
            import metrics
            return metrics.report(D)
        render(ALL)
        if args.action=='render': return 0
        if args.action=='validate':
            validate()
            return 0
        if args.action=='refresh' and len(args.tags)!=1:
            parser.error('refresh requires exactly one tag')
        if args.action=='start' and not args.tags:
            parser.error('start requires explicit tags')
        if args.action!='start' and set(args.tags)-set(tags):
            parser.error('inactive slot')
        selected=[known[t] for t in (args.tags or tags)]
        if not selected: return 0
        with checker() as child:
            if args.action in ('check','status'):
                return cycle(selected,args.action,child)
            if not pia.probe(): raise RuntimeError('direct probe failed')
            for s in selected:
                if child.poll() is not None: return 1
                if args.action=='refresh':
                    if not register(s):return 1
                elif probe(s) is None:
                    if not recover(s):return 1
                if s.tag not in tags:
                    tags.append(s.tag)
                    save(active,tags)
                print(s.tag,'ready',*exit_info(s),flush=True)
    return 0


if __name__=='__main__':
    try:
        sys.exit(main())
    except (OSError,ValueError,RuntimeError,KeyError,sp.TimeoutExpired) as exc:
        print('Lab stopped:',type(exc).__name__,str(exc) if isinstance(exc,RuntimeError) else '')
        sys.exit(1)
