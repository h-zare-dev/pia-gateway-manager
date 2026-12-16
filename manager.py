#!/usr/bin/env python3
"""Three-slot experimental PIA gateway. No production config writes."""
import argparse, base64, fcntl, ipaddress, json, os, random, re, stat, subprocess, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent
SLOTS = {'de': ('DE', 18881), 'us': ('US', 18882), 'al': ('AL', 18883)}
LIST = 'https://serverlist.piaservers.net/vpninfo/servers/v6'
TOKEN = 'https://www.privateinternetaccess.com/api/client/v2/token'
CA_URL = 'https://raw.githubusercontent.com/pia-foss/manual-connections/master/ca.rsa.4096.crt'
CHECKS = ('https://www.gstatic.com/generate_204', 'https://cp.cloudflare.com/generate_204')

def run(args, data=None, timeout=40):
    p = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if p.returncode: raise RuntimeError(f'{args[0]} exited {p.returncode}')
    return p.stdout

def curl(args, data=None):
    return run(['curl','-q','-fsS','--noproxy','*','--proto','=https','--connect-timeout','8','--max-time','20',*args], data)

def atomic(p, data):
    tmp = p.with_suffix(p.suffix+'.tmp')
    with tmp.open('w') as f: f.write(data)
    tmp.chmod(0o600); tmp.replace(p)

def env_read(p):
    return dict(line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#'))

def auth():
    p=ROOT/'.env'
    if stat.S_IMODE(p.stat().st_mode)&0o077: raise RuntimeError('.env permissions must be 600')
    e=env_read(p); user=e.get('PIA_USER',''); password=e.get('PIA_PASS','')
    if not user or not password: raise RuntimeError('Set PIA_USER and PIA_PASS')
    # curl multipart via stdin config keeps login out of process arguments.
    import uuid
    boundary=uuid.uuid4().hex
    body=b''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k,v in [('username',user),('password',password)])+f'--{boundary}--\r\n'.encode()
    t=json.loads(curl(['--header',f'Content-Type: multipart/form-data; boundary={boundary}','--data-binary','@-',TOKEN],body)).get('token')
    if not isinstance(t,str) or not t: raise RuntimeError('No PIA token')
    return t

def candidates(data, country):
    result=[]; seen=set()
    for r in data['regions']:
        if r.get('country','').upper()!=country or 'stream' in (r.get('name','')+r.get('id','')).lower(): continue
        for s in r.get('servers',{}).get('wg',[]):
            try:
                ip=str(ipaddress.IPv4Address(s['ip'])); cn=s['cn']
                if not ipaddress.ip_address(ip).is_global or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*',cn) or ip in seen: continue
                seen.add(ip); result.append((ip,cn,r.get('geo') is not False,r.get('name','')))
            except (KeyError,ValueError,TypeError): continue
    random.shuffle(result)
    return sorted(result,key=lambda x:x[2]) # prefer physical; allow virtual if needed

def config(ip, private, response):
    if response.get('status')!='OK': raise RuntimeError('Registration rejected')
    for key in (private,response['server_key']):
        if len(base64.b64decode(key,validate=True))!=32: raise ValueError('Invalid key')
    addr=ipaddress.IPv4Interface(response['peer_ip']); port=int(response['server_port'])
    if not 1<=port<=65535: raise ValueError('Invalid port')
    return '\n'.join([f'WIREGUARD_PRIVATE_KEY={private}',f'WIREGUARD_ADDRESSES={addr}',f'WIREGUARD_PUBLIC_KEY={response["server_key"]}',f'WIREGUARD_ENDPOINT_IP={ip}',f'WIREGUARD_ENDPOINT_PORT={port}'])+'\n'

def probe(port=None):
    for url in CHECKS:
        args=['curl','-q','-fsS','--connect-timeout','5','--max-time','8','-o','/dev/null','-w','%{http_code}']
        args += ['--noproxy','*'] if port is None else ['--noproxy','','--proxy',f'http://127.0.0.1:{port}']
        try:
            if run([*args,url],timeout=10).strip()==b'204': return True
        except (RuntimeError,subprocess.TimeoutExpired): pass
    return False

def compose(slot):
    run(['docker','compose','--env-file','/dev/null','up','-d','--no-deps','--force-recreate',f'pia-{slot}'],timeout=120)

def refresh(slot):
    country,port=SLOTS[slot]; path=ROOT/'cfg'/f'{slot}.env'
    old=path.read_text(); existing=env_read(path)
    pool=candidates(json.loads(curl([LIST]).splitlines()[0]),country)
    if not pool: raise RuntimeError(f'No eligible {country} endpoint')
    # Prefer the same endpoint first when still listed, then alternatives.
    pool.sort(key=lambda x:(x[0]!=existing.get('WIREGUARD_ENDPOINT_IP'),x[2]))
    token=auth(); ca=ROOT/'.state'/'pia-ca.crt'
    if not ca.exists(): atomic(ca,curl([CA_URL]).decode('ascii'))
    for ip,cn,virtual,region in pool[:3]:
        try:
            private=existing.get('WIREGUARD_PRIVATE_KEY') if ip==existing.get('WIREGUARD_ENDPOINT_IP') else None
            private=private or run(['wg','genkey']).decode().strip()
            public=run(['wg','pubkey'],(private+'\n').encode()).decode().strip()
            resp=json.loads(curl(['--connect-to',f'{cn}:1337:{ip}:1337','--cacert',str(ca),'--get','--data-urlencode','pt@-','--data-urlencode','pubkey='+public,f'https://{cn}:1337/addKey'],token.encode()))
            fresh=config(ip,private,resp)
        except (RuntimeError,ValueError,KeyError,subprocess.TimeoutExpired):
            print(f'{slot}: registration failed at {ip}',flush=True); continue
        atomic(path,fresh)
        try:
            compose(slot)
            for _ in range(6):
                time.sleep(5)
                if probe(port):
                    print(f'{slot}: healthy via {region} ({ip}, virtual={virtual})',flush=True); return True
        except (RuntimeError,subprocess.TimeoutExpired): pass
        print(f'{slot}: registration accepted but connectivity not verified',flush=True)
    # Restore last local configuration, even though server-side registration may be invalid.
    atomic(path,old)
    try:
        if old: compose(slot)
        else: run(['docker','compose','--env-file','/dev/null','stop',f'pia-{slot}'],timeout=40)
    except (RuntimeError,subprocess.TimeoutExpired): pass
    return False

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('action',choices=['start','check','status','refresh']); ap.add_argument('slots',nargs='*',choices=None); a=ap.parse_args()
    if any(s not in SLOTS for s in a.slots): ap.error('slots: de us al')
    os.chdir(ROOT); os.umask(0o077)
    for d in ('cfg','.state'): (ROOT/d).mkdir(mode=0o700,exist_ok=True)
    for s in SLOTS: (ROOT/'cfg'/f'{s}.env').touch(exist_ok=True)
    with (ROOT/'.state'/'lock').open('w') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('Another run active'); return 0
        if a.action!='status' and not probe(): print('Direct internet probe failed; no changes'); return 1
        rc=0
        for s in a.slots or SLOTS:
            port=SLOTS[s][1]; state=ROOT/'.state'/f'{s}.json'; now=int(time.time())
            try: st=json.loads(state.read_text())
            except (OSError,ValueError): st={'fails':0,'next':0}
            ok=probe(port)
            if a.action=='status': print(f'{s}: {"OK" if ok else "DOWN"}'); rc|=int(not ok); continue
            if ok and a.action!='refresh': atomic(state,'{"fails":0,"next":0}'); print(f'{s}: OK'); continue
            st['fails']+=1
            if a.action=='check' and (st['fails']<3 or now<st['next']): atomic(state,json.dumps(st)); print(f'{s}: DOWN, failures={st["fails"]}'); continue
            atomic(state,json.dumps({'fails':st['fails'],'next':now+900}))
            try: ok=refresh(s)
            except (RuntimeError,ValueError,KeyError,OSError,subprocess.TimeoutExpired) as exc: print(f'{s}: recovery failed ({type(exc).__name__})'); ok=False
            if ok: atomic(state,'{"fails":0,"next":0}')
            rc|=int(not ok)
        return rc
if __name__=='__main__': raise SystemExit(main())
