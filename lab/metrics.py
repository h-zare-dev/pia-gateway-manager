"""Private hourly journal, retained for 72 hours. Nothing sent off host."""
import collections
import json
import math
import statistics
import subprocess
import time
from pathlib import Path


def command(*args):
    try:
        return subprocess.check_output(args,timeout=12,stderr=subprocess.DEVNULL,text=True).strip()
    except (OSError,subprocess.SubprocessError):
        return ''


def cpu():
    v=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return sum(v),v[3]+v[4],v[6],v[7]


def record(folder,items,latency,state,read,env,host_mode=False):
    now=int(time.time())
    d=folder/'metrics'
    d.mkdir(exist_ok=True,mode=0o700)
    for p in d.glob('*.jsonl'):
        if p.stat().st_mtime < now-72*3600:
            p.unlink()
    prev=d/'previous'
    old=json.loads(prev.read_text()) if prev.exists() else {}
    counters={}
    ids={}
    stats={}
    if host_mode:
        # Use cross-tick /proc/stat deltas for accurate interval-averaged CPU
        # without adding sleep on steady-state runs; fall back briefly on cold start.
        cur=cpu()
        prev_cpu=old.get('_cpu')
        if (isinstance(prev_cpu,list) and len(prev_cpu)==4 and prev_cpu[3]=='cpu'
                and all(type(x) is int for x in prev_cpu[:3])
                and 0<now-prev_cpu[0]<=300 and cur[0]>prev_cpu[1]
                and 0<=cur[1]-prev_cpu[2]<=cur[0]-prev_cpu[1]):
            delta=[cur[0]-prev_cpu[1],cur[1]-prev_cpu[2]]
            last=cur
        else:
            time.sleep(.25)
            last=cpu()
            delta=[a-b for a,b in zip(last,cur)]
        counters['_cpu']=[now,last[0],last[1],'cpu']
    else:
        first=cpu()
        fmt='{{.Label "com.docker.compose.service"}} {{.ID}}'
        lines=command('docker','ps','--filter','label=com.docker.compose.project=pia-ss-lab',
                      '--format',fmt).splitlines()
        ids=dict(x.split() for x in lines if len(x.split())==2)
        if ids:
            for line in command('docker','stats','--no-stream','--format',
                    '{{.ID}} {{.CPUPerc}} {{.MemUsage}}',*ids.values()).splitlines():
                fields=line.split()
                if len(fields)>=3:stats[fields[0]]=fields[1:3]
        last=cpu()
        delta=[a-b for a,b in zip(last,first)]
    mem={x.split(':')[0]:int(x.split()[1]) for x in Path('/proc/meminfo').read_text().splitlines()
         if x.startswith(('MemAvailable:','MemTotal:'))}
    cpu_pct=round(100*(1-delta[1]/delta[0]),2) if delta[0]>0 and 0<=delta[1]<=delta[0] else None
    row=dict(ts=now,available_mib=mem['MemAvailable']//1024,
             ram_mib=(mem['MemTotal']-mem['MemAvailable'])//1024,
             cpu=cpu_pct,
             tunnels={})
    host_wg=None
    if host_mode:
        import host_wg as _host_wg
        host_wg=_host_wg
    for s in items:
        st=state(s)
        item=dict(ok=latency[s] is not None,ms=latency[s],exit=st.get('ip'),
            country=st.get('country'),failures=st['fails'],recoveries=st['recoveries'],
            last_recovery_s=st.get('duration'),container=stats.get(ids.get(s.tag)),
            endpoint=read(env(s)).get('WIREGUARD_ENDPOINT_IP'))
        row['tunnels'][s.tag]=item
        if host_mode:
            item['restarts']=0
            age=host_wg.handshake_age(s.iface,now)
            if age is not None:
                item['handshake_age']=age
            xfer=host_wg.transfer(s.iface)
            if xfer is not None:
                rx,tx=xfer
                idx=host_wg.ifindex(s.iface) or s.iface
                key=s.iface
                counters[key]=[now,rx,tx,'host',idx]
                if key in old and len(old[key])==5:
                    t,a,b,kind,old_idx=old[key]
                    if now>t and rx>=a and tx>=b and kind=='host' and old_idx==idx:
                        item['rx_mbps']=round(8*(rx-a)/(now-t)/1e6,3)
                        item['tx_mbps']=round(8*(tx-b)/(now-t)/1e6,3)
                        item['mbps']=round(item['rx_mbps']+item['tx_mbps'],3)
        else:
            cid=ids.get(s.tag)
            if not cid:continue
            info=command('docker','inspect','-f','{{.State.Pid}} {{.RestartCount}}',cid).split()
            if len(info)!=2 or int(info[0])<2:continue
            item['restarts']=int(info[1])
            prefix=['nsenter','-t',info[0],'-n','--','wg','show','tun0']
            x=command(*prefix,'transfer').split()
            h=command(*prefix,'latest-handshakes').split()
            if len(h)==2 and int(h[1]):item['handshake_age']=now-int(h[1])
            if len(x)==3:
                rx,tx=map(int,x[1:])
                counters[cid]=[now,rx,tx,info[0],info[1]]
                if cid in old and len(old[cid])==5:
                    t,a,b,pid,restarts=old[cid]
                    if now>t and rx>=a and tx>=b and [pid,restarts]==info:
                        item['rx_mbps']=round(8*(rx-a)/(now-t)/1e6,3)
                        item['tx_mbps']=round(8*(tx-b)/(now-t)/1e6,3)
                        item['mbps']=round(item['rx_mbps']+item['tx_mbps'],3)
        if 'quality' in st:
            item['quality']={k:v for k,v in st['quality'].items() if k in
                ('last_test','results','last_reason','last_result','last_attempt')}
    tmp=d/'previous.tmp'
    tmp.write_text(json.dumps(counters))
    tmp.replace(prev)
    with (d/f'{now//3600}.jsonl').open('a') as f:
        print(json.dumps(row),file=f)


def _summary(vals):
    sv=sorted(vals)
    return (f'n={len(sv)} med={round(statistics.median(sv),1)} '
            f'avg={round(statistics.mean(sv),1)} '
            f'p95={round(sv[math.ceil(.95*len(sv))-1],1)} '
            f'peak={round(max(sv),1)}')


def report(folder):
    samples=collections.defaultdict(list)
    rtt=collections.defaultdict(list)
    quality_probes=collections.defaultdict(list)
    seen_probes=set()
    seen_attempts={}
    rotations=collections.defaultdict(collections.Counter)
    last={}
    for p in sorted((folder/'metrics').glob('*.jsonl')):
        for line in p.read_text().splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r['ts']<time.time()-259200:continue
            for metric in ('cpu','ram_mib','available_mib'):
                if r[metric] is not None:samples[metric].append(r[metric])
            countries={}
            country_rates={}
            for tag,item in r['tunnels'].items():
                cc=tag.split('-')[1]
                countries[cc]=countries.get(cc,False) or item['ok']
                samples[tag].append(100*item['ok'])
                if item.get('ms') is not None:rtt[tag].append(item['ms'])
                if 'mbps' in item:samples[tag+' Mbps'].append(item['mbps'])
                for key in ('rx_mbps','tx_mbps'):
                    if key in item:
                        samples[tag+' '+key].append(item[key])
                        country_rates.setdefault((cc,key),[]).append(item[key])
                q=item.get('quality') or {}
                lt=q.get('last_test')
                if lt and (tag,lt) not in seen_probes:
                    seen_probes.add((tag,lt))
                    res=q.get('results') or {}
                    for direction in ('rx','tx'):
                        part=res.get(direction) or {}
                        for metric in ('probe_mbps','aggregate_mbps','direct_mbps'):
                            val=part.get(metric)
                            if val is not None:
                                quality_probes[(tag,direction,metric)].append(val)
                                quality_probes[(cc,direction,metric)].append(val)
                la,lr=q.get('last_attempt'),q.get('last_result')
                if la and lr and seen_attempts.get(tag)!=(la,lr):
                    seen_attempts[tag]=(la,lr)
                    rotations[tag][lr]+=1
                last[tag]=item['recoveries']
            for cc,ok in countries.items():samples[cc].append(100*ok)
            for (cc,key),values in country_rates.items():
                if len(values)==sum(tag.split('-')[1]==cc for tag in r['tunnels']):
                    samples[cc+' '+key].append(sum(values))
    for name,v in sorted(samples.items()):
        print(name,'samples',len(v),'avg',round(statistics.mean(v),2),
              'p95',sorted(v)[math.ceil(.95*len(v))-1],'peak',max(v))
    if rtt:
        print('RTT (ms):')
        for tag,v in sorted(rtt.items()):
            print(' ',tag,_summary(v))
    if quality_probes:
        print('Quality probes (Mbps):')
        for (scope,direction,metric),v in sorted(quality_probes.items()):
            print(' ',scope,direction,metric,_summary(v))
    if rotations:
        print('Quality rotations:',{tag:dict(c) for tag,c in sorted(rotations.items())})
    print('Lifetime recoveries',last)
    return 0
