"""Opt-in, traffic-aware speed and latency policy. No credentials in state/logs."""
import json
import math
import os
import statistics
from pathlib import Path
import subprocess as sp
import time

# Conservative defaults; throughput targets are operator input, not guarantees.
DEFAULTS = dict(enabled=False, download_mbps=150, upload_mbps=45,
                download_bytes=20_000_000, upload_bytes=5_000_000,
                interval=7200, retry_interval=900, failures=3, cooldown=7200,
                blacklist_seconds=21600, latency_factor=3, jitter_ms=120,
                latency_floor_ms=200, timeout=30, min_available_mib=2048,
                max_cpu_percent=50)
OVERRIDE_KEYS = {'download_mbps', 'upload_mbps', 'latency_floor_ms', 'jitter_ms'}
LIMITS = dict(download_mbps=(1,10000), upload_mbps=(1,10000),
              download_bytes=(100_000,100_000_000), upload_bytes=(100_000,25_000_000),
              interval=(60,86400), retry_interval=(30,3600), failures=(2,10),
              cooldown=(60,86400), blacklist_seconds=(60,604800),
              latency_factor=(2,20), jitter_ms=(10,2000),
              latency_floor_ms=(50,5000), timeout=(5,60), min_available_mib=(256,65536),
              max_cpu_percent=(10,95))


def _validate_override_map(mapping, allowed_keys, label):
    if not isinstance(mapping, dict):
        raise ValueError(f'quality.{label} must be a mapping')
    for key, override in mapping.items():
        if key not in allowed_keys or not isinstance(override, dict) or set(override) - OVERRIDE_KEYS:
            raise ValueError(f'invalid quality {label} override')
        for k, v in override.items():
            a, b = LIMITS[k]
            if type(v) is not int or not a <= v <= b:
                raise ValueError(f'invalid quality {label} threshold')


def settings(spec):
    value = spec.get('quality', {})
    if not isinstance(value, dict) or set(value) - set(DEFAULTS) - {'countries', 'slots'}:
        raise ValueError('invalid quality settings')
    base = DEFAULTS | {k: v for k, v in value.items() if k not in ('countries', 'slots')}
    if type(base['enabled']) is not bool:
        raise ValueError('quality.enabled must be boolean')
    for key, (a, b) in LIMITS.items():
        if type(base[key]) is not int or not a <= base[key] <= b:
            raise ValueError('invalid quality.' + key)
    if base['retry_interval'] > base['interval']:
        raise ValueError('quality retry interval exceeds normal interval')
    rows = spec.get('countries', [])
    if not isinstance(rows, list):
        raise ValueError('countries must be a list')
    valid_countries = set()
    valid_slots = set()
    for r in rows:
        if isinstance(r, dict) and isinstance(r.get('country'), str):
            cc = r['country'].lower()
            valid_countries.add(cc)
            if r.get('enabled', True) and type(r.get('replicas')) is int:
                indices = r.get('slots', list(range(1, r['replicas'] + 1)))
                if isinstance(indices, list):
                    valid_slots.update(f'pia-{cc}-{n:02}' for n in indices if type(n) is int)
    overrides = value.get('countries', {})
    slot_overrides = value.get('slots', {})
    _validate_override_map(overrides, valid_countries, 'countries')
    _validate_override_map(slot_overrides, valid_slots, 'slots')
    return base | {'countries': overrides, 'slots': slot_overrides}


def policy(config, slot):
    """Precedence: slot override -> country override -> global defaults."""
    return (config
            | config.get('countries', {}).get(slot.cc, {})
            | config.get('slots', {}).get(slot.tag, {}))


def enough_resources(config):
    try:
        available=int(Path('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0])
        if available<config['min_available_mib']*1024:
            return False
        def cpu():
            v=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
            return sum(v),v[3]+v[4]
        a=cpu()
        time.sleep(.25)
        b=cpu()
        min_idle=(100-config.get('max_cpu_percent',50))/100
        return b[0]>a[0] and (b[1]-a[1])>=min_idle*(b[0]-a[0])
    except (OSError,ValueError,IndexError):
        return False


def command(args,timeout=5):
    try:
        p=sp.run(args,capture_output=True,text=True,timeout=timeout)
        return p.stdout.strip() if p.returncode==0 else ''
    except (OSError,sp.SubprocessError):
        return ''


def sample(cid, iface=None):
    """Read per-direction WG byte counters and identity. Unknown/reset is not zero."""
    if iface:
        raw=command(['wg','show',iface,'transfer']).split()
        if len(raw)!=3 or not all(v.isdigit() for v in raw[1:]):
            return None
        try:
            idx=Path(f'/sys/class/net/{iface}/ifindex').read_text().strip()
        except OSError:
            idx=iface
        return dict(identity=f'host:{iface}:{idx}',ts=time.monotonic(),
                    rx=int(raw[1]),tx=int(raw[2]))
    if not cid:
        return None
    info=command(['docker','inspect','-f','{{.Id}} {{.State.Pid}} {{.RestartCount}}',cid]).split()
    if len(info)!=3 or not info[1].isdigit() or int(info[1])<2:
        return None
    raw=command(['nsenter','-t',info[1],'-n','--','wg','show','tun0','transfer']).split()
    if len(raw)!=3 or not all(v.isdigit() for v in raw[1:]):
        return None
    return dict(identity=':'.join(info),ts=time.monotonic(),
                rx=int(raw[1]),tx=int(raw[2]))


def rates(before,after):
    if not before or not after or before['identity']!=after['identity']:
        return None
    dt=after['ts']-before['ts']
    if dt<=0 or any(after[k]<before[k] for k in ('rx','tx')):
        return None
    return {k:8*(after[k]-before[k])/dt/1e6 for k in ('rx','tx')}


def transfer(proxy,direction,cfg,iface=None,doh_url='https://1.1.1.1/dns-query'):
    """One bounded HTTPS transfer; no retries, redirects, proxy fallback or partial success."""
    size=cfg['download_bytes' if direction=='rx' else 'upload_bytes']
    args=['curl','-q','-fsS','--proto','=https','--connect-timeout','4',
          '--max-time',str(cfg['timeout']),'-o','/dev/null','-w',
          '%{http_code} %{size_download} %{size_upload} %{time_total}']
    if iface:
        args+=['--noproxy','*','--interface',iface]
        if doh_url:
            args+=['--doh-url',doh_url]
    elif proxy:
        args+=['--noproxy','','--proxy',proxy]
    else:
        args+=['--noproxy','*']
    url=f'https://speed.cloudflare.com/__down?bytes={size}' if direction=='rx' else 'https://speed.cloudflare.com/__up'
    body=None
    if direction=='tx':
        body=b'\0'*size
        args+=['--data-binary','@-','--header','Content-Type: application/octet-stream']
    try:
        env={k:v for k,v in os.environ.items() if not k.lower().endswith('_proxy')}
        p=sp.run([*args,url],input=body,capture_output=True,env=env,timeout=cfg['timeout']+2)
        code,down,up,elapsed=p.stdout.decode().split()
        actual=int(down if direction=='rx' else up)
        elapsed=float(elapsed)
        if p.returncode or not 200<=int(code)<300 or actual!=size or not math.isfinite(elapsed) or elapsed<=0:
            return None
        return 8*actual/elapsed/1e6
    except (OSError,sp.SubprocessError,ValueError,UnicodeError):
        return None


def measure(cid,proxy,direction,cfg,iface=None,doh_url='https://1.1.1.1/dns-query'):
    previous=sample(cid,iface=iface)
    speed=transfer(proxy,direction,cfg,iface=iface,doh_url=doh_url)
    actual=rates(previous,sample(cid,iface=iface))
    # WG already contains the probe. Never add probe Mbps a second time.
    return dict(probe_mbps=speed, aggregate_mbps=actual[direction] if actual else None)


def verdict(m,control,minimum):
    """A low test alone is not proof of failure; require valid concurrent counters."""
    actual=m['aggregate_mbps']
    probe=m['probe_mbps']
    if actual is None:
        return 'unknown'
    if actual>=minimum or (probe is not None and probe>=minimum):
        return 'good'
    if control is None or control<minimum:
        return 'shared_or_unknown'
    return 'bad'


def observe(st,ms,cfg,now):
    """Lightweight relative latency/jitter trigger; never mistake high-RTT links for failure."""
    q=st.setdefault('quality',{})
    previous=q.get('latencies',[])
    if ms is None:
        return False
    baseline=statistics.median(previous[-20:]) if len(previous)>=5 else None
    spike=baseline is not None and ms>max(cfg['latency_floor_ms'],baseline*cfg['latency_factor'])
    delta=abs(ms-previous[-1]) if previous else 0
    jitter=baseline is not None and delta>cfg['jitter_ms'] and delta>baseline*0.25
    q['latencies']=(previous+[ms])[-20:]
    q['latency_bad']=q.get('latency_bad',0)+1 if spike or jitter else 0
    return q['latency_bad']>=cfg['failures']


def due(st,now):
    return st.get('quality',{}).get('next_test',0)<=now


def record(st,results,cfg,now):
    q=st.setdefault('quality',{})
    q['last_test']=now
    q['results']=results
    bad=any(v['verdict']=='bad' for v in results.values())
    unknown=any(v['verdict'] in ('unknown','shared_or_unknown') for v in results.values())
    q['bad_streak']=q.get('bad_streak',0)+1 if bad and not unknown else 0
    if not bad and not unknown:
        q['fail_rotations']=0
    q['next_test']=now+(cfg['retry_interval'] if bad or unknown else cfg['interval'])
    return q['bad_streak']>=cfg['failures'] and now>=q.get('rotate_after',0)


def next_cooldown(st,cfg):
    """Exponential backoff after consecutive failed/rolled-back rotations, capped at 24h."""
    q=st.setdefault('quality',{})
    streak=q.get('fail_rotations',0)
    return min(86400, cfg['cooldown'] * (2 ** min(max(streak - 1, 0), 4)))


def blacklist(st,now):
    q=st.setdefault('quality',{})
    q['blacklist']={ip:expiry for ip,expiry in q.get('blacklist',{}).items() if expiry>now}
    return q['blacklist']


def ban(st,ip,cfg,now):
    if ip:
        blacklist(st,now)[ip]=now+cfg['blacklist_seconds']
