"""Generate an offline, dedicated PasarGuard profile from a trusted inbound."""
import json
from pathlib import Path
import sys
import os
from layout import ROOT, slots, load_config


def build(template, fragment, items):
    matches=[i for i in template['inbounds'] if i.get('tag')=='VLESS_TCP_NOTLS_WIRE']
    if len(matches)!=1 or matches[0]['protocol']!='vless':
        raise ValueError('Expected exactly one VLESS_TCP_NOTLS_WIRE inbound')
    inbound=matches[0].copy()
    inbound['settings']=dict(inbound['settings'],clients=[])
    inbound['settings'].pop('users',None)
    security=inbound.get('streamSettings',{}).get('security','none')
    if security not in ('tls','reality') and inbound['settings'].get('decryption','none') in ('','none',None):
        raise ValueError('Encrypted VLESS, TLS or REALITY required')
    permitted={p for s in items for p in (s.test,s.balance)}
    ports=sorted({int(r['localPort']) for r in fragment['routing']['rules']
                  if 'tcp' in r.get('network','') and 'localPort' in r})
    if not {s.balance for s in items}<=set(ports)<=permitted:
        raise ValueError('invalid or missing panel route ports')
    inbound['port']=','.join(map(str,ports))
    if {s.tag for s in items}!={o['tag'] for o in fragment['outbounds'] if o['tag']!='BLOCK'}:
        raise ValueError('Render the current layout first')
    if any(o.get('protocol')=='freedom' for o in fragment['outbounds']):
        balancers={b.get('tag') for b in fragment.get('routing',{}).get('balancers',[])}
        if not fragment.get('dns') or 'balancer-pia-dns' not in balancers:
            raise ValueError('host_wg panel fragment requires DoH dns and balancer-pia-dns')
    return dict(fragment,inbounds=[inbound],log={'loglevel':'warning'})


if __name__=='__main__':
    os.umask(0o077)
    d=ROOT/'runtime'
    cfg=build(json.loads(Path(sys.argv[1]).read_text()),json.loads((d/'panel.json').read_text()),slots(load_config(d/"applied.json")))
    from pia import atomic
    atomic(d/'pasarguard.json',json.dumps(cfg,indent=2)+'\n')
