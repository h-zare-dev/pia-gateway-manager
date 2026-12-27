"""Offline regression tests for generic pooled direct gateways and recovery."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, call

import gateway as g
import interface_names as naming
import layout
import quality


def configuration():
    return dict(wireguard=dict(mtu=1280,keepalive=25),shadowsocks=dict(cipher='aes-128-gcm'),
                healthcheck=dict(interval=30,failure_threshold=3,cooldown=900),
                countries=[dict(country='XX',enabled=True,replicas=3,balancer_port=8000,
                    test_port_start=8100,shadowsocks_port_start=8200,probe_port_start=8300)],
                network=dict(mode='kernel',subnet='10.77.0.0/27',gateway='10.77.0.1',
                    addresses={f'pia-xx-{i:02}':f'10.77.0.{i+1}' for i in range(1,4)}),
                direct=True,routing=dict(strategy='roundRobin',include_test_ports=False),
                quality=dict(enabled=True,download_mbps=250,upload_mbps=30))


class Pooled(unittest.TestCase):
    def setUp(self):
        self.cfg=configuration()
        self.addCleanup(g.configure,g.SETTINGS)
        g.configure(self.cfg)

    def test_generic_pooled_direct(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            g.render(g.ALL,d)
            pane=json.loads((d/'panel.json').read_text())
            test=json.loads((d/'test.json').read_text())
            self.assertFalse((d/'probe.json').exists())
            self.assertEqual(len(test['inbounds']),4)
            self.assertEqual(len(pane['routing']['balancers']),1)
            bal=pane['routing']['balancers'][0]
            self.assertEqual(bal['strategy'],{'type':'roundRobin'})
            self.assertEqual(bal['fallbackTag'],'BLOCK')
            self.assertEqual(bal['selector'],[s.tag for s in g.ALL])
            self.assertEqual(pane['observatory']['probeInterval'],'10s')
            self.assertEqual(pane['observatory']['probeURL'],'https://www.gstatic.com/generate_204')
            self.assertNotIn('probeUrl',pane['observatory'])
            self.assertEqual({r['localPort'] for r in pane['routing']['rules']},{'8000'})
            self.assertTrue(all('ports' not in x for x in g.model(g.ALL)['services'].values()))
            self.assertTrue(all(x['environment']['HTTPPROXY']=='on'
                                for x in g.model(g.ALL)['services'].values()))
            from panel_profile import build
            profile=build({'inbounds':[dict(tag='VLESS_TCP_NOTLS_WIRE',protocol='vless',
                streamSettings=dict(security='tls'),settings=dict(clients=[]))]},pane,g.ALL)
            self.assertEqual(profile['inbounds'][0]['port'],'8000')

    def test_explicit_flat_shadowsocks_schema(self):
        self.cfg['routing']['shadowsocks_format']='flat'
        g.configure(self.cfg)
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            g.render(g.ALL,d)
            for name in ('panel','test'):
                profile=json.loads((d/(name+'.json')).read_text())
                ss=profile['outbounds'][1]['settings']
                self.assertEqual(ss['address'],'127.0.0.1')
                self.assertEqual(ss['port'],g.ALL[0].ss)
                self.assertNotIn('servers',ss)

    def test_backwards_and_invalid(self):
        invalid=copy.deepcopy(self.cfg)
        invalid.pop('routing')
        with self.assertRaises(ValueError):
            layout.slots(invalid)
        for override in ({'routing':{'strategy':'unknown'}},
                         {'quality':{'enabled':'yes'}},
                         {'quality':{'download_bytes':0}},
                         {'quality':{'countries':{'yy':{'download_mbps':2}}}},
                         {'quality':{'slots':{'pia-xx-99':{'download_mbps':2}}}},
                         {'interface_names':'true'}):
            with self.subTest(override=override),self.assertRaises(ValueError):
                layout.slots(self.cfg | override)

    def test_slot_country_global_precedence(self):
        cfg = copy.deepcopy(self.cfg)
        cfg['quality'].update({
            'download_mbps': 150,
            'upload_mbps': 45,
            'countries': {'xx': {'download_mbps': 100, 'upload_mbps': 30}},
            'slots': {'pia-xx-01': {'download_mbps': 50}},
        })
        q = quality.settings(cfg)
        p0 = quality.policy(q, g.ALL[0])
        p1 = quality.policy(q, g.ALL[1])
        self.assertEqual((p0['download_mbps'], p0['upload_mbps']), (50, 30))
        self.assertEqual((p1['download_mbps'], p1['upload_mbps']), (100, 30))

    def test_max_cpu_percent_resource_guard(self):
        cfg = copy.deepcopy(self.cfg)
        cfg['quality']['max_cpu_percent'] = 40
        q = quality.settings(cfg)
        self.assertEqual(q['max_cpu_percent'], 40)
        bad = copy.deepcopy(self.cfg)
        bad['quality']['max_cpu_percent'] = 99
        with self.assertRaises(ValueError):
            quality.settings(bad)
        # 50% busy CPU passes default 50% guard (inclusive), but defers under max_cpu_percent=40.
        self.assertEqual(quality.DEFAULTS['max_cpu_percent'], 50)
        orig_read = Path.read_text
        stat_calls = [0]

        def fake_read(self, *args, **kwargs):
            if str(self) == '/proc/meminfo':
                return 'MemAvailable: 8388608 kB\n'
            if str(self) == '/proc/stat':
                stat_calls[0] += 1
                if stat_calls[0] % 2 == 1:
                    return 'cpu  0 0 0 0 0 0 0 0 0 0\n'
                return 'cpu  50 0 0 50 0 0 0 0 0 0\n'
            return orig_read(self, *args, **kwargs)

        with patch.object(Path, 'read_text', fake_read), patch.object(quality.time, 'sleep'):
            self.assertFalse(quality.enough_resources(q))
            self.assertTrue(quality.enough_resources(quality.settings(self.cfg)))

    def state_fixture(self,folder):
        for slot in g.ALL:
            g.write(g.env(slot),'SHADOWSOCKS_PASSWORD=dummy-secret\nWIREGUARD_ENDPOINT_IP=192.0.2.'+str(slot.n)+'\n')
        st=g.state(g.ALL[0])
        st['quality']={'bad_streak':quality.DEFAULTS['failures']-1}
        g.save(folder/(g.ALL[0].tag+'.state'),st)

    def test_rotation_excludes_current_and_blacklisted(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
                patch.object(g.quality,'enough_resources',return_value=True), \
                patch.object(g.quality,'measure',return_value={'probe_mbps':5,'aggregate_mbps':25}), \
                patch.object(g.quality,'transfer',return_value=600), \
                patch.object(g,'dc',return_value='dummy-cid'), \
                patch.object(g,'exit_info',return_value=('192.0.2.9','XX')), \
                patch.object(g.pia,'probe',return_value=True),patch.object(g,'register',return_value=True) as register:
            self.state_fixture(Path(tmp))
            other=g.state(g.ALL[1])
            other['quality']={'blacklist':{'192.0.2.99':g.time.time()+1000}}
            g.save(Path(tmp)/(g.ALL[1].tag+'.state'),other)
            child=type('Child',(),{'poll':lambda self:None})()
            self.assertEqual(g.quality_check(g.ALL,{s:80 for s in g.ALL},child,quality.settings(self.cfg)),0)
            self.assertEqual(register.call_count,1)
            self.assertEqual(register.call_args.args[0],g.ALL[0])
            self.assertEqual(register.call_args.kwargs['excluded'],{'192.0.2.1','192.0.2.99'})
            q=g.state(g.ALL[0])['quality']
            self.assertIn('192.0.2.1',q['blacklist'])
            self.assertEqual(q['last_result'],'rotated')
            self.assertIn('dummy-secret',(Path(tmp)/'quality-rollback'/g.env(g.ALL[0]).name).read_text())

    def test_busy_or_shared_path_never_rotates(self):
        for aggregate,control in ((300,600),(10,10),(None,600)):
            with self.subTest(aggregate=aggregate,control=control),tempfile.TemporaryDirectory() as tmp, \
                    patch.object(g,'D',Path(tmp)),patch.object(g.quality,'enough_resources',return_value=True), \
                    patch.object(g.quality,'measure',return_value={'probe_mbps':5,'aggregate_mbps':aggregate}), \
                    patch.object(g.quality,'transfer',return_value=control),patch.object(g,'dc',return_value='id'), \
                    patch.object(g,'exit_info',return_value=('192.0.2.9','XX')),patch.object(g,'register') as register:
                self.state_fixture(Path(tmp))
                child=type('Child',(),{'poll':lambda self:None})()
                g.quality_check(g.ALL,{s:80 for s in g.ALL},child,quality.settings(self.cfg))
                register.assert_not_called()

    def test_failed_candidate_restores_original_credentials_and_slot(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
                patch.object(g.pia,'curl',return_value=b'{}'), \
                patch.object(g.pia,'candidates',return_value=[('192.0.2.9','example',False,'fixture')]), \
                patch.object(g.pia,'auth',return_value='dummy-token'), \
                patch.object(g.pia,'config',return_value='WIREGUARD_ENDPOINT_IP=192.0.2.9\n'), \
                patch.object(g,'run',return_value=b'fixture-key'), \
                patch.object(g,'ready',side_effect=[True,True]), \
                patch.object(g,'exit_info',return_value=('192.0.2.9','XX')), \
                patch.object(g,'dc') as dc:
            self.state_fixture(Path(tmp))
            slot=g.ALL[0]
            before=g.env(slot).read_bytes()
            self.assertFalse(g.register(slot,excluded={'192.0.2.1'},validate_candidate=lambda _:False))
            self.assertEqual(g.env(slot).read_bytes(),before)
            self.assertEqual(dc.call_args_list,[call('up','-d','--no-deps','--force-recreate',slot.tag)]*2)

    def test_no_peer_no_quality_rotation(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
                patch.object(g.quality,'enough_resources',return_value=True), \
                patch.object(g.quality,'measure',return_value={'probe_mbps':5,'aggregate_mbps':5}), \
                patch.object(g.quality,'transfer',return_value=500),patch.object(g,'dc',return_value='id'), \
                patch.object(g,'register') as register:
            self.state_fixture(Path(tmp))
            child=type('Child',(),{'poll':lambda self:None})()
            self.assertEqual(g.quality_check(g.ALL[:1],{g.ALL[0]:80},child,quality.settings(self.cfg)),0)
            register.assert_not_called()


class Policy(unittest.TestCase):
    def test_directional_reset_handling(self):
        a=dict(identity='a',ts=1,rx=100,tx=100)
        b=dict(identity='a',ts=3,rx=200_000_100,tx=50_000_100)
        self.assertEqual(quality.rates(a,b),{'rx':800,'tx':200})
        self.assertIsNone(quality.rates(a,b | {'identity':'b'}))
        self.assertIsNone(quality.rates(a,b | {'tx':0}))

    def test_speed_verdict(self):
        self.assertEqual(quality.verdict(dict(probe_mbps=5,aggregate_mbps=260),500,250),'good')
        self.assertEqual(quality.verdict(dict(probe_mbps=5,aggregate_mbps=25),500,250),'bad')
        self.assertEqual(quality.verdict(dict(probe_mbps=5,aggregate_mbps=25),50,250),'shared_or_unknown')
        self.assertEqual(quality.verdict(dict(probe_mbps=None,aggregate_mbps=None),500,250),'unknown')

    def test_probe_counts_actual_bytes(self):
        cfg=quality.DEFAULTS
        with patch.object(quality.sp,'run') as run:
            run.return_value.returncode=0
            run.return_value.stdout=b'200 20000000 0 1'
            self.assertEqual(quality.transfer('socks5h://127.0.0.1:8300','rx',cfg),160)
            args=run.call_args.args[0]
            self.assertIn('--proxy',args)
            self.assertNotIn('--location',args)
            run.return_value.stdout=b'200 100 0 1'
            self.assertIsNone(quality.transfer(None,'rx',cfg))
            run.return_value.stdout=b'200 0 5000000 1'
            self.assertEqual(quality.transfer(None,'tx',cfg),40)
            self.assertEqual(len(run.call_args.kwargs['input']),5000000)

    def test_ban_and_cooldown(self):
        st={}
        quality.ban(st,'192.0.2.1',quality.DEFAULTS,0)
        self.assertIn('192.0.2.1',quality.blacklist(st,100))
        self.assertFalse(quality.blacklist(st,21601))
        result={'rx':{'verdict':'bad'}}
        for i in range(quality.DEFAULTS['failures']-1):
            self.assertFalse(quality.record(st,result,quality.DEFAULTS,100+i*900))
        self.assertTrue(quality.record(st,result,quality.DEFAULTS,3000))
        st['quality']['rotate_after']=10000
        self.assertFalse(quality.record(st,result,quality.DEFAULTS,4000))
        st['quality']['fail_rotations']=1
        self.assertEqual(quality.next_cooldown(st,quality.DEFAULTS),quality.DEFAULTS['cooldown'])
        st['quality']['fail_rotations']=3
        self.assertEqual(quality.next_cooldown(st,quality.DEFAULTS),quality.DEFAULTS['cooldown']*4)
        st['quality']['fail_rotations']=10
        self.assertEqual(quality.next_cooldown(st,quality.DEFAULTS),86400)
        quality.record(st,{'rx':{'verdict':'good'}},quality.DEFAULTS,11000)
        self.assertEqual(st['quality']['fail_rotations'],0)

    def test_latency_relative(self):
        st={}
        for i in range(5):
            self.assertFalse(quality.observe(st,640,quality.DEFAULTS,i))
        # A 130 ms swing on a 640 ms link (~20%) is below the 25% relative jitter gate.
        self.assertFalse(quality.observe(st,770,quality.DEFAULTS,5))
        self.assertEqual(st['quality']['latency_bad'],0)
        # Spikes exceeding latency_factor * baseline trigger after consecutive failures.
        cfg=quality.DEFAULTS | {'failures':2}
        self.assertFalse(quality.observe(st,2100,cfg,6))
        self.assertTrue(quality.observe(st,2200,cfg,7))


class Names(unittest.TestCase):
    def test_deterministic_name_and_restore(self):
        tag='pia-xx-02'
        live=dict(cid='container',index=42,name='vethaabbcc',up=True)
        with tempfile.TemporaryDirectory() as tmp,patch.object(naming,'mapping',return_value=live) as mapping, \
                patch.object(naming,'change') as change:
            d=Path(tmp)
            self.assertEqual(naming.assign(d,tag),'veth-xx-02')
            self.assertEqual(change.call_args,call('vethaabbcc','veth-xx-02',True,tag,live))
            mapping.return_value=live | {'name':'veth-xx-02'}
            naming.restore(d,tag)
            self.assertEqual(change.call_args.args[:2],('veth-xx-02','vethaabbcc'))
            self.assertFalse(naming.path(d,tag).exists())

    def test_unmanaged_name_refused(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(naming,'mapping',
                return_value=dict(cid='x',index=1,name='veth-xx-02',up=True)),patch.object(naming,'change') as change:
            with self.assertRaises(RuntimeError):
                naming.assign(Path(tmp),'pia-xx-02')
            change.assert_not_called()

    def test_collision_never_downs_link(self):
        with patch.object(naming,'run',return_value='[{"ifname":"veth-xx-02"}]') as run:
            with self.assertRaises(RuntimeError):
                naming.change('vetha','veth-xx-02',True,'pia-xx-02',{})
            run.assert_called_once_with('ip','-j','link','show')

    def test_lifecycle_restores_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
                patch.object(naming,'restore') as restore,patch.object(g,'run',return_value=b'') as run:
            g.dc('restart','pia-xx-02')
            restore.assert_called_once_with(Path(tmp),'pia-xx-02')
            self.assertIn('restart',run.call_args.args[0])
