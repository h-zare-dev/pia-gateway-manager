import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

import bootstrap
import gateway as g
import layout
import preflight


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.cfg = layout.load_config(layout.EXAMPLE)
        self.row = self.cfg['countries'][0]
        self.addCleanup(g.configure,layout.load_config(layout.EXAMPLE))

    def test_edit(self):
        self.row.update(country='jp',replicas=2,balancer_port=8000,
                        test_port_start=8100,shadowsocks_port_start=8200,
                        probe_port_start=8300)
        self.cfg['countries'][1]['enabled']=False
        items=layout.slots(self.cfg)
        self.assertEqual(len(items),11)
        self.assertEqual(items[1],layout.Slot('jp',2,8201,8101,8000,8301))
        cfg=layout.export(items,{x.tag:'demo' for x in items})
        self.assertEqual(cfg['routing']['balancers'][0]['tag'],'balancer-pia-jp')

    def test_collisions(self):
        for key,value in [('test_port_start',65535),('country','DK'),('country','12'),
                          ('probe_port_start',2002),('test_port_start',22000),
                          ('enabled',1),('replicas',False),('replicas',0)]:
            config=copy.deepcopy(self.cfg)
            config['countries'][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                layout.slots(config)

    def test_limits(self):
        for section,key,value in [('wireguard','mtu',9900),('wireguard','keepalive',-1),
                                  ('healthcheck','interval',0),('healthcheck','cooldown',-1),
                                  ('shadowsocks','cipher','none')]:
            config=copy.deepcopy(self.cfg)
            config[section][key]=value
            with self.assertRaises(ValueError): layout.slots(config)

    def test_settings(self):
        self.cfg['wireguard'].update(mtu=1380,keepalive=37)
        self.cfg['shadowsocks']['cipher']='aes-256-gcm'
        self.cfg['healthcheck']['failure_threshold']=1
        g.configure(self.cfg)
        self.assertTrue(g.update({'fails':0,'next':0},False,10))
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            g.render(g.ALL,folder)
            ss=json.loads((folder/'probe.json').read_text())['outbounds'][1]['settings']['servers'][0]
            service=g.model(g.ALL)['services'][g.ALL[0].tag]['environment']
            self.assertEqual(service['WIREGUARD_MTU'],'1380')
            self.assertEqual(service['WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL'],'37s')
            self.assertEqual(service['SHADOWSOCKS_CIPHER'],ss['method'])

    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'archive'
            p.write_bytes(b'1234')
            bootstrap.verify(p,'sha256:'+hashlib.sha256(b'1234').hexdigest())
            for digest in ('sha256:'+'0'*64,None):
                with self.assertRaises(RuntimeError): bootstrap.verify(p,digest)

    def test_ownership(self):
        s=layout.slots(self.cfg)[0]
        with patch.object(preflight,'owners',return_value={s.ss:(layout.PROJECT,s.tag,'127.0.0.1')}),patch.object(preflight,'free',return_value=True):
            preflight.check_ports([s],[s.tag])
            with self.assertRaises(RuntimeError):preflight.check_ports([s],[])

    def test_reconcile(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
             patch.object(g,'inventory',return_value={c['country']:50 for c in self.cfg['countries']}), \
             patch.object(g,'check_ports'),patch.object(g,'validate'),patch.object(g,'dc') as dc:
            g.configure(self.cfg)
            g.render(g.ALL)
            tags=[s.tag for s in g.ALL]
            old=g.env(g.ALL[0]).read_bytes()
            self.row.update(replicas=2)
            self.cfg['countries'][1].update(replicas=4)
            g.configure(self.cfg)
            with self.assertRaises(RuntimeError):g.reconcile(tags,'apply',False)
            dc.assert_not_called()
            g.reconcile(tags,'apply',True)
            dc.assert_called_once_with('rm','-sf','pia-it-03')
            self.assertEqual(old,g.env(g.ALL[0]).read_bytes())
            self.assertNotIn('pia-it-03',tags)
            self.assertNotIn('pia-be-04',tags)
            self.assertTrue((Path(tmp)/'pia-be-04.env').exists())

    def test_no_recreate_for_panel_ports(self):
        before=layout.compose(layout.slots(self.cfg))
        self.row['balancer_port']=5511
        after=layout.compose(layout.slots(self.cfg))
        self.assertEqual(preflight.changes(before,after,list(before['services'])),([],[],[]))

    def test_existing_binary_reused(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(bootstrap,'ROOT',Path(tmp)), \
             patch.object(bootstrap,'version',return_value='26.1.1'),patch.object(bootstrap,'download') as download:
            target=Path(tmp)/'xray'
            target.write_bytes(b'unchanged')
            bootstrap.install()
            download.assert_not_called()
            self.assertEqual(target.read_bytes(),b'unchanged')

    def test_bad_release_digest_never_installs(self):
        def fake(url,path):
            if path.name=='release':
                path.write_text(json.dumps(dict(draft=False,prerelease=False,tag_name='v26.11.9',
                    assets=[dict(name='Xray-linux-64.zip',digest='sha256:'+'0'*64,
                    browser_download_url='https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip')])))
            else:
                path.write_bytes(b'not authentic')
        with tempfile.TemporaryDirectory() as tmp,patch.object(bootstrap,'ROOT',Path(tmp)), \
             patch.object(bootstrap.platform,'machine',return_value='x86_64'), \
             patch.dict(bootstrap.os.environ,{},clear=True),patch.object(bootstrap,'download',side_effect=fake):
            with self.assertRaisesRegex(RuntimeError,'digest mismatch'):
                bootstrap.install()
            self.assertFalse((Path(tmp)/'xray').exists())

    def test_rollback_failed_recreation(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(g,'D',Path(tmp)), \
             patch.object(g,'inventory',return_value={c['country']:50 for c in self.cfg['countries']}), \
             patch.object(g,'check_ports'),patch.object(g,'validate'),patch.object(g,'dc') as dc, \
             patch.object(g,'checker') as checker,patch.object(g,'ready',return_value=False):
            checker.return_value.__enter__.return_value.poll.return_value=None
            g.configure(self.cfg)
            g.render(g.ALL)
            first=g.ALL[0].tag
            previous=(Path(tmp)/'compose.json').read_bytes()
            self.row['shadowsocks_port_start']=49101
            g.configure(self.cfg)
            with self.assertRaisesRegex(RuntimeError,'failed health'):
                g.reconcile([first],'apply',True)
            self.assertEqual(dc.call_count,2)
            self.assertEqual(dc.call_args,call('up','-d','--no-deps','--force-recreate',first))
            self.assertEqual((Path(tmp)/'compose.json').read_bytes(),previous)
