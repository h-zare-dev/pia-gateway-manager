import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call

import bootstrap
import fixtures
import gateway as g
import layout
import preflight


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fixtures.pooled_config()
        self.row = self.cfg['countries'][0]
        self.addCleanup(g.configure, None)

    def test_edit(self):
        self.row.update(country='qq', replicas=2, balancer_port=9000,
                        test_port_start=9100, shadowsocks_port_start=9200,
                        probe_port_start=9300)
        self.cfg['network']['addresses'].pop('pia-xx-01')
        self.cfg['network']['addresses'].pop('pia-xx-02')
        self.cfg['network']['addresses']['pia-qq-01'] = '10.77.0.11'
        self.cfg['network']['addresses']['pia-qq-02'] = '10.77.0.12'
        self.cfg['countries'][1]['enabled'] = False
        for tag in ('pia-yy-01', 'pia-yy-02'):
            self.cfg['network']['addresses'].pop(tag)
        items = layout.slots(self.cfg)
        self.assertEqual(len(items), 8)
        self.assertEqual(items[1], layout.Slot('qq', 2, 9201, 9101, 9000, 9301))
        cfg = layout.export(items, {x.tag: 'demo' for x in items}, strategy='leastLoad')
        self.assertEqual(cfg['routing']['balancers'][0]['tag'], 'balancer-pia-qq')

    def test_collisions(self):
        for key, value in [('test_port_start', 65535), ('country', 'YY'), ('country', '12'),
                           ('probe_port_start', 8101), ('test_port_start', 8111),
                           ('enabled', 1), ('replicas', False), ('replicas', 0)]:
            config = copy.deepcopy(self.cfg)
            config['countries'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                layout.slots(config)

    def test_limits(self):
        for section, key, value in [('wireguard', 'mtu', 9900), ('wireguard', 'keepalive', -1),
                                    ('healthcheck', 'interval', 0), ('healthcheck', 'cooldown', -1),
                                    ('shadowsocks', 'cipher', 'none')]:
            config = copy.deepcopy(self.cfg)
            config[section][key] = value
            with self.assertRaises(ValueError):
                layout.slots(config)

    def test_missing_local_config_error(self):
        with patch.object(layout, 'LOCAL', Path('/nonexistent/config.local.json')):
            with self.assertRaisesRegex(RuntimeError, 'configure.py'):
                layout.load_config()

    def test_settings(self):
        self.cfg['wireguard'].update(mtu=1380, keepalive=37)
        self.cfg['shadowsocks']['cipher'] = 'aes-256-gcm'
        self.cfg['healthcheck']['failure_threshold'] = 1
        g.configure(self.cfg)
        self.assertTrue(g.update({'fails': 0, 'next': 0}, False, 10))
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            g.render(g.ALL, folder)
            self.assertFalse((folder / 'probe.json').exists())
            ss = json.loads((folder / 'test.json').read_text())['outbounds'][1]['settings']['servers'][0]
            service = g.model(g.ALL)['services'][g.ALL[0].tag]['environment']
            self.assertEqual(service['WIREGUARD_MTU'], '1380')
            self.assertEqual(service['WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL'], '37s')
            self.assertEqual(service['SHADOWSOCKS_CIPHER'], ss['method'])

    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'archive'
            p.write_bytes(b'1234')
            bootstrap.verify(p, 'sha256:' + hashlib.sha256(b'1234').hexdigest())
            for digest in ('sha256:' + '0' * 64, None):
                with self.assertRaises(RuntimeError):
                    bootstrap.verify(p, digest)

    def test_ownership(self):
        s = layout.slots(self.cfg)[0]
        with patch.object(preflight, 'owners', return_value={s.ss: ('other', 'svc', '127.0.0.1')}), \
             patch.object(preflight, 'listening_ports', return_value=set()), patch.object(preflight, 'free', return_value=True):
            with self.assertRaises(RuntimeError):
                preflight.check_ports([s], [s.tag])
        # Active kernel SS port with active ESTAB/TIME_WAIT (free=False) but no LISTEN passes.
        with patch.object(preflight, 'owners', return_value={}), \
             patch.object(preflight, 'listening_ports', return_value=set()), \
             patch.object(preflight, 'free', side_effect=lambda p: p != s.ss):
            preflight.check_ports([s], [s.tag])
        # Active kernel SS port with a real LISTEN socket is still rejected.
        with patch.object(preflight, 'owners', return_value={}), \
             patch.object(preflight, 'listening_ports', return_value={s.ss}), patch.object(preflight, 'free', return_value=True):
            with self.assertRaises(RuntimeError):
                preflight.check_ports([s], [s.tag])

    def test_policy_only_reconcile_skips_ports_and_inventory(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'D', Path(tmp)), \
             patch.object(g, 'inventory') as inv, patch.object(g, 'check_ports') as chk, \
             patch.object(g, 'dc') as dc:
            g.configure(self.cfg)
            g.render(g.ALL)
            g.save(Path(tmp) / 'applied.json', self.cfg)
            tags = [s.tag for s in g.ALL]
            updated = copy.deepcopy(self.cfg)
            updated['healthcheck']['interval'] = 90
            updated['quality'] = {'enabled': True, 'download_mbps': 150, 'upload_mbps': 45,
                                  'countries': {'xx': {'download_mbps': 50}}}
            g.configure(updated)
            g.reconcile(tags, 'apply', False)
            inv.assert_not_called()
            chk.assert_not_called()
            dc.assert_not_called()
            applied = json.loads((Path(tmp) / 'applied.json').read_text())
            self.assertEqual(applied['healthcheck']['interval'], 90)
            self.assertEqual(applied['quality']['countries']['xx']['download_mbps'], 50)

    def test_reconcile(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'D', Path(tmp)), \
             patch.object(g, 'inventory', return_value={c['country']: 50 for c in self.cfg['countries']}), \
             patch.object(g, 'check_ports'), patch.object(g, 'validate'), patch.object(g, 'dc') as dc, \
             patch.object(g.kernel_forward, 'ensure'):
            g.configure(self.cfg)
            g.render(g.ALL)
            g.save(Path(tmp) / 'applied.json', self.cfg)
            tags = [s.tag for s in g.ALL]
            old = g.env(g.ALL[0]).read_bytes()
            self.row.update(replicas=1)
            self.cfg['network']['addresses'].pop('pia-xx-02')
            self.cfg['countries'][1].update(replicas=3)
            self.cfg['network']['addresses']['pia-yy-03'] = '10.77.0.21'
            g.configure(self.cfg)
            with self.assertRaises(RuntimeError):
                g.reconcile(tags, 'apply', False)
            dc.assert_not_called()
            g.reconcile(tags, 'apply', True)
            dc.assert_called_once_with('rm', '-sf', 'pia-xx-02')
            self.assertEqual(old, g.env(g.ALL[0]).read_bytes())
            self.assertNotIn('pia-xx-02', tags)
            self.assertNotIn('pia-yy-03', tags)
            self.assertTrue((Path(tmp) / 'pia-yy-03.env').exists())

    def test_no_recreate_for_panel_ports(self):
        before = layout.compose(layout.slots(self.cfg), network=self.cfg['network'])
        self.row['balancer_port'] = 9511
        after = layout.compose(layout.slots(self.cfg), network=self.cfg['network'])
        self.assertEqual(preflight.changes(before, after, list(before['services'])), ([], [], []))

    def test_existing_binary_reused(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(bootstrap, 'ROOT', Path(tmp)), \
             patch.object(bootstrap, 'version', return_value='26.1.1'), patch.object(bootstrap, 'download') as download:
            target = Path(tmp) / 'xray'
            target.write_bytes(b'unchanged')
            bootstrap.install()
            download.assert_not_called()
            self.assertEqual(target.read_bytes(), b'unchanged')

    def test_bad_release_digest_never_installs(self):
        def fake(url, path):
            if path.name == 'release':
                path.write_text(json.dumps(dict(draft=False, prerelease=False, tag_name='v26.11.9',
                    assets=[dict(name='Xray-linux-64.zip', digest='sha256:' + '0' * 64,
                    browser_download_url='https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip')])))
            else:
                path.write_bytes(b'not authentic')
        with tempfile.TemporaryDirectory() as tmp, patch.object(bootstrap, 'ROOT', Path(tmp)), \
             patch.object(bootstrap.platform, 'machine', return_value='x86_64'), \
             patch.dict(bootstrap.os.environ, {}, clear=True), patch.object(bootstrap, 'download', side_effect=fake):
            with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
                bootstrap.install()
            self.assertFalse((Path(tmp) / 'xray').exists())

    def test_rollback_failed_recreation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, 'D', Path(tmp)), \
             patch.object(g, 'inventory', return_value={c['country']: 50 for c in self.cfg['countries']}), \
             patch.object(g, 'check_ports'), patch.object(g, 'validate'), patch.object(g, 'dc') as dc, \
             patch.object(g, 'checker') as checker, patch.object(g, 'ready', return_value=False), \
             patch.object(g, 'probe', return_value=10.0), patch.object(g.kernel_forward, 'ensure'):
            checker.return_value.__enter__.return_value.poll.return_value = None
            g.configure(self.cfg)
            g.render(g.ALL)
            g.save(Path(tmp) / 'applied.json', self.cfg)
            first = g.ALL[0].tag
            second = g.ALL[1].tag
            previous = (Path(tmp) / 'compose.json').read_bytes()
            self.cfg['wireguard']['mtu'] = 1380
            g.configure(self.cfg)
            with self.assertRaisesRegex(RuntimeError, 'failed health'):
                g.reconcile([first, second], 'apply', True)
            self.assertEqual(dc.call_count, 2)
            self.assertEqual(dc.call_args, call('up', '-d', '--no-deps', '--force-recreate', first))
            self.assertEqual((Path(tmp) / 'compose.json').read_bytes(), previous)
