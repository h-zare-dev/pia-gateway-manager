import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fixtures
import gateway as g
from layout import compose, export, slots


class Lab(unittest.TestCase):
    def setUp(self):
        self.cfg = fixtures.pooled_config()
        self.items = slots(self.cfg)
        self.passwords = {s.tag: 'demo-' + s.tag for s in self.items}
        self.addCleanup(g.configure, None)
        g.configure(self.cfg)

    def test_ports(self):
        ports = []
        for idx, cc in enumerate(('xx', 'yy', 'zz', 'aa', 'bb')):
            base = 8000 + idx * 100
            group = [s for s in self.items if s.cc == cc]
            self.assertEqual([s.test for s in group], [base + 11, base + 12])
            self.assertEqual({s.balance for s in group}, {base + 1})
            ports.extend([p for s in group for p in (s.test, s.ss, s.probe)])
        self.assertEqual(len(set(ports)), 30)

    def test_invalid_layout(self):
        with self.assertRaises(ValueError):
            slots({'xx': [1, 3, 8001], 'yy': [2, 3, 8002]})
        with self.assertRaises(ValueError):
            slots({'xx': [1, 0, 8001]})

    def test_compose(self):
        c = compose(self.items, network=self.cfg['network'])
        self.assertEqual(len(c['services']), 10)
        self.assertEqual(list(c['networks']), ['shared'])
        for tag, v in c['services'].items():
            self.assertNotIn('ports', v)
            self.assertEqual(v['networks']['shared']['ipv4_address'], self.cfg['network']['addresses'][tag])
            self.assertEqual(v['environment']['HTTPPROXY'], 'on')
            self.assertNotIn('PASSWORD', str(v))

    def test_fail_closed(self):
        c = export(self.items, self.passwords, strategy='leastLoad')
        self.assertEqual(len(c['inbounds']), 15)
        self.assertTrue(all(i['listen'] == '127.0.0.1' for i in c['inbounds']))
        self.assertEqual(c['outbounds'][0]['protocol'], 'blackhole')
        self.assertNotIn('freedom', str(c))
        for b in c['routing']['balancers']:
            self.assertEqual(b['fallbackTag'], 'BLOCK')
            self.assertEqual(len(b['selector']), 2)
            self.assertEqual(len({t[:6] for t in b['selector']}), 1)
        self.assertEqual(len(c['burstObservatory']['subjectSelector']), 10)

    def test_panel(self):
        c = export(self.items, self.passwords, 'panel', strategy='leastLoad')
        self.assertNotIn('inbounds', c)
        for s in self.items:
            self.assertTrue(any(r.get('outboundTag') == s.tag and r['localPort'] == str(s.test)
                                for r in c['routing']['rules']))

    def test_endpoint_exclusion(self):
        pool = [('a', 'cn', False, ''), ('b', 'cn', False, '')]
        self.assertEqual(g.choices(self.items[0], pool, 'a', {'a'}), pool[1:])
        self.assertFalse(g.choices(self.items[0], pool, None, {'a', 'b'}))

    def test_api_rejection(self):
        with self.assertRaises(RuntimeError):
            g.pia.config('1.1.1.1', 'secret', {'status': 'ERR'})

    def test_recovery(self):
        st = {'fails': 0, 'next': 0}
        self.assertEqual([g.update(st, False, 1) for _ in range(3)], [False, False, True])
        st['next'] = 500
        self.assertFalse(g.update(st, False, 100))
        self.assertFalse(g.update(st, True, 110))
        self.assertEqual(st['fails'], 0)

    def test_probe(self):
        with patch.object(g, 'fetch', side_effect=[RuntimeError(), ('', '204')]):
            self.assertIsNotNone(g.probe(self.items[0]))
        with patch.object(g, 'fetch', return_value=('', '403')):
            self.assertIsNone(g.probe(self.items[0]))

    def test_render_preserves_password(self):
        with tempfile.TemporaryDirectory() as d, patch.object(g, 'D', Path(d)):
            g.configure(self.cfg)
            g.render(self.items)
            a = g.env(self.items[0]).read_text()
            g.render(self.items)
            self.assertEqual(a, g.env(self.items[0]).read_text())
            self.assertNotIn(a.strip().split('=')[1], (Path(d) / 'compose.json').read_text())
            self.assertEqual(len(set(g.env(s).read_text() for s in self.items)), 10)

    def test_profile(self):
        from panel_profile import build
        template = {'inbounds': [dict(protocol='vless', tag='VLESS_TCP_NOTLS_WIRE',
                     settings=dict(clients=['old'], decryption='none'))]}
        fragment = export(self.items, self.passwords, 'panel', strategy='leastLoad')
        with self.assertRaises(ValueError):
            build(template, fragment, self.items)
        template['inbounds'][0]['streamSettings'] = {'security': 'tls'}
        profile = build(template, fragment, self.items)
        self.assertEqual(len(profile['inbounds'][0]['port'].split(',')), 15)
        self.assertFalse(profile['inbounds'][0]['settings']['clients'])
        self.assertNotIn('DIRECT', str(profile))

    def test_metrics_and_redaction(self):
        import metrics
        import io
        import contextlib
        s = self.items[0]
        with tempfile.TemporaryDirectory() as d, patch.object(metrics, 'command', return_value=''), \
             patch.object(metrics, 'cpu', side_effect=[(100, 50, 0, 0), (200, 130, 0, 0)]):
            metrics.record(Path(d), [s], {s: 42}, lambda _: dict(fails=0, recoveries=0),
                           lambda _: dict(SHADOWSOCKS_PASSWORD='never-log-me'), lambda _: None)
            raw = next((Path(d) / 'metrics').glob('*.jsonl')).read_text()
            self.assertNotIn('never-log-me', raw)
            self.assertEqual(json.loads(raw)['cpu'], 20)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                metrics.report(Path(d))
            self.assertIn('xx samples 1 avg 100', out.getvalue())
            self.assertIn('RTT (ms):', out.getvalue())

    def test_report_includes_quality_probes_and_rotations(self):
        import contextlib, io, metrics, time
        s = self.items[0]
        now = int(time.time())
        row = {
            'ts': now, 'cpu': 50, 'ram_mib': 4000, 'available_mib': 6000,
            'tunnels': {
                s.tag: {
                    'ok': True, 'ms': 200, 'rx_mbps': 10, 'tx_mbps': 2, 'recoveries': 1,
                    'quality': {
                        'last_test': now - 10, 'last_attempt': now - 20, 'last_result': 'rotated',
                        'results': {
                            'rx': {'probe_mbps': 180, 'aggregate_mbps': 190, 'direct_mbps': None},
                            'tx': {'probe_mbps': 60, 'aggregate_mbps': 62, 'direct_mbps': None},
                        },
                    },
                }
            },
        }
        with tempfile.TemporaryDirectory() as d:
            md = Path(d) / 'metrics'
            md.mkdir()
            (md / f'{now // 3600}.jsonl').write_text(json.dumps(row) + '\n' + json.dumps(row) + '\n')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                metrics.report(Path(d))
            text = out.getvalue()
            self.assertIn('Quality probes (Mbps):', text)
            self.assertIn('n=1 med=180', text)
            self.assertIn("'rotated': 1", text)

    def test_restart_before_registration(self):
        with patch.object(g, 'read', return_value={'WIREGUARD_ENDPOINT_IP': '1.1.1.1'}), \
             patch.object(g, 'dc') as dc, patch.object(g, 'ready', return_value=True), \
             patch.object(g, 'register') as register:
            self.assertTrue(g.recover(self.items[0]))
            dc.assert_called_once_with('restart', 'pia-xx-01')
            register.assert_not_called()
