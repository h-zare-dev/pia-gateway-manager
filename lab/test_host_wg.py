"""Tests for direct host kernel WireGuard backend (network.mode == 'host_wg')."""
import base64
import contextlib
import io
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import configure
import fixtures
import gateway as g
import host_wg
import layout
import metrics
import panel_profile
import quality


def _fake_key(byte):
    return base64.b64encode(bytes([byte]) * 32).decode()


class HostWgTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(g.configure, None)

    def test_slots_sparse_and_validation(self):
        cfg = fixtures.host_wg_pooled_config('roundRobin')
        items = layout.slots(cfg)
        self.assertEqual([s.tag for s in items], ['pia-xx-01', 'pia-xx-03', 'pia-yy-01', 'pia-yy-02'])
        self.assertEqual([s.iface for s in items], ['wg-pia-xx-01', 'wg-pia-xx-03', 'wg-pia-yy-01', 'wg-pia-yy-02'])
        self.assertEqual([(s.mark, s.table, s.test) for s in items[:2]], [(10001, 1001, 8101), (10003, 1003, 8103)])

        bad = fixtures.host_wg_direct_config()
        bad['interface_names'] = True
        with self.assertRaisesRegex(ValueError, 'interface_names'):
            layout.slots(bad)

        bad_mark = fixtures.host_wg_direct_config()
        bad_mark['countries'][1]['mark_start'] = 10001
        with self.assertRaisesRegex(ValueError, 'fwmark'):
            layout.slots(bad_mark)

        bad_table = fixtures.host_wg_direct_config()
        bad_table['countries'][1]['table_start'] = 1001
        with self.assertRaisesRegex(ValueError, 'table'):
            layout.slots(bad_table)

        reserved = fixtures.host_wg_direct_config()
        reserved['countries'][0]['table_start'] = 254
        with self.assertRaisesRegex(ValueError, 'table'):
            layout.slots(reserved)

        bad_dns = fixtures.host_wg_direct_config()
        bad_dns['network']['dns_servers'] = ['1.1.1.1']
        with self.assertRaisesRegex(ValueError, 'https://'):
            layout.slots(bad_dns)

        bad_direct = fixtures.host_wg_direct_config()
        bad_direct['countries'][0]['replicas'] = 2
        with self.assertRaisesRegex(ValueError, 'direct profile'):
            layout.slots(bad_direct)

    def test_export_host_wg_direct_and_pooled(self):
        cfg = fixtures.host_wg_direct_config(udp=True)
        items = layout.slots(cfg)
        panel = layout.export_host_wg(items, 'panel', strategy='direct', udp=True)
        self.assertNotIn('inbounds', panel)
        self.assertEqual(panel['dns']['disableFallback'], True)
        self.assertEqual(panel['dns']['disableFallbackIfMatch'], True)
        self.assertEqual(panel['dns']['servers'][0]['tag'], 'pia-dns')
        self.assertEqual(panel['outbounds'][0]['protocol'], 'blackhole')
        for out in panel['outbounds'][1:]:
            self.assertEqual(out['protocol'], 'freedom')
            self.assertNotIn('settings', out)
            self.assertEqual(out['streamSettings']['sockopt']['domainStrategy'], 'UseIPv4')
            self.assertGreaterEqual(out['streamSettings']['sockopt']['mark'], 10001)
        self.assertEqual(panel['routing']['rules'][0]['ip'], ['geoip:private', '169.254.169.254/32'])
        self.assertEqual(panel['routing']['rules'][1], {
            'type': 'field', 'inboundTag': ['pia-dns'], 'balancerTag': 'balancer-pia-dns',
        })
        dns_bal = next(b for b in panel['routing']['balancers'] if b['tag'] == 'balancer-pia-dns')
        self.assertEqual(dns_bal['fallbackTag'], 'BLOCK')
        self.assertEqual(dns_bal['selector'], [s.tag for s in items])
        self.assertEqual(panel['observatory']['probeURL'], 'https://1.1.1.1/cdn-cgi/trace')
        route_rules = [r for r in panel['routing']['rules'] if r.get('localPort')]
        self.assertTrue(all(r['network'] == 'tcp,udp' for r in route_rules))

        # UDP disabled emits explicit BLOCK rule before country routes.
        panel_tcp = layout.export_host_wg(items, 'panel', strategy='direct', udp=False)
        self.assertEqual(panel_tcp['routing']['rules'][1]['network'], 'udp')
        self.assertEqual(panel_tcp['routing']['rules'][1]['outboundTag'], 'BLOCK')

        # Test mode uses explicit IPv4+IPv6 CIDRs (no geoip.dat dependency).
        test_cfg = layout.export_host_wg(items, 'test', strategy='leastLoad', panel_tests=False)
        self.assertIn('::1/128', test_cfg['routing']['rules'][0]['ip'])
        self.assertIn('127.0.0.0/8', test_cfg['routing']['rules'][0]['ip'])
        self.assertEqual(test_cfg['burstObservatory']['pingConfig']['destination'], 'https://1.1.1.1/cdn-cgi/trace')
        self.assertEqual(len(test_cfg['inbounds']), 4)

    def test_rules_killswitch_and_foreign_table_refusal(self):
        cfg = fixtures.host_wg_direct_config()
        items = layout.slots(cfg)
        fp, text = host_wg.rules(cfg['network'], items)
        self.assertEqual(len(fp), 64)
        self.assertIn(f'comment "pia-hostwg-{fp}"', text)
        self.assertIn('table inet pia_host_wg', text)
        self.assertIn('meta mark 10001 oifname != "wg-pia-xx-01" counter drop', text)
        self.assertIn('oifname "wg-pia-xx-01" meta nfproto ipv6 counter drop', text)
        self.assertIn('oifname "wg-pia-xx-01" masquerade', text)
        self.assertIn('tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu', text)

        with patch.object(host_wg, 'run', return_value=json.dumps({
            'nftables': [{'table': {'family': 'ip', 'name': 'pia_lab_forward'}}]
        })):
            with self.assertRaisesRegex(RuntimeError, 'existing custom forwarding'):
                host_wg.ensure_rules(cfg['network'], items)

        with patch.object(host_wg, 'run', side_effect=[
            json.dumps({'nftables': [{'table': {'family': 'inet', 'name': 'pia_host_wg'}}]}),
            json.dumps({'nftables': [{'table': {'family': 'inet', 'name': 'pia_host_wg', 'comment': 'foreign'}}]}),
        ]):
            with self.assertRaisesRegex(RuntimeError, 'unmanaged nftables table'):
                host_wg.current_comment()

    def test_ensure_interface_uses_stdin_for_private_key(self):
        cfg = fixtures.host_wg_direct_config()
        slot = layout.slots(cfg)[0]
        priv = _fake_key(7)
        pub = _fake_key(9)
        env_data = {
            'WIREGUARD_PRIVATE_KEY': priv,
            'WIREGUARD_PUBLIC_KEY': pub,
            'WIREGUARD_ADDRESSES': '10.64.10.2/32',
            'WIREGUARD_ENDPOINT_IP': '1.1.1.1',
            'WIREGUARD_ENDPOINT_PORT': '1337',
        }
        calls = []

        stale_pub = _fake_key(11)

        def fake_run(args, data=None, timeout=30):
            calls.append((args, data))
            if args[:3] == ['wg', 'show', slot.iface] and args[3:] == ['peers']:
                return f'{stale_pub}\n{pub}\n'
            return ''

        sp_calls = []

        def fake_sp(args, capture_output=True, text=True, timeout=10):
            sp_calls.append(args)
            rc = 0 if args == ['ip', '-6', 'rule', 'show'] else 1
            return type('P', (), {'returncode': rc})()

        with patch.object(host_wg, 'interface_exists', return_value=False), \
             patch.object(host_wg, 'run', side_effect=fake_run), \
             patch.object(host_wg.sp, 'run', side_effect=fake_sp):
            host_wg.ensure_interface(slot, env_data, mtu=1280, keepalive=25)

        self.assertIn(['ip', '-6', 'rule', 'add', 'fwmark', '10001', 'prohibit', 'priority', '11000'], sp_calls)

        wg_calls = [(a, d) for a, d in calls if a[0] == 'wg']
        self.assertEqual(len(wg_calls), 3)
        args, data = wg_calls[0]
        self.assertIn('/dev/stdin', args)
        self.assertNotIn(priv, args)
        self.assertEqual(data, priv + '\n')
        self.assertIn('0.0.0.0/0,::/0', args)
        self.assertEqual(wg_calls[2][0], ['wg', 'set', slot.iface, 'peer', stale_pub, 'remove'])
        route_cmds = [a for a, _ in calls if a[:2] == ['ip', 'route']]
        self.assertIn(['ip', 'route', 'replace', 'blackhole', 'default', 'metric', '32767', 'table', '1001'], route_cmds)
        rule_cmds = [a for a, _ in calls if a[:3] == ['ip', 'rule', 'add']]
        self.assertEqual(len(rule_cmds), 3)
        self.assertIn(['ip', 'rule', 'add', 'fwmark', '10001', 'prohibit', 'priority', '11000'], rule_cmds)

        bad_env = dict(env_data, WIREGUARD_ENDPOINT_IP='10.0.0.1')
        with self.assertRaisesRegex(ValueError, 'global IPv4'):
            host_wg.ensure_interface(slot, bad_env)

    def test_fetch_uses_interface_and_doh_only_for_domains(self):
        slot = layout.slots(fixtures.host_wg_direct_config())[0]
        seen = []

        def fake_sp(args, env=None, capture_output=True, timeout=9):
            seen.append(args)
            return type('P', (), {'returncode': 0, 'stdout': b'ok\n200'})()

        with patch.object(host_wg.sp, 'run', side_effect=fake_sp):
            host_wg.fetch(slot, 'https://1.1.1.1/cdn-cgi/trace')
            host_wg.fetch(slot, 'https://example.invalid/generate_204')
        self.assertIn('--interface', seen[0])
        self.assertNotIn('--doh-url', seen[0])
        self.assertIn('--doh-url', seen[1])
        with self.assertRaisesRegex(ValueError, 'https://'):
            host_wg.fetch(slot, 'https://example.invalid/', doh_url='http://1.1.1.1/dns-query')

    def test_gateway_render_checker_recover_and_reconcile(self):
        cfg = fixtures.host_wg_direct_config()
        g.configure(cfg)
        items = layout.slots(cfg)
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with patch.object(g, 'D', d):
                g.render(items)
                self.assertFalse((d / 'compose.json').exists())
                self.assertFalse(g.env(items[0]).exists())
                self.assertIn('mark,table,iface,tag', (d / 'ports.csv').read_text())
                with patch.object(g, 'dc') as dc, patch.object(g, 'run') as run:
                    g.validate(d)
                    dc.assert_not_called()
                    run.assert_called_once()
                with g.checker() as client:
                    self.assertIsNone(client.poll())

                # Recover uses host_wg.ensure_interface before register().
                g.write(g.env(items[0]), 'WIREGUARD_ENDPOINT_IP=198.51.100.1\n')
                with patch.object(host_wg, 'ensure_interface') as ensure_if, \
                     patch.object(g, 'ready', return_value=True), \
                     patch.object(g, 'register') as reg:
                    self.assertTrue(g.recover(items[0]))
                    ensure_if.assert_called_once()
                    reg.assert_not_called()

                # Policy-only update succeeds without touching interfaces.
                (d / 'applied.json').write_text(json.dumps(cfg))
                updated = json.loads(json.dumps(cfg))
                updated['healthcheck']['interval'] = 120
                g.configure(updated)
                with patch.object(host_wg, 'ensure_rules') as ensure_rules:
                    g.reconcile([s.tag for s in items], 'apply', False)
                    ensure_rules.assert_not_called()
                self.assertEqual(json.loads((d / 'applied.json').read_text())['healthcheck']['interval'], 120)

                # Reject mark change on active slot.
                bad_mark = json.loads(json.dumps(cfg))
                bad_mark['countries'][0]['mark_start'] = 20001
                g.configure(bad_mark)
                with self.assertRaisesRegex(RuntimeError, 'retain active host_wg fwmark'):
                    g.reconcile([items[0].tag], 'plan', False)

                # Reject live mode switch from host_wg to kernel.
                kernel_cfg = fixtures.direct_config()
                g.configure(kernel_cfg)
                with self.assertRaisesRegex(RuntimeError, 'live mode switch'):
                    g.reconcile([], 'plan', False)

    def test_register_host_wg_no_ss_password_and_rollback(self):
        cfg = fixtures.host_wg_direct_config()
        g.configure(cfg)
        slot = layout.slots(cfg)[0]
        priv = _fake_key(3)
        pub = _fake_key(4)
        reply = {
            'status': 'OK', 'server_key': pub, 'peer_ip': '10.64.0.2',
            'server_port': 1337, 'dns_servers': ['10.0.0.242'],
        }
        regions = json.dumps({'regions': [{
            'country': 'XX', 'name': 'Test', 'port_forward': False,
            'servers': {'wg': [{'ip': '1.0.0.1', 'cn': 'xx.example'}]},
        }]}).encode()
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'pia-ca.crt').write_text('CA')
            with patch.object(g, 'D', d), \
                 patch.object(g.pia, 'curl', side_effect=[regions, json.dumps(reply).encode()]), \
                 patch.object(g.pia, 'auth', return_value='tok'), \
                 patch.object(g, 'run', side_effect=[(priv + '\n').encode(), (pub + '\n').encode()]), \
                 patch.object(host_wg, 'ensure_interface'), \
                 patch.object(host_wg, 'remove_interface') as rm_if, \
                 patch.object(g, 'ready', return_value=False):
                self.assertFalse(g.register(slot))
                self.assertFalse(g.env(slot).exists())
                rm_if.assert_called_once_with(slot)

    def test_quality_and_metrics_host_mode(self):
        cfg = fixtures.host_wg_direct_config()
        slot = layout.slots(cfg)[0]
        with patch.object(quality, 'command', return_value='pub 100 50'):
            s = quality.sample(None, iface=slot.iface)
        self.assertTrue(s['identity'].startswith(f'host:{slot.iface}:'))
        self.assertEqual((s['rx'], s['tx']), (100, 50))

        with tempfile.TemporaryDirectory() as d, \
             patch.object(host_wg, 'transfer', side_effect=[(1_000_000, 500_000), (2_000_000, 1_000_000)]), \
             patch.object(host_wg, 'handshake_age', return_value=12), \
             patch.object(host_wg, 'ifindex', return_value='7'), \
             patch.object(metrics, 'cpu', side_effect=[(100, 50, 0, 0), (200, 130, 0, 0), (200, 130, 0, 0), (300, 210, 0, 0)]), \
             patch.object(metrics.time, 'time', side_effect=[1000, 1010]), \
             patch.object(metrics.time, 'sleep') as sleep, \
             patch.object(metrics, 'command', side_effect=AssertionError('docker must not be called')):
            metrics.record(Path(d), [slot], {slot: 15.0},
                           lambda _: {'fails': 0, 'recoveries': 0},
                           lambda _: {'WIREGUARD_ENDPOINT_IP': '198.51.100.1'},
                           lambda _: None, host_mode=True)
            metrics.record(Path(d), [slot], {slot: 16.0},
                           lambda _: {'fails': 0, 'recoveries': 0},
                           lambda _: {'WIREGUARD_ENDPOINT_IP': '198.51.100.1'},
                           lambda _: None, host_mode=True)
            lines = [json.loads(x) for x in next((Path(d) / 'metrics').glob('*.jsonl')).read_text().splitlines()]
            self.assertEqual(lines[0]['cpu'], 20.0)
            self.assertEqual(lines[1]['cpu'], 20.0)
            self.assertEqual(lines[1]['tunnels'][slot.tag]['rx_mbps'], 0.8)
            self.assertEqual(lines[1]['tunnels'][slot.tag]['tx_mbps'], 0.4)
            self.assertEqual(lines[1]['tunnels'][slot.tag]['handshake_age'], 12)
            self.assertEqual(sleep.call_count, 2)

    def test_host_mode_cpu_cross_tick_and_fallbacks(self):
        import contextlib, io, time as real_time
        cfg = fixtures.host_wg_direct_config()
        slot = layout.slots(cfg)[0]
        base_ts = int(real_time.time()) - 100
        def rec(folder):
            metrics.record(folder, [slot], {slot: 10.0},
                           lambda _: {'fails': 0, 'recoveries': 0},
                           lambda _: {'WIREGUARD_ENDPOINT_IP': '198.51.100.1'},
                           lambda _: None, host_mode=True)
        with tempfile.TemporaryDirectory() as d, \
             patch.object(host_wg, 'transfer', return_value=None), \
             patch.object(host_wg, 'handshake_age', return_value=5), \
             patch.object(metrics, 'command', side_effect=AssertionError('docker must not be called')), \
             patch.object(metrics.time, 'sleep') as sleep:
            folder = Path(d)
            # Cold start: no _cpu baseline -> brief sleep sample (20%).
            with patch.object(metrics.time, 'time', return_value=base_ts), \
                 patch.object(metrics, 'cpu', side_effect=[(100, 50, 0, 0), (200, 130, 0, 0)]):
                rec(folder)
            self.assertEqual(sleep.call_count, 1)
            # Steady state (+15s): cross-tick delta without sleeping (40%).
            with patch.object(metrics.time, 'time', return_value=base_ts + 15), \
                 patch.object(metrics, 'cpu', side_effect=[(400, 250, 0, 0)]):
                rec(folder)
            self.assertEqual(sleep.call_count, 1)
            # Stale baseline (+400s): falls back to brief sleep sample (25%).
            with patch.object(metrics.time, 'time', return_value=base_ts + 415), \
                 patch.object(metrics, 'cpu', side_effect=[(500, 300, 0, 0), (600, 375, 0, 0)]):
                rec(folder)
            self.assertEqual(sleep.call_count, 2)
            # Counter reset (total decreased): falls back cleanly (10%).
            with patch.object(metrics.time, 'time', return_value=base_ts + 430), \
                 patch.object(metrics, 'cpu', side_effect=[(100, 50, 0, 0), (200, 140, 0, 0)]):
                rec(folder)
            self.assertEqual(sleep.call_count, 3)
            # Corrupt baseline: falls back cleanly (30%).
            prev = folder / 'metrics' / 'previous'
            prev.write_text(json.dumps({'_cpu': [base_ts + 430, 'bad', 140, 'cpu']}))
            with patch.object(metrics.time, 'time', return_value=base_ts + 445), \
                 patch.object(metrics, 'cpu', side_effect=[(200, 140, 0, 0), (300, 210, 0, 0)]):
                rec(folder)
            self.assertEqual(sleep.call_count, 4)
            rows = [json.loads(x) for p in sorted((folder / 'metrics').glob('*.jsonl'))
                    for x in p.read_text().splitlines()]
            self.assertEqual([r['cpu'] for r in rows], [20.0, 40.0, 25.0, 10.0, 30.0])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                metrics.report(folder)
            self.assertIn('cpu samples 5 avg 25.0 p95 40.0 peak 40.0', buf.getvalue())

    def test_panel_profile_preserves_dns_and_rejects_missing(self):
        cfg = fixtures.host_wg_direct_config()
        items = layout.slots(cfg)
        fragment = layout.export_host_wg(items, 'panel', strategy='direct')
        template = {'inbounds': [{
            'protocol': 'vless', 'tag': 'VLESS_TCP_NOTLS_WIRE',
            'settings': {'clients': ['old'], 'decryption': 'none'},
            'streamSettings': {'security': 'reality'},
        }]}
        profile = panel_profile.build(template, fragment, items)
        self.assertEqual(profile['dns']['servers'][0]['tag'], 'pia-dns')
        self.assertTrue(any(b['tag'] == 'balancer-pia-dns' for b in profile['routing']['balancers']))
        broken = dict(fragment)
        broken.pop('dns')
        with self.assertRaisesRegex(ValueError, 'balancer-pia-dns'):
            panel_profile.build(template, broken, items)

    def test_configure_host_wg_schema_cli_and_wizard(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(configure.main(['--print-schema', '--mode', 'host_wg']), 0)
        self.assertIn('"host_wg"', buf.getvalue())
        self.assertIn('<FWMARK_START>', buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'config.local.json'
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = configure.main([
                    '--offline', '--json', '--mode', 'host_wg', '--output', str(out),
                    '--strategy', 'roundRobin',
                    '--country', 'XX:2:8001:8101:10001:1001:1,3',
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            summary = json.loads(out_buf.getvalue())
            self.assertEqual(summary['mode'], 'host_wg')
            self.assertTrue(summary['udp'])
            self.assertEqual(summary['slots'][1]['iface'], 'wg-pia-xx-03')
            self.assertNotIn('shadowsocks', json.loads(out.read_text()))

        answers = iter([
            'host_wg', 'direct',
            'XX', '', '8001', '8101', '10001', '1001',
            '',
            '', '', 'y', 'y', '', 'n',
            'y',
        ])
        with tempfile.TemporaryDirectory() as tmp, \
             patch('builtins.input', side_effect=lambda _: next(answers)), \
             patch.object(configure.sys.stdin, 'isatty', return_value=True), \
             patch.object(configure, 'live_inventory', return_value={'XX': 3}):
            out = Path(tmp) / 'wizard.json'
            self.assertEqual(configure.main(['--output', str(out)]), 0)
            cfg = json.loads(out.read_text())
            self.assertEqual(cfg['network']['mode'], 'host_wg')
            self.assertTrue(cfg['network']['udp'])
