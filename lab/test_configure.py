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
import layout


class ConfigureTests(unittest.TestCase):
    def test_print_schema_contains_placeholders_only(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(configure.main(['--print-schema']), 0)
        text = buf.getvalue()
        self.assertIn('<ISO2_CODE>', text)
        self.assertIn('<RFC1918_CIDR>', text)
        self.assertIn('<PRODUCTION_TCP_PORT>', text)
        self.assertIn('"countries"', text)
        self.assertIn('"slots"', text)

    def test_cli_flags_generate_valid_config_and_json_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'config.local.json'
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = configure.main([
                    '--offline', '--json', '--output', str(out),
                    '--strategy', 'direct',
                    '--country', 'XX:1:8001:8101:8201:8301',
                    '--country', 'YY:1:8002:8102:8202:8302',
                    '--subnet', '10.77.0.0/27', '--gateway', '10.77.0.1',
                    '--ss-format', 'flat', '--no-include-test-ports',
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary['slot_count'], 2)
            self.assertEqual(summary['shadowsocks_format'], 'flat')
            self.assertFalse(summary['include_test_ports'])
            cfg = json.loads(out.read_text())
            self.assertEqual(cfg['network']['addresses'], {'pia-xx-01': '10.77.0.2', 'pia-yy-01': '10.77.0.3'})
            self.assertEqual(len(layout.slots(cfg)), 2)

    def test_spec_file_and_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / 'spec.json'
            out = Path(tmp) / 'config.local.json'
            spec_path.write_text(json.dumps(fixtures.pooled_config('roundRobin')))
            self.assertEqual(configure.main(['--offline', '--spec', str(spec_path), '--output', str(out)]), 0)
            with self.assertRaisesRegex(RuntimeError, 'already exists'):
                configure.main(['--offline', '--spec', str(spec_path), '--output', str(out)])
            self.assertEqual(configure.main(['--offline', '--spec', str(spec_path), '--output', str(out), '--force']), 0)

    def test_interactive_wizard_prompts_user(self):
        answers = iter([
            'kernel', 'leastLoad',
            'XX', '2', '2,3', '8001', '8101', '8201', '8301',
            '',
            '', '', 'y',
            '10.77.0.0/27', '10.77.0.1',
            '', 'legacy', 'n', 'n', 'n',
            'y',
        ])
        with tempfile.TemporaryDirectory() as tmp, \
             patch('builtins.input', side_effect=lambda _: next(answers)), \
             patch.object(configure.sys.stdin, 'isatty', return_value=True), \
             patch.object(configure, 'live_inventory', return_value={'XX': 5}):
            out = Path(tmp) / 'config.local.json'
            self.assertEqual(configure.main(['--output', str(out)]), 0)
            cfg = json.loads(out.read_text())
            self.assertEqual(cfg['countries'][0]['slots'], [2, 3])
            self.assertEqual(cfg['network']['addresses'], {'pia-xx-02': '10.77.0.2', 'pia-xx-03': '10.77.0.3'})

    def test_non_tty_without_spec_fails_clearly(self):
        with patch.object(configure.sys.stdin, 'isatty', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'No TTY'):
                configure.main(['--offline'])

    def test_rejects_port_collision_and_direct_multi_replica(self):
        bad = fixtures.direct_config()
        bad['countries'][0]['replicas'] = 2
        bad['countries'][0]['slots'] = [1, 2]
        with self.assertRaises(ValueError):
            configure.build_config(bad)
        dup = fixtures.direct_config()
        dup['countries'][1]['balancer_port'] = dup['countries'][0]['balancer_port']
        with self.assertRaises(ValueError):
            configure.build_config(dup)

    def test_spec_file_with_per_country_and_slot_quality(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = fixtures.pooled_config('roundRobin')
            spec['quality'] = {
                'enabled': True,
                'download_mbps': 150,
                'upload_mbps': 45,
                'countries': {'xx': {'download_mbps': 50, 'upload_mbps': 18, 'latency_floor_ms': 800, 'jitter_ms': 200}},
                'slots': {'pia-yy-01': {'download_mbps': 100}},
            }
            spec_path = Path(tmp) / 'spec.json'
            out = Path(tmp) / 'config.local.json'
            spec_path.write_text(json.dumps(spec))
            self.assertEqual(configure.main(['--offline', '--spec', str(spec_path), '--output', str(out)]), 0)
            cfg = json.loads(out.read_text())
            self.assertEqual(cfg['quality']['countries']['xx']['download_mbps'], 50)
            self.assertEqual(cfg['quality']['slots']['pia-yy-01']['download_mbps'], 100)

    def test_generic_balancer_tag_uses_country_code(self):
        cfg = fixtures.pooled_config('leastLoad')
        items = layout.slots(cfg)
        panel = layout.export(items, {s.tag: 'demo' for s in items}, 'panel', strategy='leastLoad')
        tags = {b['tag'] for b in panel['routing']['balancers']}
        self.assertEqual(tags, {'balancer-pia-xx', 'balancer-pia-yy', 'balancer-pia-zz', 'balancer-pia-aa', 'balancer-pia-bb'})
