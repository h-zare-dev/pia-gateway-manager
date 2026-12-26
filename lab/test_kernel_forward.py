import copy
import unittest
from unittest.mock import patch

import fixtures
import layout
import kernel_forward as k


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.cfg = fixtures.pooled_config()
        self.items = layout.slots(self.cfg)
        self.net = self.cfg['network']

    def test_default_fleet(self):
        self.assertEqual(len(self.items), 10)
        model = layout.compose(self.items, network=self.net)
        self.assertEqual(list(model['networks']), ['shared'])
        for s in self.items:
            service = model['services'][s.tag]
            self.assertNotIn('ports', service)
            self.assertEqual(service['networks']['shared']['ipv4_address'], self.net['addresses'][s.tag])
            self.assertEqual(service['environment']['FIREWALL'], 'on')
            self.assertEqual(service['environment']['WIREGUARD_IMPLEMENTATION'], 'kernelspace')
        panel = layout.export(self.items, {s.tag: 'synthetic' for s in self.items}, 'panel', strategy='leastLoad')
        self.assertEqual(len(panel['routing']['balancers']), 5)
        self.assertTrue(all(b['fallbackTag'] == 'BLOCK' for b in panel['routing']['balancers']))
        self.assertTrue(all(o['settings']['servers'][0]['address'] == '127.0.0.1' for o in panel['outbounds'][1:]))

    def test_sparse_slots(self):
        self.cfg['countries'][0]['slots'] = [2, 3]
        self.net['addresses']['pia-xx-03'] = self.net['addresses'].pop('pia-xx-01')
        items = layout.slots(self.cfg)
        self.assertEqual([(s.tag, s.ss, s.test) for s in items[:2]],
                         [('pia-xx-02', 8022, 8012), ('pia-xx-03', 8023, 8013)])

    def test_invalid_addresses(self):
        for addr in ('10.77.0.1', '10.77.0.12', '10.77.0.0', '10.88.0.2', '127.0.0.1'):
            cfg = copy.deepcopy(self.cfg)
            cfg['network']['addresses']['pia-xx-01'] = addr
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                layout.slots(cfg)

    def test_rules(self):
        digest, source = k.rules(self.net, self.items, 'br-test')
        self.assertEqual(len(digest), 64)
        self.assertEqual(source.count('counter dnat to'), 10)
        self.assertIn('ip daddr 127.0.0.1 tcp dport 8021', source)
        self.assertIn('hook output priority -110', source)
        self.assertIn('iifname "br-test" ip saddr 127.0.0.0/8 drop', source)
        self.assertIn('iifname "br-test" ip daddr 127.0.0.0/8 drop', source)
        self.assertIn('iifname != "lo" ip daddr 127.0.0.1 tcp dport {', source)
        self.assertIn('hook forward', source)
        self.assertIn('ct original ip daddr 127.0.0.1', source)
        self.assertNotIn('udp dport', source)
        self.assertEqual(k.rules(self.net, list(reversed(self.items)), 'br-test')[0], digest)

    def test_udp_rules_and_panel_export(self):
        net = dict(self.net, udp=True)
        digest_tcp, _ = k.rules(self.net, self.items, 'br-test')
        digest_udp, source = k.rules(net, self.items, 'br-test')
        self.assertNotEqual(digest_tcp, digest_udp)
        self.assertEqual(source.count('udp dport'), 12)  # 1 guard + 10 dnat + 1 snat
        self.assertIn('iifname != "lo" ip daddr 127.0.0.1 udp dport {', source)
        panel = layout.export(self.items, {s.tag: 'synthetic' for s in self.items},
                              'panel', strategy='leastLoad', udp=True)
        self.assertFalse(any(r.get('network') == 'udp' and r.get('outboundTag') == 'BLOCK'
                             for r in panel['routing']['rules']))
        self.assertTrue(all(r.get('network') == 'tcp,udp' for r in panel['routing']['rules']))
        with self.assertRaises(ValueError):
            layout.slots(dict(self.cfg, network=dict(self.net, udp='yes')))

    def test_existing_network_ownership(self):
        info = {'Driver': 'bridge', 'EnableIPv6': False, 'Labels': {k.LABEL: '1'},
                'Options': {'com.docker.network.bridge.enable_icc': 'false'},
                'IPAM': {'Config': [{'Subnet': self.net['subnet'], 'Gateway': self.net['gateway']}]},
                'Id': '123456789012345'}
        self.assertEqual(k.validate_network(info, self.net), 'br-123456789012')
        info['Labels'] = {}
        with self.assertRaises(RuntimeError):
            k.validate_network(info, self.net)

    def test_no_automatic_network_creation_on_recovery(self):
        with patch.object(k, 'names', return_value=[]), patch.object(k, 'run') as run:
            with self.assertRaises(RuntimeError):
                k.ensure_network(self.net)
            run.assert_not_called()

    def test_foreign_table_refusal(self):
        with patch.object(k, 'run', side_effect=[
          '{"nftables":[{"table":{"family":"ip","name":"pia_gateway_kernel"}}]}',
          '{"nftables":[{"table":{"family":"ip","name":"pia_gateway_kernel"}}]}']):
            with self.assertRaises(RuntimeError):
                k.current()
