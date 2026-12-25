import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import direct_check
import gateway as g
import layout


class DirectProfile(unittest.TestCase):
    def setUp(self):
        self.cfg = layout.load_config(layout.ROOT/'config.direct.example.json')
        self.addCleanup(g.configure, g.SETTINGS)
        g.configure(self.cfg)
        self.slot = g.ALL[0]

    def test_six_direct_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            g.render(g.ALL,folder)
            self.assertFalse((folder/'probe.json').exists())
            panel = json.loads((folder/'panel.json').read_text())
            self.assertNotIn('burstObservatory',panel)
            self.assertNotIn('balancers',panel['routing'])
            rules = panel['routing']['rules']
            self.assertEqual((rules[0]['network'], rules[0]['outboundTag']), ('udp','BLOCK'))
            self.assertEqual({r['localPort']:r['outboundTag'] for r in rules[1:]},
                {'2001':'pia-it-02','21002':'pia-it-02','2004':'pia-at-01',
                 '24001':'pia-at-01','2005':'pia-ch-02','25002':'pia-ch-02'})
            self.assertTrue(all('balancerTag' not in r for r in rules))
            self.assertEqual([s.ss for s in g.ALL],[19012,19031,19022])

    def test_unpublished(self):
        model = g.model(g.ALL)
        self.assertTrue(model['networks']['shared']['external'])
        for service in model['services'].values():
            self.assertNotIn('ports',service)
            self.assertEqual(service['environment']['HTTPPROXY'],'on')

    def test_invalid_profiles(self):
        for v in ['yes',1,None,False]:
            with self.assertRaises(ValueError):
                layout.slots(dict(self.cfg,direct=v))
        other = layout.load_config(layout.ROOT/'config.kernel.example.json')
        other.pop('routing')
        with self.assertRaises(ValueError):
            layout.slots(other)
        with self.assertRaises(ValueError):
            layout.slots(dict(self.cfg,network={'mode':'published'}))
        without_net = dict(self.cfg)
        without_net.pop('network')
        with self.assertRaises(ValueError):
            layout.slots(without_net)

    def test_both_probes_required(self):
        with patch.object(direct_check,'request',side_effect=[('','204'),('','204')]) as req:
            self.assertIsNotNone(g.probe(self.slot))
            self.assertEqual([c.args[0] for c in req.call_args_list],
                ['http://192.168.253.11:8888','socks5h://127.0.0.1:39012'])
        with patch.object(direct_check,'request',side_effect=[('','204'),RuntimeError()]*len(g.pia.CHECKS)):
            self.assertIsNone(g.probe(self.slot))

    def test_exit_mismatch(self):
        with patch.object(direct_check,'request',side_effect=[
                ('ip=192.0.2.1\nloc=IT','200'),('ip=192.0.2.2\nloc=IT','200')]):
            self.assertEqual(g.exit_info(self.slot),(None,None))

    def test_probe_lifetime(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(direct_check.sp,'Popen') as start, \
                patch.object(direct_check.socket,'create_connection'):
            start.return_value.poll.return_value=None
            with direct_check.clients([self.slot],Path(tmp),'aes-128-gcm',
                    lambda _: {'SHADOWSOCKS_PASSWORD':'dummy-secret'}) as group:
                self.assertIsNone(group.poll())
                self.assertEqual(start.call_args.args[0][0],'ss-local')
                self.assertNotIn('dummy-secret',str(start.call_args))
            start.return_value.terminate.assert_called_once()
            start.return_value.wait.assert_called_once()
