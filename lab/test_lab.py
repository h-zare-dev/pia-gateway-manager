import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import gateway as g
from layout import compose, export, slots


class Lab(unittest.TestCase):
    def setUp(self):
        self.items=slots()
        self.passwords={s.tag:'demo-'+s.tag for s in self.items}

    def test_ports(self):
        ports=[]
        for i,cc in enumerate(['it','be','dk','at','ch'],1):
            group=[s for s in self.items if s.cc==cc]
            self.assertEqual([s.test for s in group],[20000+1000*i+n for n in (1,2,3)])
            self.assertEqual({s.balance for s in group},{2000+i})
            ports.extend([p for s in group for p in (s.test,s.ss,s.probe)])
        self.assertEqual(len(set(ports)),45)

    def test_invalid_layout(self):
        with self.assertRaises(ValueError):slots({'be':[1,3,19001],'dk':[2,3,19002]})
        with self.assertRaises(ValueError):slots({'it':[1,0,19001]})

    def test_compose(self):
        c=compose(self.items)
        self.assertEqual(len(c['services']),15)
        for tag,v in c['services'].items():
            self.assertEqual(v['networks'],[tag])
            self.assertTrue(v['ports'][0].startswith('127.0.0.1:'))
            self.assertEqual(v['environment']['HTTPPROXY'],'off')
            self.assertNotIn('PASSWORD',str(v))

    def test_fail_closed(self):
        c=export(self.items,self.passwords)
        self.assertEqual(len(c['inbounds']),20)
        self.assertTrue(all(i['listen']=='127.0.0.1' for i in c['inbounds']))
        self.assertEqual(c['outbounds'][0]['protocol'],'blackhole')
        self.assertNotIn('freedom',str(c))
        for b in c['routing']['balancers']:
            self.assertEqual(b['fallbackTag'],'BLOCK')
            self.assertEqual(len(b['selector']),3)
            self.assertEqual(len({t[:6] for t in b['selector']}),1)
        self.assertEqual(len(c['burstObservatory']['subjectSelector']),15)

    def test_panel(self):
        c=export(self.items,self.passwords,'panel')
        self.assertNotIn('inbounds',c)
        for s in self.items:
            self.assertTrue(any(r.get('outboundTag')==s.tag and r['localPort']==str(s.test)
                                for r in c['routing']['rules']))

    def test_endpoint_exclusion(self):
        pool=[('a','cn',False,''),('b','cn',False,'')]
        self.assertEqual(g.choices(self.items[0],pool,'a',{'a'}),pool[1:])
        self.assertFalse(g.choices(self.items[0],pool,None,{'a','b'}))

    def test_api_rejection(self):
        with self.assertRaises(RuntimeError):g.pia.config('1.1.1.1','secret',{'status':'ERR'})

    def test_recovery(self):
        st={'fails':0,'next':0}
        self.assertEqual([g.update(st,False,1) for _ in range(3)],[False,False,True])
        st['next']=500
        self.assertFalse(g.update(st,False,100))
        self.assertFalse(g.update(st,True,110))
        self.assertEqual(st['fails'],0)

    def test_probe(self):
        with patch.object(g,'fetch',side_effect=[RuntimeError(),('', '204')]):
            self.assertIsNotNone(g.probe(self.items[0]))
        with patch.object(g,'fetch',return_value=('','403')):
            self.assertIsNone(g.probe(self.items[0]))

    def test_render_preserves_password(self):
        with tempfile.TemporaryDirectory() as d,patch.object(g,'D',Path(d)):
            g.render(self.items)
            a=g.env(self.items[0]).read_text()
            g.render(self.items)
            self.assertEqual(a,g.env(self.items[0]).read_text())
            self.assertNotIn(a.strip().split('=')[1],(Path(d)/'compose.json').read_text())
            self.assertEqual(len(set(g.env(s).read_text() for s in self.items)),15)
