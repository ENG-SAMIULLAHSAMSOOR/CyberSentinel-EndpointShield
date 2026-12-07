import tempfile, unittest, threading, json, socket
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from rules_engine import RuleStore,TEMPLATES,normalize,evaluate,validate_fixtures,RuleConflict,collect,scan
from dashboard_server import Server

class RulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.s=RuleStore(Path(self.tmp.name)/"test.db",True)
    def get(self):return self.s.view()["rules"][0]
    def act(self,op,**kw):
        r=self.get();return self.s.change(dict(op=op,id=r["id"],version=r["version"],**kw))
    def create(self,t=0):self.s.change({"op":"create","rule":TEMPLATES[t]});return self.get()
    def activate(self,t=0):
        self.create(t);self.act("test",fixtures=TEMPLATES[t]["fixtures"]);self.act("enable",confirm="ENABLE")
    def test_lifecycle(self):
        r=self.create()
        with self.assertRaises(RuleConflict):self.act("enable",confirm="ENABLE")
        self.act("test",fixtures=TEMPLATES[0]["fixtures"])
        with self.assertRaises(RuleConflict):self.act("enable",confirm="")
        self.act("enable",confirm="ENABLE");self.assertEqual(self.get()["status"],"enabled")
        self.act("disable",confirm="DISABLE");self.assertEqual(self.get()["status"],"disabled")
        self.act("rollback",target=r["version"]);self.assertIsNone(self.get()["test"]);self.assertEqual(self.get()["status"],"draft")
        self.assertEqual(len(self.s.view()["history"]),5)
    def test_edit_invalidates_and_stale(self):
        self.activate();r=self.get()
        self.act("edit",rule=TEMPLATES[1]);self.assertEqual(self.get()["status"],"draft");self.assertIsNone(self.get()["test"])
        with self.assertRaises(RuleConflict):self.s.change({"op":"disable","id":r["id"],"version":r["version"],"confirm":"DISABLE"})
    def test_template_fixtures(self):
        for t in TEMPLATES:
            self.assertTrue(validate_fixtures(normalize(t),t["fixtures"])["passed"])
    def test_invalid_inputs(self):
        t=normalize(TEMPLATES[0])
        for bad in [{"field":"name","op":"exec","value":"x"},{"field":"rss_mib","op":"gt","value":"x"},{"field":"pid","op":"gt","value":True}]:
            with self.assertRaises(ValueError):normalize(dict(t,conditions=[bad]))
        with self.assertRaises(ValueError):validate_fixtures(t,[{"row":{},"expected":True}]*2)
    def test_missing_logic(self):
        anyrule=normalize(TEMPLATES[0]);allrule=normalize(TEMPLATES[1])
        self.assertIsNone(evaluate(anyrule,{})[0]);self.assertIsNone(evaluate(allrule,{"rss_mib":800})[0]);self.assertIs(evaluate(allrule,{"rss_mib":10})[0],False)
        self.assertIs(evaluate(anyrule,{"name":"POWERSHELL.EXE"})[0],True)
    def test_failed_test_disables(self):
        self.activate()
        self.act("test",fixtures=[{"row":{"name":"ordinary"},"expected":True},{"row":{"name":"pwsh.exe"},"expected":False}])
        self.assertEqual(self.get()["status"],"draft");self.assertFalse(self.get()["test"]["passed"])
    def test_scan_counts_and_persistence(self):
        self.activate()
        def sampler(source):return ([{"name":"pwsh.exe","pid":7},{"name":"other"},{"name":None}],{"available":True,"total":3})
        d=self.s.change({"op":"scan"},sampler)["latest"]
        self.assertEqual([d["summary"][0][k] for k in ("match","no_match","unknown")],[1,1,1])
        self.assertEqual(d["matches"][0]["evidence"]["pid"],7)
        reopened=RuleStore(self.s.path);self.assertIsNone(reopened.view()["latest"]);self.assertEqual(reopened.view()["rules"][0]["status"],"enabled")
    def test_bounded_evidence(self):
        self.activate()
        d=scan([self.get()],lambda src:([{"name":"pwsh.exe"}]*300,{"available":True}))
        self.assertEqual(len(d["matches"]),200);self.assertEqual(d["summary"][0]["match"],300);self.assertTrue(d["truncated"])
    def test_real_loopback(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));sock.listen()
            rows,meta=collect("network")
            if not meta["available"] or meta["truncated"]:self.skipTest("Network sample unavailable or truncated")
            self.assertTrue(any(x["local_port"]==sock.getsockname()[1] and x["state"]=="LISTEN" for x in rows))
    def test_version_retention_and_disable(self):
        self.activate()
        with patch("rules_engine.MAX_VERSIONS",3):
            self.act("disable",confirm="DISABLE")
            self.act("enable",confirm="ENABLE")
            self.act("disable",confirm="DISABLE")
            self.assertEqual(len(self.s.view()["history"]),3)
    def test_http(self):
        with Server(0) as s:
            s.rules_store=self.s;t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            b=f"http://127.0.0.1:{s.server_port}"
            h={"Authorization":"Bearer "+s.token,"Content-Type":"application/json"}
            def post(extra={}):return urlopen(Request(b+"/api/rules",data=json.dumps({"op":"create","rule":TEMPLATES[0]}).encode(),headers=h|extra))
            try:
                for p in ("/rules","/rules.css","/rules.js"):
                    with urlopen(b+p) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(b+"/api/rules")
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:post({"Origin":"https://example.invalid"})
                self.assertEqual(e.exception.code,403)
                with post() as r:self.assertEqual(json.load(r)["rules"][0]["status"],"draft")
            finally:s.shutdown();t.join()
