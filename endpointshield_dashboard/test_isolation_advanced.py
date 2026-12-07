import json, socket, tempfile, threading, unittest, time
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from isolation_advanced import AdvancedIsolation, Conflict, PROFILES
from isolation import probe_open
from dashboard_server import Server

class AdvancedIsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.lab=AdvancedIsolation(Path(self.tmp.name)/"lab.db",True);self.addCleanup(self.lab.close)
    def req(self,op,**kw):
        return dict(op=op,session=self.lab.session,revision=self.lab.revision,confirm=op.upper(),reason="Test reason",case_ref="INC-LAB")|kw
    def act(self,op,**kw):return self.lab.mutate(self.req(op,**kw))
    def apply(self,profile):return self.act("apply",plan_id=self.act("preview",profile=profile)["plan"]["id"])
    def test_all_profiles_and_recovery(self):
        start=self.act("start")
        self.assertEqual(start["state"],"verified")
        mp=self.lab.ports["management"]
        self.assertEqual(len(set(self.lab.ports.values())),4)
        for profile,blocked in PROFILES.items():
            r=self.apply(profile)
            self.assertEqual(r["state"],"verified")
            self.assertEqual(r["verification"]["matched"],4)
            self.assertEqual({x["channel"] for x in r["verification"]["channels"] if x["result"]=="refused"},set(blocked))
            self.assertEqual(self.lab.ports["management"],mp)
            self.assertEqual(r["baseline"],start["baseline"])
        self.assertEqual(self.apply("monitor")["state"],"verified")
        self.assertEqual(self.act("stop")["state"],"inactive")
        self.assertFalse(self.lab.sockets)
    def test_preview_no_side_effect(self):
        self.act("start");old=self.lab.sockets.copy();rev=self.lab.revision
        p=self.act("preview",profile="isolate_data")["plan"]
        self.assertEqual(self.lab.sockets,old);self.assertEqual(self.lab.revision,rev)
        self.assertEqual(p["changes"][-1]["after"],"open")
        with self.assertRaises(ValueError):self.act("apply",confirm="",plan_id=p["id"])
        with self.assertRaises(ValueError):self.act("apply",reason="",plan_id=p["id"])
        self.assertEqual(self.lab.sockets,old)
    def test_plan_expired_replaced_and_stale(self):
        self.act("start");p=self.act("preview",profile="isolate_data")["plan"]
        self.lab.plan["expires"]=time.monotonic()-1
        with self.assertRaises(Conflict):self.act("apply",plan_id=p["id"])
        p=self.act("preview",profile="restrict_transfer")["plan"]
        self.act("preview",profile="isolate_data")
        with self.assertRaises(Conflict):self.act("apply",plan_id=p["id"])
        p=self.lab.plan["id"];self.act("probe")
        with self.assertRaises(Conflict):self.act("apply",plan_id=p)
    def test_no_false_verification(self):
        self.act("start")
        with patch("isolation_advanced.probe_closed",return_value={"result":"unverified","port":9999}):
            r=self.apply("isolate_data")
        self.assertEqual(r["state"],"review");self.assertEqual(r["verification"]["matched"],1)
        self.assertEqual(r["events"][0]["outcome"],"unverified")
        self.assertEqual(self.act("probe")["state"],"verified")
    def test_unrelated_listener(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));s.listen(1)
            self.act("start");self.apply("isolate_data")
            self.assertEqual(probe_open(s)["result"],"reachable")
    def test_persistent_history(self):
        self.act("start");self.apply("contain_workload")
        other=AdvancedIsolation(self.lab.path)
        self.assertEqual(other.state,"inactive");self.assertEqual(len(other.events()),4)
        self.assertNotEqual(other.session,self.lab.session)
    def test_http_auth_and_origin(self):
        with Server(0) as s:
            s.advanced_isolation=self.lab;t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{s.server_port}/api/isolation-advanced"
            headers={"Authorization":"Bearer "+s.token,"Content-Type":"application/json"}
            def post(extra={}):
                return urlopen(Request(base,data=json.dumps(self.req("start")).encode(),headers=headers|extra))
            try:
                with self.assertRaises(HTTPError) as e:urlopen(base)
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:post({"Origin":"https://example.invalid"})
                self.assertEqual(e.exception.code,403)
                with post() as r:self.assertEqual(json.load(r)["state"],"verified")
            finally:s.shutdown();t.join()
    def test_invalid_profile(self):
        self.act("start")
        with self.assertRaises(ValueError):self.act("preview",profile="arbitrary")
