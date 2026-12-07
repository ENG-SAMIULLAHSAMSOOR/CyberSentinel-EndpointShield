import tempfile, unittest, threading, json, socket
from pathlib import Path
from unittest.mock import patch, MagicMock
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from isolation import IsolationLab,Conflict,probe_closed,probe_open
from dashboard_server import Server

class IsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.lab=IsolationLab(Path(self.tmp.name)/"lab.db",True);self.addCleanup(self.lab.close)
    def req(self,op,**overrides):
        return {"op":op,"confirm":op.upper(),"session":self.lab.session,"revision":self.lab.revision,"reason":"Benign test",**overrides}
    def action(self,op,**overrides):return self.lab.mutate(self.req(op,**overrides))
    def test_real_roundtrip(self):
        a=self.action("start");self.assertEqual(a["state"],"online")
        self.assertEqual(a["verification"]["data"]["result"],"reachable")
        b=self.action("isolate");self.assertEqual(b["state"],"isolated")
        self.assertEqual(b["verification"]["data"]["result"],"refused")
        self.assertEqual(b["verification"]["management"]["result"],"reachable")
        self.assertEqual(b["management_port"],a["management_port"])
        c=self.action("recover");self.assertEqual(c["state"],"online")
        self.assertEqual(c["verification"]["data"]["result"],"reachable")
        d=self.action("stop");self.assertEqual(d["state"],"inactive")
        self.assertIsNone(self.lab.data);self.assertIsNone(self.lab.management)
        self.assertEqual(len(d["events"]),8)
    def test_consent_and_stale(self):
        with self.assertRaises(ValueError):self.action("start",confirm="")
        with self.assertRaises(ValueError):self.action("start",reason="")
        stale=self.req("start");self.action("start")
        with self.assertRaises(Conflict):self.lab.mutate(stale)
        with self.assertRaises(Conflict):self.action("isolate",session="old")
        self.assertEqual(self.lab.state,"online")
    def test_transition_policy(self):
        with self.assertRaises(Conflict):self.action("isolate")
        with self.assertRaises(Conflict):self.action("probe")
        self.action("start")
        with self.assertRaises(Conflict):self.action("recover")
        self.action("isolate")
        with self.assertRaises(Conflict):self.action("isolate")
    def test_uncertain_result(self):
        self.action("start")
        with patch("isolation.probe_closed",return_value={"result":"unexpected_reachable","port":9999}):
            b=self.action("isolate")
        self.assertEqual(b["state"],"review");self.assertEqual(b["events"][0]["outcome"],"unverified")
        with self.assertRaises(Conflict):self.action("recover")
        self.assertEqual(self.action("stop")["state"],"inactive")
    def test_probe_and_persistence(self):
        self.action("start");d=self.action("probe")
        self.assertEqual(d["revision"],2);self.assertEqual(d["events"][0]["operation"],"probe")
        other=IsolationLab(self.lab.path);self.assertEqual(other.public()["state"],"inactive")
        self.assertEqual(len(other.events()),3)
        with self.assertRaises(Conflict):other.mutate(self.req("stop"))
    def test_unrelated_listener_unchanged(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));s.listen(1);s.settimeout(.5)
            self.action("start");self.action("isolate")
            self.assertEqual(probe_open(s)["result"],"reachable")
    def test_windows_refusal_retry(self):
        sock=MagicMock()
        sock.__enter__.return_value=sock
        sock.connect_ex.side_effect=[10060,10061]
        with patch("isolation.socket.socket",return_value=sock),patch("isolation.time.sleep"):
            result=probe_closed(51234)
        self.assertEqual(result["result"],"refused")
        self.assertEqual(result["error_codes"],[10060,10061])
    def test_windows_timeout_not_refusal(self):
        sock=MagicMock()
        sock.__enter__.return_value=sock
        sock.connect_ex.return_value=10060
        with patch("isolation.socket.socket",return_value=sock),patch("isolation.time.sleep"):
            result=probe_closed(51234)
        self.assertEqual(result["result"],"unverified")
        self.assertEqual(result["attempts"],3)
    def test_review_can_reprobe(self):
        self.action("start")
        with patch("isolation.probe_closed",return_value={"result":"unverified","port":9999}):
            self.assertEqual(self.action("isolate")["state"],"review")
        self.assertEqual(self.action("probe")["state"],"isolated")
        self.assertEqual(self.action("recover")["state"],"online")
    def test_launcher_keeps_inconclusive_lab(self):
        from launch_isolation import verify
        with Server(0) as s:
            with patch("isolation.probe_closed",return_value={"result":"unverified","port":9999}):
                result=verify(s,Path(self.tmp.name)/"launcher.db")
            self.assertFalse(result)
            self.assertEqual(s.isolation_lab.public()["state"],"review")
            self.assertIsNotNone(s.isolation_lab.management)
    def test_http(self):
        with Server(0) as s:
            s.isolation_lab=self.lab;t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{s.server_port}";headers={"Authorization":"Bearer "+s.token,"Content-Type":"application/json"}
            def post(q,extra={}):
                with urlopen(Request(base+"/api/isolation",data=json.dumps(q).encode(),headers={**headers,**extra})) as r:return json.load(r)
            try:
                for p in ("/isolation","/isolation.js","/isolation.css"):
                    with urlopen(base+p) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/isolation")
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:post(self.req("start"),{"Origin":"https://example.invalid"})
                self.assertEqual(e.exception.code,403)
                self.assertEqual(post(self.req("start"))["state"],"online")
                self.assertEqual(post(self.req("isolate"))["state"],"isolated")
                with urlopen(Request(base+"/api/isolation",headers=headers)) as r:self.assertEqual(json.load(r)["state"],"isolated")
            finally:s.shutdown();t.join()
