from contextlib import closing
import json, sqlite3, tempfile, threading, unittest
from pathlib import Path
from audit_center import AuditStore,verify
from dashboard_server import Server
from incidents import IncidentStore
from launch_audit import verify_launch
class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)/"audit.db";self.s=AuditStore(self.path,limit=3)
    def test_retention_restart(self):
        for _ in range(5):self.assertTrue(self.s.record("GET","/api/audit",401))
        d=AuditStore(self.path,limit=3).view()
        self.assertTrue(verify(d));self.assertEqual(d["anchor"]["seq"],2);self.assertEqual(d["head"]["seq"],5);self.assertEqual(len(d["events"]),3)
        self.assertFalse(verify(d,"f"*64))
    def test_tamper_rejects_append(self):
        self.s.record("POST","/api/rules",200,True,{"op":"test"})
        with closing(sqlite3.connect(self.path)) as c, c:
            r=json.loads(c.execute("SELECT data FROM events").fetchone()[0]);r["status"]=401;c.execute("UPDATE events SET data=?",(json.dumps(r),))
        self.assertEqual(self.s.view()["integrity"],"invalid");self.assertFalse(self.s.record("GET","/api/audit",401));self.assertEqual(self.s.view()["write_failures"],1)
    def test_no_secret_or_raw_payload(self):
        self.assertIsNone(self.s.record("GET","/api/timeline",200,True))
        self.assertIsNone(self.s.record("GET","/api/secret-token",401))
        self.s.record("POST","/api/incidents",400,True,{"op":"unknown-secret","title":"private-secret"})
        d=json.dumps(self.s.view());self.assertNotIn("secret",d)
    def test_concurrent(self):
        s=AuditStore(self.path,limit=100)
        ts=[threading.Thread(target=lambda:s.record("GET","/api/audit",401)) for _ in range(20)]
        for t in ts:t.start()
        for t in ts:t.join()
        d=s.view();self.assertTrue(verify(d));self.assertEqual(len(d["events"]),20)
    def test_http(self):
        with Server(0) as server:
            server.audit_store=AuditStore(self.path,temporary=True);server.incident_store=IncidentStore(Path(self.tmp.name)/"cases.db")
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                verify_launch(server)
                self.assertEqual(server.audit_store.view()["head"]["seq"],5)
                from urllib.request import Request,urlopen
                url=f"http://127.0.0.1:{server.server_port}/api/audit"
                with urlopen(Request(url,headers={"Authorization":"Bearer "+server.token}),timeout=15) as r:d=json.load(r)
                self.assertTrue(verify(d["chain"]));self.assertTrue(any(x["module"]=="incidents" for x in d["history"]["events"]))
            finally:server.shutdown();t.join()
