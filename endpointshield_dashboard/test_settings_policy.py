from contextlib import closing
import tempfile, unittest, sqlite3, json, threading
from pathlib import Path
from settings_policy import PolicyStore,PolicyConflict,DEFAULT,PROFILES,BASE,verify,validate
from dashboard_server import Server
from audit_center import AuditStore
from detection import evaluate
from timeline import TimelineMonitor
from launch_settings import verify_launch
class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"policy.db";self.s=PolicyStore(self.path,temporary=True)
    def q(self,r=BASE,**kw):
        return dict(op="apply",expected_revision=r["revision"],expected_sha256=r["sha256"],values=PROFILES["high_visibility"],confirm="APPLY POLICY")|kw
    def test_bounds(self):
        self.assertEqual(validate(DEFAULT),DEFAULT)
        for bad in [dict(DEFAULT,cpu_review_percent=21),dict(DEFAULT,socket_sample_limit=True),dict(DEFAULT,unknown=1),dict(DEFAULT,timeline_event_limit=599),dict(DEFAULT,global_peer_review_count=3)]:
            with self.assertRaises(ValueError):validate(bad)
    def test_preview_does_not_write(self):
        d=self.s.change(self.q(op="preview"),BASE)
        self.assertTrue(d["preview"]);self.assertEqual(len(d["changes"]),4);self.assertFalse(self.path.exists())
    def test_apply_rollback_restart(self):
        r=self.s.change(self.q(),BASE)
        self.assertTrue(verify(self.s.history()))
        self.assertEqual(PolicyStore(self.path).history()[-1],r)
        with self.assertRaises(PolicyConflict):self.s.change(self.q(),BASE)
        r2=self.s.change(self.q(r,op="rollback",target_revision=0),r)
        self.assertEqual(r2["values"],DEFAULT);self.assertEqual(r2["revision"],2)
        self.assertEqual(len(self.s.history()),3)
    def test_confirmation_required(self):
        with self.assertRaises(ValueError):self.s.change(self.q(confirm=""),BASE)
        self.assertFalse(self.path.exists())
    def test_tamper(self):
        r=self.s.change(self.q(),BASE)
        with closing(sqlite3.connect(self.path)) as c, c:
            payload=json.loads(c.execute("SELECT payload FROM revisions WHERE revision=1").fetchone()[0])
            payload["values"]["cpu_review_percent"]=20
            c.execute("UPDATE revisions SET payload=? WHERE revision=1",(json.dumps(payload),))
        self.assertEqual(self.s.view()["integrity"],"unavailable_or_invalid")
        with self.assertRaises(PolicyConflict):self.s.change(self.q(r),r)
    def test_live_threshold_fixture(self):
        fixture={"processes":[{"pid":42,"name":"example","cpu_percent":15,"created":"t"}]}
        self.assertFalse(evaluate(fixture,None))
        a=evaluate(fixture,None,cpu_threshold=10)
        self.assertEqual(a[0]["evidence"]["threshold_percent"],10)
        self.assertIn("10%",a[0]["rationale"])
    def test_timeline_resize(self):
        m=TimelineMonitor();m.apply_policy(10,4,1200);m.events.extend(range(800));m.previous["Detection"]={"old":1}
        m.apply_policy(20,8,600);self.assertEqual(len(m.events),600);self.assertEqual(m.evicted,200);self.assertNotIn("Detection",m.previous)
    def test_runtime_drift(self):
        with Server(0,self.s) as server:
            server.audit_store=AuditStore(Path(self.tmp.name)/"audit.db")
            self.assertFalse(server.settings_view()["drift"])
            server.detection_monitor.cpu_threshold=15
            self.assertTrue(server.settings_view()["drift"])
    def test_http(self):
        with Server(0,self.s) as server:
            server.audit_store=AuditStore(Path(self.tmp.name)/"audit.db",temporary=True)
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:verify_launch(server)
            finally:server.shutdown();t.join()
