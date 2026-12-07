from contextlib import closing
import copy,json,tempfile,threading,unittest,sqlite3
from pathlib import Path
from io import BytesIO
from zipfile import ZipFile,ZIP_DEFLATED
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from unittest.mock import patch,MagicMock
from dashboard_server import Server
from incidents import IncidentStore
from rules_engine import RuleStore
from isolation_advanced import AdvancedIsolation
from process_response import ProcessResponse
from quarantine import QuarantineStore
from reports import ReportStore,ReportConflict,compile_report,verify,bundle,verify_bundle,pdf,html_report,source,encoded

class ReportsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)
        self.s=Server(0);self.addCleanup(self.s.server_close)
        self.s.report_store=ReportStore(self.p/"reports.db",True)
        self.s.incident_store=IncidentStore(self.p/"incidents.db")
        self.s.rules_store=RuleStore(self.p/"rules.db",True)
        self.s.process_response=ProcessResponse(self.p/"process.db",True)
        self.s.advanced_isolation=AdvancedIsolation(self.p/"isolation.db",True)
        self.s.quarantine_store=QuarantineStore(self.p/"vault",True)
    def req(self,scope="operations",**kw):return dict(scope=scope,title="Forensic <review>",analyst="Analyst",note="Scope note",**kw)
    def create(self,**kw):return self.s.report_store.create(self.s,self.req(**kw))
    def test_operations_archive(self):
        r=self.create();self.assertTrue(verify(r))
        self.assertEqual(r,self.s.report_store.get(r["body"]["id"]))
        self.assertEqual(len(self.s.report_store.list()),1)
        sources={s["name"]:s for s in r["body"]["sources"]}
        self.assertEqual(sources["Attack timeline"]["status"],"not_captured")
        self.assertIsNone(sources["Attack timeline"]["total"])
        self.assertEqual(sources["Custom rule evaluation"]["status"],"not_captured")
        self.assertIn("Detection review leads",sources)
    def test_case_scope(self):
        a=self.s.incident_store.mutate(dict(op="create",title="Selected",severity="high"))
        b=self.s.incident_store.mutate(dict(op="create",title="Other",severity="low"))
        self.s.incident_store.mutate(dict(op="note",id=a["id"],revision=a["revision"],text="Observed context"))
        # record-only fixtures; no response actions
        self.s.process_response.record(dict(id="fixture",pid=111,created="t"),"test","unverified","fixture",a["id"])
        self.s.process_response.record(dict(id="fixture2",pid=222,created="t"),"test","unverified","fixture",b["id"])
        r=self.create(scope="case",case_id=a["id"])
        src={s["name"]:s for s in r["body"]["sources"]}
        self.assertNotIn("Detection review leads",src);self.assertEqual(src["Incident case"]["records"][0]["data"]["id"],a["id"])
        self.assertEqual(src["Analyst notes"]["retained"],1);self.assertEqual(src["Process response ledger"]["retained"],1)
        self.assertNotIn(b["id"],json.dumps(r));self.assertEqual(r["body"]["summary"]["case_severity"],{"high":1})
    def test_bundle_and_tamper(self):
        r=self.create();p=self.p/"bundle.zip";p.write_bytes(bundle(r))
        self.assertTrue(verify_bundle(p,r["sha256"]));self.assertFalse(verify_bundle(p,"0"*64))
        with ZipFile(p) as z:files={n:z.read(n) for n in z.namelist()}
        self.assertTrue(files["report.pdf"].startswith(b"%PDF-1.4"))
        self.assertIn(b"Forensic &lt;review&gt;",files["report.html"])
        files["report.pdf"]+=b"changed"
        with ZipFile(p,"w",ZIP_DEFLATED) as z:
            for n,v in files.items():z.writestr(n,v)
        self.assertFalse(verify_bundle(p));p.write_bytes(b"not zip");self.assertFalse(verify_bundle(p))
    def test_report_tamper_refused(self):
        r=self.create();r["body"]["title"]="Edited";self.assertFalse(verify(r))
        with closing(sqlite3.connect(self.s.report_store.path)) as db, db:db.execute("UPDATE reports SET payload=?",(encoded(r),))
        with self.assertRaises(ReportConflict):self.s.report_store.get(r["body"]["id"])
    def test_limit_and_unavailable(self):
        a=source("Test",[{"x":i} for i in range(150)],"scope");self.assertEqual(a["retained"],100);self.assertEqual(a["omitted"],50);self.assertEqual(a["status"],"partial")
        with patch.object(self.s.detection_monitor,"collect",side_effect=OSError):
            r=self.create()
        s=r["body"]["sources"][0];self.assertEqual(s["status"],"unavailable");self.assertIsNone(s["total"])
    def test_empty_and_invalid_inputs(self):
        for q in ({"scope":"other","title":"x"},{"scope":"case","title":"x","case_id":"../../x"},{"scope":"operations","title":""}):
            with self.assertRaises(ValueError):self.s.report_store.create(self.s,q)
    def test_capacity_without_deletion(self):
        with patch("reports.MAX_REPORTS",1):
            self.create()
            with self.assertRaises(ReportConflict):self.create()
            self.assertEqual(len(self.s.report_store.list()),1)
    def test_http_authenticated_exports(self):
        t=threading.Thread(target=self.s.serve_forever,daemon=True);t.start()
        base=f"http://127.0.0.1:{self.s.server_port}"
        hdr={"Authorization":"Bearer "+self.s.token,"Content-Type":"application/json"}
        try:
            for p in ("/reports","/reports.js","/reports.css"):
                with urlopen(base+p) as r:self.assertEqual(r.status,200)
            with self.assertRaises(HTTPError) as e:urlopen(base+"/api/reports")
            self.assertEqual(e.exception.code,401)
            q=json.dumps(self.req()).encode()
            with self.assertRaises(HTTPError) as e:urlopen(Request(base+"/api/reports",data=q,headers=hdr|{"Origin":"https://example.invalid"}))
            self.assertEqual(e.exception.code,403)
            with urlopen(Request(base+"/api/reports",data=q,headers=hdr)) as r:id=json.load(r)["body"]["id"]
            for kind,mime in (("pdf","application/pdf"),("bundle","application/zip")):
                path=base+"/api/reports/"+id+"/"+kind
                with self.assertRaises(HTTPError) as e:urlopen(path)
                self.assertEqual(e.exception.code,401)
                with urlopen(Request(path,headers=hdr)) as r:
                    self.assertEqual(r.headers["Content-Type"],mime);self.assertIn(id,r.headers["Content-Disposition"]);self.assertGreater(len(r.read()),100)
        finally:self.s.shutdown();t.join()
