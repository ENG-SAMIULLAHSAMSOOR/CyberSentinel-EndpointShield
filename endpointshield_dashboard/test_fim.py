import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import fim
import fim_lab
import ransomware
from dashboard_server import Server

class FimTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent=Path(self.tmp.name).resolve()
        self.root=self.parent/"watch";self.target=self.parent/"baseline.json"
        self.folder,self.rows=fim_lab.create_fixture(self.root)
    def capture(self):return fim.capture_baseline(self.root,self.target)
    def verify(self):return fim.collect(self.root,self.target)
    def test_clean_and_persistent_drift(self):
        env=self.capture()
        self.assertEqual(self.verify()["unchanged"],8)
        self.assertEqual(self.verify()["counts"],{})
        original=self.target.read_bytes()
        fim_lab.apply_fixture(self.folder,self.rows)
        r=self.verify()
        self.assertEqual(r["counts"]["modified"],3)
        self.assertEqual(r["counts"]["metadata"],1)
        self.assertEqual(r["counts"].get("rename_candidate",0)+r["counts"].get("missing",0),1)
        self.assertEqual(r["unchanged"],3)
        self.assertEqual(r["baseline_sha256"],env["sha256"])
        self.assertEqual(self.verify()["counts"],r["counts"])
        self.assertEqual(self.target.read_bytes(),original)
        for c in r["changes"]:
            for x in (c["before"],c["after"]):
                if x:self.assertIsInstance(x["mtime_ns"],str)
    def test_missing_baseline(self):
        r=self.verify()
        self.assertEqual(r["baseline_status"],"missing")
        self.assertIsNone(r["counts"])
    def test_replacement_is_explicit(self):
        self.capture()
        fim_lab.apply_fixture(self.folder,self.rows)
        with self.assertRaises(FileExistsError):self.capture()
        fim.capture_baseline(self.root,self.target,replace=True)
        self.assertEqual(self.verify()["counts"],{})
        self.assertEqual(self.verify()["baseline_files"],9)
    def test_tamper(self):
        self.capture()
        env=json.loads(self.target.read_bytes())
        env["payload"]["captured_at"]="2026-01-01T00:00:00Z"
        self.target.write_text(json.dumps(env))
        self.assertEqual(self.verify()["baseline_status"],"invalid")
        self.assertIsNone(self.verify()["counts"])
    def test_malformed_recomputed_checksum_rejected(self):
        env=self.capture()
        env["payload"]["files"]["../outside"]={"path":"../outside","size":0,"mtime_ns":0,"sha256":"0"*64}
        env["sha256"]=fim.digest(env["payload"])
        self.target.write_text(json.dumps(env))
        self.assertEqual(self.verify()["baseline_status"],"invalid")
    def test_partial_does_not_infer_missing(self):
        self.capture()
        with patch.object(ransomware,"MAX_SINGLE",1):
            r=self.verify()
        self.assertFalse(r["complete"])
        self.assertIsNone(r["counts"])
        self.assertEqual(r["changes"],[])
        self.assertEqual(self.verify()["unchanged"],8)
    def test_missing_path(self):
        self.capture()
        self.rows[0][0].rename(self.parent/"outside-fixture.txt")
        r=self.verify()
        self.assertEqual(r["counts"],{"missing":1})
    def test_empty_baseline_rejected(self):
        empty=self.parent/"empty";empty.mkdir()
        with self.assertRaises(ValueError):fim.capture_baseline(empty,self.target)
        self.assertFalse(self.target.exists())
    def test_bad_manifest_type(self):
        self.target.write_text("[]")
        self.assertEqual(self.verify()["baseline_status"],"invalid")
    def test_routes(self):
        self.capture()
        s=Server(0);t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        def get(path,auth=False,method="GET"):
            req=Request("http://127.0.0.1:"+str(s.server_port)+path,headers={"Authorization":"Bearer "+s.token} if auth else {},method=method)
            try:
                with urlopen(req,timeout=10) as r:return r.status,r.read()
            except HTTPError as e:return e.code,e.read()
        try:
            real_collect=fim.collect
            with patch.object(fim,"collect",lambda:real_collect(self.root,self.target)):
                for route in ("/fim","/fim.css","/fim.js"):
                    self.assertEqual(get(route)[0],200)
                self.assertEqual(get("/api/fim")[0],401)
                self.assertEqual(get("/api/fim",True,"POST")[0],405)
                self.assertEqual(get("/fim_baseline.local.json")[0],404)
                self.assertEqual(json.loads(get("/api/fim",True)[1])["unchanged"],8)
                fim_lab.apply_fixture(self.folder,self.rows)
                self.assertEqual(json.loads(get("/api/fim",True)[1])["counts"]["modified"],3)
        finally:s.shutdown();s.server_close();t.join()
