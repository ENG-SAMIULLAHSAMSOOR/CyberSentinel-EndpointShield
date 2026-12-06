import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error
import ransomware
import ransomware_lab
from dashboard_server import Server

class FileBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()/"watch"
        self.root.mkdir()
        self.monitor=ransomware.Monitor(self.root)
    def test_live_lab(self):
        with patch.object(ransomware_lab,"ROOT",self.root):
            directory,fixtures=ransomware_lab.create_fixture()
            baseline=self.monitor.collect()
            self.assertEqual(baseline["state"],"baseline")
            self.assertEqual(baseline["files"],15)
            ransomware_lab.apply_fixture(directory,fixtures)
        result=self.monitor.collect()
        self.assertEqual(result["counts"]["modified"],12)
        # File identity support varies by filesystem.
        self.assertEqual(result["counts"].get("rename_candidate",0)+result["counts"].get("missing",0),3)
        self.assertTrue(result["rules"][0]["matched"])
        self.assertEqual(self.monitor.collect()["changes"],[])
    def test_missing_added(self):
        (self.root/"a.txt").write_text("a")
        self.monitor.collect()
        (self.root/"a.txt").unlink()
        (self.root/"b.txt").write_text("b")
        self.assertEqual(self.monitor.collect()["counts"],{"added":1,"missing":1})
    def test_metadata(self):
        p=self.root/"a.txt";p.write_text("a")
        self.monitor.collect()
        st=p.stat()
        os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns+2000000000))
        self.assertEqual(self.monitor.collect()["counts"],{"metadata":1})
    def test_gap_resets(self):
        p=self.root/"a.txt";p.write_text("a")
        self.monitor.collect()
        with patch.object(ransomware,"MAX_SINGLE",0):
            result=self.monitor.collect()
        self.assertEqual(result["state"],"partial")
        self.assertIsNone(result["counts"])
        self.assertEqual(result["changes"],[])
        p.write_text("b")
        self.assertEqual(self.monitor.collect()["state"],"baseline")
    def test_windows_direntry_identity_regression(self):
        # Windows DirEntry.stat returns st_dev and st_ino as zero. The
        # collector must obtain identity from the actual path instead.
        (self.root/"sample.txt").write_text("safe fixture")
        real_scandir=os.scandir
        class FakeEntry:
            def __init__(self, entry): self.path=entry.path
            def stat(self, **kwargs):
                st=os.stat(self.path, follow_symlinks=False)
                fields=list(st)
                fields[1]=fields[2]=0
                return os.stat_result(fields)
        class Scandir:
            def __init__(self,path): self.items=real_scandir(path)
            def __enter__(self): return (FakeEntry(e) for e in self.items)
            def __exit__(self,*args): self.items.close()
        with patch.object(ransomware.os,"scandir",Scandir):
            result=self.monitor.collect()
        self.assertEqual(result["state"],"baseline")
        self.assertEqual(result["files"],1)
        self.assertEqual(result["excluded"],0)
    def test_exclusion_reasons(self):
        (self.root/"large.txt").write_text("too large")
        with patch.object(ransomware,"MAX_SINGLE",1):
            result=self.monitor.collect()
        self.assertEqual(result["exclusion_reasons"]["file or sample byte limit"],1)
    def test_missing_directory(self):
        self.root.rmdir()
        self.assertEqual(self.monitor.collect()["state"],"unavailable")
    def test_rule_boundaries(self):
        for kind,limit in ransomware.THRESHOLDS.items():
            rules=ransomware.evaluate([{"kind":kind}]*(limit-1))
            self.assertFalse(any(r["matched"] for r in rules))
            self.assertEqual(sum(r["matched"] for r in ransomware.evaluate([{"kind":kind}]*limit)),1)
    def test_no_rename_from_equal_content_alone(self):
        a={"identity":[1,1],"sha256":"same","mtime_ns":1}
        b={**a,"identity":[1,2]}
        self.assertEqual({r["kind"] for r in ransomware.compare({"a":a},{"b":b})},{"added","missing"})
    def test_entry_limit(self):
        for i in range(3):(self.root/str(i)).write_text("a")
        with patch.object(ransomware,"MAX_ENTRIES",1):
            self.assertEqual(self.monitor.collect()["state"],"partial")
    def test_symlink(self):
        try:(self.root/"link").symlink_to(Path(self.tmp.name)/"outside")
        except (OSError,NotImplementedError):self.skipTest("symlink creation unavailable")
        self.assertEqual(self.monitor.collect()["state"],"partial")

class RansomwareRoutes(unittest.TestCase):
    def test_routes(self):
        server=Server(0)
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        def get(path,auth=False,method="GET"):
            request=urllib.request.Request("http://127.0.0.1:"+str(server.server_port)+path,headers={"Authorization":"Bearer "+server.token} if auth else {},method=method)
            try:
                with urllib.request.urlopen(request,timeout=10) as r:return r.status,r.read()
            except urllib.error.HTTPError as e:return e.code,e.read()
        try:
            for path in ("/ransomware","/ransomware.js","/ransomware.css"):
                self.assertEqual(get(path)[0],200)
            self.assertEqual(get("/api/ransomware")[0],401)
            self.assertEqual(get("/api/ransomware",True,"POST")[0],405)
            self.assertEqual(get("/ransomware_lab.py")[0],404)
            self.assertEqual(json.loads(get("/api/ransomware",True)[1])["mode"],"read_only")
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve()/"watch"
                with patch.object(ransomware_lab,"ROOT",root):
                    folder,fixtures=ransomware_lab.create_fixture()
                    server.ransomware_monitor=ransomware.Monitor(root)
                    baseline=json.loads(get("/api/ransomware",True)[1])
                    self.assertEqual(baseline["state"],"baseline")
                    self.assertEqual(baseline["files"],15)
                    ransomware_lab.apply_fixture(folder,fixtures)
                    result=json.loads(get("/api/ransomware",True)[1])
                    self.assertEqual(result["state"],"compared")
                    self.assertEqual(result["counts"]["modified"],12)
                    self.assertEqual(result["counts"].get("rename_candidate",0)+result["counts"].get("missing",0),3)
                    self.assertTrue(result["rules"][0]["matched"])

        finally:server.shutdown();server.server_close();t.join()
