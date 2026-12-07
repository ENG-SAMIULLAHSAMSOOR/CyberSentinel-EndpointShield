import json, tempfile, unittest, threading, os
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from quarantine import QuarantineStore, Conflict, safe_name
from dashboard_server import Server
class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.s=QuarantineStore(Path(self.temp.name));self.s.list()
        self.p=self.s.inbox/"sample.txt";self.p.write_bytes(b"harmless test")
    def inspection(self):return self.s.mutate({"op":"inspect","name":self.p.name})
    def contain(self,**kwargs):return self.s.mutate({"op":"contain",**self.inspection(),"reason":"review","confirm":"CONTAIN",**kwargs})
    def restore(self,r):return self.s.mutate({"op":"restore","id":r["id"],"reason":"authorized test","confirm":"RESTORE"})
    def test_real_roundtrip(self):
        r=self.contain();self.assertEqual(r["state"],"contained");self.assertFalse(self.p.exists())
        self.assertEqual(self.s.mutate({"op":"verify","id":r["id"]})["state"],"contained")
        r=self.restore(r);self.assertEqual(r["state"],"recovered")
        self.assertEqual((self.s.restored/r["recovered_name"]).read_bytes(),b"harmless test")
        self.assertEqual((self.s.vault/r["id"]/"evidence.bin").read_bytes(),b"harmless test")
        self.assertEqual(QuarantineStore(self.s.root).list()["items"][0],r)
    def test_changed_after_preview(self):
        p=self.inspection();self.p.write_bytes(b"changed")
        with self.assertRaises(Conflict):self.s.mutate({"op":"contain",**p,"reason":"test","confirm":"CONTAIN"})
        self.assertTrue(self.p.exists());self.assertEqual(self.s.list()["items"],[])
    def test_confirmation(self):
        with self.assertRaises(ValueError):self.s.mutate({"op":"contain",**self.inspection(),"reason":"test"})
        r=self.contain()
        with self.assertRaises(ValueError):self.s.mutate({"op":"restore","id":r["id"],"reason":"test"})
    def test_path_restrictions(self):
        for n in ("../sample.txt","C:\\Windows\\x","a:b","NUL.txt","CON .txt","a.","/etc/passwd"):
            with self.assertRaises(ValueError):safe_name(n)
        other=self.s.inbox/"hardlink.txt";os.link(self.p,other)
        with self.assertRaises(ValueError):self.inspection()
    def test_symlink(self):
        try:(self.s.inbox/"symlink.txt").symlink_to(self.p)
        except OSError:self.skipTest("Symlink not available")
        with self.assertRaises(ValueError):self.s.mutate({"op":"inspect","name":"symlink.txt"})
    def test_digest_tamper(self):
        r=self.contain();(self.s.vault/r["id"]/"evidence.bin").write_bytes(b"changed")
        with self.assertRaises(Conflict):self.restore(r)
        self.assertEqual(self.s.list()["items"][0]["state"],"review")
    def test_restore_collision(self):
        r=self.contain();dst=self.s.restored/(r["id"]+".recovered.bin");dst.write_bytes(b"preserve")
        with self.assertRaises(Conflict):self.restore(r)
        self.assertEqual(dst.read_bytes(),b"preserve")
    def test_http(self):
        with Server(0) as s:
            s.quarantine_store=self.s;t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{s.server_port}";headers={"Authorization":"Bearer "+s.token,"Content-Type":"application/json"}
            def post(payload,extra={}):
                with urlopen(Request(base+"/api/quarantine",data=json.dumps(payload).encode(),headers={**headers,**extra})) as r:return json.load(r)
            try:
                for p in ("/quarantine","/quarantine.css","/quarantine.js"):
                    with urlopen(base+p) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/quarantine")
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:post({"op":"inspect","name":self.p.name},{"Origin":"https://example.invalid"})
                self.assertEqual(e.exception.code,403)
                p=post({"op":"inspect","name":self.p.name});r=post({"op":"contain",**p,"confirm":"CONTAIN","reason":"test"})
                self.assertEqual(r["state"],"contained")
                with urlopen(Request(base+"/api/quarantine",headers=headers)) as res:self.assertEqual(json.load(res)["items"][0]["id"],r["id"])
            finally:s.shutdown();t.join()
