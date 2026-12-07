import os, tempfile, unittest, json, threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request,urlopen
from process_response import ProcessResponse,Conflict
from dashboard_server import Server

class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.store=ProcessResponse(Path(self.temp.name)/"records.sqlite3",lab=True)
        self.addCleanup(self.store.close)
    def launch(self):return self.store.mutate({"op":"launch","confirm":"START"})
    def request(self,c,**overrides):return {"op":"terminate","id":c["id"],"pid":c["pid"],"created":c["created"],"confirm":"TERMINATE","reason":"Benign test","case_ref":"LAB",**overrides}
    def test_actual_exit(self):
        c=self.launch();self.assertTrue(c["eligible"])
        d=self.store.mutate(self.request(c));self.assertEqual(d["state"],"exited");self.assertEqual(d["outcome"],"exit_observed")
        self.assertIsNotNone(self.store.children[c["id"]]["handle"].poll())
        events=self.store.events();self.assertEqual([e["outcome"] for e in events],["exit_observed","requested","started"])
        with self.assertRaises(Conflict):self.store.mutate(self.request(c))
    def test_identity_mismatch(self):
        c=self.launch()
        with self.assertRaises(Conflict):self.store.mutate(self.request(c,pid=os.getpid()))
        with self.assertRaises(Conflict):self.store.mutate(self.request(c,created="old"))
        self.assertTrue(self.store.list()["children"][0]["eligible"])
    def test_consent(self):
        with self.assertRaises(ValueError):self.store.mutate({"op":"launch"})
        c=self.launch()
        with self.assertRaises(ValueError):self.store.mutate(self.request(c,confirm=""))
        with self.assertRaises(ValueError):self.store.mutate(self.request(c,reason=""))
        self.assertTrue(self.store.list()["children"][0]["eligible"])
    def test_scope(self):
        with self.assertRaises(Conflict):self.store.mutate({"op":"terminate","id":"unmanaged","pid":os.getpid(),"confirm":"TERMINATE","reason":"test"})
        with self.assertRaises(ValueError):self.store.mutate({"op":"kill_tree","pid":os.getpid()})
    def test_capacity(self):
        for _ in range(3):self.launch()
        with self.assertRaises(Conflict):self.launch()
        self.assertEqual(len(self.store.list()["children"]),3)
    def test_restart_history(self):
        c=self.launch();self.store.mutate(self.request(c))
        other=ProcessResponse(self.store.path)
        self.assertEqual(len(other.events()),3);self.assertEqual(other.list()["children"],[])
        with self.assertRaises(Conflict):other.mutate(self.request(c))
    def test_cleanup(self):
        c=self.launch();self.store.close()
        self.assertIsNotNone(self.store.children[c["id"]]["handle"].poll())
        self.assertEqual(self.store.events()[0]["operation"],"cleanup")
    def test_http(self):
        with Server(0) as s:
            s.process_response=self.store
            t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{s.server_port}";headers={"Authorization":"Bearer "+s.token,"Content-Type":"application/json"}
            def post(q,extra={}):
                with urlopen(Request(base+"/api/response-process",data=json.dumps(q).encode(),headers={**headers,**extra})) as r:return json.load(r)
            try:
                for p in ("/response-process","/response-process.js","/response-process.css"):
                    with urlopen(base+p) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/response-process")
                self.assertEqual(e.exception.code,401)
                with self.assertRaises(HTTPError) as e:post({"op":"launch","confirm":"START"},{"Origin":"https://example.invalid"})
                self.assertEqual(e.exception.code,403)
                c=post({"op":"launch","confirm":"START"})
                self.assertEqual(post(self.request(c))["outcome"],"exit_observed")
                with urlopen(Request(base+"/api/response-process",headers=headers)) as r:self.assertEqual(json.load(r)["children"][0]["state"],"exited")
            finally:s.shutdown();t.join()
