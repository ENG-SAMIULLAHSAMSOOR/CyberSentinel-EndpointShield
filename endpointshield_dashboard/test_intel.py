import json, tempfile, threading, unittest
from pathlib import Path
from datetime import datetime, timezone
from contextlib import ExitStack
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from intel import validate,load_feed,correlate,canonical,MAX_MATCHES,MAX_BYTES,lab_feed
from dashboard_server import Server
from launch_intel import verify

NOW=datetime(2026,12,8,tzinfo=timezone.utc)
def i(kind,value,source="Inspection fixture",expiry=None):
    return {"type":kind,"value":value,"source":source,"label":"Benign unit-test datum","confidence":40,"expires_at":expiry}
def feed(*rows):
    return {"status":"loaded","reason":"Test only","digest":"a"*64,"rows":validate({"version":1,"indicators":list(rows)})}
def net(*rows):
    return {"available":True,"truncated":False,"sockets":list(rows),"captured_at":NOW.isoformat()}
def peer(ip,port=443,pid=5):
    return {"pid":pid,"process":"test.exe","local":{"ip":"127.0.0.1","port":1234},"remote":{"ip":ip,"port":port},"state":"ESTABLISHED"}
class IntelTests(unittest.TestCase):
    def test_normalization_validation(self):
        self.assertEqual(canonical("ip","2001:0db8::1"),"2001:db8::1")
        self.assertEqual(canonical("domain","EXAMPLE.INVALID."),"example.invalid")
        for kind,value in [("domain","https://example.invalid"),("domain","*.example.invalid"),("domain","example.invalid.."),("domain","127.0.0.1"),("ip","fe80::1%5"),("sha256","abcd")]:
            with self.assertRaises(ValueError):canonical(kind,value)
        with self.assertRaises(ValueError):feed(i("ip","192.0.2.1"),i("ip","192.0.2.1"))
        with self.assertRaises(ValueError):feed({**i("ip","192.0.2.1"),"confidence":True})
        with self.assertRaises(ValueError):feed(i("ip","192.0.2.1",expiry="2026-12-08"))
    def test_feed_local_and_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"feed.json"
            self.assertEqual(load_feed(path)["status"],"not_configured")
            path.write_text(json.dumps({"version":1,"indicators":[i("ip","192.0.2.1")]}))
            data=load_feed(path);self.assertEqual(data["status"],"loaded");self.assertEqual(len(data["digest"]),64)
            path.write_text("{" );self.assertEqual(load_feed(path)["status"],"invalid")
            path.write_bytes(b" "* (MAX_BYTES+1));self.assertEqual(load_feed(path)["status"],"invalid")
    def test_exact_active_remote_only(self):
        f=feed(i("ip","192.0.2.1"),i("ip","127.0.0.1"),i("ip","192.0.2.9",expiry="2026-12-07T00:00:00Z"),i("domain","example.invalid"))
        x=correlate(f,net(peer("192.0.2.1"),peer("192.0.2.9"),peer("192.0.2.11")),None,now=NOW)
        self.assertEqual([r["value"] for r in x["matches"]],["192.0.2.1"])
        self.assertEqual(sum(r["status"]=="expired" for r in x["indicators"]),1)
        self.assertIn("no DNS",x["coverage"]["domain_observability"])
    def test_hash_full_only(self):
        h="a"*64
        files={"available":True,"rows":[{"name":"sample.exe","status":"hashed","sha256":h},{"name":"partial.exe","status":"changed","sha256":h}]}
        x=correlate(feed(i("sha256",h)),None,files,now=NOW)
        self.assertEqual(len(x["matches"]),1);self.assertEqual(x["matches"][0]["subject"],"sample.exe")
        self.assertEqual(x["coverage"]["hash_sampled"],1);self.assertTrue(x["coverage"]["hash_partial"])
    def test_timeline_reference_and_duplicate(self):
        r=peer("192.0.2.1")
        x=correlate(feed(i("ip","192.0.2.1")),net(r,r),None,[{"id":"TL-1","source":"Network","kind":"newly_observed","evidence":r,"subject":"test"},{"id":"TL-2","source":"Network","kind":"no_longer_sampled","evidence":r}],now=NOW)
        self.assertEqual(len(x["matches"]),2);self.assertIn("TL-1",[m["reference"] for m in x["matches"]])
    def test_limit_and_provenance(self):
        f=feed(*(i("ip","192.0.2.1",source=f"Source {j}") for j in range(20)))
        x=correlate(f,net(*(peer("192.0.2.1",port=j) for j in range(50))),None,now=NOW)
        self.assertEqual(x["total_matches"],1000);self.assertEqual(len(x["matches"]),MAX_MATCHES);self.assertEqual(x["omitted"],1000-MAX_MATCHES)
    def test_api_and_live_fixture(self):
        with ExitStack() as stack:
            server=stack.enter_context(Server(0))
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{server.server_port}"
            try:
                for path in ("/intel","/intel.css","/intel.js"):
                    with urlopen(base+path) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/intel")
                self.assertEqual(e.exception.code,401)
                tested=verify(server,stack)
                with urlopen(Request(base+"/api/intel",headers={"Authorization":"Bearer "+server.token})) as r:data=json.load(r)
                self.assertEqual(data["source"],"endpoint_intelligence_correlation");self.assertEqual(data["feed"]["status"],"lab")
                if tested:self.assertTrue(data["matches"]);self.assertTrue(all(m["lab"] for m in data["matches"]))
                else:self.skipTest("Local peer visibility unavailable")
                with self.assertRaises(HTTPError) as e:urlopen(Request(base+"/api/intel",method="POST"))
                self.assertEqual(e.exception.code,405)
            finally:server.shutdown();t.join()
