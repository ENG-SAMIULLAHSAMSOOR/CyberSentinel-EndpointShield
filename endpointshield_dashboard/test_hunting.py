import json
import socket
import threading
import unittest
import urllib.request
import urllib.error
from hunting import correlate, HuntingMonitor
from dashboard_server import Server

class HuntTests(unittest.TestCase):
    def test_rules(self):
        p=[dict(pid=1,name="excel.exe",created="1",ppid=0,parent_state="Not sampled"),
           dict(pid=2,name="powershell.exe",created="2",ppid=1,parent_state="Sampled association")]
        s=[dict(pid=2,process="powershell.exe",local={"scope":"Unspecified"},remote=None,protocol="TCP",state="LISTEN"),
           dict(pid=2,process="different.exe",local=None,remote={"scope":"Global"},protocol="TCP",state="ESTABLISHED")]
        rows=correlate(p,s)
        self.assertEqual(rows[1]["tags"],["shell","office_shell"])
        self.assertEqual(rows[2]["tags"],["wildcard_listener","shell_socket"])
        self.assertEqual(rows[3]["tags"],["global_peer"])
        self.assertEqual(rows[3]["association"],"Unverified owner")
        p[1]["parent_state"]="Identity mismatch"
        self.assertEqual(correlate(p,s)[1]["tags"],["shell"])

    def test_live_fixture(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0)); listener.listen()
            result=HuntingMonitor().collect()
            self.assertEqual(result["mode"],"read_only")
            if not result["socket_available"] or result["socket_truncated"]:
                self.skipTest("Socket sample unavailable or truncated")
            self.assertTrue(any(r["kind"]=="socket" and r.get("local",{}).get("port")==listener.getsockname()[1] and "loopback_listener" in r["tags"] for r in result["rows"] if r.get("local")))

    def test_http(self):
        with Server(0) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
            base=f"http://127.0.0.1:{server.server_port}"
            try:
                for path in ("/hunting","/hunting.css","/hunting.js"):
                    with urllib.request.urlopen(base+path) as resp:self.assertEqual(resp.status,200)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(base+"/api/hunting")
                self.assertEqual(ctx.exception.code,401)
                req=urllib.request.Request(base+"/api/hunting",headers={"Authorization":"Bearer "+server.token})
                with urllib.request.urlopen(req) as resp:self.assertEqual(json.load(resp)["source"],"local_hunt_snapshot")
            finally:
                server.shutdown(); thread.join()
