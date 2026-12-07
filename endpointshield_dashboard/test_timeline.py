import json
import socket
import threading
import unittest
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from timeline import TimelineMonitor,MAX_EVENTS,MAX_CAPTURES,PER_SOURCE
from dashboard_server import Server

def proc(rows=(),skipped=0,truncated=False):
    return {"processes":list(rows),"skipped":skipped,"truncated":truncated}
def row(pid,created="2026-12-07T00:00:00Z",name="python.exe"):
    return {"pid":pid,"ppid":1,"created":created,"name":name,"parent_state":"Sampled association","exe":None}
def net(rows=(),available=True,truncated=False):
    return {"available":available,"truncated":truncated,"sockets":list(rows)}
def sock(pid=2):
    return {"pid":pid,"process":"python.exe","family":"IPv4","protocol":"TCP","state":"LISTEN","local":{"ip":"127.0.0.1","port":9999,"scope":"Loopback"},"remote":None}
def integrity(changes=(),baseline="a"):
    return {"state":"compared","complete":True,"changes":list(changes),"baseline_sha256":baseline,"current_files":1}
def new(m,p,n,i=None,a=()):
    return m.update(p,n,i,list(a),"2026-12-07T00:00:00Z","TEST")
def current(x,source):
    return [e for e in x["events"] if e["capture_id"]==x["capture_id"] and e["source"]==source]
class TimelineTests(unittest.TestCase):
    def test_baseline_deltas_and_identity(self):
        m=TimelineMonitor();x=new(m,proc([row(1)]),net())
        self.assertEqual([e["kind"] for e in current(x,"Process")],["baseline"])
        x=new(m,proc([row(1),row(2)]),net([sock()]))
        p=current(x,"Process")[0];n=current(x,"Network")[0]
        self.assertEqual(p["kind"],"newly_observed");self.assertEqual(n["kind"],"newly_observed")
        self.assertEqual(p["entity"],n["entity"]);self.assertIn("Candidate",n["confidence"])
        x=new(m,proc([row(1)]),net())
        self.assertEqual(current(x,"Process")[0]["kind"],"no_longer_sampled")
        self.assertEqual(current(x,"Network")[0]["kind"],"no_longer_sampled")
    def test_partial_and_recovery(self):
        m=TimelineMonitor();new(m,proc([row(1)]),net([sock()]))
        x=new(m,proc([row(2)],skipped=1),net(available=False))
        self.assertTrue(x["coverage"]["Process"]["partial"])
        self.assertNotIn("no_longer_sampled",[e["kind"] for e in current(x,"Process")])
        self.assertIn("partial",current(x,"Process")[0]["confidence"])
        self.assertEqual(current(x,"Network")[0]["kind"],"coverage_gap")
        x=new(m,proc([row(1)]),net([sock()]))
        self.assertNotIn("no_longer_sampled",[e["kind"] for e in current(x,"Process")])
        self.assertEqual([e["kind"] for e in current(x,"Network")],["baseline"])
    def test_truncated_network_retains_positive_evidence_without_absence(self):
        m=TimelineMonitor();new(m,proc([row(2)]),net())
        x=new(m,proc([row(2)]),net([sock()],truncated=True))
        self.assertTrue(x["coverage"]["Network"]["usable"])
        self.assertTrue(x["coverage"]["Network"]["partial"])
        self.assertTrue(x["coverage"]["Detection"]["partial"])
        record=current(x,"Network")[0]
        self.assertEqual(record["kind"],"newly_observed")
        self.assertIn("partial comparison",record["confidence"])
        x=new(m,proc([row(2)]),net([],truncated=True))
        self.assertFalse(current(x,"Network"))
        x=new(m,proc([row(2)]),net([sock(),sock()],truncated=True))
        x=new(m,proc([row(2)]),net([sock()]))
        self.assertFalse(current(x,"Network"))

    def test_listener_changes_survive_ordinary_socket_churn(self):
        m=TimelineMonitor();new(m,proc(),net())
        rows=[{**sock(), "state":"ESTABLISHED", "local":{"ip":"127.0.0.1","port":10000+j}} for j in range(150)]
        x=new(m,proc(),net(rows+[sock()]))
        self.assertGreater(x["omitted"],0)
        self.assertTrue(any(e["evidence"].get("state")=="LISTEN" for e in current(x,"Network")))

    def test_pid_reuse_and_socket_multiplicity(self):
        m=TimelineMonitor();new(m,proc([row(2)]),net([sock()]))
        x=new(m,proc([row(2)]),net([sock(),sock()]))
        self.assertEqual(current(x,"Network")[0]["kind"],"sample_count_changed")
        self.assertEqual(current(x,"Network")[0]["evidence"]["multiplicity"],2)
        x=new(m,proc([row(2,"2026-12-07T01:00:00Z")]),net([sock()]))
        self.assertEqual({e["kind"] for e in current(x,"Process")},{"newly_observed","no_longer_sampled"})
        self.assertEqual({e["kind"] for e in current(x,"Network")},{"association_changed","sample_count_changed"})
        changed=next(e for e in current(x,"Network") if e["kind"]=="association_changed")
        self.assertNotEqual(changed["entity"],changed["evidence"]["previous_entity"])
    def test_integrity_baseline_change(self):
        m=TimelineMonitor();r={"kind":"modified","path":"lab/config.txt","old_path":None,"before":{"sha256":"a"},"after":{"sha256":"b"}}
        x=new(m,proc(),net(),integrity([r]));self.assertEqual([e["kind"] for e in current(x,"Integrity")],["baseline","initial_observation"])
        x=new(m,proc(),net(),integrity([r]));self.assertFalse(current(x,"Integrity"))
        x=new(m,proc(),net(),integrity([],baseline="b"));self.assertEqual([e["kind"] for e in current(x,"Integrity")],["baseline"])
    def test_rule_correlation(self):
        m=TimelineMonitor();a={"id":"r1","title":"Office-associated shell","rule_id":"ES-B01","subject":{"pid":2,"name":"python.exe","created":row(2)["created"]},"evidence":{},"rationale":"Review","severity":"medium"}
        x=new(m,proc(),net());x=new(m,proc([row(2)]),net(),a=[a])
        self.assertEqual(current(x,"Detection")[0]["entity"],current(x,"Process")[0]["entity"])
        self.assertEqual(current(x,"Detection")[0]["level"],"review")
        x=new(m,proc([row(2)]),net(),a=[a]);self.assertFalse(current(x,"Detection"))
    def test_retention(self):
        m=TimelineMonitor();new(m,proc(),net())
        for i in range(MAX_CAPTURES+3):x=new(m,proc([row(j+i*1000) for j in range(150)]),net())
        self.assertLessEqual(len(x["events"]),MAX_EVENTS);self.assertEqual(len(x["captures"]),MAX_CAPTURES)
        self.assertGreater(x["omitted"],0);self.assertGreater(x["evicted"],0)
        self.assertLessEqual(len(current(x,"Process")),PER_SOURCE)
    def test_real_loopback_and_authenticated_api(self):
        with Server(0) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{server.server_port}"
            try:
                for path in ("/timeline","/timeline.css","/timeline.js"):
                    with urlopen(base+path) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/timeline")
                self.assertEqual(e.exception.code,401)
                def capture():
                    with urlopen(Request(base+"/api/timeline",headers={"Authorization":"Bearer "+server.token}),timeout=20) as r:return json.load(r)
                first=capture();self.assertEqual(first["source"],"endpoint_observation_timeline")
                with socket.socket() as fixture:
                    fixture.bind(("127.0.0.1",0));fixture.listen()
                    port=fixture.getsockname()[1]
                    x=capture()
                    if not first["coverage"]["Network"]["usable"] or not x["coverage"]["Network"]["usable"]:self.skipTest("Network sample unavailable")
                    self.assertTrue(any(e["kind"]=="newly_observed" and (e["evidence"].get("local") or {}).get("port")==port for e in current(x,"Network")))
                x=capture();self.assertTrue(any(e["kind"]=="no_longer_sampled" and (e["evidence"].get("local") or {}).get("port")==port for e in current(x,"Network")))
            finally:
                server.shutdown();t.join()
