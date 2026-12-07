import json, threading, unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from attack import CATALOG, map_snapshot, technique, LIMIT
from dashboard_server import Server

def row(pid,name,parent=None):
    return {"pid":pid,"name":name,"ppid":parent,"created":"2026-12-07T01:00:00Z","parent_state":"Sampled association" if parent else "Unresolved","exe":None}
def process(rows):
    return {"processes":rows,"skipped":0,"truncated":False}

class AttackTests(unittest.TestCase):
    def test_curated_catalog(self):
        self.assertEqual(len(CATALOG["tactics"]),15)
        self.assertEqual(len(CATALOG["techniques"]),10)
        self.assertIn("TA0112",{t["id"] for t in CATALOG["tactics"]})
        self.assertEqual(json.loads(Path("attack-catalog.js").read_text().split(" = ",1)[1].strip().rstrip(";")),CATALOG)
        self.assertEqual(technique("python3.12"),"T1059.006")
        self.assertEqual(technique("WSCRIPT.EXE"),"T1059")
        self.assertIsNone(technique("powershell-copy.exe"))
    def test_ordinary_tools_context_only(self):
        x=map_snapshot(process([row(1,"python.exe"),row(2,"whoami.exe"),row(3,"chrome.exe")]))
        self.assertEqual({r["technique"] for r in x["records"]},{"T1059.006","T1033"})
        self.assertTrue(all(r["level"]=="context" for r in x["records"]))
    def test_office_rule_requires_parent_association(self):
        p=process([row(1,"excel.exe"),row(2,"powershell.exe",1),row(3,"cmd.exe")])
        x=map_snapshot(p)
        self.assertEqual([r["subject"] for r in x["records"] if r["level"]=="review"],["powershell.exe"])
        p["processes"][1]["parent_state"]="Identity mismatch"
        self.assertFalse(any(r["level"]=="review" for r in map_snapshot(p)["records"]))
    def test_timeline_and_unmapped(self):
        events=[{"id":"TL-1","source":"Process","kind":"newly_observed","time":"2026-12-07T01:00:00Z","subject":"cmd.exe","evidence":{"name":"cmd.exe","pid":2}},
                {"id":"TL-2","source":"Network","kind":"newly_observed","evidence":{}},
                {"id":"TL-3","source":"Process","kind":"no_longer_sampled","evidence":{"name":"cmd.exe"}},
                {"id":"TL-4","source":"Detection","kind":"initial_observation","subject":"powershell.exe","evidence":{"rule_id":"ES-B01","subject":{"name":"powershell.exe","pid":5}}}]
        x=map_snapshot(None,events)
        self.assertFalse(x["coverage"]["process_available"])
        self.assertEqual({r["reference"] for r in x["records"]},{"TL-1","TL-4"})
        self.assertEqual(x["records"][0]["level"],"review")
    def test_limits(self):
        x=map_snapshot(process([row(i,"python.exe") for i in range(LIMIT+20)]))
        self.assertEqual(len(x["records"]),LIMIT);self.assertEqual(x["omitted"],20)
    def test_live_api_and_assets(self):
        with Server(0) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{server.server_port}"
            try:
                for path in ("/attack","/attack.css","/attack.js","/attack-catalog.js"):
                    with urlopen(base+path) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as e:urlopen(base+"/api/attack")
                self.assertEqual(e.exception.code,401)
                with urlopen(Request(base+"/api/attack",headers={"Authorization":"Bearer "+server.token})) as r:
                    data=json.load(r);self.assertEqual(data["source"],"endpoint_attack_mapping")
                    self.assertTrue(data["coverage"]["process_available"])
                with self.assertRaises(HTTPError) as e:urlopen(Request(base+"/api/attack",method="POST"))
                self.assertEqual(e.exception.code,405)
            finally:server.shutdown();t.join()
