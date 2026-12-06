import json
import unittest
from detection import evaluate,temporary_path,DetectionMonitor
import test_dashboard

def proc(pid,name,**kwargs):
    return {"pid":pid,"name":name,"created":"2026-12-06T10:00:00Z",**kwargs}

def net(pid=10, name="browser.exe", scope="Global", ip="8.8.8.8"):
    return {"pid":pid,"process":name,"protocol":"TCP","state":"ESTABLISHED","remote":{"ip":ip,"scope":scope}}

def ids(rows):
    return [r["rule_id"] for r in rows]

class RulesTest(unittest.TestCase):
    def test_office_child_and_identity(self):
        p={"processes":[proc(1,"WINWORD.EXE"),proc(2,"powershell.exe",ppid=1,parent_state="Sampled association")]}
        self.assertEqual(ids(evaluate(p,None)),["ES-B01"])
        p["processes"][1]["parent_state"]="Identity mismatch"
        self.assertEqual(evaluate(p,None),[])
    def test_temp_boundary(self):
        roots=[r"C:\Users\Demo\Temp"]
        self.assertTrue(temporary_path(r"c:\users\DEMO\temp\foo.exe",roots))
        self.assertFalse(temporary_path(r"C:\Users\Demo\TempOther\foo.exe",roots))
        self.assertFalse(temporary_path(None,roots))
        self.assertFalse(temporary_path(r"C:\Users\Demo\Temp\..\foo.exe",roots))
    def test_temp_rule(self):
        p={"processes":[proc(1,"a.exe",exe=r"C:\Temp\a.exe")]}
        self.assertEqual(ids(evaluate(p,None,[r"C:\Temp"])),["ES-B02"])
    def test_cpu_requires_interval(self):
        p={"processes":[proc(1,"a.exe",cpu_percent=None),proc(2,"b.exe",cpu_percent=19.9),proc(3,"c.exe",cpu_percent=20)]}
        self.assertEqual(ids(evaluate(p,None)),["ES-B03"])
    def test_peers_unique_threshold(self):
        rows=[net(ip="8.8.8."+str(i)) for i in range(1,9)]
        self.assertEqual(ids(evaluate(None,{"available":True,"sockets":rows})),["ES-N01"])
        self.assertEqual(evaluate(None,{"available":True,"sockets":rows[:7]+rows[:1]}),[])
        self.assertEqual(evaluate(None,{"available":False,"sockets":rows}),[])
    def test_peer_scope_and_pid(self):
        rows=[net(pid=None,ip="8.8.8."+str(i)) for i in range(1,9)]
        self.assertEqual(evaluate(None,{"available":True,"sockets":rows}),[])
        rows=[net(scope="Documentation",ip="198.51.100."+str(i)) for i in range(1,9)]
        self.assertEqual(evaluate(None,{"available":True,"sockets":rows}),[])
    def test_listener(self):
        r={"protocol":"TCP","state":"LISTEN","pid":1,"process":"a.exe","local":{"scope":"Unspecified","ip":"0.0.0.0","port":80}}
        d=evaluate(None,{"available":True,"sockets":[r,r]})
        self.assertEqual(ids(d),["ES-N02"])
        self.assertEqual(d[0]["evidence"]["listener_count"],1)
        self.assertEqual(d[0]["severity"],"info")
    def test_stable_id_and_identity_change(self):
        p={"processes":[proc(1,"a.exe",cpu_percent=25)]}
        a=evaluate(p,None)[0]["id"]
        p["processes"][0]["cpu_percent"]=26
        self.assertEqual(evaluate(p,None)[0]["id"],a)
        p["processes"][0]["created"]="different"
        self.assertNotEqual(evaluate(p,None)[0]["id"],a)
    def test_collection(self):
        r=DetectionMonitor().collect()
        self.assertEqual(r["source"],"local_snapshot_rules")
        self.assertIn("Process",r["coverage"])
        self.assertIn("Network",r["coverage"])
        self.assertLessEqual(len(r["alerts"]),500)

class DetectionAPI(unittest.TestCase):
    setUpClass=classmethod(test_dashboard.Validation.setUpClass.__func__)
    tearDownClass=classmethod(test_dashboard.Validation.tearDownClass.__func__)
    request=test_dashboard.Validation.request
    def test_assets(self):
        for p in ("/alerts","/behavior","/detection.css","/detection.js"):
            self.assertEqual(self.request(p)[0],200)
    def test_denied(self):
        self.assertEqual(self.request("/api/detection")[0],401)
        self.assertEqual(self.request("/api/detection",{"Authorization":"Bearer invalid"})[0],401)
        self.assertEqual(self.request("/api/detection",method="POST")[0],405)
        self.assertEqual(self.request("/detection.py")[0],404)
    def test_auth(self):
        status,body=self.request("/api/detection",{"Authorization":"Bearer "+self.server.token})
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body)["mode"],"read_only")
