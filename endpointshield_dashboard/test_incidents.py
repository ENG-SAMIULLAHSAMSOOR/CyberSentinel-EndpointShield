from contextlib import closing
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from incidents import IncidentStore, candidate_records, Conflict, Missing
from dashboard_server import Server

class CaseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"case.db";self.store=IncidentStore(self.path)
    def create(self):return self.store.mutate({"op":"create","title":"Investigation","severity":"high"})
    def change(self,c,op,**fields):return self.store.mutate({"op":op,"id":c["id"],"revision":c["revision"],**fields})
    def test_persistence(self):
        c=self.create();self.assertEqual(IncidentStore(self.path).get(c["id"]),c)
        self.assertEqual(self.store.list()[0]["evidence_count"],0)
        with self.assertRaises(Missing):self.store.get("absent")
    def test_states_conflict(self):
        c=self.create()
        with self.assertRaises(ValueError):self.change(c,"update",state="closed")
        d=self.change(c,"update",state="triage")
        with self.assertRaises(Conflict):self.change(c,"note",text="Stale")
        d=self.change(d,"update",state="investigating")
        d=self.change(d,"update",state="containment_review")
        d=self.change(d,"update",state="resolved")
        d=self.change(d,"update",state="closed")
        d=self.change(d,"update",state="triage")
        self.assertTrue(d["audit_valid"])
    def test_evidence(self):
        c=self.create();records=candidate_records([{"id":"TL-1","title":"Test","subject":"fixture","evidence":{"port":1234},"lab":True}],{})
        r=records[0]
        req={"op":"attach","id":c["id"],"revision":c["revision"],"source":"timeline","reference":"TL-1","sha256":"x"*64}
        with self.assertRaises(Conflict):self.store.mutate(req,records)
        req["sha256"]=r["sha256"];d=self.store.mutate(req,records)
        self.assertTrue(d["evidence"][0]["lab"]);self.assertTrue(d["audit_valid"])
        req["revision"]=d["revision"]
        with self.assertRaises(ValueError):self.store.mutate(req,records)
    def test_actions_notes(self):
        c=self.change(self.create(),"note",text="Analyst observation")
        c=self.change(c,"action_add",title="Review evidence",owner="analyst")
        with self.assertRaises(ValueError):self.change(c,"action_state",action_id=c["actions"][0]["id"],state="completed",note="")
        c=self.change(c,"action_state",action_id=c["actions"][0]["id"],state="completed",note="Reviewed manually")
        self.assertEqual(c["actions"][0]["state"],"completed")
        self.assertTrue(self.store.get(c["id"])["audit_valid"])
    def test_audit_corruption(self):
        c=self.create();data={k:v for k,v in c.items() if k!="audit_valid"};data["audit"][0]["detail"]["title"]="Changed"
        with closing(sqlite3.connect(self.path)) as db, db:db.execute("UPDATE cases SET payload=? WHERE id=?",(json.dumps(data),c["id"]))
        self.assertFalse(self.store.get(c["id"])["audit_valid"])
        with self.assertRaises(Conflict):self.change(c,"note",text="blocked")
    def test_http(self):
        with Server(0) as s:
            s.incident_store=self.store
            t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
            base=f"http://127.0.0.1:{s.server_port}"
            headers={"Authorization":"Bearer "+s.token}
            def get(path):
                with urlopen(Request(base+path,headers=headers)) as r:return json.load(r)
            def post(data,extra=None,path="/api/incidents"):
                with urlopen(Request(base+path,data=json.dumps(data).encode(),headers={**headers,"Content-Type":"application/json",**(extra or {})})) as r:return json.load(r)
            try:
                for p in ("/incidents","/incidents.js","/incidents.css"):
                    with urlopen(base+p) as r:self.assertEqual(r.status,200)
                with self.assertRaises(HTTPError) as err:urlopen(base+"/api/incidents")
                self.assertEqual(err.exception.code,401)
                req={"op":"create","title":"HTTP case","severity":"medium"}
                with self.assertRaises(HTTPError) as err:post(req,{"Origin":"https://invalid.example"})
                self.assertEqual(err.exception.code,403)
                with self.assertRaises(HTTPError) as err:post(req,path="/api/timeline")
                self.assertEqual(err.exception.code,405)
                c=post(req);self.assertEqual(get("/api/incidents")["cases"][0]["id"],c["id"])
                self.assertEqual(get("/api/incidents/"+c["id"]),c)
                s.timeline_monitor.events.append({"id":"TL-test","title":"Fixture","subject":"test","lab":True})
                e=get("/api/incidents")["candidates"][0];self.assertNotIn("record",e)
                a=post({"op":"attach","id":c["id"],"revision":c["revision"],"source":e["source"],"reference":e["id"],"sha256":e["sha256"]})
                self.assertTrue(a["evidence"][0]["lab"])
            finally:s.shutdown();t.join()
