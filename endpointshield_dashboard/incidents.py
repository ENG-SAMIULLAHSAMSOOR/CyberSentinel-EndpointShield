"""Local incident records only: no automated endpoint response."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import uuid

DEFAULT_DB=Path.home()/".endpointshield"/"incidents-v1.sqlite3"
SEVERITIES=("critical","high","medium","low","informational")
STATES=("new","triage","investigating","containment_review","resolved","closed")
TRANSITIONS={
 "new":("triage",),"triage":("investigating","resolved"),"investigating":("containment_review","resolved"),
 "containment_review":("investigating","resolved"),"resolved":("closed","investigating"),"closed":("triage",)}
MAX_CASES=500
MAX_ENTRIES=100
MAX_AUDIT=1200
MAX_EVIDENCE_BYTES=32*1024
MAX_CASE_BYTES=1024*1024

def now():return datetime.now(timezone.utc).isoformat()
def encode(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)
def sha(v):return hashlib.sha256(encode(v).encode()).hexdigest()
def checked(v,label,limit,required=True):
    if not isinstance(v,str) or len(v)>limit or (required and not v.strip()) or any(ord(c)<32 and c not in "\n\t" for c in v):raise ValueError("Invalid "+label)
    return v.strip()
def choice(v,options,label):
    if v not in options:raise ValueError("Invalid "+label)
    return v
class Conflict(Exception):pass
class Missing(Exception):pass

def candidate_records(timeline,snapshots):
    out=[]
    def add(source,row,subject,summary,lab=False):
        ident=row.get("id")
        if not isinstance(ident,str) or len(ident)>100:return
        try:
            if len(encode(row).encode())>MAX_EVIDENCE_BYTES:return
        except (ValueError,TypeError):return
        out.append({"source":source,"id":ident,"subject":str(subject or "Observation")[:200],"summary":str(summary or "")[:200],
                    "lab":bool(lab),"record":row,"sha256":sha(row)})
    # Latest per source, retain limited server-owned records; not a comprehensive incident detector.
    for e in list(timeline)[-100:][::-1]:
        add("timeline",e,e.get("subject"),e.get("title"),e.get("lab",False))
    for source,field in (("detection","alerts"),("attack","records"),("intel","matches")):
        data=snapshots.get(source) or {}
        for r in data.get(field,[])[:100]:
            subject=r.get("subject")
            if isinstance(subject,dict):subject=subject.get("name")
            add(source,r,subject,r.get("title") or r.get("technique") or r.get("value"),r.get("lab") or (data.get("feed") or {}).get("status")=="lab")
    return out
def summary(r):
    return {k:v for k,v in r.items() if k not in ("notes","evidence","actions","audit","description")}|{"evidence_count":len(r["evidence"]),"action_count":len(r["actions"])}
def audit_valid(case):
    prev=None
    for idx,event in enumerate(case.get("audit",[]),1):
        if event.get("revision")!=idx or event.get("previous_sha256")!=prev or event.get("sha256")!=sha({k:v for k,v in event.items() if k!="sha256"}):return False
        prev=event["sha256"]
    return len(case.get("audit",[]))==case.get("revision") and all(item.get("sha256")==sha(item.get("record")) for item in case.get("evidence",[]))

def candidate_summary(candidates):
    return [{k:v for k,v in c.items() if k!="record"} for c in candidates]

class IncidentStore:
    def __init__(self,path=DEFAULT_DB):self.path=Path(path)
    def connect(self):
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        con=sqlite3.connect(self.path,timeout=5)
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, payload TEXT NOT NULL, summary TEXT NOT NULL)")
            if os.name!="nt":os.chmod(self.path,0o600)
            con.commit();return con
        except Exception:con.close();raise
    def list(self):
        c=self.connect()
        try:rows=[json.loads(r[0]) for r in c.execute("SELECT summary FROM cases")]
        finally:c.close()
        return sorted(rows,key=lambda r:r["updated_at"],reverse=True)
    def get(self,cid):
        con=self.connect()
        try:
            row=con.execute("SELECT payload FROM cases WHERE id=?",(cid,)).fetchone()
            if not row:raise Missing("Incident not found")
            case=json.loads(row[0]);return {**case,"audit_valid":audit_valid(case)}
        finally:con.close()
    def mutate(self,request,candidates=()):
        if not isinstance(request,dict):raise ValueError("Expected JSON object")
        op=request.get("op")
        con=self.connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            stamp=now()
            if op=="create":
                if con.execute("SELECT COUNT(*) FROM cases").fetchone()[0]>=MAX_CASES:raise ValueError("Case capacity reached")
                case={"id":"INC-"+uuid.uuid4().hex[:12].upper(),"title":checked(request.get("title"),"title",160),
                      "description":checked(request.get("description",""),"description",3000,False),
                      "severity":choice(request.get("severity"),SEVERITIES,"severity"),"owner":checked(request.get("owner",""),"owner",80,False),
                      "state":"new","revision":0,"created_at":stamp,"updated_at":stamp,"notes":[],"evidence":[],"actions":[],"audit":[]}
                detail={"title":case["title"],"severity":case["severity"],"state":"new"}
            else:
                cid=checked(request.get("id"),"case ID",64)
                row=con.execute("SELECT payload FROM cases WHERE id=?",(cid,)).fetchone()
                if not row:raise Missing("Incident not found")
                case=json.loads(row[0])
                if not audit_valid(case):raise Conflict("Audit consistency check failed; preserve and inspect database")
                if type(request.get("revision")) is not int or request["revision"]!=case["revision"]:raise Conflict("Case changed; reload before retrying")
                if len(case["audit"])>=MAX_AUDIT:raise ValueError("Audit capacity reached; export this case")
                if op=="update":
                    detail={}
                    for k,limit in (("title",160),("description",3000),("owner",80)):
                        if k in request:
                            v=checked(request[k],k,limit,k=="title")
                            if v!=case[k]:detail[k]={"from":case[k],"to":v};case[k]=v
                    if "severity" in request:
                        v=choice(request["severity"],SEVERITIES,"severity")
                        if v!=case["severity"]:detail["severity"]={"from":case["severity"],"to":v};case["severity"]=v
                    if "state" in request:
                        v=choice(request["state"],STATES,"state")
                        if v!=case["state"]:
                            if v not in TRANSITIONS[case["state"]]:raise ValueError("Invalid lifecycle transition")
                            detail["state"]={"from":case["state"],"to":v};case["state"]=v
                    if not detail:raise ValueError("No changes to save")
                elif op=="note":
                    if len(case["notes"])>=MAX_ENTRIES:raise ValueError("Note capacity reached")
                    note={"id":uuid.uuid4().hex,"time":stamp,"text":checked(request.get("text"),"note",3000)}
                    case["notes"].append(note);detail={"note_id":note["id"]}
                elif op=="attach":
                    if len(case["evidence"])>=MAX_ENTRIES:raise ValueError("Evidence capacity reached")
                    src=checked(request.get("source"),"source",30);ref=checked(request.get("reference"),"reference",100)
                    digest=checked(request.get("sha256"),"evidence digest",64)
                    item=next((c for c in candidates if c["source"]==src and c["id"]==ref and c["sha256"]==digest),None)
                    if not item:raise Conflict("Evidence not retained or changed; reload candidates")
                    if any(c["source"]==src and c["id"]==ref and c["sha256"]==digest for c in case["evidence"]):raise ValueError("Evidence already attached")
                    case["evidence"].append({**item,"attached_at":stamp});detail={"source":src,"reference":ref,"sha256":digest,"lab":item["lab"]}
                elif op=="action_add":
                    if len(case["actions"])>=MAX_ENTRIES:raise ValueError("Action capacity reached")
                    act={"id":uuid.uuid4().hex,"title":checked(request.get("title"),"action title",160),
                         "owner":checked(request.get("owner",""),"action owner",80,False),"state":"planned","created_at":stamp,"updated_at":stamp,
                         "note":"Tracking only; no action executed by EndpointShield"}
                    case["actions"].append(act);detail={"action_id":act["id"],"title":act["title"]}
                elif op=="action_state":
                    act=next((a for a in case["actions"] if a["id"]==request.get("action_id")),None)
                    if not act:raise Missing("Action not found")
                    v=choice(request.get("state"),("completed","cancelled"),"action state")
                    if act["state"]!="planned":raise ValueError("Only planned actions can be updated")
                    note=checked(request.get("note"),"action outcome",1000)
                    act.update(state=v,note=note,updated_at=stamp);detail={"action_id":act["id"],"state":v,"note":note}
                else:raise ValueError("Unknown case operation")
            case["revision"]+=1;case["updated_at"]=stamp
            last=case["audit"][-1]["sha256"] if case["audit"] else None
            event={"revision":case["revision"],"time":stamp,"operation":op,"detail":detail,"previous_sha256":last}
            case["audit"].append({**event,"sha256":sha(event)})
            encoded=encode(case)
            if len(encoded.encode())>MAX_CASE_BYTES:raise ValueError("Case storage limit reached; export this case")
            con.execute("INSERT OR REPLACE INTO cases(id,payload,summary) VALUES(?,?,?)",(case["id"],encoded,encode(summary(case))))
            con.commit();return {**case,"audit_valid":True}
        except Exception:con.rollback();raise
        finally:con.close()
