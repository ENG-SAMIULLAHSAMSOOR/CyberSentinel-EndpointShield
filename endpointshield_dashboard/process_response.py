"""Controlled response actions on EndpointShield-owned harmless child processes only."""
from pathlib import Path
from datetime import datetime, timezone
import os, sys, subprocess, sqlite3, uuid, json
import psutil
from process_explorer import iso

DEFAULT_DB=Path.home()/".endpointshield"/"process-response-v1.sqlite3"
MAX_CHILDREN=3
MAX_EVENTS=500
class Conflict(Exception):pass

def now():return datetime.now(timezone.utc).isoformat()
def text(v,limit,required=True):
    if not isinstance(v,str) or len(v)>limit or (required and not v.strip()) or any(ord(c)<32 and c not in "\n\t\r" for c in v):raise ValueError("Invalid response record text")
    return v.strip()

class ProcessResponse:
    def __init__(self,path=DEFAULT_DB,lab=False):
        self.path=Path(path);self.lab=lab;self.children={};self.session=uuid.uuid4().hex
    def connect(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        c=sqlite3.connect(self.path,timeout=5)
        try:
            c.execute("CREATE TABLE IF NOT EXISTS events (n INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL)")
            c.commit()
            if os.name!="nt":os.chmod(self.path,0o600)
            return c
        except BaseException:c.close();raise
    def events(self):
        c=self.connect()
        try:return [json.loads(r[0]) for r in c.execute("SELECT data FROM events ORDER BY n DESC LIMIT ?",(MAX_EVENTS,))]
        finally:c.close()
    def record(self,child,operation,outcome,reason,case_ref=""):
        row={"event_id":uuid.uuid4().hex,"session":self.session,"time":now(),"target_id":child["id"],"pid":child["pid"],"created":child["created"],"operation":operation,"outcome":outcome,"reason":reason,"case_ref":case_ref,"lab":self.lab}
        c=self.connect()
        try:
            c.execute("INSERT INTO events(data) VALUES(?)",(json.dumps(row,ensure_ascii=False),))
            c.execute("DELETE FROM events WHERE n <= (SELECT MAX(n)-? FROM events)",(MAX_EVENTS,))
            c.commit()
        finally:c.close()
        return row
    def observe(self,child):
        p=child["handle"];code=p.poll()
        if code is not None:return "exited",code
        try:
            fresh=psutil.Process(p.pid)
            if fresh.create_time()!=child["created_raw"] or not fresh.is_running():return "identity_unverified",None
        except (psutil.Error,OSError):return "identity_unverified",None
        return "running",None
    def public(self,child):
        state,code=self.observe(child)
        return {k:child[k] for k in ("id","pid","created","name","started_at")}|{"state":state,"exit_code":code,"eligible":state=="running"}
    def list(self):
        return {"source":"endpoint_owned_process_response","lab":self.lab,"session":self.session,"max_children":MAX_CHILDREN,"children":[self.public(c) for c in self.children.values()],"events":self.events(),"scope":"Only harmless children launched by this server; no arbitrary PID actions"}
    def launch(self,request):
        if request.get("confirm")!="START":raise ValueError("Explicit test-process consent required")
        if sum(c["handle"].poll() is None for c in self.children.values())>=MAX_CHILDREN:raise Conflict("Managed child limit reached")
        # Never accept an executable, argument string, command, shell, or PID from the request.
        p=subprocess.Popen([sys.executable,"-I","-c","import time; time.sleep(600)"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,shell=False)
        try:
            proc=psutil.Process(p.pid);created=proc.create_time()
            child={"id":"PR-"+uuid.uuid4().hex[:16].upper(),"pid":p.pid,"created_raw":created,"created":iso(created),"name":"EndpointShield benign sleep fixture","started_at":now(),"handle":p}
            self.record(child,"launch","started","Fixed harmless 10-minute sleep fixture")
            self.children[child["id"]]=child
            # Keep current session inventory bounded; historical events remain in SQLite.
            for k in list(self.children):
                if len(self.children)<=50:break
                if self.children[k]["handle"].poll() is not None:del self.children[k]
            return self.public(child)
        except BaseException as exc:
            if p.poll() is None:p.terminate()
            try:p.wait(timeout=3)
            except subprocess.TimeoutExpired:pass
            if isinstance(exc,psutil.Error):raise Conflict("Managed process identity unavailable") from exc
            raise
    def mutate(self,q):
        if not isinstance(q,dict):raise ValueError("Expected JSON object")
        if q.get("op")=="launch":return self.launch(q)
        if q.get("op")!="terminate":raise ValueError("Unknown response operation")
        key=q.get("id")
        if not isinstance(key,str) or key not in self.children:raise Conflict("Target is not a child managed by this server session")
        child=self.children[key];p=child["handle"]
        if type(q.get("pid")) is not int or q["pid"]!=child["pid"] or q.get("created")!=child["created"]:raise Conflict("Process identity changed or not confirmed")
        if q.get("confirm")!="TERMINATE":raise ValueError("Explicit termination confirmation required")
        reason=text(q.get("reason"),1000);case_ref=text(q.get("case_ref",""),100,False)
        if self.observe(child)[0]!="running":raise Conflict("Target is not a verified running managed process")
        self.record(child,"terminate","requested",reason,case_ref)
        # Use the retained child handle. No psutil.kill on caller-selected PID; never walk a process tree.
        try:
            if self.observe(child)[0]!="running":raise Conflict("Target exited or its identity could not be reverified")
            p.terminate()
            try:
                code=p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.record(child,"terminate","unverified","No exit observed within wait limit; no escalation",case_ref)
                return self.public(child)|{"outcome":"unverified"}
        except (OSError,Conflict):
            self.record(child,"terminate","unverified","Termination could not be verified",case_ref)
            raise Conflict("Termination could not be verified")
        self.record(child,"terminate","exit_observed",f"Managed child exit observed; code {code}",case_ref)
        return self.public(child)|{"outcome":"exit_observed"}
    def close(self):
        for child in list(self.children.values()):
            p=child["handle"]
            try:
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=3)
                    except subprocess.TimeoutExpired:continue
                    try:self.record(child,"cleanup","exit_observed","Server closed; managed fixture stopped")
                    except (OSError,sqlite3.Error):pass
            except OSError:pass
