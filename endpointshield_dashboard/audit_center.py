"""Bounded local HTTP outcome ledger; checksums are not signatures."""
import hashlib, json, os, re, sqlite3, threading, uuid
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing
ZERO="0"*64
DEFAULT_DB=Path.home()/".endpointshield"/"audit-http-v1.sqlite3"
OPS={
"incidents": "create update note attach action_add action_state",
"quarantine":"inspect contain verify restore",
"response-process":"launch inspect terminate",
"isolation":"start isolate recover stop probe",
"isolation-advanced":"start preview apply probe stop recover",
"rules":"create edit test enable disable rollback scan",
"reports":"create", "audit":"", "settings":"preview apply rollback",
}
READS=set("snapshot activity inventory agents processes network detection malware malware-lab malware-native ransomware fim hunting timeline attack intel".split())
REF=re.compile(r"(?:INC-[A-F0-9]{12}|ES-REP-[A-F0-9]{12}|PR-[A-F0-9]{16}|ES-R-[A-F0-9]{10}|Q-[A-F0-9]{16})")
def ref(v):return v if isinstance(v,str) and REF.fullmatch(v) else ""
def stamp():return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
def digest(row):return hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
def verify(data,expected_head=None):
    try:
        if data["schema"]!=1:return False
        a,h=data["anchor"],data["head"]; seq,prev=a["seq"],a["sha256"]
        if type(seq) is not int or seq<0 or not re.fullmatch("[a-f0-9]{64}",prev) or (seq==0 and prev!=ZERO):return False
        if not isinstance(data["events"],list) or len(data["events"])>2000:return False
        for item in data["events"]:
            row=dict(item); key=row.pop("sha256");seq+=1
            if type(row["seq"]) is not int or row["seq"]!=seq or row["previous_sha256"]!=prev or digest(row)!=key:return False
            prev=key
        return h=={"seq":seq,"sha256":prev} and (expected_head is None or prev==expected_head)
    except (KeyError,ValueError,TypeError,OverflowError):return False

class AuditStore:
    def __init__(self,path=DEFAULT_DB,temporary=False,limit=2000):
        self.path=Path(path);self.temporary=temporary;self.limit=max(1,min(2000,int(limit)));self.session=uuid.uuid4().hex
        self.failures=0;self.lock=threading.Lock()
    def connect(self):
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        c=sqlite3.connect(self.path,timeout=5)
        try:
            c.execute("BEGIN IMMEDIATE")
            c.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, data TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS metadata(id INTEGER PRIMARY KEY CHECK(id=1), anchor_seq INTEGER, anchor_hash TEXT, head_seq INTEGER, head_hash TEXT)")
            c.execute("INSERT OR IGNORE INTO metadata VALUES(1,0,?,0,?)",(ZERO,ZERO))
            c.commit()
            if os.name!="nt":os.chmod(self.path,0o600)
            return c
        except BaseException:c.close();raise
    def read(self,c):
        a,ah,h,hh=c.execute("SELECT anchor_seq,anchor_hash,head_seq,head_hash FROM metadata WHERE id=1").fetchone()
        raw=c.execute("SELECT seq,data FROM events ORDER BY seq LIMIT 2001").fetchall()
        events=[json.loads(r[1]) for r in raw]
        result={"schema":1,"anchor":{"seq":a,"sha256":ah},"head":{"seq":h,"sha256":hh},"events":events,"temporary":self.temporary,"retention_limit":self.limit}
        result["integrity"]="verified" if verify(result) and all(isinstance(x,dict) and x.get("seq")==r[0] for x,r in zip(events,raw)) else "invalid"
        return result
    def view(self):
        try:
            with closing(self.connect()) as c:
                c.execute("BEGIN");d=self.read(c)
        except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,OverflowError):
            d={"schema":1,"integrity":"unavailable","anchor":None,"head":None,"events":[],"temporary":self.temporary,"retention_limit":self.limit}
        with self.lock:d["write_failures"]=self.failures
        return d
    def record(self,method,path,status,authenticated=False,request=None,result_ref=""):
        parts=path.split("/")
        if len(parts)<3 or parts[:2]!=["","api"]:return None
        module=parts[2]
        if module not in OPS and module not in READS:return None
        target=""
        if len(parts)==4 and module=="incidents" and ref(parts[3]).startswith("INC-"):target=parts[3]
        elif module=="reports" and len(parts) in (4,5) and ref(parts[3]).startswith("ES-REP-") and (len(parts)==4 or parts[4] in ("pdf","bundle")):target=parts[3]
        elif not(len(parts)==3 or parts in (["","api","audit","export"],["","api","settings","export"])):return None
        export=parts in (["","api","audit","export"],["","api","settings","export"]) or (module=="reports" and len(parts)==5)
        if method=="GET" and status<400 and not export:return None
        q=request if authenticated and isinstance(request,dict) else {}
        op=q.get("op")
        operation=("export" if export else "read") if method=="GET" else (op if isinstance(op,str) and op in OPS.get(module,"").split() else "create" if module=="reports" and q else "request")
        row={"time":stamp(),"session":self.session,"method":method if method in ("GET","POST","PUT","PATCH","DELETE","OPTIONS") else "OTHER","module":module,"operation":operation,"status":status,"outcome":"accepted" if status<400 else "error" if status>=500 else "rejected","actor":"authorized local session" if authenticated else "unverified caller","target":ref(result_ref) or ref(q.get("id")) or target,"case_ref":ref(q.get("case_ref") or q.get("case_id")) if ref(q.get("case_ref") or q.get("case_id")).startswith("INC-") else ""}
        if row["target"].startswith("INC-"):row["case_ref"]=row["target"]
        try:
            with closing(self.connect()) as c:
                c.execute("BEGIN IMMEDIATE");d=self.read(c)
                if d["integrity"]!="verified":raise ValueError("Invalid chain")
                row.update(seq=d["head"]["seq"]+1,previous_sha256=d["head"]["sha256"])
                row["sha256"]=digest(row)
                c.execute("INSERT INTO events VALUES(?,?)",(row["seq"],json.dumps(row)))
                trim=max(0,len(d["events"])+1-self.limit)
                if trim:
                    anchor=d["events"][trim-1]
                    c.execute("DELETE FROM events WHERE seq<=?",(anchor["seq"],))
                    c.execute("UPDATE metadata SET anchor_seq=?,anchor_hash=? WHERE id=1",(anchor["seq"],anchor["sha256"]))
                c.execute("UPDATE metadata SET head_seq=?,head_hash=? WHERE id=1",(row["seq"],row["sha256"]));c.commit()
            return True
        except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,OverflowError):
            with self.lock:self.failures+=1
            return False

def history(server):
    events=[];sources=[]
    def collect(module,reader,scope):
        try:
            rows=reader()[:100];local=[]
            for r in rows:
                t=r.get("time",r.get("created_at",r.get("created","")))
                if not isinstance(t,str) or not re.fullmatch(r"[0-9T:.+Z-]{10,40}",t):continue
                op=r.get("operation",r.get("op",r.get("state","record")))
                if not isinstance(op,str) or not re.fullmatch(r"[a-z_]{1,32}",op):op="record"
                target=ref(r.get("id")) or ref(r.get("target_id"))
                case=ref(r.get("case_ref") or r.get("case_id")) or (target if target.startswith("INC-") else "")
                local.append({"time":t,"module":module,"operation":op,"target":target,"case_ref":case,"outcome":"historical","scope":scope,"actor":"not independently identified"})
            events.extend(local)
            sources.append({"module":module,"status":"available","count":len(local),"scope":scope})
        except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):
            sources.append({"module":module,"status":"unavailable","count":0,"scope":scope})
    collect("incidents",lambda:[dict(a,id=r["id"]) for r in server.incident_store.list()[:15] for a in server.incident_store.get(r["id"])["audit"][-20:][::-1]],"Case registry")
    collect("rules",lambda:server.rules_store.view()["audit"],"Rule registry")
    collect("reports",lambda:[dict(r,operation="create") for r in server.report_store.list()],"Report archive")
    collect("quarantine",lambda:[dict(a,id=r["id"]) for r in server.quarantine_store.list()["items"][:20] for a in r["history"][-10:][::-1]],"Managed staging vault")
    collect("response-process",server.process_response.events,"Owned process fixtures")
    collect("isolation",server.isolation_lab.events,"Owned loopback fixtures")
    collect("isolation-advanced",server.advanced_isolation.events,"Owned loopback fixtures")
    return {"events":sorted(events,key=lambda r:r["time"],reverse=True),"sources":sources}
