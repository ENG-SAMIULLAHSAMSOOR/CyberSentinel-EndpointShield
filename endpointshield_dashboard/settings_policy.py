"""Local, revisioned observation policy. No OS control, automatic response or remote management."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib, json, os, sqlite3, threading, time
from pathlib import Path

DEFAULT_DB=Path.home()/".endpointshield"/"settings-v1.sqlite3"
DEFAULT={"cpu_review_percent":20,"global_peer_review_count":8,"socket_sample_limit":1000,"timeline_event_limit":600}
BOUNDS={"cpu_review_percent":(10,20),"global_peer_review_count":(4,8),"socket_sample_limit":(1000,4096),"timeline_event_limit":(600,1200)}
PROFILES={"standard":DEFAULT,"enhanced":{"cpu_review_percent":15,"global_peer_review_count":6,"socket_sample_limit":2048,"timeline_event_limit":900},"high_visibility":{"cpu_review_percent":10,"global_peer_review_count":4,"socket_sample_limit":4096,"timeline_event_limit":1200}}
MAX_REVISIONS=100
ZERO="0"*64
class PolicyConflict(ValueError):pass
def now():return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
def sha(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
def validate(values):
    if not isinstance(values,dict) or set(values)!=set(DEFAULT):raise ValueError("Supply exactly the four supported observation settings")
    for k,(lo,hi) in BOUNDS.items():
        if type(values[k]) is not int or not lo<=values[k]<=hi:raise ValueError(k+" outside permitted integer bounds")
    return dict(values)
def row(rev,values,previous,operation,restored=None,stamp=None):
    d={"revision":rev,"values":validate(values),"previous_sha256":previous,"operation":operation,"restored_from":restored,"time":stamp or now()}
    return dict(d,sha256=sha(d))
BASE=row(0,DEFAULT,ZERO,"baseline",stamp="built-in")
def verify(rows):
    try:
        if not isinstance(rows,list) or not rows or len(rows)>MAX_REVISIONS+1 or rows[0]!=BASE:return False
        for i,r in enumerate(rows[1:],1):
            if type(r["revision"]) is not int or r["revision"]!=i or r["previous_sha256"]!=rows[i-1]["sha256"]:return False
            if row(i,r["values"],r["previous_sha256"],r["operation"],r["restored_from"],r["time"])!=r:return False
            if r["operation"] not in ("apply","rollback"):return False
            if r["operation"]=="rollback" and (type(r["restored_from"]) is not int or not 0<=r["restored_from"]<i or r["values"]!=rows[r["restored_from"]]["values"]):return False
            if r["operation"]=="apply" and r["restored_from"] is not None:return False
        return True
    except (ValueError,TypeError,KeyError,OverflowError):return False
class PolicyStore:
    def __init__(self,path=DEFAULT_DB,temporary=False):self.path=Path(path);self.temporary=temporary
    def connect(self,write=False):
        if write:self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        c=sqlite3.connect(self.path if write else self.path.resolve().as_uri()+"?mode=ro",timeout=5,uri=not write)
        try:
            if write:
                c.execute("BEGIN IMMEDIATE")
                c.execute("CREATE TABLE IF NOT EXISTS revisions (revision INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
                c.execute("CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER, sha256 TEXT)")
                # Initialise only a new empty database; missing head in an existing ledger is inconsistent.
                n=c.execute("SELECT count(*) FROM revisions").fetchone()[0]
                h=c.execute("SELECT count(*) FROM head").fetchone()[0]
                if n==0 and h==0:
                    c.execute("INSERT INTO revisions VALUES(0,?)",(json.dumps(BASE),))
                    c.execute("INSERT INTO head VALUES(1,0,?)",(BASE["sha256"],))
                if os.name!="nt":os.chmod(self.path,0o600)
            else:c.execute("BEGIN")
            return c
        except BaseException:c.close();raise
    def read(self,c):
        records=c.execute("SELECT revision,payload FROM revisions ORDER BY revision LIMIT ?",(MAX_REVISIONS+2,)).fetchall()
        rows=[json.loads(x[1]) for x in records]
        h=c.execute("SELECT revision,sha256 FROM head WHERE id=1").fetchone()
        if not verify(rows) or any(r["revision"]!=x[0] for r,x in zip(rows,records)) or h!=(rows[-1]["revision"],rows[-1]["sha256"]):raise PolicyConflict("Stored policy integrity mismatch")
        return rows
    def history(self):
        if not self.path.exists():return [dict(BASE,values=dict(DEFAULT))]
        with closing(self.connect()) as c:return self.read(c)
    def view(self):
        try:return {"integrity":"verified","history":self.history(),"temporary":self.temporary}
        except (PolicyConflict,ValueError,TypeError,OSError,sqlite3.Error,KeyError,OverflowError):return {"integrity":"unavailable_or_invalid","history":[],"temporary":self.temporary}
    def proposed(self,q,rows,runtime):
        if not isinstance(q,dict):raise ValueError("Expected object")
        if type(q.get("expected_revision")) is not int or q["expected_revision"]!=rows[-1]["revision"] or q.get("expected_sha256")!=rows[-1]["sha256"] or runtime["sha256"]!=rows[-1]["sha256"]:raise PolicyConflict("Policy revision changed or runtime drift detected; restart/reload before changing")
        op=q.get("op")
        if op=="rollback":
            target=q.get("target_revision")
            if type(target) is not int or not 0<=target<rows[-1]["revision"]:raise ValueError("Invalid historical revision")
            return rows[target]["values"],target
        if op not in ("preview","apply"):raise ValueError("Unsupported policy operation")
        return validate(q.get("values")),None
    def change(self,q,runtime):
        if not isinstance(q,dict):raise ValueError("Expected object")
        op=q.get("op")
        if op=="preview":
            rows=self.history();values,_=self.proposed(q,rows,runtime)
            return {"preview":True,"base_revision":runtime["revision"],"changes":diff(runtime["values"],values),"values":values}
        if q.get("confirm")!="APPLY POLICY":raise ValueError("Explicit APPLY POLICY confirmation required")
        # Validate before creating a database (a corrupt existing DB must never be silently replaced).
        values,target=self.proposed(q,self.history(),runtime)
        if values==runtime["values"]:raise ValueError("No policy changes")
        with closing(self.connect(write=True)) as c:
            rows=self.read(c);values,target=self.proposed(q,rows,runtime)
            if len(rows)>MAX_REVISIONS:raise PolicyConflict("Revision capacity reached; archive for review")
            new=row(len(rows),values,rows[-1]["sha256"],op,target)
            c.execute("INSERT INTO revisions VALUES(?,?)",(new["revision"],json.dumps(new)))
            c.execute("UPDATE head SET revision=?,sha256=? WHERE id=1",(new["revision"],new["sha256"]));c.commit()
            return new
def diff(old,new):
    return [{"field":k,"before":old[k],"after":new[k]} for k in DEFAULT if old[k]!=new[k]]

SOURCES=set("snapshot activity inventory agents processes network detection malware malware-lab malware-native ransomware fim hunting timeline attack intel".split())
class OperationalHealth:
    def __init__(self):self.started=time.monotonic();self.lock=threading.Lock();self.rows={}
    def record(self,source,status,ms):
        if source not in SOURCES:return
        with self.lock:
            r=self.rows.setdefault(source,{"requests":0,"success":0,"errors":0,"last_status":None,"last_ms":None,"last_utc":None})
            r["requests"]+=1;r["success"]+=int(status==200);r["errors"]+=int(status>=400);r.update(last_status=status,last_ms=round(ms,1),last_utc=now())
    def view(self):
        with self.lock:return {"uptime_seconds":round(time.monotonic()-self.started),"sources":[{"source":k,**self.rows.get(k,{"requests":0,"success":0,"errors":0,"last_status":None,"last_ms":None,"last_utc":None})} for k in sorted(SOURCES)]}
