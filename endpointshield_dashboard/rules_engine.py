"""Bounded, declarative local snapshot rule evaluation with revision governance."""
from __future__ import annotations
import json, math, os, sqlite3, time, uuid
from pathlib import Path
from datetime import datetime, timezone

DEFAULT_DB = Path.home()/".endpointshield"/"rules-v1.sqlite3"
FIELDS = {"process":{"name":"text","pid":"number","rss_mib":"number","threads":"number","status":"text"},
          "network":{"process":"text","pid":"number","protocol":"text","state":"text","local_port":"number","remote_port":"number","remote_scope":"text","local_scope":"text"}}
OPS={"text":["eq","contains","starts_with","ends_with"],"number":["eq","gt","gte","lt","lte"]}
SEVERITIES=["info","low","medium","high","critical"]
MAX_RULES=60
MAX_VERSIONS=40
MAX_AUDIT=250
class RuleConflict(Exception):pass

def now():return datetime.now(timezone.utc).isoformat()
def bounded(v,n):
    if not isinstance(v,str) or not v.strip() or len(v)>n or any(ord(c)<32 for c in v):raise ValueError("Invalid text")
    return v.strip()
def typed(v,t):
    if t=="text":return isinstance(v,str) and len(v)<=500
    return type(v) in (float,int) and math.isfinite(v) and abs(v)<=10**12
def normalize(q):
    if not isinstance(q,dict):raise ValueError("Expected rule object")
    name=bounded(q.get("name"),100);description=q.get("description","")
    if description:description=bounded(description,400)
    elif description!="":raise ValueError("Invalid description")
    source=q.get("source");mode=q.get("mode");severity=q.get("severity")
    if source not in FIELDS or mode not in ("all","any") or severity not in SEVERITIES:raise ValueError("Invalid source, mode or severity")
    conditions=q.get("conditions")
    if not isinstance(conditions,list) or not 1<=len(conditions)<=8:raise ValueError("Provide 1–8 conditions")
    out=[]
    for c in conditions:
        if not isinstance(c,dict):raise ValueError("Invalid condition")
        field,op,value=c.get("field"),c.get("op"),c.get("value")
        if field not in FIELDS[source] or op not in OPS[FIELDS[source][field]]:raise ValueError("Invalid field or operator")
        t=FIELDS[source][field]
        if not typed(value,t) or (t=="text" and not value.strip()):raise ValueError("Invalid condition value")
        out.append({"field":field,"op":op,"value":value})
    if len({json.dumps(c,sort_keys=True) for c in out})!=len(out):raise ValueError("Duplicate condition")
    return dict(name=name,description=description,source=source,mode=mode,severity=severity,conditions=out)

def evaluate(rule,row):
    states=[]
    for c in rule["conditions"]:
        a=row.get(c["field"]);b=c["value"];op=c["op"]
        if not typed(a,FIELDS[rule["source"]][c["field"]]):states.append(None);continue
        if isinstance(a,str):a,b=a.casefold(),b.casefold()
        states.append({"eq":lambda:a==b,"contains":lambda:b in a,"starts_with":lambda:a.startswith(b),"ends_with":lambda:a.endswith(b),"gt":lambda:a>b,"gte":lambda:a>=b,"lt":lambda:a<b,"lte":lambda:a<=b}[op]())
    if rule["mode"]=="all":result=False if False in states else None if None in states else True
    else:result=True if True in states else None if None in states else False
    return result,states

def label(v):return "match" if v is True else "no_match" if v is False else "unknown"
def validate_fixtures(rule,fixtures):
    if not isinstance(fixtures,list) or not 2<=len(fixtures)<=30:raise ValueError("Provide 2–30 labeled fixtures")
    rows=[]
    for f in fixtures:
        if not isinstance(f,dict) or type(f.get("expected")) is not bool or not isinstance(f.get("row"),dict):raise ValueError("Each fixture requires a row and boolean expected")
        row=f["row"]
        if any(k not in FIELDS[rule["source"]] or (v is not None and not typed(v,FIELDS[rule["source"]][k])) for k,v in row.items()):raise ValueError("Fixture field or value is invalid")
        r,trace=evaluate(rule,row)
        rows.append({"name":bounded(f.get("name","Fixture"),100),"expected":label(f["expected"]),"observed":label(r),"passed":r is f["expected"],"trace":[label(x) for x in trace]})
    if {f["expected"] for f in fixtures}!={True,False}:raise ValueError("Both positive and negative fixtures are required")
    return {"passed":all(r["passed"] for r in rows),"cases":rows,"count":len(rows),"time":now()}

TEMPLATES=[
 {"name":"PowerShell process review","source":"process","severity":"low","mode":"any","description":"Interpreter presence is a review signal, not malicious behavior.","conditions":[{"field":"name","op":"eq","value":"powershell.exe"},{"field":"name","op":"eq","value":"pwsh.exe"}],
 "fixtures":[{"name":"PowerShell present","row":{"name":"PowerShell.exe"},"expected":True},{"name":"Ordinary editor","row":{"name":"notepad.exe"},"expected":False}]},
 {"name":"High memory process review","source":"process","severity":"info","mode":"all","description":"Resource observation, not an attack verdict.","conditions":[{"field":"rss_mib","op":"gte","value":512},{"field":"threads","op":"gte","value":10}],
 "fixtures":[{"name":"Above both thresholds","row":{"rss_mib":700,"threads":18},"expected":True},{"name":"Below memory threshold","row":{"rss_mib":128,"threads":18},"expected":False}]},
 {"name":"Global established TCP review","source":"network","severity":"low","mode":"all","description":"Established global connection review, not a malicious destination verdict.","conditions":[{"field":"protocol","op":"eq","value":"TCP"},{"field":"state","op":"eq","value":"ESTABLISHED"},{"field":"remote_scope","op":"eq","value":"Global"}],
 "fixtures":[{"name":"Global TCP fixture","row":{"protocol":"TCP","state":"ESTABLISHED","remote_scope":"Global"},"expected":True},{"name":"Loopback TCP fixture","row":{"protocol":"TCP","state":"ESTABLISHED","remote_scope":"Loopback"},"expected":False}]},
 {"name":"Non-loopback listening service","source":"network","severity":"low","mode":"all","description":"Wildcard-bound TCP listener review; reachability from outside is not established.","conditions":[{"field":"protocol","op":"eq","value":"TCP"},{"field":"state","op":"eq","value":"LISTEN"},{"field":"local_scope","op":"eq","value":"Unspecified"}],
 "fixtures":[{"name":"Wildcard TCP fixture","row":{"protocol":"TCP","state":"LISTEN","local_scope":"Unspecified"},"expected":True},{"name":"Local fixture","row":{"protocol":"TCP","state":"LISTEN","local_scope":"Loopback"},"expected":False}]}
]

class RuleStore:
    def __init__(self,path=DEFAULT_DB,temporary=False):
        self.path=Path(path);self.temporary=temporary;self.latest=None
    def connect(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        db=sqlite3.connect(self.path,timeout=5)
        db.row_factory=sqlite3.Row
        db.executescript("""CREATE TABLE IF NOT EXISTS versions(id TEXT, version INTEGER, rule TEXT NOT NULL, status TEXT NOT NULL, test TEXT, created TEXT NOT NULL, PRIMARY KEY(id,version));
        CREATE TABLE IF NOT EXISTS audit(n INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);""")
        if os.name!="nt":os.chmod(self.path,0o600)
        return db
    @staticmethod
    def decode(r):
        return {"id":r["id"],"version":r["version"],"rule":json.loads(r["rule"]),"status":r["status"],"test":json.loads(r["test"]) if r["test"] else None,"created":r["created"]}
    def current(self,db):
        return [self.decode(r) for r in db.execute("SELECT * FROM versions v WHERE version=(SELECT MAX(version) FROM versions WHERE id=v.id) ORDER BY id")]
    def log(self,db,op,**kw):
        db.execute("INSERT INTO audit(data) VALUES(?)",(json.dumps(dict(time=now(),operation=op,**kw)),))
        db.execute("DELETE FROM audit WHERE n <= (SELECT MAX(n)-? FROM audit)",(MAX_AUDIT,))
    def view(self):
        db=self.connect()
        try:
            current=self.current(db)
            history=[self.decode(r) for r in db.execute("SELECT * FROM versions ORDER BY id,version DESC")]
            return dict(source="local_declarative_rules",temporary=self.temporary,rules=current,history=history,
                        audit=[json.loads(r[0]) for r in db.execute("SELECT data FROM audit ORDER BY n DESC")],
                        latest=self.latest,fields=FIELDS,operators=OPS,severities=SEVERITIES,templates=TEMPLATES,limits={"rules":MAX_RULES,"versions":MAX_VERSIONS})
        finally:db.close()
    @staticmethod
    def insert(db,id,version,rule,status="draft",test=None):
        db.execute("INSERT INTO versions VALUES(?,?,?,?,?,?)",(id,version,json.dumps(rule),status,json.dumps(test) if test is not None else None,now()))
    def change(self,q,collector=None):
        if not isinstance(q,dict):raise ValueError("Expected object")
        op=q.get("op")
        db=self.connect()
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                current=self.current(db)
                if op=="create":
                    if len(current)>=MAX_RULES:raise RuleConflict("Rule limit reached")
                    rule=normalize(q.get("rule"));id="ES-R-"+uuid.uuid4().hex[:10].upper()
                    self.insert(db,id,1,rule);self.log(db,op,id=id,version=1)
                elif op=="scan":
                    if collector is None:raise ValueError("Live collector unavailable")
                    enabled=[r for r in current if r["status"]=="enabled"]
                    if not enabled:raise RuleConflict("Enable a tested rule before scanning")
                    result=scan(enabled,collector)
                    self.log(db,op,summary=result["summary"],coverage=result["coverage"])
                    self.latest=result
                else:
                    r=next((r for r in current if r["id"]==q.get("id")),None)
                    if r is None:raise RuleConflict("Rule not found")
                    if type(q.get("version")) is not int or q["version"]!=r["version"]:raise RuleConflict("Rule revision changed; load latest")
                    id=r["id"];v=r["version"]+1
                    if op not in ("edit","test","enable","disable","rollback"):raise ValueError("Unknown rule operation")
                    rule=r["rule"];test=r["test"];status=r["status"]
                    if op=="edit":rule=normalize(q.get("rule"));test=None;status="draft"
                    elif op=="test":
                        test=validate_fixtures(rule,q.get("fixtures"));status="draft" if status=="enabled" and not test["passed"] else status
                    elif op=="enable":
                        if q.get("confirm")!="ENABLE" or not test or not test["passed"]:raise RuleConflict("Passing fixtures and explicit approval required")
                        if status=="enabled":raise RuleConflict("Already enabled")
                        status="enabled"
                    elif op=="disable":
                        if q.get("confirm")!="DISABLE" or status!="enabled":raise RuleConflict("Explicit approval for an enabled rule required")
                        status="disabled"
                    elif op=="rollback":
                        if type(q.get("target")) is not int or q["target"]>=r["version"]:raise ValueError("Select earlier revision")
                        old=db.execute("SELECT rule FROM versions WHERE id=? AND version=?",(id,q["target"])).fetchone()
                        if old is None:raise RuleConflict("Revision not found")
                        rule=json.loads(old["rule"]);test=None;status="draft"
                    self.insert(db,id,v,rule,status,test)
                    db.execute("DELETE FROM versions WHERE id=? AND version<=?",(id,v-MAX_VERSIONS))
                    self.log(db,op,id=id,version=v,status=status,passed=test["passed"] if test else None)
        finally:db.close()
        return self.view()

def scan(enabled,collector):
    started=time.monotonic();coverage={};rows={};summary=[];matches=[]
    for source in {r["rule"]["source"] for r in enabled}:
        records,meta=collector(source)
        rows[source]=records[:1000];coverage[source]=dict(meta,sampled=len(rows[source]))
    for r in enabled:
        rule=r["rule"];counts={"match":0,"no_match":0,"unknown":0}
        for i,row in enumerate(rows[rule["source"]]):
            result,trace=evaluate(rule,row);counts[label(result)]+=1
            if result is True and len(matches)<200:
                evidence={k:row.get(k) for k in {"pid","name","process"}|{c["field"] for c in rule["conditions"]} if k in row}
                matches.append({"id":r["id"],"version":r["version"],"name":rule["name"],"severity":rule["severity"],"source":rule["source"],"row":i+1,"evidence":evidence,"trace":[label(x) for x in trace]})
        summary.append({"id":r["id"],"version":r["version"],"name":rule["name"],"source":rule["source"],**counts})
    return {"time":now(),"duration_ms":round((time.monotonic()-started)*1000,1),"coverage":coverage,"summary":summary,"matches":matches,"truncated":sum(r["match"] for r in summary)>len(matches)}

def collect(source):
    if source=="process":
        from process_explorer import ProcessMonitor
        d=ProcessMonitor().collect()
        return [dict(name=r["name"],pid=r["pid"],rss_mib=round(r["rss"]/1048576,3) if r["rss"] is not None else None,threads=r["threads"],status=r["status"]) for r in d["processes"]],{"available":True,"total":d["listed_pids"],"skipped":d["skipped"],"truncated":d["truncated"],"captured_at":d["captured_at"]}
    from network_inventory import collect_network
    d=collect_network()
    return [dict(process=r["process"],pid=r["pid"],protocol=r["protocol"],state=r["state"],local_port=(r["local"] or {}).get("port"),remote_port=(r["remote"] or {}).get("port"),remote_scope=(r["remote"] or {}).get("scope"),local_scope=(r["local"] or {}).get("scope")) for r in d["sockets"]],{k:d[k] for k in ("available","total","truncated","captured_at")}
