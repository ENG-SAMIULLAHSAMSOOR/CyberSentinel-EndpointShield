"""Loopback-only network containment exercise; no host firewall or adapter changes."""
from pathlib import Path
from datetime import datetime, timezone
import socket, errno, sqlite3, os, json, uuid, time

DEFAULT_DB=Path.home()/".endpointshield"/"isolation-v1.sqlite3"
MAX_EVENTS=500
REFUSED={errno.ECONNREFUSED,10061}
PROBE_TIMEOUT=2.5
REFUSAL_ATTEMPTS=3
class Conflict(Exception):pass

def now():return datetime.now(timezone.utc).isoformat()
def checked(value,limit,required=True):
    if not isinstance(value,str) or len(value)>limit or (required and not value.strip()) or any(ord(c)<32 and c not in "\r\n\t" for c in value):raise ValueError("Invalid reason or case reference")
    return value.strip()
def listener():
    s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        if os.name=="nt" and hasattr(socket,"SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        s.bind(("127.0.0.1",0));s.listen(4);s.settimeout(.5);return s
    except BaseException:s.close();raise

def error_code(exc):
    return getattr(exc,"winerror",None) or getattr(exc,"errno",None)

def probe_open(s):
    if s is None:return {"result":"unavailable","port":None}
    port=s.getsockname()[1]
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=PROBE_TIMEOUT) as c:
            c.settimeout(PROBE_TIMEOUT)
            deadline=time.monotonic()+PROBE_TIMEOUT
            # Ignore a bounded number of unrelated queued loopback peers.
            for _ in range(8):
                remaining=deadline-time.monotonic()
                if remaining<=0:break
                s.settimeout(remaining)
                with s.accept()[0] as peer:
                    if peer.getpeername()!=c.getsockname():continue
                    peer.settimeout(PROBE_TIMEOUT)
                    peer.sendall(b"ES-LAB-OK")
                    chunks=b""
                    while len(chunks)<9:
                        b=c.recv(9-len(chunks))
                        if not b:break
                        chunks+=b
                    return {"result":"reachable" if chunks==b"ES-LAB-OK" else "unverified","port":port}
            return {"result":"unverified","port":port,"detail":"Matching owned client not accepted"}
    except OSError as e:return {"result":"unverified","port":port,"error_code":error_code(e),"detail":type(e).__name__}

def probe_closed(port):
    if not port:return {"result":"unavailable","port":None}
    observations=[]
    # Windows can delay loopback connection refusal beyond the old 0.5s timeout.
    # Only explicit ECONNREFUSED/WSAECONNREFUSED confirms refusal; timeout is not proof.
    for attempt in range(1,REFUSAL_ATTEMPTS+1):
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as c:
                c.settimeout(PROBE_TIMEOUT)
                code=c.connect_ex(("127.0.0.1",port))
        except OSError as e:
            code=error_code(e)
        observations.append(code)
        if code in REFUSED:return {"result":"refused","port":port,"attempts":attempt,"error_codes":observations}
        if code==0:return {"result":"unexpected_reachable","port":port,"attempts":attempt,"error_codes":observations}
        if attempt<REFUSAL_ATTEMPTS:time.sleep(.15)
    return {"result":"unverified","port":port,"attempts":REFUSAL_ATTEMPTS,"error_codes":observations,
            "detail":"No explicit TCP refusal; a timeout or socket error is not evidence of isolation"}

class IsolationLab:
    def __init__(self,path=DEFAULT_DB,temporary=False):
        self.path=Path(path);self.temporary=temporary;self.session=uuid.uuid4().hex
        self.data=None;self.management=None;self.last_port=None
        self.state="inactive";self.revision=0;self.latest=None
    def connect(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        c=sqlite3.connect(self.path,timeout=5)
        try:
            c.execute("CREATE TABLE IF NOT EXISTS events(n INTEGER PRIMARY KEY AUTOINCREMENT,data TEXT NOT NULL)")
            c.commit()
            if os.name!="nt":os.chmod(self.path,0o600)
            return c
        except BaseException:c.close();raise
    def events(self):
        c=self.connect()
        try:return [json.loads(r[0]) for r in c.execute("SELECT data FROM events ORDER BY n DESC LIMIT ?",(MAX_EVENTS,))]
        finally:c.close()
    def record(self,op,outcome,reason,case_ref=""):
        row={"event_id":uuid.uuid4().hex,"session":self.session,"revision":self.revision,"time":now(),"operation":op,"outcome":outcome,"state":self.state,"reason":reason,"case_ref":case_ref,"verification":self.latest}
        c=self.connect()
        try:
            c.execute("INSERT INTO events(data) VALUES(?)",(json.dumps(row,ensure_ascii=False),))
            c.execute("DELETE FROM events WHERE n<=(SELECT MAX(n)-? FROM events)",(MAX_EVENTS,))
            c.commit()
        finally:c.close()
    def public(self):
        return {"source":"local_loopback_containment_lab","session":self.session,"revision":self.revision,"state":self.state,"temporary":self.temporary,
                "data_port":self.data.getsockname()[1] if self.data else self.last_port,
                "management_port":self.management.getsockname()[1] if self.management else None,
                "verification":self.latest,"events":self.events(),"scope":"Owned loopback listeners only"}
    def sample(self):
        self.latest={"time":now(),"data":probe_open(self.data) if self.data else probe_closed(self.last_port),"management":probe_open(self.management)}
        return self.latest
    def verified(self,expected):
        v=self.latest
        return v["data"]["result"]==expected and v["management"]["result"]=="reachable"
    def mutate(self,q):
        if not isinstance(q,dict):raise ValueError("Expected JSON object")
        op=q.get("op")
        if op not in ("start","probe","isolate","recover","stop"):raise ValueError("Unknown lab operation")
        if q.get("session")!=self.session or type(q.get("revision")) is not int or q["revision"]!=self.revision:raise Conflict("Session or revision changed; refresh before retrying")
        if op=="probe":
            if self.state=="inactive":raise Conflict("Start the lab before probing")
            self.sample();self.revision+=1
            expected="reachable" if self.data else "refused"
            ok=self.verified(expected)
            self.state=("online" if self.data else "isolated") if ok else "review"
            self.record("probe","verified" if ok else "unverified","Explicit loopback connectivity check")
            return self.public()
        if q.get("confirm")!=op.upper():raise ValueError("Explicit operation confirmation required")
        reason=checked(q.get("reason",""),1000);case=checked(q.get("case_ref",""),100,False)
        if op=="start" and self.state!="inactive":raise Conflict("Lab already running")
        if op=="isolate" and self.state!="online":raise Conflict("Only a verified online lab can be isolated")
        if op=="recover" and self.state!="isolated":raise Conflict("Only a verified isolated lab can be recovered")
        if op=="stop" and self.state=="inactive":raise Conflict("Lab already stopped")
        self.revision+=1
        self.record(op,"requested",reason,case)
        try:
            if op=="start":
                self.management=listener();self.data=listener();self.last_port=self.data.getsockname()[1]
                self.sample();self.state="online" if self.verified("reachable") else "review"
            elif op=="isolate":
                self.last_port=self.data.getsockname()[1];self.data.close();self.data=None
                self.sample();self.state="isolated" if self.verified("refused") else "review"
            elif op=="recover":
                # New ephemeral port avoids platform-dependent TIME_WAIT rebinding.
                self.data=listener();self.last_port=self.data.getsockname()[1]
                self.sample();self.state="online" if self.verified("reachable") else "review"
            else:
                self.close();self.latest=None;self.state="inactive"
        except OSError:
            self.state="review";self.latest=None
            self.record(op,"unverified","Local socket operation failed",case)
            raise Conflict("Loopback action not verified; stop the lab and retry")
        self.record(op,"verified" if self.state!="review" else "unverified","Observed loopback result; no host network action",case)
        return self.public()
    def close(self):
        for field in ("data","management"):
            s=getattr(self,field)
            if s is not None:s.close();setattr(self,field,None)
        self.state="inactive";self.last_port=None
