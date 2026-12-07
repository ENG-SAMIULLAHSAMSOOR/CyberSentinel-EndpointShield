"""Evidence-driven containment policies for four owned local TCP service fixtures."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import time, uuid
from isolation import IsolationLab, Conflict, checked, listener, probe_open, probe_closed, now

DEFAULT_DB=Path.home()/".endpointshield"/"isolation-advanced-v1.sqlite3"
CHANNELS={"workload":"Application workload","transfer":"File-transfer fixture","telemetry":"Telemetry fixture","management":"Management fixture"}
PROFILES={"monitor":(),"restrict_transfer":("transfer",),"contain_workload":("workload","transfer"),"isolate_data":("workload","transfer","telemetry")}
LABELS={"monitor":"All services online","restrict_transfer":"Restrict transfer","contain_workload":"Contain workload","isolate_data":"Isolate all data services"}
class AdvancedIsolation(IsolationLab):
    def __init__(self,path=DEFAULT_DB,temporary=False):
        super().__init__(path,temporary)
        self.sockets={};self.ports={};self.profile=None;self.baseline=None;self.plan=None
    def allocate(self,key):
        # Never deliberately reuse a port belonging to a different channel.
        for _ in range(8):
            s=listener();port=s.getsockname()[1]
            if port not in {v for k,v in self.ports.items() if k!=key}:
                self.sockets[key]=s;self.ports[key]=port;return
            s.close()
        raise OSError("Could not allocate distinct lab port")
    def close(self):
        for s in self.sockets.values():s.close()
        self.sockets.clear();self.ports.clear();self.state="inactive";self.profile=None;self.plan=None;self.baseline=None;self.latest=None
    def expected(self,key,profile=None):
        return "refused" if key in PROFILES[profile if profile is not None else self.profile] else "reachable"
    def sample(self):
        started=time.monotonic()
        def one(key):
            t=time.monotonic()
            if key in self.sockets:r=probe_open(self.sockets[key])
            elif key in self.ports:r=probe_closed(self.ports[key])
            else:r={"result":"unavailable","port":None}
            return {"channel":key,"label":CHANNELS[key],**r,"duration_ms":round((time.monotonic()-t)*1000,1),"expected":self.expected(key)}
        with ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(one,CHANNELS))
        self.latest={"time":now(),"duration_ms":round((time.monotonic()-started)*1000,1),"channels":rows,"matched":sum(r["result"]==r["expected"] for r in rows)}
        return self.latest
    def refresh_state(self):
        self.state=("verified" if self.latest["matched"]==len(CHANNELS) else "review")
    def public(self):
        plan=None
        if self.plan and self.plan["expires"]>time.monotonic():
            plan={k:v for k,v in self.plan.items() if k!="expires"}|{"remaining_seconds":max(0,round(self.plan["expires"]-time.monotonic()))}
        return {"source":"advanced_owned_loopback_lab","session":self.session,"revision":self.revision,"state":self.state,"temporary":self.temporary,"profile":self.profile,
                "profiles":[{"id":k,"label":LABELS[k],"blocked":list(v)} for k,v in PROFILES.items()],"channels":[{"id":k,"label":v,"port":self.ports.get(k),"listener_open":k in self.sockets} for k,v in CHANNELS.items()],
                "baseline":self.baseline,"verification":self.latest,"plan":plan,"events":self.events(),"scope":"Four owned loopback fixtures; no host firewall or adapter control"}
    def mutate(self,q):
        if not isinstance(q,dict):raise ValueError("Expected JSON object")
        op=q.get("op")
        if q.get("session")!=self.session or type(q.get("revision")) is not int or q["revision"]!=self.revision:raise Conflict("Session or revision changed; refresh")
        if op=="preview":
            target=q.get("profile")
            if not isinstance(target,str) or target not in PROFILES:raise ValueError("Unknown containment policy")
            if self.state=="inactive" or "management" not in self.sockets:raise Conflict("Start an available lab first")
            self.plan={"id":uuid.uuid4().hex,"profile":target,"revision":self.revision,"expires":time.monotonic()+90,"changes":[{"channel":k,"label":CHANNELS[k],"before":"open" if k in self.sockets else "closed","after":"closed" if k in PROFILES[target] else "open"} for k in CHANNELS]}
            return self.public()
        if op=="probe":
            if self.state=="inactive" or self.profile is None:raise Conflict("Start the lab first")
            self.plan=None;self.revision+=1;self.sample();self.refresh_state()
            self.record("probe","verified" if self.state=="verified" else "unverified","Fresh concurrent TCP measurements")
            return self.public()
        if op not in ("start","apply","stop"):raise ValueError("Unknown lab action")
        if q.get("confirm")!=op.upper():raise ValueError("Explicit approval required")
        reason=checked(q.get("reason",""),1000);case=checked(q.get("case_ref",""),100,False)
        if op=="start" and self.state!="inactive":raise Conflict("Lab already started")
        if op=="stop" and self.state=="inactive":raise Conflict("Lab is inactive")
        if op=="apply":
            if not self.plan or self.plan["expires"]<=time.monotonic() or self.plan["revision"]!=self.revision or q.get("plan_id")!=self.plan["id"]:raise Conflict("Preview expired or changed; generate a fresh preview")
            if "management" not in self.sockets:raise Conflict("Management listener unavailable; stop and restart")
            target=self.plan["profile"]
        self.plan=None;self.revision+=1;self.record(op,"requested",reason,case)
        try:
            if op=="start":
                self.profile="monitor"
                for k in CHANNELS:self.allocate(k)
                self.sample();self.refresh_state();self.baseline=self.latest
            elif op=="apply":
                self.profile=target
                for k in CHANNELS:
                    if k in PROFILES[target] and k in self.sockets:self.sockets.pop(k).close()
                    elif k not in PROFILES[target] and k not in self.sockets:self.allocate(k)
                self.sample();self.refresh_state()
            else:self.close()
        except OSError:
            self.state="review";self.latest=None
            self.record(op,"unverified","Local fixture allocation or closure failed; review or stop",case)
            raise Conflict("Lab action could not be verified")
        self.record(op,"unverified" if self.state=="review" else ("completed" if op=="stop" else "verified"),"Measured policy result" if op!="stop" else "Owned sockets closed",case)
        return self.public()
