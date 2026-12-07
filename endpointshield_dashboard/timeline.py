"""Bounded, read-only observed chronology. No inferred attack or kernel event claims."""
from collections import Counter, deque
from datetime import datetime, timezone
import hashlib
import json
import ntpath
import os
import time
import psutil
from process_explorer import ProcessMonitor
from network_inventory import collect_network
from detection import evaluate
import fim

MAX_EVENTS, MAX_CAPTURES, PER_SOURCE = 600, 40, 100
NETWORK_LIMIT = 4096
SOURCES = ("Process", "Network", "Detection", "Integrity")
def utc():
    return datetime.now(timezone.utc).isoformat()
def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True,default=str).encode()).hexdigest()[:24]
def identity(row):
    return "process:"+digest([row["pid"],row["created"]]) if row.get("created") else None
def ep(e):
    return [e.get("ip"),e.get("port")] if e else None
def socket_key(r):
    return digest([r.get("pid"),r.get("family"),r.get("protocol"),r.get("state"),ep(r.get("local")),ep(r.get("remote"))])
def snapshot_entries(process, network, integrity, alerts):
    p_rows=process["processes"] if process else []
    p_by={r["pid"]:r for r in p_rows}
    p_good=process is not None
    p_partial=bool(process and (process["truncated"] or process["skipped"] or any(not r.get("created") for r in p_rows)))
    n_good=bool(network and network["available"])
    n_partial=bool(n_good and network["truncated"])
    i_good=bool(integrity and integrity["state"]=="compared" and integrity["complete"])
    entries={s:{} for s in SOURCES}
    def entry(title,subject,entity,evidence,confidence,level="context"):
        return {"title":title,"subject":subject,"entity":entity,"evidence":evidence,"confidence":confidence,"level":level}
    if p_good:
        for r in p_rows:
            key=identity(r)
            if key is None:continue
            entries["Process"][key]=entry("Process identity",r["name"],key,
                {k:r.get(k) for k in ("pid","ppid","created","name","parent_state","exe")},
                "PID + sampled creation time")
    if n_good:
        for r in network["sockets"]:
            p=p_by.get(r.get("pid")); candidate=bool(p and p.get("created") and r.get("process") and p["name"].casefold()==r["process"].casefold())
            # Duplicate tuples are aggregated as sampled multiplicity, not individual connection IDs.
            key=socket_key(r)
            if key in entries["Network"]:
                entries["Network"][key]["evidence"]["multiplicity"]+=1
                continue
            ent=identity(p) if candidate else "socket:"+key
            entries["Network"][key]=entry("Socket tuple",r.get("process") or "Unattributed socket",ent,
                {**r,"multiplicity":1},"Candidate PID/name association" if candidate else "Unverified socket owner")
    # Partial sources retain positive observations, but cannot establish disappearance.
    d_good=p_good and n_good
    if d_good:
        for a in alerts:
            subj=a["subject"]; p=p_by.get(subj.get("pid"))
            candidate=bool(p and p.get("created") and subj.get("name") and p["name"].casefold()==subj["name"].casefold())
            entity=identity(p) if candidate and (subj.get("created")==p["created"] or subj.get("created") is None) else "rule:"+a["id"]
            conf="Sampled process identity" if candidate and subj.get("created")==p["created"] else "Candidate PID/name association" if candidate else "Rule evidence only"
            entries["Detection"][a["id"]]=entry(a["title"],subj["name"],entity,
                {"rule_id":a["rule_id"],"subject":subj,"evidence":a["evidence"],"rationale":a["rationale"]},conf,"review" if a["severity"]=="medium" else "context")
    if i_good:
        for r in integrity["changes"]:
            key=digest([r["kind"],r.get("path"),r.get("old_path"),r.get("before"),r.get("after")])
            entries["Integrity"][key]=entry("Baseline drift: "+r["kind"],r.get("path") or r.get("old_path"),
                "file:"+digest(r.get("path") or r.get("old_path")),r,"Verified baseline checksum; scoped comparison","review" if r["kind"] in ("modified","missing") else "context")
    coverage={
        "Process":{"usable":p_good,"partial":p_partial,"sampled":len(p_rows) if process else None,"reason":"Partial identity sample; absence not assessed" if p_partial else "Comparable identity sample" if p_good else "Process sample unavailable"},
        "Network":{"usable":n_good,"partial":n_partial,"sampled":len(network["sockets"]) if n_good else None,
                   "total":network.get("total") if network else None,
                   "reason":"Truncated socket sample; absence not assessed" if n_partial else "Bounded socket snapshot" if n_good else "Socket sample unavailable"+(" ("+network["error_type"]+")" if network and network.get("error_type") else "")},
        "Detection":{"usable":d_good,"partial":p_partial or n_partial,"sampled":len(alerts) if d_good else None,"reason":"Scoped rules evaluated; partial source coverage" if d_good and (p_partial or n_partial) else "Snapshot rules evaluated" if d_good else "Source coverage insufficient for rule comparison"},
        "Integrity":{"usable":i_good,"partial":False,"sampled":integrity.get("current_files") if integrity else None,"reason":"Scoped baseline comparison" if i_good else (integrity or {}).get("reason") or "Baseline comparison unavailable"},
    }
    return entries,coverage

class TimelineMonitor:
    def __init__(self):
        self.process=ProcessMonitor()
        self.cpu_threshold=20;self.peer_threshold=8
        self.previous={}
        self.previous_partial={}
        self.baseline=None
        self.events=deque(maxlen=MAX_EVENTS)
        self.captures=deque(maxlen=MAX_CAPTURES)
        self.sequence=0
        self.capture_id=0
        self.omitted=0
        self.evicted=0

    def apply_policy(self,cpu,peers,capacity):
        if (cpu,peers)!=(self.cpu_threshold,self.peer_threshold):
            self.previous.pop("Detection",None)
            self.previous_partial.pop("Detection",None)
        self.cpu_threshold=cpu;self.peer_threshold=peers
        if capacity!=self.events.maxlen:
            self.evicted+=max(0,len(self.events)-capacity)
            self.events=deque(self.events,maxlen=capacity)
    def update(self, process, network, integrity, alerts, captured_at, hostname, collection_ms=0):
        self.capture_id+=1
        cid=self.capture_id
        entries,coverage=snapshot_entries(process,network,integrity,alerts)
        batch=[]
        def emit(source,kind,e):
            self.sequence+=1
            batch.append({"id":f"TL-{self.sequence:07}","capture_id":cid,"time":captured_at,"source":source,"kind":kind,**e})
        for source in SOURCES:
            current=entries[source]; old=self.previous.get(source)
            good=coverage[source]["usable"]
            changed_base=source=="Integrity" and good and self.baseline!=integrity.get("baseline_sha256")
            if source=="Integrity":
                self.baseline=integrity.get("baseline_sha256") if good else None
            if not good:
                if old is not None or cid==1:
                    emit(source,"coverage_gap",{"title":"Comparison unavailable","subject":source,"entity":None,"evidence":{"reason":coverage[source]["reason"]},"confidence":"Collection status","level":"coverage"})
                self.previous[source]=None
                continue
            if old is None or changed_base:
                emit(source,"baseline",{"title":"Comparison reference established","subject":source,"entity":None,"evidence":{"sampled":coverage[source]["sampled"],"baseline_changed":changed_base},"confidence":"Collection status","level":"coverage"})
                # Existing rule matches and FIM drift remain visible at initial observation,
                # but are not described as new activity.
                additions=sorted(current) if source in ("Detection","Integrity") else []
                transitions=[("initial_observation",current[k]) for k in additions]
            else:
                partial=coverage[source]["partial"] or self.previous_partial.get(source,False)
                transitions=[("newly_observed",{**current[k],"confidence":current[k]["confidence"]+("; partial comparison" if partial else "")}) for k in sorted(current.keys()-old.keys())]
                if not partial:transitions += [("no_longer_sampled",old[k]) for k in sorted(old.keys()-current.keys())]
                if source=="Network" and not partial:
                    transitions += [("sample_count_changed",{**current[k],"evidence":{**current[k]["evidence"],"previous_multiplicity":old[k]["evidence"]["multiplicity"]}}) for k in sorted(current.keys()&old.keys()) if current[k]["evidence"]["multiplicity"]!=old[k]["evidence"]["multiplicity"]]
                    transitions += [("association_changed",{**current[k],"evidence":{**current[k]["evidence"],"previous_entity":old[k]["entity"],"previous_association":old[k]["confidence"],"previous_subject":old[k]["subject"]}}) for k in sorted(current.keys()&old.keys()) if current[k]["entity"]!=old[k]["entity"] or current[k]["confidence"]!=old[k]["confidence"] or current[k]["subject"]!=old[k]["subject"]]
            # Prioritize listener changes within the network ledger, not as attack verdicts.
            transitions.sort(key=lambda x: (x[1]["level"]!="review",
                source=="Network" and x[1]["evidence"].get("state")!="LISTEN",
                x[0],str(x[1]["subject"])))
            self.omitted+=max(0,len(transitions)-PER_SOURCE)
            for kind,e in transitions[:PER_SOURCE]:emit(source,kind,e)
            self.previous[source]=current
            self.previous_partial[source]=coverage[source]["partial"]
        self.evicted+=max(0,len(self.events)+len(batch)-self.events.maxlen)
        self.events.extend(batch)
        self.captures.append({"id":cid,"time":captured_at,"counts":dict(Counter(e["source"] for e in batch)),"total":len(batch),"coverage":coverage})
        return {"source":"endpoint_observation_timeline","mode":"read_only","captured_at":captured_at,"host":hostname,
                "events":list(self.events),"captures":list(self.captures),"coverage":coverage,"capture_id":cid,
                "omitted":self.omitted,"evicted":self.evicted,"collection_ms":collection_ms,"limit":self.events.maxlen}

    def collect(self):
        start=time.monotonic()
        def safe(fn):
            try:return fn()
            except (psutil.Error,OSError,RuntimeError,ValueError,NotImplementedError):return None
        p=safe(self.process.collect);n=safe(lambda:collect_network(limit=NETWORK_LIMIT,prioritize_listeners=True))
        # No baseline or watch-folder writes; existing FIM collector handles its dedicated scope only.
        i=safe(fim.collect)
        roots=[os.environ.get(k) for k in ("TEMP","TMP")]
        if os.name=="nt" and os.environ.get("SystemRoot"):roots.append(ntpath.join(os.environ["SystemRoot"],"Temp"))
        alerts=evaluate(p,n,roots,cpu_threshold=self.cpu_threshold,peer_threshold=self.peer_threshold)
        return self.update(p,n,i,alerts,utc(),(p or n or {}).get("hostname","Local endpoint"),round((time.monotonic()-start)*1000,1))
