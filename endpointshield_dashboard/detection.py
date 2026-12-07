"""Explainable local snapshot rule evaluation. No active response or malware verdicts."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import ntpath
import os
import time
import psutil
from process_explorer import ProcessMonitor
from network_inventory import collect_network

RULES = [
    {"id":"ES-B01","name":"Office-associated shell","family":"Process lineage","severity":"medium","source":"Process","description":"Sampled office parent and a shell/interpreter child; verify the context."},
    {"id":"ES-B02","name":"Executable under temporary path","family":"Execution location","severity":"low","source":"Process","description":"Readable executable path is inside a configured temporary directory."},
    {"id":"ES-B03","name":"High sampled CPU share","family":"Resource behavior","severity":"low","source":"Process","description":"At least 20% of total logical CPU capacity in a measured interval."},
    {"id":"ES-N01","name":"Multiple global peers","family":"Network behavior","severity":"low","source":"Network","description":"At least 8 unique global remote IPs on established TCP sockets with the same candidate PID and name."},
    {"id":"ES-N02","name":"Wildcard TCP listener","family":"Listening exposure","severity":"info","source":"Network","description":"A TCP LISTEN row has an unspecified local address; not a reachability test."},
]
BY_ID = {r["id"]:r for r in RULES}
OFFICE = {"winword.exe","excel.exe","powerpnt.exe","outlook.exe","msaccess.exe"}
SHELLS = {"cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe"}

def temporary_path(path, roots):
    if not path:
        return False
    norm = ntpath.normcase(ntpath.normpath(path))
    return any(norm.startswith(ntpath.normcase(ntpath.normpath(root)).rstrip("\\") + "\\") for root in roots if root and ntpath.isabs(root))

def finding(rule, subject, evidence, identity):
    rid = rule["id"]
    key = hashlib.sha256(repr((rid, identity)).encode("utf-8")).hexdigest()[:24]
    return {"id":key,"rule_id":rid,"title":rule["name"],"family":rule["family"],"severity":rule["severity"],
            "source":rule["source"],"subject":subject,"evidence":evidence,"rationale":rule["description"],
            "verdict":"Requires analyst context; not a confirmed threat"}

def evaluate(process, network, temp_roots=(), *, cpu_threshold=20, peer_threshold=8):
    out=[]
    rows=process.get("processes",[]) if process else []
    parents={r["pid"]:r for r in rows}
    for r in rows:
        name=r["name"]
        subject={"name":name,"pid":r["pid"],"created":r.get("created")}
        ident=(r["pid"],r.get("created"),name)
        parent=parents.get(r.get("ppid"))
        if (parent and r.get("parent_state")=="Sampled association" and
            name.lower() in SHELLS and parent["name"].lower() in OFFICE):
            out.append(finding(BY_ID["ES-B01"],subject,{"parent":parent["name"],"parent_pid":parent["pid"],
                "child":name,"relationship":r["parent_state"]},ident))
        if temporary_path(r.get("exe"),temp_roots):
            out.append(finding(BY_ID["ES-B02"],subject,{"executable":r["exe"]},ident))
        cpu=r.get("cpu_percent")
        if cpu is not None and cpu>=cpu_threshold:
            out.append(finding(dict(BY_ID["ES-B03"],description=f"At least {cpu_threshold}% of total logical CPU capacity in a measured interval."),subject,{"cpu_percent":cpu,"threshold_percent":cpu_threshold},ident))
    peers=defaultdict(set)
    listeners=defaultdict(set)
    if network and network.get("available"):
        for r in network.get("sockets",[]):
            pid,name=r.get("pid"),r.get("process")
            remote=r.get("remote") or {}
            local=r.get("local") or {}
            if r.get("protocol")=="TCP" and r.get("state")=="ESTABLISHED" and pid is not None and name and remote.get("scope")=="Global" and remote.get("ip"):
                peers[(pid,name)].add(remote["ip"])
            if r.get("protocol")=="TCP" and r.get("state")=="LISTEN" and local.get("scope")=="Unspecified":
                listeners[(pid,name)].add((local.get("ip",""),local.get("port",0)))
        for (pid,name),ips in peers.items():
            if len(ips)>=peer_threshold:
                out.append(finding(dict(BY_ID["ES-N01"],description=f"At least {peer_threshold} unique global remote IPs on established TCP sockets with the same candidate PID and name."),{"name":name,"pid":pid,"created":None},
                  {"distinct_global_peers":len(ips),"threshold":peer_threshold,"peer_sample":sorted(ips)[:12],"association":"Candidate PID/name lookup; identity not verified"},(pid,name)))
        for (pid,name),endpoints in listeners.items():
            out.append(finding(BY_ID["ES-N02"],{"name":name or "Not attributed","pid":pid,"created":None},
              {"listener_count":len(endpoints),"listener_sample":[{"ip":ip,"port":port} for ip,port in sorted(endpoints)[:12]],"association":"Candidate PID/name lookup; identity not verified"},(pid,name)))
    rank={"medium":0,"low":1,"info":2}
    return sorted(out,key=lambda x:(rank[x["severity"]],x["rule_id"],x["id"]))

class DetectionMonitor:
    def __init__(self):
        self.process_monitor=ProcessMonitor()
        self.cpu_threshold=20;self.peer_threshold=8;self.socket_limit=1000

    def collect(self):
        start=time.monotonic()
        process=None
        network=None
        try:
            process=self.process_monitor.collect()
        except (psutil.Error, OSError, RuntimeError, ValueError):
            pass
        try:
            network=collect_network(limit=self.socket_limit)
        except (psutil.Error, OSError, RuntimeError, ValueError):
            pass
        roots=[os.environ.get(k) for k in ("TEMP","TMP")]
        if os.name=="nt" and os.environ.get("SystemRoot"):
            roots.append(ntpath.join(os.environ["SystemRoot"],"Temp"))
        alerts=evaluate(process,network,roots,cpu_threshold=self.cpu_threshold,peer_threshold=self.peer_threshold)
        rules=[dict(r,description=(f'At least {self.cpu_threshold}% of total logical CPU capacity in a measured interval.' if r['id']=='ES-B03' else f'At least {self.peer_threshold} unique global remote IPs on established TCP sockets with the same candidate PID and name.' if r['id']=='ES-N01' else r['description'])) for r in RULES]
        total=len(alerts)
        coverage={"Process":{"available":process is not None,"sampled":len(process["processes"]) if process else None,
                             "partial":bool(process and (process["truncated"] or process["skipped"]))},
                  "Network":{"available":bool(network and network["available"]),"sampled":len(network["sockets"]) if network and network["available"] else None,
                             "partial":bool(network and network["truncated"])}}
        cpu_rows=sum(r.get("cpu_percent") is not None for r in process["processes"]) if process else 0
        return {"source":"local_snapshot_rules","mode":"read_only","captured_at":datetime.now(timezone.utc).isoformat(),
                "hostname":(process or network or {}).get("hostname","Local endpoint"),"rules":rules,
                "coverage":coverage,"cpu_measured":cpu_rows,"total":total,"truncated":total>500,
                "alerts":alerts[:500],"collection_ms":round((time.monotonic()-start)*1000,1)}
