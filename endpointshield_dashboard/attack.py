"""Read-only ATT&CK candidate mapping; process names and rules are not proof of abuse."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
import psutil
from process_explorer import ProcessMonitor
from detection import RULES, evaluate

TACTICS = [
 ("TA0043","Reconnaissance","External targeting telemetry"),
 ("TA0042","Resource Development","External infrastructure intelligence"),
 ("TA0001","Initial Access","Mail, authentication and exploit telemetry"),
 ("TA0002","Execution","Process creation, arguments and script telemetry"),
 ("TA0003","Persistence","Registry, services and scheduled tasks"),
 ("TA0004","Privilege Escalation","Token, privilege and exploit telemetry"),
 ("TA0005","Stealth","Command content, module loads and evasion context"),
 ("TA0112","Defense Impairment","Security service and configuration changes"),
 ("TA0006","Credential Access","Protected access and authentication events"),
 ("TA0007","Discovery","Process creation and command arguments"),
 ("TA0008","Lateral Movement","Remote authentication and service events"),
 ("TA0009","Collection","File access and data staging telemetry"),
 ("TA0011","Command and Control","Protocol content and destination intelligence"),
 ("TA0010","Exfiltration","Transfer volume, direction and data context"),
 ("TA0040","Impact","File operation history and verified impact evidence"),
]
TECHNIQUES = [
 ("T1059","Command and Scripting Interpreter","TA0002","Windows Script Host (language unresolved)"),
 ("T1059.001","PowerShell","TA0002","PowerShell interpreter name"),
 ("T1059.003","Windows Command Shell","TA0002","Command shell process name"),
 ("T1059.004","Unix Shell","TA0002","Unix shell interpreter name"),
 ("T1059.006","Python","TA0002","Python interpreter name"),
 ("T1033","System Owner/User Discovery","TA0007","whoami process name"),
 ("T1082","System Information Discovery","TA0007","systeminfo or hostname process name"),
 ("T1016","System Network Configuration Discovery","TA0007","ipconfig or ifconfig process name"),
 ("T1049","System Network Connections Discovery","TA0007","netstat process name"),
 ("T1057","Process Discovery","TA0007","tasklist or ps process name"),
]
NAME_MAP = {
 "powershell":"T1059.001","pwsh":"T1059.001","cmd":"T1059.003",
 "wscript":"T1059","cscript":"T1059","bash":"T1059.004","sh":"T1059.004","zsh":"T1059.004","dash":"T1059.004",
 "whoami":"T1033","systeminfo":"T1082","hostname":"T1082","ipconfig":"T1016","ifconfig":"T1016",
 "netstat":"T1049","tasklist":"T1057","ps":"T1057",
}
LIMIT = 400
CATALOG = {
 "reference": "Selected Enterprise ATT&CK mapping; tactic taxonomy checked 2026-12-08",
 "tactics":[{"id":i,"name":n,"gap":g,"url":"https://attack.mitre.org/tactics/"+i+"/"} for i,n,g in TACTICS],
 "techniques":[{"id":i,"name":n,"tactic":t,"signal":s,"url":"https://attack.mitre.org/techniques/"+i.replace(".","/")+"/"} for i,n,t,s in TECHNIQUES],
 "rules":[{"id":r["id"],"name":r["name"],"mapped":r["id"]=="ES-B01",
           "reason":"Interpreter subtype from sampled Office-child lineage; review only" if r["id"]=="ES-B01" else "Insufficient specificity for an ATT&CK mapping"} for r in RULES],
}
def technique(name):
    n=str(name or "").casefold()
    if n.endswith(".exe"): n=n[:-4]
    if re.fullmatch(r"python(?:w|[23](?:\.\d+)?)?",n): return "T1059.006"
    return NAME_MAP.get(n)

def map_snapshot(process, timeline=(), *, hostname="Local endpoint", captured_at=None):
    now=captured_at or datetime.now(timezone.utc).isoformat()
    rows=process.get("processes",[]) if process else []
    alerts=evaluate(process,None)
    leads={(a["subject"]["pid"],a["subject"].get("created")):a for a in alerts if a["rule_id"]=="ES-B01"}
    out=[]
    def add(tid,source,name,pid,created,stamp,level,evidence,ref):
        if not tid:return
        key=hashlib.sha256(repr((source,tid,pid,created,ref)).encode()).hexdigest()[:20]
        out.append({"id":key,"technique":tid,"source":source,"subject":name,"pid":pid,"created":created,
                    "observed_at":stamp,"level":level,"evidence":evidence,"reference":ref})
    for p in rows:
        tid=technique(p.get("name"))
        a=leads.get((p["pid"],p.get("created")))
        ev={k:p.get(k) for k in ("name","pid","created","ppid","parent_state","exe")}
        if a:ev["rule"]={"id":"ES-B01","evidence":a["evidence"]}
        add(tid,"Current process",p["name"],p["pid"],p.get("created"),now,"review" if a else "context",ev,None)
    for e in timeline:
        if e.get("kind") not in ("newly_observed","initial_observation"):continue
        evidence=e.get("evidence") or {}
        if e.get("source")=="Process":
            name=evidence.get("name") or e.get("subject")
            add(technique(name),"Retained timeline",name,evidence.get("pid"),evidence.get("created"),e.get("time"),"context",evidence,e["id"])
        elif e.get("source")=="Detection" and evidence.get("rule_id")=="ES-B01":
            subj=evidence.get("subject") or {}
            name=subj.get("name") or e.get("subject")
            add(technique(name),"Retained timeline",name,subj.get("pid"),subj.get("created"),e.get("time"),"review",evidence,e["id"])
    out.sort(key=lambda r:(r["level"]!="review",r["source"]!="Current process",r["technique"],r["id"]))
    return {"source":"endpoint_attack_mapping","mode":"read_only","host":hostname,"captured_at":now,
            "coverage":{"process_available":process is not None,"process_partial":bool(process and (process.get("truncated") or process.get("skipped") or any(not r.get("created") for r in rows))),
                        "process_sampled":len(rows) if process is not None else None,"timeline_records":len(timeline)},
            "total":len(out),"omitted":max(0,len(out)-LIMIT),"records":out[:LIMIT]}

class AttackMonitor:
    def __init__(self):self.process=ProcessMonitor()
    def collect(self,timeline):
        start=time.monotonic()
        try:p=self.process.collect()
        except (psutil.Error,OSError,RuntimeError,ValueError):p=None
        result=map_snapshot(p,list(timeline),hostname=(p or {}).get("hostname","Local endpoint"))
        result["collection_ms"]=round((time.monotonic()-start)*1000,1)
        return result
