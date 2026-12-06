"""Bounded read-only file-change monitoring for a dedicated local laboratory scope."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import stat
import time
from malware import fingerprint,local_fixed_path,identity
import ntpath

ROOT=Path(__file__).resolve().parent/"ransomware_watch"
MAX_ENTRIES=512
MAX_FILES=240
MAX_SINGLE=1024*1024
MAX_TOTAL=16*1024*1024
MAX_DEPTH=4
THRESHOLDS={"modified":8,"rename_candidate":3,"missing":6}

def utc():
    return datetime.now(timezone.utc).isoformat()

def is_link(s):
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s,"st_file_attributes",0)&0x400)

def safe_directory(path):
    p=Path(path)
    if not p.is_absolute():
        raise ValueError("Scope must be absolute")
    for q in [*reversed(p.parents),p]:
        info=q.lstat()
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("Non-directory or reparse point excluded")
    if os.name=="nt" and not local_fixed_path(str(p)):
        raise ValueError("Not on a fixed local drive")

def snapshot(root=ROOT):
    start=time.monotonic()
    result={"available":False,"complete":False,"captured_at":utc(),"files":{},"entries":0,"bytes_read":0,"excluded":0,"reason":None}
    try:
        safe_directory(root)
    except FileNotFoundError:
        result["reason"]="Lab watch folder not created. Start the controlled lab first."
        return result
    except (OSError,ValueError):
        result["reason"]="Watch folder unavailable or excluded by path policy."
        return result
    result["available"]=True
    exclusions=Counter()
    todo=[(root,0)]
    complete=True
    while todo:
        directory,depth=todo.pop()
        try:
            safe_directory(directory)
            with os.scandir(directory) as items:
                for e in items:
                    result["entries"]+=1
                    if result["entries"]>MAX_ENTRIES:
                        complete=False;exclusions["entry or file limit"]+=1;todo.clear();break
                    try:
                        # DirEntry.stat on Windows supplies zero st_ino/st_dev.
                        # Use the same fresh lstat source before and after hashing.
                        p=Path(e.path)
                        info=p.lstat()
                        if is_link(info):
                            result["excluded"]+=1;exclusions["link or reparse point"]+=1;complete=False;continue
                        if stat.S_ISDIR(info.st_mode):
                            if depth>=MAX_DEPTH:
                                complete=False;result["excluded"]+=1;exclusions["directory depth limit"]+=1
                            else:todo.append((p,depth+1))
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            result["excluded"]+=1;exclusions["non-regular file"]+=1;complete=False;continue
                        if len(result["files"])>=MAX_FILES:
                            complete=False;exclusions["entry or file limit"]+=1;todo.clear();break
                        if info.st_size>MAX_SINGLE or info.st_size>MAX_TOTAL-result["bytes_read"]:
                            result["excluded"]+=1;exclusions["file or sample byte limit"]+=1;complete=False;continue
                        obs=fingerprint(str(p),min(MAX_SINGLE,MAX_TOTAL-result["bytes_read"]),lambda x: os.name!="nt" or local_fixed_path(x))
                        result["bytes_read"]+=obs["bytes_read"]
                        after=p.lstat()
                        if obs["status"]!="hashed" or identity(info)!=identity(after):
                            result["excluded"]+=1;exclusions[obs["reason"] if obs["status"]!="hashed" else "file changed during scan"]+=1;complete=False;continue
                        rel=p.relative_to(root).as_posix()
                        result["files"][rel]={"path":rel,"size":info.st_size,"mtime_ns":info.st_mtime_ns,
                            "identity":[info.st_dev,info.st_ino] if info.st_ino else None,"sha256":obs["sha256"]}
                    except (OSError,ValueError):
                        result["excluded"]+=1;exclusions["path access or metadata failure"]+=1;complete=False
        except (OSError,ValueError):
            result["excluded"]+=1;exclusions["path access or metadata failure"]+=1;complete=False
    result.update(exclusion_reasons=dict(exclusions),complete=complete,captured_at=utc(),collection_ms=round((time.monotonic()-start)*1000,1))
    if not complete:result["reason"]="Incomplete sample; changes are not inferred across a coverage gap."
    return result

def compare(before,after):
    old=set(before);new=set(after)
    removed=old-new;added=new-old;common=old&new
    changes=[]
    def record(kind,path,previous=None,current=None,old_path=None):
        changes.append({"kind":kind,"path":path,"old_path":old_path,"before":previous,"after":current})
    # Rename is a candidate association only: uniquely sampled identity AND identical content.
    def identity(r):
        return tuple(r["identity"]) if r.get("identity") else None
    oc=Counter(identity(x) for x in before.values());nc=Counter(identity(x) for x in after.values())
    targets={identity(after[p]):p for p in added if identity(after[p]) is not None and nc[identity(after[p])]==1}
    for p in sorted(removed):
        i=identity(before[p])
        q=targets.get(i)
        if i and oc[i]==1 and q in added and before[p]["sha256"]==after[q]["sha256"]:
            record("rename_candidate",q,before[p],after[q],p)
            added.remove(q);removed.remove(p)
    for p in sorted(common):
        if before[p]["sha256"]!=after[p]["sha256"]:
            record("modified",p,before[p],after[p])
        elif before[p]["mtime_ns"]!=after[p]["mtime_ns"]:
            record("metadata",p,before[p],after[p])
    for p in sorted(added):record("added",p,None,after[p])
    for p in sorted(removed):record("missing",p,before[p],None)
    return changes

def evaluate(changes):
    counts=Counter(x["kind"] for x in changes)
    rules=[{"id":"ES-R01","name":"Content change burst","kind":"modified","threshold":THRESHOLDS["modified"]},
           {"id":"ES-R02","name":"Rename candidate burst","kind":"rename_candidate","threshold":THRESHOLDS["rename_candidate"]},
           {"id":"ES-R03","name":"Missing path burst","kind":"missing","threshold":THRESHOLDS["missing"]}]
    return [{**r,"observed":counts[r["kind"]],"matched":counts[r["kind"]]>=r["threshold"]} for r in rules]

class Monitor:
    def __init__(self,root=ROOT):
        self.root=Path(root);self.baseline=None
    def collect(self):
        s=snapshot(self.root)
        changes=[];rules=[];state="unavailable";previous=None
        if s["available"] and s["complete"]:
            if self.baseline is None:state="baseline"
            else:
                state="compared";previous=self.baseline["captured_at"]
                changes=compare(self.baseline["files"],s["files"]);rules=evaluate(changes)
            self.baseline=s
        else:
            self.baseline=None
            if s["available"]:state="partial"
        return {"source":"scoped_file_change_monitor","mode":"read_only","captured_at":s["captured_at"],
                "previous_at":previous,"state":state,"available":s["available"],"complete":s["complete"],"reason":s["reason"],
                "scope":"endpointshield_dashboard/ransomware_watch","files":len(s["files"]) if s["available"] else None,
                "bytes_read":s["bytes_read"],"entries":s["entries"],"excluded":s["excluded"],"collection_ms":s.get("collection_ms"),
                "limits":{"entries":MAX_ENTRIES,"files":MAX_FILES,"single_bytes":MAX_SINGLE,"total_bytes":MAX_TOTAL,"depth":MAX_DEPTH},
                "exclusion_reasons":s.get("exclusion_reasons",{}),"changes":changes,"rules":rules,"counts":dict(Counter(c["kind"] for c in changes)) if state=="compared" else None,
                "note":"Observed file changes only. No process attribution, encryption test, malware verdict, or automatic response."}
