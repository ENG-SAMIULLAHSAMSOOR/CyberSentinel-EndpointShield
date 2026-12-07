"""File integrity monitoring against a deliberately captured, persistent local baseline."""
from collections import Counter
from datetime import datetime, timezone
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
from ransomware import snapshot, compare, safe_directory, MAX_FILES
from malware import protected_regular_file, identity

ROOT=Path(__file__).resolve().parent/"fim_watch"
BASELINE=Path(__file__).resolve().parent/"fim_baseline.local.json"
SCOPE="endpointshield_dashboard/fim_watch"
MAX_BASELINE=1024*1024

def canonical(payload):
    return json.dumps(payload,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()

def digest(payload):
    return hashlib.sha256(canonical(payload)).hexdigest()

def valid_path(p):
    return isinstance(p,str) and 0<len(p)<=4096 and not any(c in p for c in ("\\",":","\x00")) and not PurePosixPath(p).is_absolute() and all(part not in ("",".","..") for part in p.split("/"))

def valid_record(p,r):
    return (valid_path(p) and isinstance(r,dict) and r.get("path")==p
            and type(r.get("size")) is int and 0<=r["size"]<=1024*1024
            and type(r.get("mtime_ns")) is int and r["mtime_ns"]>=0
            and isinstance(r.get("sha256"),str) and re.fullmatch("[0-9a-f]{64}",r["sha256"])
            and (r.get("identity") is None or isinstance(r["identity"],list) and len(r["identity"])==2 and all(type(x) is int and x>=0 for x in r["identity"])))

def capture_baseline(root=ROOT, target=BASELINE, replace=False):
    root,target=Path(root),Path(target)
    safe_directory(target.parent)
    if target.exists() or target.is_symlink():
        protected_regular_file(target)
        if not replace:raise FileExistsError("Baseline already exists; explicitly authorize replacement with --replace-baseline.")
    s=snapshot(root)
    if not s["complete"] or not s["available"] or not s["files"]:
        raise ValueError("Complete nonempty baseline required: "+str(s["reason"] or "No files"))
    if not all(valid_record(p,r) for p,r in s["files"].items()):raise ValueError("Unsupported file metadata in baseline")
    payload={"schema":1,"scope":SCOPE,"captured_at":s["captured_at"],"files":s["files"]}
    envelope={"payload":payload,"sha256":digest(payload)}
    raw=canonical(envelope)
    if len(raw)>MAX_BASELINE:raise ValueError("Baseline exceeds size limit")
    if replace:
        temp=None
        try:
            with tempfile.NamedTemporaryFile(mode="wb",prefix="fim-baseline-",dir=target.parent,delete=False) as f:
                temp=Path(f.name);f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(temp,target)
        finally:
            if temp is not None and temp.exists():temp.unlink()
    else:
        with target.open("xb") as f:f.write(raw)
    return envelope

def read_baseline(target=BASELINE):
    target=Path(target)
    try:
        before=protected_regular_file(target)
        if before.st_size>MAX_BASELINE:raise ValueError("Manifest size limit")
        with target.open("rb") as f:
            if identity(os.fstat(f.fileno()))!=identity(before):raise ValueError("Manifest changed")
            raw=f.read(MAX_BASELINE+1)
            if identity(os.fstat(f.fileno()))!=identity(before):raise ValueError("Manifest changed")
        if len(raw)>MAX_BASELINE or identity(protected_regular_file(target))!=identity(before):raise ValueError("Manifest changed")
        env=json.loads(raw)
        payload=env["payload"]
        files=payload["files"]
        if (payload["schema"]!=1 or payload["scope"]!=SCOPE or not isinstance(files,dict)
            or not 1<=len(files)<=MAX_FILES or not all(valid_record(p,r) for p,r in files.items())
            or not isinstance(payload["captured_at"],str) or len(payload["captured_at"])>64
            or not isinstance(env["sha256"],str) or not hmac.compare_digest(digest(payload),env["sha256"])):
            raise ValueError("Manifest validation or checksum failed")
        dt=datetime.fromisoformat(payload["captured_at"])
        if dt.tzinfo is None:raise ValueError("Manifest timestamp must include timezone")
        return "verified",env,None
    except FileNotFoundError:return "missing",None,"No baseline exists. Run the controlled FIM lab or capture a baseline using the CLI."
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):return "invalid",None,"Baseline unreadable, malformed, changed, or checksum mismatch. No comparison made."

def collect(root=ROOT,target=BASELINE):
    state,env,reason=read_baseline(target)
    s=snapshot(root)
    base=env["payload"]["files"] if env else {}
    result={"source":"scoped_file_integrity_monitor","mode":"read_only","captured_at":s["captured_at"],
            "scope":SCOPE,"baseline_status":state,"baseline_at":env["payload"]["captured_at"] if env else None,
            "baseline_sha256":env["sha256"] if env else None,"baseline_files":len(base) if env else None,
            "current_files":len(s["files"]) if s["available"] else None,"complete":s["complete"],
            "excluded":s["excluded"],"exclusion_reasons":s.get("exclusion_reasons",{}),"bytes_read":s["bytes_read"],
            "collection_ms":s.get("collection_ms"),"state":"not_compared","reason":reason or s["reason"],
            "changes":[],"counts":None,"unchanged":None}
    if env and s["available"] and s["complete"]:
        changes=compare(base,s["files"])
        changed_old={r["old_path"] or r["path"] for r in changes if r["before"] is not None}
        # Preserve exact nanosecond timestamps and large file IDs through JSON/JavaScript.
        evidence=[]
        for r in changes:
            row={**r}
            for field in ("before","after"):
                if r[field] is not None:
                    rec={**r[field],"mtime_ns":str(r[field]["mtime_ns"])}
                    if rec["identity"] is not None:rec["identity"]=[str(v) for v in rec["identity"]]
                    row[field]=rec
            evidence.append(row)
        result.update(state="compared",reason=None,changes=evidence,counts=dict(Counter(r["kind"] for r in changes)),unchanged=len(base)-len(changed_old))
    return result

def main():
    parser=argparse.ArgumentParser(description="Capture a complete integrity baseline from the dedicated fim_watch folder.")
    parser.add_argument("--replace-baseline",action="store_true",help="Explicitly replace the existing baseline with current file state.")
    args=parser.parse_args()
    try:
        env=capture_baseline(replace=args.replace_baseline)
        print("PASS: baseline captured",len(env["payload"]["files"]),"files; SHA-256",env["sha256"])
    except (OSError,ValueError) as e:
        print("FAIL:",e);raise SystemExit(1)
if __name__=="__main__":main()
