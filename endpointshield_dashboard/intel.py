"""Local, bounded, read-only IOC catalog and exact sampled-evidence correlation."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import time
import psutil

from network_inventory import collect_network
import malware

ROOT=Path(__file__).resolve().parent
DEFAULT_FEED=ROOT/"intel_indicators.local.json"
MAX_BYTES=256*1024
MAX_INDICATORS=1000
MAX_MATCHES=400
TYPES=("ip","sha256","domain")
def utc():return datetime.now(timezone.utc)
def timestamp(x):
    if not isinstance(x,str):raise ValueError("Expiry must be an ISO timestamp with timezone")
    dt=datetime.fromisoformat(x.replace("Z","+00:00"))
    if dt.tzinfo is None:raise ValueError("Expiry must include timezone")
    return dt.astimezone(timezone.utc)
def canonical(kind,value):
    if not isinstance(value,str) or not value or len(value)>253:raise ValueError("Invalid value")
    v=value.strip().lower()
    if kind=="ip":
        if "%" in v:raise ValueError("Scoped IP is not supported")
        return str(ipaddress.ip_address(v))
    if kind=="sha256":
        if not re.fullmatch("[0-9a-f]{64}",v):raise ValueError("Expected full SHA-256")
        return v
    if kind=="domain":
        v=v.removesuffix(".")
        try: ipaddress.ip_address(v)
        except ValueError: pass
        else: raise ValueError("Use IP type for numeric address")
        if len(v)>253 or "." not in v or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",p) for p in v.split(".")):
            raise ValueError("Expected DNS domain (ASCII or punycode), not URL/wildcard")
        return v
    raise ValueError("Unsupported indicator type")
def field(row,key,limit):
    v=row.get(key)
    if not isinstance(v,str) or not v.strip() or len(v)>limit or any(ord(c)<32 for c in v):raise ValueError("Invalid "+key)
    return v.strip()
def validate(doc):
    if not isinstance(doc,dict) or type(doc.get("version")) is not int or doc["version"]!=1 or not isinstance(doc.get("indicators"),list):raise ValueError("Expected version 1 indicator document")
    rows=doc["indicators"]
    if len(rows)>MAX_INDICATORS:raise ValueError("Indicator count exceeds limit")
    seen=set();out=[]
    for i,r in enumerate(rows,1):
        try:
            if not isinstance(r,dict):raise ValueError("Expected indicator object")
            kind=r.get("type")
            val=canonical(kind,r.get("value"))
            source=field(r,"source",100);label=field(r,"label",160)
            confidence=r.get("confidence")
            if type(confidence) is not int or not 0<=confidence<=100:raise ValueError("Confidence must be integer 0–100")
            expiry=timestamp(r["expires_at"]).isoformat() if r.get("expires_at") is not None else None
            key=(kind,val,source.casefold())
            if key in seen:raise ValueError("Duplicate indicator/source")
            seen.add(key)
            ident=hashlib.sha256(repr(key).encode()).hexdigest()[:24]
            out.append({"id":ident,"type":kind,"value":val,"source":source,"label":label,"confidence":confidence,"expires_at":expiry})
        except (ValueError,TypeError,KeyError,OverflowError) as e:raise ValueError(f"Indicator {i}: {e}") from None
    return out
def load_feed(path=DEFAULT_FEED):
    p=Path(path)
    try:
        if not stat.S_ISREG(p.stat().st_mode):raise ValueError("Expected regular file")
        with p.open("rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):raise ValueError("Expected regular file")
            raw=f.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES:raise ValueError("Feed exceeds 256 KiB")
        doc=json.loads(raw.decode("utf-8-sig"))
        return {"status":"loaded","reason":"Validated local file; provenance is supplied by operator","digest":hashlib.sha256(raw).hexdigest(),"rows":validate(doc)}
    except FileNotFoundError:return {"status":"not_configured","reason":"No local indicator file configured","digest":None,"rows":[]}
    except (OSError,UnicodeError,ValueError,RecursionError) as e:return {"status":"invalid","reason":str(e)[:200] if isinstance(e,ValueError) else type(e).__name__,"digest":None,"rows":[]}
def lab_feed():
    doc={"version":1,"indicators":[{"type":"ip","value":"127.0.0.1","source":"EndpointShield benign lab","label":"Loopback test only; not malicious","confidence":0,"expires_at":None}]}
    return {"status":"lab","reason":"Explicit benign loopback validation feed; not threat intelligence","digest":None,"rows":validate(doc)}
def correlate(feed,network,files,timeline=(),now=None):
    now=now or utc()
    indicators=[{**r,"status":"expired" if r["expires_at"] and timestamp(r["expires_at"])<=now else "active"} for r in feed["rows"]]
    active={}
    for i in indicators:
        if i["status"]=="active":active.setdefault((i["type"],i["value"]),[]).append(i)
    matches=[];seen=set();total_matches=0
    def match(kind,value,source,subject,pid,evidence,reference=None,observed_at=None):
        nonlocal total_matches
        try:v=canonical(kind,value)
        except (ValueError,TypeError):return
        candidates=active.get((kind,v),[])
        if not candidates:return
        identity=(kind,v,source,pid,reference,json.dumps(evidence,sort_keys=True,default=str))
        if identity in seen:return
        seen.add(identity)
        total_matches+=len(candidates)
        for i in candidates[:max(0,MAX_MATCHES-len(matches))]:
            key=(i["id"],identity)
            matches.append({"id":hashlib.sha256(repr(key).encode()).hexdigest()[:24],"indicator_id":i["id"],"type":kind,"value":v,
                            "source":source,"subject":subject,"pid":pid,"evidence":evidence,"reference":reference,
                            "observed_at":observed_at or now.isoformat(),"lab":feed["status"]=="lab"})
    if network and network.get("available"):
        for r in network.get("sockets",[]):
            peer=r.get("remote") or {}
            if peer.get("ip"):
                match("ip",peer["ip"],"Current remote peer",r.get("process") or "Unattributed",r.get("pid"),r,observed_at=network.get("captured_at"))
    if files and files.get("available"):
        for r in files.get("rows",[]):
            if r.get("status")=="hashed" and r.get("sha256"):
                match("sha256",r["sha256"],"Executable fingerprint",r.get("name") or "Sampled file",None,
                      {k:r.get(k) for k in ("path","sha256","pids","size","status")},observed_at=files.get("captured_at"))
    for e in timeline:
        if e.get("source")!="Network" or e.get("kind") not in ("newly_observed","initial_observation"):continue
        r=e.get("evidence") or {};peer=r.get("remote") or {}
        if peer.get("ip"):match("ip",peer["ip"],"Retained timeline peer",e.get("subject") or "Unattributed",r.get("pid"),r,e.get("id"),e.get("time"))
    matches.sort(key=lambda m:(m["source"].startswith("Retained"),m["indicator_id"],m["id"]))
    return {"source":"endpoint_intelligence_correlation","mode":"read_only","host":socket.gethostname()[:200],"captured_at":now.isoformat(),
            "feed":{"status":feed["status"],"reason":feed["reason"],"digest":feed["digest"]},"indicators":indicators,"matches":matches[:MAX_MATCHES],
            "total_matches":total_matches,"omitted":max(0,total_matches-len(matches)),
            "coverage":{"network_available":bool(network and network.get("available")),"network_partial":bool(network and network.get("truncated")),
            "network_sampled":len(network.get("sockets",[])) if network and network.get("available") else None,
            "hash_available":bool(files and files.get("available")),"hash_requested":any(k[0]=="sha256" for k in active),
            "hash_sampled":sum(r.get("status")=="hashed" and bool(r.get("sha256")) for r in (files or {}).get("rows",[])),
            "hash_partial":bool(files and (files.get("truncated") or files.get("unreadable_paths") or any(r.get("status")!="hashed" for r in files.get("rows",[])))),
            "timeline_records":len(timeline),"domain_observability":"Catalog/manual lookup only; no DNS event source"}}
class IntelMonitor:
    def __init__(self,feed_path=DEFAULT_FEED):self.feed_path=feed_path;self.override=None
    def collect(self,timeline=()):
        started=time.monotonic()
        feed=self.override if self.override is not None else load_feed(self.feed_path)
        now=utc()
        def safe(fn):
            try:return fn()
            except (psutil.Error,OSError,RuntimeError,ValueError,NotImplementedError):return None
        network=safe(lambda:collect_network(limit=4096))
        need_hash=any(r["type"]=="sha256" and (not r["expires_at"] or timestamp(r["expires_at"])>now) for r in feed["rows"])
        files=safe(malware.collect) if need_hash else None
        result=correlate(feed,network,files,list(timeline),now)
        result["collection_ms"]=round((time.monotonic()-started)*1000,1)
        return result
