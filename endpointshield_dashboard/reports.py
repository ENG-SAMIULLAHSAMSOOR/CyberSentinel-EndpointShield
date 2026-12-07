"""Versioned, local forensic report snapshots and offline-verifiable exports."""
from __future__ import annotations
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from io import BytesIO,StringIO
from zipfile import ZipFile,ZIP_DEFLATED,BadZipFile
import csv, hashlib, html, json, os, re, sqlite3, textwrap, uuid
from incidents import Missing
DEFAULT_DB=Path.home()/".endpointshield"/"reports-v1.sqlite3"
MAX_REPORTS=30
MAX_ROWS=100
MAX_RECORD=48*1024
MAX_REPORT_BYTES=2*1024*1024
ID=re.compile(r"ES-REP-[A-F0-9]{12}")
class ReportConflict(Exception):pass
def now():return datetime.now(timezone.utc).isoformat()
def encoded(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def digest(b):return hashlib.sha256(b).hexdigest()
def hashobj(x):return digest(encoded(x))
def safe_text(x,n,required=False):
    if not isinstance(x,str) or len(x)>n or (required and not x.strip()) or any(ord(c)<32 and c not in "\n\r\t" for c in x):raise ValueError("Invalid report text")
    return x.strip()
def pick(r,keys):return {k:r[k] for k in keys if k in r}
def source(name,rows,scope,status="available",captured=None,detail="",total=None,lab=False):
    records=[];omitted=0
    for r in rows[:MAX_ROWS]:
        if not isinstance(r,dict) or len(encoded(r))>MAX_RECORD:omitted+=1;continue
        records.append({"sha256":hashobj(r),"data":r})
    omitted+=max(0,len(rows)-MAX_ROWS)
    if omitted and status=="available":status="partial"
    return dict(name=name,scope=scope,status=status,captured_at=captured,detail=detail,total=(None if status in ("unavailable","not_captured") else len(rows)) if total is None else total,
                retained=len(records),omitted=omitted,lab=lab,records=records)
def unavailable(name,scope,detail,status="unavailable"):
    return source(name,[],scope,status,detail=detail,total=None)
def guarded(name,scope,fn):
    try:return fn()
    except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,RuntimeError,Missing) as exc:
        return unavailable(name,scope,"Source could not be read ("+type(exc).__name__+").")
def ledger(name,rows,scope,case=None,lab=True):
    rows=[r for r in rows if case is None or r.get("case_ref")==case]
    return source(name,rows,scope,detail="Bounded retained registry; not proof of system-wide enforcement.",lab=lab)
def build_sources(s,scope,case_id):
    if scope=="case":
        case=s.incident_store.get(case_id)
        # Include complete evidence records separately; preserve note/action/audit provenance.
        meta=pick(case,("id","title","description","severity","owner","state","revision","created_at","updated_at","audit_valid"))
        meta["evidence_count"]=len(case["evidence"]);meta["note_count"]=len(case["notes"]);meta["action_count"]=len(case["actions"]);meta["audit_count"]=len(case["audit"])
        out=[source("Incident case",[meta],"Selected incident revision","available" if case["audit_valid"] else "partial",case["updated_at"],"Case audit chain and attached evidence hashes checked by existing incident store.",lab=s.incident_lab),
             source("Attached evidence",case["evidence"],"Selected incident","available" if case["audit_valid"] else "partial",case["updated_at"],"Original attachment hashes retained; individual records bounded.",lab=s.incident_lab),
             source("Analyst notes",case["notes"],"Selected incident",captured=case["updated_at"],lab=s.incident_lab),
             source("Tracked response actions",case["actions"],"Selected incident",captured=case["updated_at"],detail="Analyst tracking only; not execution proof.",lab=s.incident_lab),
             source("Incident audit",case["audit"],"Selected incident","available" if case["audit_valid"] else "partial",case["updated_at"],lab=s.incident_lab)]
    else:
        def detection():
            d=s.detection_monitor.collect()
            coverage=d.get("coverage",{})
            good=bool(coverage) and bool(d.get("cpu_measured")) and not d.get("truncated") and all(c.get("available") and not c.get("partial",False) and not c.get("truncated",False) for c in coverage.values())
            rows=d["alerts"]
            return source("Detection review leads",rows,"Fresh local snapshot","available" if good else "partial" if any(c.get("available") for c in coverage.values()) else "unavailable",d.get("captured_at"),
                "Heuristic findings; not confirmed attacks. CPU interval may be unavailable on first sample. Coverage: "+json.dumps(coverage,ensure_ascii=False)+f"; upstream alert sample capped: {bool(d.get('truncated'))}; CPU rows measured: {d.get('cpu_measured',0)}.",total=d.get("total",len(rows)))
        def timeline():
            m=s.timeline_monitor
            if not m.captures:return unavailable("Attack timeline","Current server session","No timeline capture in this session.","not_captured")
            c=m.captures[-1]
            return source("Attack timeline",list(m.events)[::-1],"Retained session observations","partial" if m.evicted or m.omitted or any(not v.get("usable") or v.get("partial") for v in c["coverage"].values()) else "available",c["time"],
                f"Retention: {m.evicted} evicted, {m.omitted} omitted; not a complete event log.")
        def rules():
            d=s.rules_store.view()
            rows=[pick(r,("id","version","rule","status","test","created")) for r in d["rules"]]
            return source("Rule policy inventory",rows,"Current custom rule revisions",detail="Separate from built-in detection rules. Fixture tests do not establish real-world accuracy.",lab=d["temporary"])
        def scan():
            d=s.rules_store.latest
            if d is None:return unavailable("Custom rule evaluation","Latest session scan","No custom rule scan in this server session.","not_captured")
            return source("Custom rule evaluation",d["summary"],"Latest retained aggregate results","partial" if any(not c.get("available") or c.get("truncated") or c.get("skipped") for c in d["coverage"].values()) else "available",d["time"],"Review counts are rule-row pairs, not unique threats. Coverage: "+json.dumps(d["coverage"]))
        out=[guarded("Detection review leads","Fresh snapshot",detection),guarded("Attack timeline","Current session",timeline),
             guarded("Incident inventory","Retained cases",lambda:source("Incident inventory",s.incident_store.list(),"Retained incident summaries",detail="Analyst-assigned severity and lifecycle state.",lab=s.incident_lab)),
             guarded("Rule policy inventory","Current rule repository",rules),guarded("Custom rule evaluation","Session scan",scan)]
    ref=case_id if scope=="case" else None
    suffix="Exact case reference" if ref else "Retained local registry"
    out.extend([
        guarded("Quarantine registry",suffix,lambda:ledger("Quarantine registry",s.quarantine_store.list()["items"],suffix,ref,s.quarantine_store.lab)),
        guarded("Process response ledger",suffix,lambda:ledger("Process response ledger",s.process_response.events(),suffix,ref,True)),
        guarded("Isolation policy ledger",suffix,lambda:ledger("Isolation policy ledger",s.advanced_isolation.events(),suffix,ref,True))
    ])
    return out

def compute_summary(sources):
    alerts=Counter();cases=Counter();states=Counter();review_actions=0;total=0;available=0
    for src in sources:
        total+=src["retained"];available+=src["status"]=="available"
        for item in src["records"]:
            r=item["data"]
            if src["name"]=="Detection review leads":alerts[str(r.get("severity","unknown"))]+=1
            if src["name"] in ("Incident inventory","Incident case"):
                cases[str(r.get("severity","unknown"))]+=1;states[str(r.get("state","unknown"))]+=1
            if src["name"] in ("Process response ledger","Isolation policy ledger") and r.get("outcome") in ("unverified","review","failed"):review_actions+=1
            if src["name"]=="Quarantine registry" and r.get("state")=="review":review_actions+=1
    return dict(records=total,sources=len(sources),complete_sources=available,attention_sources=len(sources)-available,detection_severity=dict(alerts),
                case_severity=dict(cases),case_states=dict(states),response_review_records=review_actions)
def recommendations(sources,summary):
    out=[]
    if summary["attention_sources"]:out.append("Review partial/unavailable/not-captured sources before drawing negative conclusions.")
    if summary["detection_severity"]:out.append("Triage retained detection review leads against relevant endpoint context; preserve original evidence.")
    if summary["case_states"]:out.append("Review incident ownership, lifecycle state and outstanding analyst actions.")
    if summary["response_review_records"]:out.append("Investigate response registry entries that require review; do not assume containment succeeded.")
    if not out:out.append("No retained review lead in this scoped report requires automatic action. Continue evidence collection as appropriate.")
    return out
def compile_report(server,q):
    if not isinstance(q,dict):raise ValueError("Expected report request")
    scope=q.get("scope")
    if scope not in ("operations","case"):raise ValueError("Select report scope")
    title=safe_text(q.get("title",""),120,True);analyst=safe_text(q.get("analyst",""),80);note=safe_text(q.get("note",""),1500)
    case=q.get("case_id") if scope=="case" else None
    if scope=="case" and (not isinstance(case,str) or not re.fullmatch(r"INC-[A-F0-9]{12}",case)):raise ValueError("Select valid case")
    sources=build_sources(server,scope,case)
    # Enforce a global bounded archive: preserve source coverage and mark omissions.
    remaining=MAX_REPORT_BYTES-96*1024
    for src in sources:
        kept=[]
        for record in src["records"]:
            n=len(encoded(record))+2
            if n<=remaining:kept.append(record);remaining-=n
            else:src["omitted"]+=1
        if len(kept)<len(src["records"]):
            src["status"]="partial" if src["status"]=="available" else src["status"]
            src["detail"]+=" Global report byte budget reached."
        src["records"]=kept;src["retained"]=len(kept)
    summary=compute_summary(sources)
    body=dict(schema=1,id="ES-REP-"+uuid.uuid4().hex[:12].upper(),created_at=now(),title=title,scope=scope,case_id=case,analyst=analyst,note=note,
              sources=sources,summary=summary,recommendations=recommendations(sources,summary),
              limitations=["Point-in-time and retained records only; no assertion of full telemetry coverage or confirmed compromise.",
                           "Lab registries and analyst statements are distinguished from measured observations; containment is not whole-device enforcement.",
                           "SHA-256 detects changes relative to this snapshot, not authenticity or independent chain of custody."])
    return {"body":body,"sha256":hashobj(body)}
def verify(report):
    try:return report["sha256"]==hashobj(report["body"]) and all(x["sha256"]==hashobj(x["data"]) for src in report["body"]["sources"] for x in src["records"])
    except (KeyError,TypeError,ValueError):return False
class ReportStore:
    def __init__(self,path=DEFAULT_DB,temporary=False):self.path=Path(path);self.temporary=temporary
    def connect(self):
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        c=sqlite3.connect(self.path,timeout=5)
        try:
            c.execute("CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, created TEXT, header TEXT NOT NULL, payload BLOB NOT NULL)")
            c.commit()
            if os.name!="nt":os.chmod(self.path,0o600)
            return c
        except Exception:c.close();raise
    def list(self):
        c=self.connect()
        try:return [json.loads(r[0]) for r in c.execute("SELECT header FROM reports ORDER BY created DESC")]
        finally:c.close()
    def get(self,id):
        if not isinstance(id,str) or not ID.fullmatch(id):raise ValueError("Invalid report ID")
        c=self.connect()
        try:r=c.execute("SELECT payload FROM reports WHERE id=?",(id,)).fetchone()
        finally:c.close()
        if r is None:raise Missing("Report not found")
        data=json.loads(r[0])
        if not verify(data) or data["body"]["id"]!=id:raise ReportConflict("Report integrity check failed; preserve archive for review")
        return data
    def create(self,server,q):
        c=self.connect()
        try:
            with c:
                c.execute("BEGIN IMMEDIATE")
                if c.execute("SELECT COUNT(*) FROM reports").fetchone()[0]>=MAX_REPORTS:raise ReportConflict("Report archive capacity reached; preserve/export existing reports.")
                report=compile_report(server,q);body=report["body"];raw=encoded(report)
                if len(raw)>MAX_REPORT_BYTES:raise ReportConflict("Report exceeds archive limit")
                header=pick(body,("id","title","created_at","scope","case_id","summary"))|{"sha256":report["sha256"]}
                c.execute("INSERT INTO reports VALUES(?,?,?,?)",(body["id"],body["created_at"],encoded(header),raw))
            return report
        finally:c.close()

def report_lines(report):
    b=report["body"];u=b["summary"]
    lines=[("heading",b["title"]),("text","Report ID: "+b["id"]),("text","Created UTC: "+b["created_at"]),("text","Scope: "+b["scope"]+" | Case: "+str(b["case_id"] or "Not selected")),("text","Analyst: "+(b["analyst"] or "Not specified")),
           ("heading","Executive summary"),("text",f"{u['records']} retained records | {u['complete_sources']}/{u['sources']} sources available without reported omissions | {u['attention_sources']} sources need coverage review"),
           ("text","Detection review leads by severity: "+json.dumps(u["detection_severity"],ensure_ascii=False)),("text","Incident severity (analyst assigned): "+json.dumps(u["case_severity"],ensure_ascii=False)),("text","Incident states: "+json.dumps(u["case_states"],ensure_ascii=False)),
           ("text",f"Retained response records requiring review: {u['response_review_records']}"),("heading","Evidence provenance")]
    for s in b["sources"]:
        lines.extend([("sub",s["name"]+" | "+s["status"].upper()),("text",f"Scope: {s['scope']} | Retained: {s['retained']} | Total: {s['total'] if s['total'] is not None else 'unknown'} | Omitted by report: {s['omitted']} | Lab: {'yes' if s['lab'] else 'not flagged'}"),("text","Capture UTC: "+(s["captured_at"] or "Not recorded")),("text",s["detail"] or "Retained source records.")])
    if b["note"]:lines.extend([("heading","Analyst statement (not measured evidence)"),("text",b["note"])])
    lines.extend([("heading","Recommended review priorities")]+[("text","- "+v) for v in b["recommendations"]]+[("heading","Scope and integrity limitations")]+[("text","- "+v) for v in b["limitations"]]+[("text","Report SHA-256: "+report["sha256"]),("text","Complete UTF-8 evidence records and individual hashes are in report.json. PDF is the executive summary; unsupported glyphs may be replaced.")])
    return lines
def pdf(report):
    # Dependency-free, printable PDF with standard Helvetica fonts and page flow.
    def literal(v):
        return b"("+v.encode("cp1252","replace").replace(b"\\",b"\\\\").replace(b"(",b"\\(").replace(b")",b"\\)").replace(b"\r",b" ").replace(b"\n",b" ")+b")"
    def text_at(x,y,v,size=10,bold=False,color="0.12 0.20 0.29"):
        return f"BT /{'F2' if bold else 'F1'} {size} Tf {color} rg 1 0 0 1 {x} {y} Tm ".encode()+literal(v)+b" Tj ET\n"
    pages=[];page=[];y=639
    u=report["body"]["summary"]
    for x,number,title in [(46,str(u["records"]),"RETAINED RECORDS"),(218,f"{u['complete_sources']}/{u['sources']}","AVAILABLE SOURCES"),(390,str(u["attention_sources"]),"COVERAGE REVIEW")]:
        page.append(f"0.92 0.96 0.97 rg {x} 661 159 61 re f\n0.09 0.52 0.58 rg {x} 719 159 3 re f\n".encode())
        page.append(text_at(x+10,694,number,21,True,"0.04 0.33 0.42"))
        page.append(text_at(x+10,675,title,9,True))
    def wrap(value,size,bold):
        # Conservative Helvetica widths; allow normal text to use the full page.
        def w(c):
            return (.95 if c in "MW@%&" else .30 if c in " .,iIl!|:;'" else .66 if c.isupper() else .57)*size*(1.06 if bold else 1.0)
        out=[];line="";width=0
        for word in str(value).split():
            for chunk in textwrap.wrap(word,width=max(30,int(490/(size*.95))),break_long_words=True,break_on_hyphens=False) if sum(w(c) for c in word)>490 else [word]:
                cw=sum(w(c) for c in chunk)
                if line and width+w(" ")+cw>490:
                    out.append(line);line="";width=0
                line+=(" " if line else "")+chunk;width=sum(w(c) for c in line)
        return out+[line] if line else out or [""]
    def push():
        nonlocal page,y
        pages.append(b"".join(page));page=[];y=724
    for kind,value in report_lines(report):
        size={"heading":16,"sub":11,"text":10}[kind];height=size+5
        for t in wrap(value,size,kind!="text"):
            if y-height<54:push()
            page.append(text_at(46,y,t,size,kind!="text","0.04 0.33 0.42" if kind!="text" else "0.12 0.20 0.29"));y-=height
        y-=8 if kind=="heading" else 3
    if page:push()
    objs=[b"<< /Type /Catalog /Pages 2 0 R >>",b"",b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
    kids=[]
    for i,p in enumerate(pages,1):
        p=b"0.06 0.15 0.22 rg 0 742 595 100 re f\n"+text_at(46,798,"CYBERSENTINEL  /  ENDPOINTSHIELD",17,True,"1 1 1")+text_at(46,773,"SECURITY EVIDENCE REPORT  |  PRIVATE",10,False,"0.63 0.86 0.9")+p+text_at(46,30,report["body"]["id"]+f"  |  Page {i} / {len(pages)}",9)
        page_id=len(objs)+1;stream_id=page_id+1;kids.append(f"{page_id} 0 R")
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {stream_id} 0 R >>".encode())
        objs.append(f"<< /Length {len(p)} >>\nstream\n".encode()+p+b"endstream")
    objs[1]=f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(pages)} >>".encode()
    out=bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");offsets=[0]
    for i,obj in enumerate(objs,1):
        offsets.append(len(out));out.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
    xref=len(out);out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    out.extend(b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets[1:]))
    out.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(out)
def html_report(report):
    esc=lambda x:html.escape(str(x),quote=True)
    lines="".join(f"<{tag}>{esc(v)}</{tag}>" for k,v in report_lines(report) for tag in [{"heading":"h2","sub":"h3","text":"p"}[k]])
    body=report["body"]
    evidence="".join("<section><h3>"+esc(s["name"])+"</h3>"+ "".join("<details><summary>"+esc(x["sha256"])+"</summary><pre>"+esc(json.dumps(x["data"],ensure_ascii=False,indent=2))+"</pre></details>" for x in s["records"])+"</section>" for s in body["sources"])
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><title>'+esc(body["title"])+'</title><style>body{font:15px system-ui;color:#153047;max-width:950px;margin:40px auto;padding:0 20px}header{background:#102c3b;color:white;padding:24px}h2{color:#126275;border-bottom:1px solid #b1d1d9;padding-top:22px}p{line-height:1.55}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eff5f7;padding:12px}summary{overflow-wrap:anywhere;cursor:pointer}details{margin:7px 0}@media print{details{break-inside:avoid}}</style><header><h1>CYBERSENTINEL / ENDPOINTSHIELD</h1>PRIVATE SECURITY EVIDENCE REPORT</header>'+lines+'<h2>Retained evidence records</h2>'+evidence+'</html>').encode()
def csv_report(report):
    out=StringIO(newline="");writer=csv.writer(out)
    writer.writerow(["source","status","record_sha256","record_json"])
    def sanitize(v):
        v=str(v)
        return "'"+v if v.lstrip().startswith(("=","+","-","@","\t","\r")) else v
    for s in report["body"]["sources"]:
        for r in s["records"]:writer.writerow([sanitize(s["name"]),sanitize(s["status"]),r["sha256"],sanitize(encoded(r["data"]).decode())])
    return out.getvalue().encode("utf-8-sig")
def bundle(report):
    if not verify(report):raise ReportConflict("Report integrity check failed")
    files={"report.pdf":pdf(report),"report.html":html_report(report),"report.json":encoded(report),"evidence.csv":csv_report(report)}
    manifest={"schema":1,"report_id":report["body"]["id"],"report_sha256":report["sha256"],"files":{k:{"sha256":digest(v),"bytes":len(v)} for k,v in files.items()},"note":"Unsigned hash manifest; independent trusted checksum required to establish provenance."}
    files["manifest.json"]=encoded(manifest)
    out=BytesIO()
    with ZipFile(out,"w",ZIP_DEFLATED) as z:
        for k,v in files.items():z.writestr(k,v)
    return out.getvalue()
def verify_bundle(path,expected=None):
    names={"report.pdf","report.html","report.json","evidence.csv","manifest.json"}
    try:
        with ZipFile(path) as z:
            if set(z.namelist())!=names or len(z.namelist())!=len(names) or sum(i.file_size for i in z.infolist())>20*1024*1024:return False
            m=json.loads(z.read("manifest.json"))
            if set(m["files"])!=names-{"manifest.json"}:return False
            for n,v in m["files"].items():
                raw=z.read(n)
                if len(raw)!=v["bytes"] or digest(raw)!=v["sha256"]:return False
            r=json.loads(z.read("report.json"))
            return verify(r) and r["sha256"]==m["report_sha256"] and r["body"]["id"]==m["report_id"] and (expected is None or r["sha256"]==expected)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,AttributeError,BadZipFile):return False
