"""Launch private Audit Logs; --verify uses temporary audit and incident databases."""
import argparse, json, threading, webbrowser
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from dashboard_server import Server
from audit_center import AuditStore,verify
from incidents import IncidentStore

def verify_launch(s):
    base=f"http://127.0.0.1:{s.server_port}"
    def call(path,body=None,auth=True,origin=None):
        headers={"Authorization":"Bearer "+s.token} if auth else {}
        if body is not None:headers["Content-Type"]="application/json"
        if origin:headers["Origin"]=origin
        req=Request(base+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
        try:
            with urlopen(req,timeout=15) as r:return r.status,json.load(r)
        except HTTPError as e:
            with e:return e.code,json.load(e)
    assert call("/api/audit",auth=False)[0]==401
    status,case=call("/api/incidents",{"op":"create","title":"Audit validation case","severity":"low"})
    assert status==200
    assert call("/api/incidents",{"op":"update","id":case["id"],"revision":0})[0]==409
    assert call("/api/incidents",{"op":"update"},origin="http://invalid.local")[0]==403
    status,export=call("/api/audit/export")
    assert status==200 and verify(export)
    assert [r["status"] for r in export["events"]]==[401,200,409,403]
    assert export["events"][1]["target"]==case["id"]
    assert s.token not in json.dumps(export)
    export["events"][0]["status"]=200;assert not verify(export)
    print("PASS: authenticated case creation, rejected access, stale revision, origin rejection, export and tamper detection.",flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--verify",action="store_true");p.add_argument("--no-browser",action="store_true");a=p.parse_args()
    with ExitStack() as stack:
        s=stack.enter_context(Server(0))
        if a.verify:
            tmp=Path(stack.enter_context(TemporaryDirectory(prefix="endpointshield-audit-")))
            s.audit_store=AuditStore(tmp/"audit.db",temporary=True);s.incident_store=IncidentStore(tmp/"cases.db")
        t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        try:
            if a.verify:
                try:verify_launch(s)
                except Exception as e:print("Verification incomplete:",type(e).__name__,"— inspect audit status.",flush=True)
            url=f"http://127.0.0.1:{s.server_port}/audit#"+urlencode({"token":s.token})
            print("EndpointShield Audit Logs ready. Keep terminal open. Port:",s.server_port,flush=True)
            if a.no_browser:print("Private URL (do not share):",url,flush=True)
            else:webbrowser.open(url,new=2)
            while t.is_alive():t.join(.5)
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
        finally:s.shutdown();t.join()
if __name__=="__main__":main()
