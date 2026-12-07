"""Private Settings launcher. Verification uses temporary policy and audit databases."""
import argparse,json,threading,webbrowser
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from urllib.parse import urlencode
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from dashboard_server import Server
from settings_policy import PolicyStore,PROFILES,verify
from audit_center import AuditStore

def verify_launch(server):
    base=f"http://127.0.0.1:{server.server_port}"
    def request(path,q=None,auth=True):
        headers={"Authorization":"Bearer "+server.token} if auth else {}
        if q is not None:headers["Content-Type"]="application/json"
        try:
            with urlopen(Request(base+path,data=json.dumps(q).encode() if q is not None else None,headers=headers),timeout=20) as r:return r.status,json.load(r)
        except HTTPError as e:
            with e:return e.code,json.load(e)
    assert request("/api/settings",auth=False)[0]==401
    status,s=request("/api/settings");assert status==200 and not s["drift"] and s["temporary"]
    r=s["runtime"];q={"op":"preview","expected_revision":r["revision"],"expected_sha256":r["sha256"],"values":PROFILES["high_visibility"]}
    assert request("/api/settings",q)[1]["preview"]
    assert request("/api/settings",dict(q,op="apply"))[0]==400
    status,changed=request("/api/settings",dict(q,op="apply",confirm="APPLY POLICY"))
    assert status==200 and changed["runtime"]["revision"]==1 and not changed["drift"]
    assert request("/api/settings",dict(q,op="apply",confirm="APPLY POLICY"))[0]==409
    status,network=request("/api/network");assert status==200 and network["limit"]==4096
    status,det=request("/api/detection");assert status==200 and any("10%" in x["description"] for x in det["rules"] if x["id"]=="ES-B03")
    status,export=request("/api/settings/export");assert status==200 and verify(export["history"])
    assert server.timeline_monitor.events.maxlen==1200
    r=changed["runtime"];status,rolled=request("/api/settings",{"op":"rollback","expected_revision":r["revision"],"expected_sha256":r["sha256"],"target_revision":0,"confirm":"APPLY POLICY"})
    assert status==200 and rolled["runtime"]["revision"]==2 and not rolled["drift"] and rolled["runtime"]["values"]==PROFILES["standard"]
    assert any(h["source"]=="network" and h["success"]==1 for h in rolled["health"]["sources"])
    assert PolicyStore(server.policy_store.path).history()[-1]==rolled["runtime"]
    assert any(e["module"]=="settings" and e["operation"]=="apply" and e["status"]==200 for e in server.audit_store.view()["events"])
    print("PASS: private access, preview, confirmed apply, stale rejection, live network cap and detection thresholds, health, export, persistence, rollback and audit.",flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--verify",action="store_true");p.add_argument("--no-browser",action="store_true");a=p.parse_args()
    with ExitStack() as stack:
        tmp=Path(stack.enter_context(TemporaryDirectory(prefix="endpointshield-settings-"))) if a.verify else None
        s=stack.enter_context(Server(0,PolicyStore(tmp/"policy.db",temporary=True) if tmp else None))
        if tmp:s.audit_store=AuditStore(tmp/"audit.db",temporary=True)
        t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        try:
            if a.verify:
                try:verify_launch(s)
                except Exception as exc:print("Verification incomplete:",type(exc).__name__,"— inspect the dashboard.",flush=True)
            url=f"http://127.0.0.1:{s.server_port}/settings#"+urlencode({"token":s.token})
            print("EndpointShield Settings ready. Keep terminal open. Port:",s.server_port,flush=True)
            if a.no_browser:print("Private URL (do not share):",url,flush=True)
            else:webbrowser.open(url,new=2)
            while t.is_alive():t.join(.5)
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
        finally:s.shutdown();t.join()
if __name__=="__main__":main()
