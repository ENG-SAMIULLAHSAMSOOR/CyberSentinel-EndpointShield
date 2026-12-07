"""Launch private Rule Management; verification uses a temporary repository."""
import argparse, threading, webbrowser
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from dashboard_server import Server
from rules_engine import RuleStore,TEMPLATES,collect
def verify(s,path):
    s.rules_store=store=RuleStore(path,temporary=True)
    for template in TEMPLATES:
        d=store.change({"op":"create","rule":template})
        id=d["audit"][0]["id"];r=next(r for r in d["rules"] if r["id"]==id)
        d=store.change({"op":"test","id":id,"version":r["version"],"fixtures":template["fixtures"]})
        r=next(r for r in d["rules"] if r["id"]==id)
        if not r["test"]["passed"]:
            print("REVIEW: starter fixture failed:",template["name"],flush=True);continue
        store.change({"op":"enable","id":id,"version":r["version"],"confirm":"ENABLE"})
        print("PASS:",template["name"],"— positive and negative fixtures",flush=True)
    result=store.change({"op":"scan"},collect)["latest"]
    print("Live evaluation:",len(result["summary"]),"rules;",sum(r["match"] for r in result["summary"]),"review leads;",sum(r["unknown"] for r in result["summary"]),"unknown evaluations",flush=True)
    for source,c in result["coverage"].items():print(source,":",c["sampled"],"sampled; available =",c["available"],flush=True)
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--verify",action="store_true");p.add_argument("--no-browser",action="store_true");a=p.parse_args()
    with ExitStack() as stack:
        tmp=stack.enter_context(TemporaryDirectory(prefix="endpointshield-rules-")) if a.verify else None
        s=stack.enter_context(Server(0))
        if tmp:
            try:verify(s,Path(tmp)/"rules.db")
            except Exception as exc:print("Verification incomplete:",type(exc).__name__,"— inspect the dashboard.",flush=True)
        url=f"http://127.0.0.1:{s.server_port}/rules#"+urlencode({"token":s.token})
        print("EndpointShield Rules Management ready. Keep terminal open. Port:",s.server_port,flush=True)
        if a.no_browser:print("Private URL (do not share):",url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
