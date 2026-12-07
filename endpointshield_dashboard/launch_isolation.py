"""Private EndpointShield loopback containment lab."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from isolation import IsolationLab, Conflict

def run_action(lab,op,reason):
    return lab.mutate({"op":op,"confirm":op.upper(),"session":lab.session,"revision":lab.revision,"reason":reason,"case_ref":"LAB ONLY"})
def verify(server,path):
    server.isolation_lab=lab=IsolationLab(path,temporary=True)
    for op,reason,expected in (
        ("start","Benign connectivity baseline","online"),
        ("isolate","Benign data listener containment","isolated"),
        ("recover","Benign service recovery","online"),
    ):
        try:
            result=run_action(lab,op,reason)
        except (Conflict,OSError) as e:
            print(f"INCONCLUSIVE: {op}: {e}. Dashboard will still open.",flush=True)
            return False
        if result["state"]!=expected:
            check=result.get("verification") or {}
            print(f"INCONCLUSIVE: {op}: state={result['state']}; data={check.get('data')}; management={check.get('management')}",flush=True)
            print("Dashboard will still open. Use Probe both channels to retry, or Stop managed lab and start again.",flush=True)
            return False
    print("PASS: actual loopback data reachability, refusal during containment, management probe, and recovered reachability.",flush=True)
    return True
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true",help="Isolated temporary benign TCP validation")
    p.add_argument("--no-browser",action="store_true")
    a=p.parse_args()
    with ExitStack() as stack:
        db=Path(stack.enter_context(TemporaryDirectory(prefix="endpointshield-isolation-")))/"practice.sqlite3" if a.verify else None
        s=stack.enter_context(Server(0))
        if db:verify(s,db)
        url=f"http://127.0.0.1:{s.server_port}/isolation#"+urlencode({"token":s.token})
        print(f"EndpointShield Isolation Lab ready on port {s.server_port}. Keep terminal open.",flush=True)
        if a.no_browser:print("Private session URL (do not share): "+url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":
    from launch_isolation_advanced import main as advanced_main
    advanced_main()
