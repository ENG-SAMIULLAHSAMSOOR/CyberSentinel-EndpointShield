"""Launch the advanced four-channel private loopback lab."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from isolation_advanced import AdvancedIsolation, Conflict

def verify(server, path):
    lab=server.advanced_isolation=AdvancedIsolation(path, temporary=True)
    def action(op, **kw):
        return lab.mutate(dict(op=op, session=lab.session, revision=lab.revision,
            confirm=op.upper(), reason="Benign owned-loopback validation", case_ref="LAB ONLY", **kw))
    try:
        result=action("start")
        if result["state"]!="verified":
            print("INCONCLUSIVE: baseline requires review.",flush=True)
            return False
        for profile in ("restrict_transfer","isolate_data","monitor","contain_workload"):
            plan=action("preview",profile=profile)["plan"]
            result=action("apply",plan_id=plan["id"])
            print(profile+": "+", ".join(c["channel"]+"="+c["result"] for c in result["verification"]["channels"]),flush=True)
            if result["state"]!="verified":
                print("INCONCLUSIVE: measured outcome differs from policy. Dashboard remains available.",flush=True)
                return False
        print("PASS: selective restriction, full data containment, recovery and management reachability.",flush=True)
        return True
    except (Conflict,OSError) as exc:
        print("INCONCLUSIVE: "+str(exc)+". Dashboard remains available.",flush=True)
        return False

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true",help="Run a temporary benign validation; leave the measured lab available")
    p.add_argument("--no-browser",action="store_true")
    a=p.parse_args()
    with ExitStack() as stack:
        db=Path(stack.enter_context(TemporaryDirectory(prefix="endpointshield-advanced-")))/"lab.sqlite3" if a.verify else None
        s=stack.enter_context(Server(0))
        if db:verify(s,db)
        url=f"http://127.0.0.1:{s.server_port}/isolation#"+urlencode({"token":s.token})
        print(f"EndpointShield Advanced Isolation ready on port {s.server_port}. Keep terminal open.",flush=True)
        if a.no_browser:print("Private session URL (do not share): "+url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)

if __name__=="__main__":main()
