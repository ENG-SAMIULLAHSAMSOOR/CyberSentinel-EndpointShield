"""Launch private Process Response workspace. Optional isolated benign validation."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from process_response import ProcessResponse

def verify(server,path):
    server.process_response=store=ProcessResponse(path,lab=True)
    c=store.mutate({"op":"launch","confirm":"START"})
    r=store.mutate({"op":"terminate","id":c["id"],"pid":c["pid"],"created":c["created"],"reason":"Explicit harmless validation","case_ref":"LAB ONLY","confirm":"TERMINATE"})
    assert r["outcome"]=="exit_observed" and r["state"]=="exited"
    c=store.mutate({"op":"launch","confirm":"START"})
    print(f"PASS: managed test child exit observed; another harmless fixture (PID {c['pid']}) is ready for practice.",flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true",help="Perform actual termination of a harmless owned child in an isolated temporary ledger")
    p.add_argument("--no-browser",action="store_true")
    a=p.parse_args()
    with ExitStack() as stack:
        path=Path(stack.enter_context(TemporaryDirectory(prefix="endpointshield-response-")))/"practice.sqlite3" if a.verify else None
        s=stack.enter_context(Server(0))
        if path:verify(s,path)
        url=f"http://127.0.0.1:{s.server_port}/response-process#"+urlencode({"token":s.token})
        print(f"EndpointShield Process Response ready on port {s.server_port}. Keep terminal open.",flush=True)
        if a.no_browser:print("Private session URL (do not share): "+url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
