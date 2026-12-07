"""Launch EndpointShield's private managed quarantine workspace."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from quarantine import QuarantineStore

def verify(server,stack):
    tmp=stack.enter_context(TemporaryDirectory(prefix="endpointshield-quarantine-"))
    server.quarantine_store=store=QuarantineStore(Path(tmp),lab=True)
    store.list()
    name="benign-validation.txt"
    (store.inbox/name).write_bytes(b"EndpointShield harmless quarantine validation. Not malware.\n")
    p=store.mutate({"op":"inspect","name":name})
    r=store.mutate({"op":"contain",**p,"reason":"Explicit benign validation","confirm":"CONTAIN","case_ref":"LAB ONLY"})
    assert not (store.inbox/name).exists()
    r=store.mutate({"op":"restore","id":r["id"],"reason":"Verify benign recovered copy","confirm":"RESTORE"})
    assert r["state"]=="recovered" and (store.restored/r["recovered_name"]).read_bytes()==b"EndpointShield harmless quarantine validation. Not malware.\n"
    (store.inbox/"practice-sample.txt").write_text("Harmless operator practice sample.\n")
    print("PASS: actual harmless file moved, SHA-256 verified, recovered copy verified.",flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify",action="store_true",help="Isolated temporary harmless validation workspace")
    p.add_argument("--no-browser",action="store_true")
    a=p.parse_args()
    with ExitStack() as stack:
        s=stack.enter_context(Server(0))
        if a.verify:verify(s,stack)
        url=f"http://127.0.0.1:{s.server_port}/quarantine#"+urlencode({"token":s.token})
        print(f"EndpointShield Quarantine Management ready on port {s.server_port}. Keep terminal open.",flush=True)
        if a.no_browser:print("Private session URL (do not share): "+url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
