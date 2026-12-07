"""Private local case management launcher; optional isolated practice store."""
import argparse
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from incidents import IncidentStore, candidate_records

def verify(server, stack):
    temp=stack.enter_context(TemporaryDirectory(prefix="endpointshield-cases-"))
    server.incident_store=IncidentStore(Path(temp)/"practice.sqlite3")
    server.incident_lab=True
    store=server.incident_store
    row=store.mutate({"op":"create","title":"BENIGN VALIDATION — incident workflow","severity":"informational","owner":"Practice analyst","description":"Isolated exercise only; no attack or threat asserted."})
    row=store.mutate({"op":"update","id":row["id"],"revision":row["revision"],"state":"triage"})
    fixture={"id":"PRACTICE-1","subject":"Illustrative evidence","title":"Synthetic workflow validation","lab":True}
    records=candidate_records([fixture],{})
    r=records[0]
    row=store.mutate({"op":"attach","id":row["id"],"revision":row["revision"],"source":r["source"],"reference":r["id"],"sha256":r["sha256"]},records)
    assert row["audit_valid"] and store.get(row["id"])["evidence"][0]["lab"]
    print("PASS: isolated case creation, transition, evidence attachment and integrity check. Synthetic evidence only.",flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify",action="store_true",help="Isolated temporary practice store; discarded when launcher exits")
    parser.add_argument("--no-browser",action="store_true")
    args=parser.parse_args()
    with ExitStack() as stack:
        server=stack.enter_context(Server(0))
        if args.verify:verify(server,stack)
        url=f"http://127.0.0.1:{server.server_port}/incidents#"+urlencode({"token":server.token,"live":"1"})
        print(f"EndpointShield Incident Management ready on port {server.server_port}. Keep terminal open.",flush=True)
        if args.no_browser:print("Private session URL (do not share): "+url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:server.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
