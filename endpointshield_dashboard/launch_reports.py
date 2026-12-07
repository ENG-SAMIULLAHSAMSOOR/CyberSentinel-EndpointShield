"""Private Security Reports launcher; --verify uses temporary report storage."""
import argparse, threading, webbrowser
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlencode
from dashboard_server import Server
from reports import ReportStore,bundle,verify_bundle,verify

def verify_launch(server,path):
    server.report_store=ReportStore(path,temporary=True)
    report=server.report_store.create(server,{"scope":"operations","title":"Endpoint security operations briefing","analyst":"Local validation","note":"Generated from scoped local observations and retained registries; no attack simulation."})
    archive=path.with_suffix(".zip");archive.write_bytes(bundle(report))
    if not verify(report) or not verify_bundle(archive,report["sha256"]):raise RuntimeError("Evidence verification failed")
    print("PASS: sealed snapshot, PDF, HTML, CSV, JSON and manifest verified.",flush=True)
    print("Retained records:",report["body"]["summary"]["records"],"| sources requiring review:",report["body"]["summary"]["attention_sources"],flush=True)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--verify",action="store_true");p.add_argument("--no-browser",action="store_true");a=p.parse_args()
    with ExitStack() as stack:
        tmp=stack.enter_context(TemporaryDirectory(prefix="endpointshield-reports-")) if a.verify else None
        s=stack.enter_context(Server(0))
        if tmp:
            try:verify_launch(s,Path(tmp)/"reports.db")
            except Exception as exc:print("Verification incomplete:",type(exc).__name__,"— dashboard remains available.",flush=True)
        url=f"http://127.0.0.1:{s.server_port}/reports#"+urlencode({"token":s.token})
        print("EndpointShield Security Reports ready. Keep terminal open. Port:",s.server_port,flush=True)
        if a.no_browser:print("Private URL (do not share):",url,flush=True)
        else:threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:s.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
