"""Start a private local threat-intelligence workspace; optional benign validation."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import socket
import threading
import time
from urllib.parse import urlencode
import webbrowser
from dashboard_server import Server
from intel import load_feed, lab_feed

def verify(server, stack):
    server.intel_monitor.override=lab_feed()
    listener=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
    listener.bind(("127.0.0.1",0));listener.listen(1)
    client=stack.enter_context(socket.create_connection(listener.getsockname(),timeout=3))
    peer,_=listener.accept();stack.enter_context(peer)
    for _ in range(3):
        time.sleep(.4)
        data=server.intel_monitor.collect()
        if any((m["evidence"].get("remote") or {}).get("port")==listener.getsockname()[1] and m["value"]=="127.0.0.1" for m in data["matches"]):
            print("PASS: actual local TCP peer matched benign lab indicator.",flush=True)
            print("Benign fixture remains open until this terminal stops.",flush=True)
            return True
    print("INCONCLUSIVE: local socket not visible in bounded collection.",flush=True)
    return False

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    g=parser.add_mutually_exclusive_group()
    g.add_argument("--feed",type=Path,help="Use this local JSON feed for this server session")
    g.add_argument("--verify",action="store_true",help="Run a separate benign loopback validation; no threat claims")
    args=parser.parse_args()
    with ExitStack() as stack:
        server=stack.enter_context(Server(0))
        if args.feed:
            result=load_feed(args.feed)
            if result["status"]!="loaded":parser.error("Feed rejected: "+result["reason"])
            server.intel_monitor.feed_path=args.feed.resolve()
            print(f"Validated {len(result['rows'])} indicators.",flush=True)
        if args.verify:
            verify(server, stack)
            # Lab feed is explicit, session-local, and never replaces operator data.
        url=f"http://127.0.0.1:{server.server_port}/intel#"+urlencode({"token":server.token,"live":"1"})
        print(f"EndpointShield Threat Intelligence ready on port {server.server_port}. Keep terminal open.",flush=True)
        threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:server.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
