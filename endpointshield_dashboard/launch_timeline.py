"""Open a private EndpointShield Attack Timeline session without manual tokens."""
import argparse
import socket
import threading
import time
import webbrowser
from urllib.parse import urlencode

from dashboard_server import Server


def verify_capture(server):
    """Observe a benign loopback listener appearing and disappearing."""
    monitor = server.timeline_monitor

    def capture(label):
        data = monitor.collect()
        c = data["coverage"]["Network"]
        print(f"{label}: Network sampled={c['sampled']}, total={c.get('total')}, "
              f"partial={c['partial']}, reason={c['reason']}, "
              f"omitted records={data['omitted']}", flush=True)
        return data

    def found(payload, kind, port):
        return any(
            event["source"] == "Network"
            and event["kind"] == kind
            and (event["evidence"].get("local") or {}).get("port") == port
            and (event["evidence"].get("local") or {}).get("ip") == "127.0.0.1"
            and event["evidence"].get("state") == "LISTEN"
            for event in payload["events"]
        )

    capture("Baseline")
    opened = removed = False
    visible = False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as fixture:
        fixture.bind(("127.0.0.1", 0))
        fixture.listen(1)
        port = fixture.getsockname()[1]
        for attempt in range(3):
            time.sleep(0.5)
            observed = capture("Listener open")
            visible |= any(
                (entry["evidence"].get("local") or {}).get("port") == port
                and (entry["evidence"].get("local") or {}).get("ip") == "127.0.0.1"
                and entry["evidence"].get("state") == "LISTEN"
                for entry in (monitor.previous.get("Network") or {}).values()
            )
            opened |= found(observed, "newly_observed", port)
            if opened:
                break
    for attempt in range(3):
        time.sleep(0.5)
        closed = capture("Listener closed")
        removed |= found(closed, "no_longer_sampled", port)
        if removed:
            break
    print(f"Safe local capture check: port {port}; observed={opened}; "
          f"no longer sampled={removed}; visible in source={visible}", flush=True)
    if opened and removed:
        print("PASS: loopback capture verified.", flush=True)
    elif opened:
        print("PARTIAL: listener appeared in captured evidence; disappearance not verified.", flush=True)
    else:
        print("INCONCLUSIVE: listener change not retained; inspect coverage messages above.", flush=True)
    return port, opened


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Run a benign loopback observation check first")
    args = parser.parse_args()
    with Server(0) as server:
        params = {"token": server.token, "live": "1"}
        if args.verify:
            port, passed = verify_capture(server)
            if passed:
                params["search"] = str(port)
        url = f"http://127.0.0.1:{server.server_port}/timeline#{urlencode(params)}"
        print("EndpointShield private LIVE timeline ready. Keep this terminal open; Ctrl+C exits.", flush=True)
        print(f"Dashboard port: {server.server_port}", flush=True)

        def open_dashboard():
            if not webbrowser.open(url, new=2):
                print("Browser could not launch. Restart from a normal Windows desktop terminal.", flush=True)

        threading.Timer(0.3, open_dashboard).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("EndpointShield stopped.", flush=True)


if __name__ == "__main__":
    main()
