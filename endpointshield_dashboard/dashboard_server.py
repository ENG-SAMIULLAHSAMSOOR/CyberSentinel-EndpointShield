"""EndpointShield dashboard milestone: local read-only snapshot server."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import secrets
import socket
import threading
import time
import webbrowser

import psutil
from activity import ActivityMonitor
from inventory import collect_inventory
from agent_status import AgentMonitor
from process_explorer import ProcessMonitor
from network_inventory import collect_network
from detection import DetectionMonitor
import malware
import native_malware
from ransomware import Monitor as RansomwareMonitor

ROOT = Path(__file__).resolve().parent
ASSETS = {"/ransomware": ("ransomware.html", "text/html; charset=utf-8"),
          "/ransomware.css": ("ransomware.css", "text/css; charset=utf-8"),
          "/ransomware.js": ("ransomware.js", "text/javascript; charset=utf-8"),
          "/malware": ("malware.html", "text/html; charset=utf-8"),
          "/malware.css": ("malware.css", "text/css; charset=utf-8"),
          "/malware.js": ("malware.js", "text/javascript; charset=utf-8"),
          "/malware-native.js": ("malware-native.js", "text/javascript; charset=utf-8"),
          "/alerts": ("alerts.html", "text/html; charset=utf-8"),
          "/behavior": ("behavior.html", "text/html; charset=utf-8"),
          "/detection.css": ("detection.css", "text/css; charset=utf-8"),
          "/detection.js": ("detection.js", "text/javascript; charset=utf-8"),
          "/network": ("network.html", "text/html; charset=utf-8"),
          "/network.css": ("network.css", "text/css; charset=utf-8"),
          "/network.js": ("network.js", "text/javascript; charset=utf-8"),
          "/processes": ("processes.html", "text/html; charset=utf-8"),
          "/processes.css": ("processes.css", "text/css; charset=utf-8"),
          "/processes.js": ("processes.js", "text/javascript; charset=utf-8"),
          "/agents": ("agents.html", "text/html; charset=utf-8"),
          "/agents.css": ("agents.css", "text/css; charset=utf-8"),
          "/agents.js": ("agents.js", "text/javascript; charset=utf-8"),
          "/inventory": ("inventory.html", "text/html; charset=utf-8"),
          "/inventory.css": ("inventory.css", "text/css; charset=utf-8"),
          "/inventory.js": ("inventory.js", "text/javascript; charset=utf-8"),
          "/activity": ("activity.html", "text/html; charset=utf-8"),
          "/activity.css": ("activity.css", "text/css; charset=utf-8"),
          "/activity.js": ("activity.js", "text/javascript; charset=utf-8"),
          "/": ("index.html", "text/html; charset=utf-8"),
          "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
          "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8")}
MAX_ROWS = 500
CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"


def utc(value: float | None = None) -> str:
    return (datetime.now(timezone.utc) if value is None else datetime.fromtimestamp(value, timezone.utc)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def collect_snapshot() -> dict:
    start = time.monotonic()
    processes = []
    skipped = 0
    for process in psutil.process_iter(["pid", "ppid", "name", "create_time"], ad_value=None):
        try:
            info = process.info
            if info["pid"] is None or info["ppid"] is None or info["name"] is None:
                skipped += 1
                continue
            processes.append({"pid": int(info["pid"]), "ppid": int(info["ppid"]),
                              "name": str(info["name"])[:200],
                              "created": utc(info["create_time"]) if info["create_time"] is not None else None})
        except (psutil.Error, OSError, ValueError, OverflowError):
            skipped += 1
    connections = None
    connection_status = "available"
    try:
        connections = len(psutil.net_connections(kind="inet"))
    except (psutil.Error, OSError):
        connection_status = "unavailable"
    processes.sort(key=lambda p: p["pid"])
    return {"captured_at": utc(), "hostname": socket.gethostname()[:200],
            "process_count": len(processes), "processes": processes[:MAX_ROWS],
            "processes_skipped": skipped, "process_sample_truncated": len(processes) > MAX_ROWS,
            "connection_count": connections, "connection_status": connection_status,
            "collection_ms": round((time.monotonic()-start)*1000, 1),
            "source": "local_psutil_snapshot", "mode": "read_only"}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 8783):
        self.token = secrets.token_urlsafe(32)
        self.snapshot_lock = threading.Lock()
        self.activity = ActivityMonitor()
        self.agent_monitor = AgentMonitor()
        self.process_monitor = ProcessMonitor()
        self.detection_monitor = DetectionMonitor()
        self.ransomware_monitor = RansomwareMonitor()
        super().__init__(("127.0.0.1", port), Handler)
        self.expected_host = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    server_version = "EndpointShieldDashboard/0.1"
    sys_version = ""

    def log_message(self, format, *args):
        # Avoid logging request headers, tokens or private telemetry.
        pass

    def send_body(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def reply(self, status: int, data: dict):
        self.send_body(status, json.dumps(data, allow_nan=False).encode("utf-8"), "application/json; charset=utf-8")

    def valid_host(self):
        if self.headers.get("Host") != self.server.expected_host:
            self.reply(400, {"error": "Invalid Host"})
            return False
        return True

    def do_GET(self):
        if not self.valid_host():
            return
        if self.path in ASSETS:
            name, content_type = ASSETS[self.path]
            self.send_body(200, (ROOT / name).read_bytes(), content_type)
        elif self.path in ("/api/snapshot", "/api/activity", "/api/inventory", "/api/agents", "/api/processes", "/api/network", "/api/detection", "/api/malware", "/api/malware-lab", "/api/malware-native", "/api/ransomware"):
            provided = self.headers.get("Authorization", "")
            if not hmac.compare_digest(provided.encode("utf-8"), ("Bearer " + self.server.token).encode("ascii")):
                self.reply(401, {"error": "Local session token required"})
                return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503, {"error": "Collection busy; retry next interval"})
                return
            try:
                payload = (self.server.process_monitor.collect() if self.path == "/api/processes" else
                           collect_network() if self.path == "/api/network" else
                           self.server.detection_monitor.collect() if self.path == "/api/detection" else
                           malware.collect() if self.path == "/api/malware" else
                           malware.lab() if self.path == "/api/malware-lab" else
                           native_malware.collect() if self.path == "/api/malware-native" else
                           self.server.ransomware_monitor.collect() if self.path == "/api/ransomware" else collect_snapshot())
                if self.path == "/api/activity":
                    payload = self.server.activity.update(payload)
                elif self.path == "/api/inventory":
                    payload = collect_inventory(payload)
                elif self.path == "/api/agents":
                    payload = self.server.agent_monitor.update(payload)
            except Exception:
                self.reply(503, {"error": "Collection unavailable"})
            else:
                self.reply(200, payload)
            finally:
                self.server.snapshot_lock.release()
        else:
            self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if self.valid_host():
            self.reply(405, {"error": "Read-only server"})

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_POST


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8783)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    with Server(args.port) as server:
        url = f"http://127.0.0.1:{server.server_port}/#token={server.token}"
        print("CYBERSENTINEL ENDPOINTSHIELD | DASHBOARD READY")
        print(f"Open in your local browser (private session URL):\n{url}")
        print("Demo mode starts first. Click Live mode to collect local read-only samples.")
        print("Do not share the session URL or live telemetry. Ctrl+C stops the server.")
        if not args.no_browser:
            threading.Timer(0.5, lambda: webbrowser.open(url)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nEndpointShield stopped.")


if __name__ == "__main__":
    main()
