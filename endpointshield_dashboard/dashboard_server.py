"""EndpointShield dashboard milestone: local snapshot server and incident registry."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import re
import sqlite3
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
import fim
from hunting import HuntingMonitor
from timeline import TimelineMonitor
from attack import AttackMonitor
from intel import IntelMonitor
from settings_policy import PolicyStore, PolicyConflict, OperationalHealth, BASE, DEFAULT, BOUNDS, PROFILES, diff
from audit_center import AuditStore, history as audit_history
from reports import ReportStore, ReportConflict, pdf as report_pdf, bundle as report_bundle
from rules_engine import RuleStore, RuleConflict, collect as collect_rule_source
from isolation_advanced import AdvancedIsolation
from isolation import IsolationLab, Conflict as IsolationConflict
from process_response import ProcessResponse, Conflict as ResponseConflict
from quarantine import QuarantineStore, Conflict as QuarantineConflict
from incidents import IncidentStore, candidate_records, candidate_summary, Conflict, Missing, TRANSITIONS, SEVERITIES
from ransomware import Monitor as RansomwareMonitor

ROOT = Path(__file__).resolve().parent
ASSETS = {"/settings": ("settings.html", "text/html; charset=utf-8"),
          "/settings.css": ("settings.css", "text/css; charset=utf-8"),
          "/settings.js": ("settings.js", "text/javascript; charset=utf-8"),"/audit": ("audit.html", "text/html; charset=utf-8"),
          "/audit.css": ("audit.css", "text/css; charset=utf-8"),
          "/audit.js": ("audit.js", "text/javascript; charset=utf-8"),"/reports": ("reports.html", "text/html; charset=utf-8"),
          "/reports.css": ("reports.css", "text/css; charset=utf-8"),
          "/reports.js": ("reports.js", "text/javascript; charset=utf-8"),
          "/rules": ("rules.html", "text/html; charset=utf-8"),
          "/rules.css": ("rules.css", "text/css; charset=utf-8"),
          "/rules.js": ("rules.js", "text/javascript; charset=utf-8"),
          "/isolation": ("isolation.html", "text/html; charset=utf-8"),
          "/isolation.css": ("isolation.css", "text/css; charset=utf-8"),
          "/isolation.js": ("isolation.js", "text/javascript; charset=utf-8"),
          "/response-process": ("response-process.html", "text/html; charset=utf-8"),
          "/response-process.css": ("response-process.css", "text/css; charset=utf-8"),
          "/response-process.js": ("response-process.js", "text/javascript; charset=utf-8"),
          "/quarantine": ("quarantine.html", "text/html; charset=utf-8"),
          "/quarantine.css": ("quarantine.css", "text/css; charset=utf-8"),
          "/quarantine.js": ("quarantine.js", "text/javascript; charset=utf-8"),
          "/incidents": ("incidents.html", "text/html; charset=utf-8"),
          "/incidents.css": ("incidents.css", "text/css; charset=utf-8"),
          "/incidents.js": ("incidents.js", "text/javascript; charset=utf-8"),
          "/intel": ("intel.html", "text/html; charset=utf-8"),
          "/intel.css": ("intel.css", "text/css; charset=utf-8"),
          "/intel.js": ("intel.js", "text/javascript; charset=utf-8"),
          "/attack": ("attack.html", "text/html; charset=utf-8"),
          "/attack.css": ("attack.css", "text/css; charset=utf-8"),
          "/attack.js": ("attack.js", "text/javascript; charset=utf-8"),
          "/attack-catalog.js": ("attack-catalog.js", "text/javascript; charset=utf-8"),
          "/timeline": ("timeline.html", "text/html; charset=utf-8"),
          "/timeline.css": ("timeline.css", "text/css; charset=utf-8"),
          "/timeline.js": ("timeline.js", "text/javascript; charset=utf-8"),
          "/hunting": ("hunting.html", "text/html; charset=utf-8"),
          "/hunting.css": ("hunting.css", "text/css; charset=utf-8"),
          "/hunting.js": ("hunting.js", "text/javascript; charset=utf-8"),
          "/fim": ("fim.html", "text/html; charset=utf-8"),
          "/fim.css": ("fim.css", "text/css; charset=utf-8"),
          "/fim.js": ("fim.js", "text/javascript; charset=utf-8"),
          "/ransomware": ("ransomware.html", "text/html; charset=utf-8"),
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

    def __init__(self, port: int = 8783, policy_store=None):
        self.token = secrets.token_urlsafe(32)
        self.snapshot_lock = threading.Lock()
        self.activity = ActivityMonitor()
        self.agent_monitor = AgentMonitor()
        self.process_monitor = ProcessMonitor()
        self.detection_monitor = DetectionMonitor()
        self.hunting_monitor = HuntingMonitor()
        self.timeline_monitor = TimelineMonitor()
        self.attack_monitor = AttackMonitor()
        self.intel_monitor = IntelMonitor()
        self.isolation_lab = IsolationLab()
        self.advanced_isolation = AdvancedIsolation()
        self.rules_store = RuleStore()
        self.report_store = ReportStore()
        self.audit_store = AuditStore()
        self.process_response = ProcessResponse()
        self.quarantine_store = QuarantineStore()
        self.incident_store = IncidentStore()
        self.incident_lab = False
        self.incident_snapshots = {}
        self.ransomware_monitor = RansomwareMonitor()
        self.policy_store = policy_store if policy_store is not None else PolicyStore()
        self.operational_health = OperationalHealth()
        stored=self.policy_store.view()
        self.apply_observation_policy(stored["history"][-1] if stored["integrity"]=="verified" else BASE)
        super().__init__(("127.0.0.1", port), Handler)
        self.expected_host = f"127.0.0.1:{self.server_port}"


    def apply_observation_policy(self, policy):
        self.active_policy=policy
        v=policy["values"]
        self.detection_monitor.cpu_threshold=v["cpu_review_percent"]
        self.detection_monitor.peer_threshold=v["global_peer_review_count"]
        self.detection_monitor.socket_limit=v["socket_sample_limit"]
        self.hunting_monitor.socket_limit=v["socket_sample_limit"]
        self.timeline_monitor.apply_policy(v["cpu_review_percent"],v["global_peer_review_count"],v["timeline_event_limit"])

    def settings_view(self):
        stored=self.policy_store.view()
        head=stored["history"][-1] if stored["history"] else None
        v=self.active_policy["values"]
        checks=[
            {"control":"Detection CPU threshold","expected":v["cpu_review_percent"],"observed":self.detection_monitor.cpu_threshold},
            {"control":"Detection peer threshold","expected":v["global_peer_review_count"],"observed":self.detection_monitor.peer_threshold},
            {"control":"Detection socket cap","expected":v["socket_sample_limit"],"observed":self.detection_monitor.socket_limit},
            {"control":"Hunting socket cap","expected":v["socket_sample_limit"],"observed":self.hunting_monitor.socket_limit},
            {"control":"Timeline CPU threshold","expected":v["cpu_review_percent"],"observed":self.timeline_monitor.cpu_threshold},
            {"control":"Timeline peer threshold","expected":v["global_peer_review_count"],"observed":self.timeline_monitor.peer_threshold},
            {"control":"Timeline retention","expected":v["timeline_event_limit"],"observed":self.timeline_monitor.events.maxlen},
        ]
        drift=head is None or head["sha256"]!=self.active_policy["sha256"] or any(c["expected"]!=c["observed"] for c in checks)
        audit=self.audit_store.view()
        return {"runtime":self.active_policy,"stored":head,"history":stored["history"],"integrity":stored["integrity"],
                "temporary":stored["temporary"],"drift":drift,"checks":checks,"bounds":BOUNDS,"profiles":PROFILES,
                "health":self.operational_health.view(),"audit":{"integrity":audit["integrity"],"write_failures":audit["write_failures"]},
                "controls":{"loopback_binding":self.server_address[0]=="127.0.0.1","session_token_required":True,"automatic_response":False,"remote_management":False},
                "timeline_retained":len(self.timeline_monitor.events),"timeline_evicted":self.timeline_monitor.evicted}

    def server_close(self):
        with self.snapshot_lock:
            self.isolation_lab.close()
            self.advanced_isolation.close()
            self.process_response.close()
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    server_version = "EndpointShieldDashboard/0.1"
    sys_version = ""

    def log_message(self, format, *args):
        # Avoid logging request headers, tokens or private telemetry.
        pass

    def handle_one_request(self):
        self._request_started=time.monotonic()
        self._audit_authenticated=False
        self._audit_request=None
        self._audit_result_ref=""
        return super().handle_one_request()

    def send_body(self, status: int, body: bytes, content_type: str, attachment=None):
        audit = self.server.audit_store.record(self.command,self.path,status,getattr(self,"_audit_authenticated",False),getattr(self,"_audit_request",None),getattr(self,"_audit_result_ref",""))
        if getattr(self,"_audit_authenticated",False) and self.command=="GET" and self.path.startswith("/api/"):
            self.server.operational_health.record(self.path[5:],status,(time.monotonic()-self._request_started)*1000)
        self.send_response(status)
        if audit is False:self.send_header("X-EndpointShield-Audit","unavailable")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if attachment:self.send_header("Content-Disposition", 'attachment; filename="'+attachment+'"')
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

    def authorized(self):
        provided=self.headers.get("Authorization","")
        if not hmac.compare_digest(provided.encode("utf-8"),("Bearer "+self.server.token).encode("ascii")):
            self.reply(401,{"error":"Local session token required"});return False
        self._audit_authenticated=True
        return True

    def incident_candidates(self):
        return candidate_records(self.server.timeline_monitor.events,self.server.incident_snapshots)

    def incident_get(self):
        if not self.authorized():return
        if not self.server.snapshot_lock.acquire(blocking=False):
            self.reply(503,{"error":"Collection busy; retry"});return
        try:
            if self.path=="/api/incidents":
                data={"source":"endpoint_incident_store","lab":self.server.incident_lab,"cases":self.server.incident_store.list(),
                      "candidates":candidate_summary(self.incident_candidates()),"transitions":TRANSITIONS,"severities":SEVERITIES}
            else:data=self.server.incident_store.get(self.path.rsplit("/",1)[-1])
            self.reply(200,data)
        except Missing as e:self.reply(404,{"error":str(e)})
        except (sqlite3.Error,OSError,ValueError):self.reply(503,{"error":"Local case storage unavailable"})
        finally:self.server.snapshot_lock.release()

    def do_GET(self):
        if not self.valid_host():
            return
        if self.path in ("/api/settings","/api/settings/export"):
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:
                d=self.server.settings_view()
                if self.path.endswith("/export"):
                    if d["integrity"]!="verified" or d["drift"]:self.reply(409,{"error":"Policy drift or integrity failure; export unavailable"});return
                    self.send_body(200,json.dumps({"schema":1,"history":d["history"]},ensure_ascii=True).encode(),"application/json","EndpointShield-policy.json")
                else:self.reply(200,d)
            finally:self.server.snapshot_lock.release()
            return
        if self.path in ("/api/audit","/api/audit/export"):
            if not self.authorized():return
            chain=self.server.audit_store.view()
            if self.path.endswith("/export"):
                if chain["integrity"]!="verified":self.reply(409,{"error":"Audit chain cannot be verified"});return
                self.send_body(200,json.dumps(chain,ensure_ascii=True).encode(),"application/json","EndpointShield-audit.json");return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,{"chain":chain,"history":audit_history(self.server)})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/reports" or re.fullmatch(r"/api/reports/ES-REP-[A-F0-9]{12}(?:/(?:pdf|bundle))?",self.path):
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:
                if self.path=="/api/reports":
                    self.reply(200,{"reports":self.server.report_store.list(),"cases":self.server.incident_store.list(),"temporary":self.server.report_store.temporary})
                else:
                    parts=self.path.split("/")
                    report=self.server.report_store.get(parts[3])
                    if len(parts)==4:self.reply(200,report)
                    elif parts[4]=="pdf":self.send_body(200,report_pdf(report),"application/pdf",parts[3]+".pdf")
                    else:self.send_body(200,report_bundle(report),"application/zip",parts[3]+".zip")
            except Missing as e:self.reply(404,{"error":str(e)})
            except ReportConflict as e:self.reply(409,{"error":str(e)})
            except (OSError,sqlite3.Error,ValueError,TypeError):self.reply(503,{"error":"Report archive unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/rules":
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,self.server.rules_store.view())
            except (OSError,sqlite3.Error,ValueError):self.reply(503,{"error":"Rule store unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/isolation-advanced":
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,self.server.advanced_isolation.public())
            except (OSError,sqlite3.Error,ValueError):self.reply(503,{"error":"Advanced isolation ledger unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/isolation":
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,self.server.isolation_lab.public())
            except (OSError,sqlite3.Error,ValueError):self.reply(503,{"error":"Isolation ledger unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/response-process":
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,self.server.process_response.list())
            except (OSError,sqlite3.Error,ValueError):self.reply(503,{"error":"Response history unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/quarantine":
            if not self.authorized():return
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503,{"error":"Collection busy; retry"});return
            try:self.reply(200,self.server.quarantine_store.list())
            except (OSError,sqlite3.Error,ValueError):self.reply(503,{"error":"Managed vault unavailable"})
            finally:self.server.snapshot_lock.release()
            return
        if self.path=="/api/incidents" or re.fullmatch(r"/api/incidents/INC-[A-F0-9]{12}",self.path):
            self.incident_get();return
        if self.path in ASSETS:
            name, content_type = ASSETS[self.path]
            self.send_body(200, (ROOT / name).read_bytes(), content_type)
        elif self.path in ("/api/snapshot", "/api/activity", "/api/inventory", "/api/agents", "/api/processes", "/api/network", "/api/detection", "/api/malware", "/api/malware-lab", "/api/malware-native", "/api/ransomware", "/api/fim", "/api/hunting", "/api/timeline", "/api/attack", "/api/intel"):
            provided = self.headers.get("Authorization", "")
            if not hmac.compare_digest(provided.encode("utf-8"), ("Bearer " + self.server.token).encode("ascii")):
                self.reply(401, {"error": "Local session token required"})
                return
            self._audit_authenticated=True
            if not self.server.snapshot_lock.acquire(blocking=False):
                self.reply(503, {"error": "Collection busy; retry next interval"})
                return
            try:
                payload = (self.server.process_monitor.collect() if self.path == "/api/processes" else
                           collect_network(limit=self.server.active_policy["values"]["socket_sample_limit"]) if self.path == "/api/network" else
                           self.server.detection_monitor.collect() if self.path == "/api/detection" else
                           malware.collect() if self.path == "/api/malware" else
                           malware.lab() if self.path == "/api/malware-lab" else
                           native_malware.collect() if self.path == "/api/malware-native" else
                           self.server.ransomware_monitor.collect() if self.path == "/api/ransomware" else
                           fim.collect() if self.path == "/api/fim" else
                           self.server.hunting_monitor.collect() if self.path == "/api/hunting" else
                           self.server.timeline_monitor.collect() if self.path == "/api/timeline" else
                           self.server.attack_monitor.collect(self.server.timeline_monitor.events) if self.path == "/api/attack" else
                           self.server.intel_monitor.collect(self.server.timeline_monitor.events) if self.path == "/api/intel" else collect_snapshot())
                if self.path == "/api/activity":
                    payload = self.server.activity.update(payload)
                elif self.path == "/api/inventory":
                    payload = collect_inventory(payload)
                elif self.path == "/api/agents":
                    payload = self.server.agent_monitor.update(payload)
            except Exception:
                self.reply(503, {"error": "Collection unavailable"})
            else:
                source=self.path.removeprefix("/api/")
                if source in ("detection","attack","intel"):
                    self.server.incident_snapshots[source]=payload
                self.reply(200, payload)
            finally:
                self.server.snapshot_lock.release()
        else:
            self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if not self.valid_host():return
        if self.path not in ("/api/incidents","/api/quarantine","/api/response-process","/api/isolation","/api/isolation-advanced","/api/rules","/api/reports","/api/settings"):
            self.reply(405,{"error":"Read-only endpoint"});return
        if not self.authorized():return
        origin=self.headers.get("Origin")
        if origin is not None and origin!="http://"+self.server.expected_host:
            self.reply(403,{"error":"Invalid origin"});return
        if self.headers.get("Content-Type","").split(";",1)[0].strip().lower()!="application/json" or self.headers.get("Transfer-Encoding"):
            self.reply(415,{"error":"Expected JSON body"});return
        try:length=int(self.headers.get("Content-Length","0"))
        except ValueError:length=0
        if not 0<length<=16384:
            self.reply(413,{"error":"Invalid body size"});return
        try:
            self.connection.settimeout(10)
            raw=self.rfile.read(length)
            if len(raw)!=length:raise ValueError("Incomplete body")
            request=json.loads(raw.decode("utf-8"))
        except (ValueError,UnicodeError,OSError,RecursionError):
            self.reply(400,{"error":"Invalid JSON"});return
        self._audit_request=request
        if not self.server.snapshot_lock.acquire(blocking=False):
            self.reply(503,{"error":"Collection busy; retry"});return
        try:
            if self.path=="/api/settings":
                if self.server.settings_view()["drift"]:raise PolicyConflict("Runtime or stored policy drift; restart after reviewing the storage")
                data=self.server.policy_store.change(request,self.server.active_policy)
                if not data.get("preview"):
                    self.server.apply_observation_policy(data)
                    data=self.server.settings_view()
            elif self.path=="/api/reports":data=self.server.report_store.create(self.server,request)
            elif self.path=="/api/rules":data=self.server.rules_store.change(request,collect_rule_source)
            elif self.path=="/api/isolation-advanced":data=self.server.advanced_isolation.mutate(request)
            elif self.path=="/api/isolation":data=self.server.isolation_lab.mutate(request)
            elif self.path=="/api/response-process":data=self.server.process_response.mutate(request)
            elif self.path=="/api/quarantine":data=self.server.quarantine_store.mutate(request)
            else:data=self.server.incident_store.mutate(request,self.incident_candidates() if isinstance(request,dict) and request.get("op")=="attach" else ())
            if isinstance(data,dict):
                self._audit_result_ref=data.get("id") or (data.get("body") or {}).get("id","")
                if self.path=="/api/rules" and data.get("audit"):self._audit_result_ref=data["audit"][0].get("id","")
            self.reply(200,data)
        except (Conflict,QuarantineConflict,ResponseConflict,IsolationConflict,RuleConflict,ReportConflict,PolicyConflict) as e:self.reply(409,{"error":str(e)})
        except Missing as e:self.reply(404,{"error":str(e)})
        except (ValueError,TypeError,OverflowError) as e:self.reply(400,{"error":str(e)[:200]})
        except (sqlite3.Error,OSError):self.reply(503,{"error":"Local case storage unavailable"})
        finally:self.server.snapshot_lock.release()

    def reject_method(self):
        if self.valid_host():self.reply(405,{"error":"Method not allowed"})
    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = reject_method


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
