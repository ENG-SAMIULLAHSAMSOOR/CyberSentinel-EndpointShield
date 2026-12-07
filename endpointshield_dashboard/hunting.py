"""Local read-only threat-hunting evidence, not a malware verdict."""
from datetime import datetime, timezone
import time
from process_explorer import ProcessMonitor
from network_inventory import collect_network

SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "bash", "sh", "zsh", "wscript.exe", "cscript.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}

def correlate(processes, sockets):
    by_pid = {p["pid"]: p for p in processes}
    rows = []
    for p in processes:
        name = p["name"].casefold()
        parent = by_pid.get(p.get("ppid")) if p.get("parent_state") == "Sampled association" else None
        tags = []
        if name in SHELLS:
            tags.append("shell")
            if parent and parent["name"].casefold() in OFFICE:
                tags.append("office_shell")
        rows.append({"kind":"process", "pid":p["pid"], "name":p["name"], "created":p["created"],
                     "parent":parent["name"] if parent else None, "ppid":p.get("ppid"),
                     "association":p.get("parent_state"), "tags":tags})
    for s in sockets:
        p = by_pid.get(s.get("pid"))
        # PID/name matching between sequential snapshots is not proof of identity.
        match = bool(p and s.get("process") and p["name"].casefold() == s["process"].casefold())
        local, remote = s.get("local"), s.get("remote")
        tags = []
        if remote and remote["scope"] == "Global":
            tags.append("global_peer")
        if local and s["state"] == "LISTEN":
            if local["scope"] == "Unspecified":
                tags.append("wildcard_listener")
            if local["scope"] == "Loopback":
                tags.append("loopback_listener")
        if match and p["name"].casefold() in SHELLS:
            tags.append("shell_socket")
        rows.append({"kind":"socket", "pid":s.get("pid"), "name":s.get("process"), "created":None,
                     "association":"Candidate PID/name match" if match else "Unverified owner",
                     "local":local, "remote":remote, "protocol":s["protocol"], "state":s["state"], "tags":tags})
    return rows

class HuntingMonitor:
    def __init__(self):
        self.processes = ProcessMonitor()
        self.socket_limit=1000

    def collect(self):
        start = time.monotonic()
        p = self.processes.collect(lightweight=True)
        n = collect_network(limit=self.socket_limit)
        return {"source":"local_hunt_snapshot", "mode":"read_only",
                "captured_at":datetime.now(timezone.utc).isoformat(), "hostname":p["hostname"],
                "process_count":len(p["processes"]), "process_skipped":p["skipped"],
                "process_truncated":p["truncated"], "socket_count":len(n["sockets"]) if n["available"] else None,
                "socket_available":n["available"],"socket_truncated":n["truncated"],
                "process_captured_at":p["captured_at"], "socket_captured_at":n["captured_at"],
                "collection_ms":round((time.monotonic()-start)*1000,1),
                "rows":correlate(p["processes"],n["sockets"])}
