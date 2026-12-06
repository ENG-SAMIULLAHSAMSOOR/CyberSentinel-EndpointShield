"""Local collector health, not remote agent enrollment or service management."""
from collections import deque

MAX_HEARTBEATS = 120
VERSION = "0.4"


class AgentMonitor:
    def __init__(self):
        self.samples = deque(maxlen=MAX_HEARTBEATS)
        self.total = 0

    def update(self, snapshot):
        process_status = ("Partial" if snapshot["process_sample_truncated"] or snapshot["processes_skipped"] else "Available")
        socket_status = "Available" if snapshot["connection_count"] is not None and snapshot["connection_status"] == "available" else "Unavailable"
        self.total += 1
        caps = [
            {"name": "Process snapshots", "status": process_status, "detail": "Bounded psutil process enumeration"},
            {"name": "Socket counts", "status": socket_status, "detail": "Aggregate observed INET socket count"},
            {"name": "Process identity deltas", "status": "Supported", "detail": "Available through Live Activity; no kernel event capture"},
            {"name": "System inventory", "status": "Supported", "detail": "Separate local inventory endpoint"},
            {"name": "Kernel events", "status": "Not implemented", "detail": "No kernel event provider connected"},
            {"name": "File events", "status": "Not implemented", "detail": "No file-event collector connected"},
            {"name": "Remote response", "status": "Disabled", "detail": "Read-only collector; no remote response"},
        ]
        sample = {
            "sequence": self.total,
            "time": snapshot["captured_at"],
            "duration_ms": snapshot["collection_ms"],
            "processes": snapshot["process_count"],
            "sockets": snapshot["connection_count"],
            "coverage": process_status,
        }
        self.samples.append(sample)
        return {
            "source": "local_collector_health",
            "mode": "read_only",
            "captured_at": snapshot["captured_at"],
            "agent": {
                "id": "LOCAL-COLLECTOR",
                "hostname": snapshot["hostname"],
                "version": VERSION,
                "status": "Reporting",
                "transport": "Local loopback API",
                "type": "On-demand local adapter",
                "last_seen": snapshot["captured_at"],
                "collection_ms": snapshot["collection_ms"],
                "process_count": snapshot["process_count"],
                "connection_count": snapshot["connection_count"],
                "processes_skipped": snapshot["processes_skipped"],
                "process_sample_truncated": snapshot["process_sample_truncated"],
                "capabilities": caps,
                "remote_enrolled": False,
            },
            "heartbeats": list(self.samples),
            "total_successful_samples": self.total,
            "retention_limit": MAX_HEARTBEATS,
        }
