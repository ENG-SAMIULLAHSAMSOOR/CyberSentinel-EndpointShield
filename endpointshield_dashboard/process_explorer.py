"""Bounded read-only process inventory and identity-aware CPU sampling."""
from datetime import datetime, timezone
import socket
import time
import psutil

MAX_PROCESSES = 1000


def iso(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z") if value is not None else None


def parent_state(row, by_pid):
    if row["pid"] == row["ppid"] or row["ppid"] is None:
        return "Unresolved"
    parent = by_pid.get(row["ppid"])
    if parent is None:
        return "Not sampled"
    if row["created"] is None or parent["created"] is None:
        return "Unresolved"
    if parent["created"] > row["created"]:
        return "Identity mismatch"
    return "Sampled association"


class ProcessMonitor:
    def __init__(self):
        self.prior = {}

    def update(self, observations, now, logical_cpus):
        current = {}
        rows = []
        for info in observations:
            row = dict(info)
            clock = row.pop("sample_clock", now)
            cpu_seconds = row.pop("cpu_seconds", None)
            key = (row["pid"], row["created"])
            usage = None
            if row["created"] is not None and cpu_seconds is not None:
                old = self.prior.get(key)
                if old and clock > old[0] and cpu_seconds >= old[1] and logical_cpus:
                    usage = round(min(100.0, 100*(cpu_seconds-old[1])/(clock-old[0])/logical_cpus), 2)
                current[key] = (clock, cpu_seconds)
            row["cpu_percent"] = usage
            rows.append(row)
        self.prior = current
        by_pid = {r["pid"]: r for r in rows}
        for row in rows:
            row["parent_state"] = parent_state(row, by_pid)
        return rows

    def collect(self):
        started = time.monotonic()
        observations = []
        skipped = 0
        listed = sorted(psutil.pids())
        for pid in listed[:MAX_PROCESSES]:
            try:
                process = psutil.Process(pid)
                info = process.as_dict(attrs=["pid", "ppid", "name", "create_time", "cpu_times",
                                               "memory_info", "num_threads", "status", "exe"], ad_value=None)
                if info["name"] is None:
                    skipped += 1
                    continue
                cpu = info["cpu_times"]
                memory = info["memory_info"]
                observations.append({
                    "pid": pid, "ppid": info["ppid"], "name": str(info["name"])[:200],
                    "created": iso(info["create_time"]), "cpu_seconds": cpu.user+cpu.system if cpu else None,
                    "sample_clock": time.monotonic(),
                    "rss": memory.rss if memory else None, "threads": info["num_threads"],
                    "status": info["status"], "exe": str(info["exe"])[:1024] if info["exe"] else None,
                })
            except (psutil.Error, OSError, ValueError, OverflowError):
                skipped += 1
        rows = self.update(observations, time.monotonic(), psutil.cpu_count(logical=True))
        return {"source": "local_process_snapshot", "mode": "read_only", "captured_at": iso(time.time()),
                "hostname": socket.gethostname()[:200], "listed_pids": len(listed),
                "skipped": skipped, "truncated": len(listed) > MAX_PROCESSES,
                "limit": MAX_PROCESSES, "collection_ms": round((time.monotonic()-started)*1000, 1),
                "processes": rows}
