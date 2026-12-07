"""Bounded read-only process inventory and identity-aware CPU sampling."""
from datetime import datetime, timezone
import socket
import os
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


def windows_parent_map():
    """Optional bulk Windows lookup with portable fallback."""
    if os.name != "nt":
        return None, None

    try:
        platform = getattr(psutil, "_psplatform", None)
        native = getattr(platform, "cext", None)
        getter = getattr(native, "ppid_map", None)

        if not callable(getter):
            return None, None

        captured = time.time()
        mapping = getter()

        if not isinstance(mapping, dict):
            return None, None

        return mapping, captured

    except (psutil.Error, OSError, RuntimeError,
            AttributeError, TypeError, ValueError):
        return None, None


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

    def collect(self, *, lightweight=False):
        started = time.monotonic()
        observations = []
        skipped = 0
        listed = sorted(psutil.pids())
        parent_map, parent_map_time = windows_parent_map()
        for pid in listed[:MAX_PROCESSES]:
            try:
                process = psutil.Process(pid)
                attrs = ["pid", "name", "create_time"]

                if parent_map is None:
                    attrs.append("ppid")
                if not lightweight:
                    attrs += ["cpu_times", "memory_info",
                              "num_threads", "status", "exe"]

                info = process.as_dict(
                    attrs=attrs, ad_value=None
                )
                if parent_map is not None:
                    created = info["create_time"]

                    if (pid in parent_map
                            and created is not None
                            and created <= parent_map_time):
                        info["ppid"] = parent_map[pid]
                    else:
                        try:
                            info["ppid"] = process.ppid()
                        except psutil.Error:
                            info["ppid"] = None

                if info["name"] is None:
                    skipped += 1
                    continue
                cpu = info.get("cpu_times")
                memory = info.get("memory_info")
                observations.append({
                    "pid": pid, "ppid": info["ppid"], "name": str(info["name"])[:200],
                    "created": iso(info["create_time"]), "cpu_seconds": cpu.user+cpu.system if cpu else None,
                    "sample_clock": time.monotonic(),
                    "rss": memory.rss if memory else None, "threads": info.get("num_threads"),
                    "status": info.get("status"), "exe": str(info.get("exe"))[:1024] if info.get("exe") else None,
                })
            except (psutil.Error, OSError, ValueError, OverflowError):
                skipped += 1
        rows = self.update(observations, time.monotonic(), psutil.cpu_count(logical=True))
        return {"source": "local_process_snapshot", "mode": "read_only", "captured_at": iso(time.time()),
                "hostname": socket.gethostname()[:200], "listed_pids": len(listed),
                "skipped": skipped, "truncated": len(listed) > MAX_PROCESSES,
                "parent_lookup": (
                    "windows_bulk" if parent_map is not None
                    else "per_process"
                ),
                "limit": MAX_PROCESSES, "collection_ms": round((time.monotonic()-started)*1000, 1),
                "processes": rows}
