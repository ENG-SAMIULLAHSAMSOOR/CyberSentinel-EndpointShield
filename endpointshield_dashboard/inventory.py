"""Read-only inventory of the local endpoint (not remote enrollment)."""
import os
import platform
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil


def optional(fn):
    try:
        return fn()
    except (OSError, psutil.Error, ValueError, NotImplementedError):
        return None


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def collect_inventory(snapshot):
    start = time.monotonic()
    memory = optional(psutil.virtual_memory)
    volume = Path.home().anchor or os.path.abspath(os.sep)
    disk = optional(lambda: psutil.disk_usage(volume))
    boot = optional(psutil.boot_time)
    cpu = optional(lambda: psutil.cpu_percent(interval=0.1))
    return {
        "source": "local_inventory_snapshot",
        "mode": "read_only",
        "captured_at": iso(time.time()),
        "device": {
            "id": "LOCAL-ENDPOINT",
            "hostname": socket.gethostname()[:200],
            "status": "Reporting",
            "os": platform.system() + " " + platform.release(),
            "os_build": platform.version()[:180],
            "architecture": platform.machine(),
            "logical_cpus": optional(lambda: psutil.cpu_count(logical=True)),
            "physical_cpus": optional(lambda: psutil.cpu_count(logical=False)),
            "cpu_percent": cpu,
            "memory_total": memory.total if memory else None,
            "memory_used": memory.used if memory else None,
            "memory_percent": memory.percent if memory else None,
            "disk_volume": volume,
            "disk_total": disk.total if disk else None,
            "disk_used": disk.used if disk else None,
            "disk_percent": disk.percent if disk else None,
            "boot_at": iso(boot) if boot is not None else None,
            "uptime_seconds": max(0, int(time.time()-boot)) if boot is not None else None,
            "process_count": snapshot["process_count"],
            "connection_count": snapshot["connection_count"],
            "connection_status": snapshot["connection_status"],
            "process_sample_truncated": snapshot["process_sample_truncated"],
            "processes_skipped": snapshot["processes_skipped"],
            "collection_ms": round(snapshot["collection_ms"] + (time.monotonic()-start)*1000, 1),
            "last_seen": snapshot["captured_at"],
        },
    }
