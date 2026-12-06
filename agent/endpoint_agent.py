import platform
import time
from datetime import datetime, timezone

import psutil


AGENT_VERSION = "0.1.0"
MAX_PROCESSES = 2000


def collect_system_information():
    memory = psutil.virtual_memory()

    return {
        "agent_version": AGENT_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "operating_system": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "logical_cpu_count": psutil.cpu_count(logical=True),
        "memory_total_bytes": memory.total,
        "memory_usage_percent": memory.percent,
        "cpu_usage_percent": psutil.cpu_percent(interval=0.2),
        "boot_time": datetime.fromtimestamp(
            psutil.boot_time(), timezone.utc
        ).isoformat(),
        "monitoring_mode": "read_only",
    }


def collect_processes():
    records = []
    skipped = 0
    truncated = False

    for process in psutil.process_iter(
        ["pid", "name", "create_time"],
        ad_value=None
    ):
        if len(records) >= MAX_PROCESSES:
            truncated = True
            break

        try:
            info = process.info

            records.append({
                "pid": info["pid"],
                "name": info["name"],
                "creation_time": info["create_time"],
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            skipped += 1

    return {
        "records": records,
        "count": len(records),
        "skipped": skipped,
        "truncated": truncated,
    }


def collect_snapshot():
    started = time.perf_counter()

    system = collect_system_information()
    processes = collect_processes()

    return {
        "system": system,
        "processes": processes,
        "collection_duration_ms": round(
            (time.perf_counter() - started) * 1000, 2
        ),
    }


if __name__ == "__main__":
    snapshot = collect_snapshot()
    system = snapshot["system"]

    print("=" * 60)
    print("CYBERSENTINEL ENDPOINTSHIELD")
    print("Endpoint Agent - Initial Validation")
    print("=" * 60)

    print("Agent version:", system["agent_version"])
    print("Operating system:", system["operating_system"])
    print("OS release:", system["os_release"])
    print("Architecture:", system["architecture"])
    print("CPU cores:", system["logical_cpu_count"])
    print("CPU usage:", system["cpu_usage_percent"], "%")
    print("Memory usage:", system["memory_usage_percent"], "%")
    print("Processes collected:", snapshot["processes"]["count"])
    print("Processes skipped:", snapshot["processes"]["skipped"])
    print("Sample truncated:", snapshot["processes"]["truncated"])
    print("Collection time:", snapshot["collection_duration_ms"], "ms")
    print("Monitoring mode:", system["monitoring_mode"])

    print("=" * 60)
    print("PASS: Initial endpoint snapshot collected")
    print("=" * 60)
