import time
from datetime import datetime, timezone

import psutil


def process_snapshot():
    records = {}

    for process in psutil.process_iter(
        ["pid", "name", "create_time"], ad_value=None
    ):
        info = process.info

        if info["create_time"] is None:
            continue

        identity = (info["pid"], info["create_time"])
        records[identity] = info["name"]

    return records


def monitor():
    previous = process_snapshot()

    print("CYBERSENTINEL ENDPOINTSHIELD")
    print("Live Process Observation")
    print("Baseline processes:", len(previous))
    print("Monitoring started. Press Ctrl+C to stop.")
    print("-" * 60)

    try:
        while True:
            time.sleep(2)
            current = process_snapshot()

            for identity in current.keys() - previous.keys():
                timestamp = datetime.now(timezone.utc).isoformat()

                print(
                    timestamp,
                    "[PROCESS OBSERVED]",
                    "PID:", identity[0],
                    "Name:", current[identity],
                    flush=True
                )

            for identity in previous.keys() - current.keys():
                timestamp = datetime.now(timezone.utc).isoformat()

                print(
                    timestamp,
                    "[NO LONGER OBSERVED]",
                    "PID:", identity[0],
                    "Name:", previous[identity],
                    flush=True
                )

            previous = current

    except KeyboardInterrupt:
        print("\nMonitoring stopped safely.")


if __name__ == "__main__":
    monitor()
