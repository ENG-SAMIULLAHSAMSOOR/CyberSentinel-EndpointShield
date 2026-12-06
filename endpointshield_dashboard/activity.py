"""Bounded snapshot-delta monitor. Observations are not kernel process events."""
from collections import deque
from datetime import datetime, timezone

MAX_EVENTS = 1000
MAX_SAMPLES = 120


class ActivityMonitor:
    def __init__(self):
        self.previous = None
        self.events = deque(maxlen=MAX_EVENTS)
        self.samples = deque(maxlen=MAX_SAMPLES)
        self.sequence = 0

    def update(self, snapshot):
        previous = self.previous
        current = {(p["pid"], p["created"]): p for p in snapshot["processes"] if p["created"]}
        complete = (not snapshot["process_sample_truncated"] and snapshot["processes_skipped"] == 0
                    and len(current) == len(snapshot["processes"]))
        unknown = {p["pid"] for p in snapshot["processes"] if not p["created"]}
        comparable = not snapshot["process_sample_truncated"]
        added = removed = None
        socket_delta = None
        new_events = []

        def emit(kind, name, pid=None, ppid=None, created=None, detail="", prior=None, value=None):
            self.sequence += 1
            ev = {"id": f"OBS-{self.sequence:06}", "time": snapshot["captured_at"],
                  "host": snapshot["hostname"], "type": kind, "process": name,
                  "pid": pid, "ppid": ppid, "created": created, "detail": detail,
                  "previous": prior, "current": value}
            self.events.append(ev)
            new_events.append(ev)

        if previous is None:
            emit("baseline", "Collector", detail="Initial snapshot established; existing processes are not reported as newly started.")
        else:
            if previous["comparable"] and comparable:
                added_keys = {key for key in current.keys() - previous["identity"].keys() if key[0] not in previous["unknown"]}
                removed_keys = {key for key in previous["identity"].keys() - current.keys() if key[0] not in unknown}
                added, removed = len(added_keys), len(removed_keys)
                for key in sorted(added_keys):
                    p = current[key]
                    emit("newly_observed", p["name"], p["pid"], p["ppid"], p["created"],
                         "Process identity present in current sample but absent from prior sample.")
                for key in sorted(removed_keys):
                    p = previous["identity"][key]
                    emit("no_longer_sampled", p["name"], p["pid"], p["ppid"], p["created"],
                         "Process identity absent from current sample; exit not independently confirmed.")
            old, new = previous["connections"], snapshot["connection_count"]
            if old is not None and new is not None:
                socket_delta = new-old
                if socket_delta:
                    emit("socket_count_change", "Network sockets", detail="Aggregate observed socket count changed; individual connections not attributed.", prior=old, value=new)
        self.previous = {"identity": current, "complete": complete, "comparable": comparable, "unknown": unknown, "connections": snapshot["connection_count"]}
        self.samples.append({"time": snapshot["captured_at"], "processes": snapshot["process_count"],
                             "connections": snapshot["connection_count"], "added": added, "removed": removed,
                             "socket_delta": socket_delta, "complete": complete})
        return {"source": "local_snapshot_differences", "mode": "read_only", "captured_at": snapshot["captured_at"],
                "host": snapshot["hostname"], "process_count": snapshot["process_count"],
                "connection_count": snapshot["connection_count"], "connection_status": snapshot["connection_status"],
                "processes_skipped": snapshot["processes_skipped"], "complete": complete,
                "collection_ms": snapshot["collection_ms"], "added": added, "removed": removed,
                "new_event_count": len(new_events), "events": list(reversed(self.events)),
                "samples": list(self.samples), "retention_limit": MAX_EVENTS,
                "samples_limit": MAX_SAMPLES}
