"""Read-only local INET socket inventory; no packet capture or network requests."""
from datetime import datetime, timezone
import ipaddress
import socket
import time

import psutil

MAX_SOCKETS = 1000
DOC_NETS = tuple(ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def classify(address):
    if not address:
        return "Not reported"
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return "Unknown"
    if ip.is_unspecified:
        return "Unspecified"
    if ip.is_loopback:
        return "Loopback"
    if ip.is_link_local:
        return "Link-local"
    if ip.is_multicast:
        return "Multicast"
    if any(ip.version == n.version and ip in n for n in DOC_NETS):
        return "Documentation"
    if ip.is_global:
        return "Global"
    return "Non-global"


def endpoint(addr):
    if not addr:
        return None
    try:
        ip, port = str(addr[0])[:160], int(addr[1])
    except (IndexError, TypeError, ValueError):
        return None
    return {"ip": ip, "port": port, "scope": classify(ip)}


def normalize(conn, process_name=None):
    proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP" if conn.type == socket.SOCK_DGRAM else "Other"
    family = "IPv4" if conn.family == socket.AF_INET else "IPv6" if conn.family == socket.AF_INET6 else "Other"
    return {"protocol": proto, "family": family, "state": str(conn.status) if proto == "TCP" else "N/A",
            "pid": conn.pid, "process": process_name, "local": endpoint(conn.laddr), "remote": endpoint(conn.raddr),
            "association": "Candidate PID lookup" if process_name else "Not attributed"}


def collect_network(*, limit=MAX_SOCKETS, prioritize_listeners=False):
    start = time.monotonic()
    captured = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    result = {"source": "local_inet_socket_snapshot", "mode": "read_only", "captured_at": captured,
              "hostname": socket.gethostname()[:200], "available": False, "total": None,
              "limit": limit, "truncated": False, "sockets": []}
    try:
        raw = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError, NotImplementedError) as exc:
        result["error_type"] = type(exc).__name__
        result["collection_ms"] = round((time.monotonic()-start)*1000, 1)
        return result
    # Sort for deterministic bounded sampling, retaining duplicate tuples as separate rows.
    raw.sort(key=lambda c: (prioritize_listeners and c.status != "LISTEN", c.pid is None, c.pid if c.pid is not None else -1, str(c.laddr), str(c.raddr), str(c.status)))
    names = {}
    rows = []
    for conn in raw[:limit]:
        if conn.pid is not None and conn.pid not in names:
            try:
                names[conn.pid] = psutil.Process(conn.pid).name()[:200]
            except (psutil.Error, OSError):
                names[conn.pid] = None
        rows.append(normalize(conn, names.get(conn.pid)))
    result.update(captured_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                  available=True, total=len(raw), truncated=len(raw)>limit,
                  sockets=rows, collection_ms=round((time.monotonic()-start)*1000, 1))
    return result
