# Advanced Endpoint Isolation — v0.18.2

Start with `python endpointshield_dashboard/launch_isolation_advanced.py --verify`.
The browser opens automatically with a private session token. Keep the terminal open.
The verification mode uses an isolated temporary SQLite ledger and runs four policies.
Without --verify the lab begins inactive and uses a persistent local ledger.
Stop an older dashboard using Ctrl+C in its own terminal, then start this launcher.

| Profile | Workload | Transfer | Telemetry | Management |
|---|---|---|---|---|
| All services online | open | open | open | open |
| Restrict transfer | open | closed | open | open |
| Contain workload | closed | closed | open | open |
| Isolate all data services | closed | closed | closed | open |

Select a profile, preview its changes, enter a justification, approve, and apply.
Previews are revision-bound, single-use, and expire after 90 seconds.
Start and stop also require explicit approval.
Use All services online to recover; Probe now to repeat actual checks.
The service map, baseline comparison, verification history and searchable ledger
show measured results. Export evidence downloads the current session and retained ledger.
A timeout or ambiguous failure is unverified, not evidence of containment.
Management is an independent lab socket, not a remote EDR management transport.
Recovery allocates new ephemeral ports to avoid platform-dependent rebinding.
No external connection, real file transfer, firewall, network adapter, or arbitrary
process is modified. This is an actual loopback fixture lab, not full device isolation.
The verification launcher opens the dashboard even if a measurement is inconclusive.
