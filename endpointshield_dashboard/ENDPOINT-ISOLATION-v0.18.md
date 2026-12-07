# EndpointShield v0.18 — Loopback Network Containment Lab

Install over v0.17. Stop the old dashboard first and run from the project root:

    .\.venv\Scripts\python.exe .\endpointshield_dashboard\launch_isolation.py --verify

The launch opens a private loopback dashboard using an automatically issued token.
In verification mode it creates a temporary ledger, starts two owned TCP listeners,
measures both channels, closes the data listener, probes for connection refusal,
probes the still-open management listener, and recovers a data service on a new
ephemeral port. This leaves the managed lab online for manual practice.

## Operator workflow

1. Start managed loopback lab (if not already started).
2. Review measured data and management channel reachability.
3. Select Isolate data channel, enter a reason, optionally associate a case
   reference, explicitly approve, and apply.
4. Review the observed TCP result. "Isolated" requires a refused connection to
   the former data port and a successful management probe.
5. Select Recover data channel and explicitly approve. The data listener is
   reopened on a fresh ephemeral port to avoid rebinding/TIME_WAIT ambiguity.
6. Use Probe both channels for fresh observations, or Stop managed lab to close
   both owned sockets. Export the local evidence ledger if authorized.

All actions use the current session and revision. Unexpected connectivity or
failed probes enter review; retry a bounded probe or stop and restart the managed lab rather than
escalating. v0.18.1 permits up to three refusal attempts with a 2.5-second timeout each, records socket codes, and keeps the dashboard open if automatic validation is inconclusive. The previous closed port could be reused by another local process;
the probe records an unexpected reachable result rather than treating it
as isolation. Probe evidence represents bounded local checks at measurement
time, not continuous monitoring.

Normal launcher mode (without --verify) uses the persistent
%USERPROFILE%\.endpointshield\isolation-v1.sqlite3, retaining the latest 500
events. The optional case reference is a text label, not a database join.
The temporary verification ledger is discarded on exit. Normal server
shutdown closes its owned sockets; OS process cleanup also closes them.
No file, firewall, route, interface, VPN, DNS, or external-network changes
are made. No arbitrary destination addresses or ports are accepted.

This is an actual TCP service containment exercise, not full-host or
kernel/network-layer endpoint isolation. The management listener models an
independent local channel, not a production EDR control-plane connection.
No security boundary exists against other same-host software; the lab listeners
bind only to 127.0.0.1. They are not intended for public access. Ledger data
is not encrypted or tamper-proof. Protect local evidence and exported JSON.

Automated unit/HTTP and mocked UI tests verify the lab workflow, including
an unrelated listener remaining reachable. Windows-specific socket behavior
and browser rendering still require local validation.
