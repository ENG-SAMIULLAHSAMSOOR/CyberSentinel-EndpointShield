# EndpointShield v0.15 — Incident Management

Install over EndpointShield v0.14. Stop the old dashboard before installing. Launch
`python endpointshield_dashboard/launch_incidents.py` from the project root. The
launcher binds an ephemeral loopback port, opens a browser with a private session
token and removes the fragment after the page reads it. Keep the terminal running.
Use `--no-browser` only if automatic browser launching fails; never share the URL.

## Workflow

Create a case, select its severity and optional owner, and choose a permitted state
transition. Collect a source (timeline, security alerts, ATT&CK, intelligence) to
populate bounded, current-session candidates. Attach the selected server-owned
record; the server checks that its identifier and digest match. Examine the
preserved record, append notes, plan response tasks, then record manually verified
outcomes. Export case JSON for authorized review. Cases survive server restarts.
Resolved and closed cases can be reopened using the supported transitions.

`launch_incidents.py --verify` starts a separate temporary store with a case
clearly marked BENIGN VALIDATION and a synthetic evidence record. The store is
discarded when the process exits. It is not an attack simulation or real detection.
Normal mode starts with the real local registry (empty on first use).

## Boundaries

The operational database is `~/.endpointshield/incidents-v1.sqlite3`, not inside
this project. It is not encrypted by the application; protect it and exported
JSON with operating system permissions and authorized backups. No case data or
secrets are shipped in this update. Do not commit or publish live evidence.
This is a single local operator workspace, not centralized multi-user RBAC.
Audit hashes check event-chain consistency and preserved evidence digests; they
are not a signature, proof of identity, or tamper-proof ledger. Evidence visibility
is bounded by the underlying snapshot collectors and retained session records.
Severity, state, and outcomes are analyst assertions. No endpoint isolation,
process termination, quarantine or other response action is executed here.
Prior GET collection routes remain read-only; only the case-record POST route
writes case data and requires the private bearer token.

## Test

From endpointshield_dashboard run `python -m unittest discover -q` and, if Node
is installed, `node test_incidents_ui.cjs`. Automated UI tests exercise JavaScript
logic with mocked DOM and API, not an actual Windows browser.
