# EndpointShield v0.21 — Security Accountability Center

Install this incremental ZIP over the existing v0.20 project only after stopping its server and backing up the dashboard directory. No project files are deleted by the archive.

Launch from the project root:

    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_audit.py" --verify

Verification creates a temporary audit ledger and a temporary incident registry. It sends real loopback HTTP requests: unauthorized read, authorized benign case creation, stale-revision conflict, cross-origin rejection and JSON export. It verifies the exported chain and detects a modified record in memory. Other module history sources are the existing local registries (read only). Temporary case and audit data disappear when the launcher closes; do not use validation mode for durable case work.

For normal persistent use:

    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_audit.py"

Keep the terminal open. A private session URL opens automatically; never share the private token. Audit Logs is reachable from every dashboard navigation menu. The persistent ledger lives at ~/.endpointshield/audit-http-v1.sqlite3, with up to 2,000 retained HTTP outcome records and a moving retention anchor. The export is a snapshot before the export request itself is recorded.

Offline check:

    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\verify_audit.py" "$env:USERPROFILE\Downloads\EndpointShield-audit.json"

Optionally pass --expected-head with a previously independently retained digest to compare the exported head. SHA-256 consistency does not prove authenticity against someone who can rewrite the entire ledger and metadata. The ledger records local dashboard HTTP outcomes, not Windows Security Events, individual human identities or proof of host enforcement. Successful routine reads and unknown URLs are not recorded. Module historical excerpts are separate and unsealed by this ledger. A failed ledger write is flagged rather than silently represented as a recorded event; the underlying request is not rolled back. Write failure count is session-local. No raw payload, note, path or session token is intentionally recorded. References are restricted to expected ID shapes.
