# EndpointShield v0.22 — Settings & Security Governance

Incremental upgrade for v0.21. Stop the old dashboard, back up the existing directory, then extract the ZIP into the project root. All existing sections remain available; Settings is wired into the navigation.

    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_settings.py" --verify

Verification uses temporary policy and audit databases. Real loopback HTTP tests exercise unauthorized access, preview, explicit confirmation, successful revision, stale rejection, network sample cap, detection rule descriptions, export, health records, rollback, and storage consistency. It restores the original policy as a new revision. All temporary policy and audit changes disappear when the process closes. No attacks or host-response actions are performed. Other modules remain connected to their existing local stores, so do not mistake verification mode for a globally isolated sandbox.

Normal persistent launch:

    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_settings.py"

Use the browser opened by the launcher (private session token); keep the terminal open. Active configuration is loaded at startup from ~/.endpointshield/settings-v1.sqlite3. A missing file means the built-in revision zero. The first approved change creates the database. There are 100 retained mutable revisions plus the baseline. Rollback appends a new revision. A mismatch between the stored and active policy prevents changes; a corrupt database on startup causes safe baseline fallback and drift warning, not silent rewriting. Do not delete the database to resolve drift; preserve and inspect it. A separate process can change the stored revision; refresh to check drift. The application has no multi-user identity or remote policy distribution.

Supported controls:
- CPU review threshold 10–20%: detection and timeline snapshot review rules.
- Distinct global peers 4–8: detection and timeline snapshot review rules.
- Socket sampling 1,000–4,096: Network Connections, Detection and Threat Hunting. Acquisition still queries local socket inventory; the cap limits retained/processed rows, not system-wide collection cost. Timeline has its own fixed 4,096 socket sampling scope.
- Timeline event cap 600–1,200: reducing the cap may evict retained events; counted explicitly. Threshold changes reset the detection comparison reference so the next observation is labelled initial rather than a new incident. Previously retained evidence is not rewritten.
- Service health reports authorized GET request counts, HTTP status, handler latency and last UTC observation since launch. HTTP success is not a guarantee of complete telemetry. Unsampled sources remain unknown.
- Authentication, loopback binding, automatic response prohibition and no remote management are not changeable by this module. Existing explicitly approved, scoped response labs remain separate.

Preview is non-mutating; the service validates again on commit. Type APPLY POLICY; the request must reference the current revision and digest. Revision hashes are local consistency checks, not signatures or immutable records. Settings changes and exports appear in the local HTTP audit ledger; failed audit writes do not roll back a committed policy. Higher sensitivity can increase benign review leads and resource consumption.

Export policy history, then verify offline:
    & ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\verify_policy.py" "$env:USERPROFILE\Downloads\EndpointShield-policy.json"

Optional --expected-head compares the archive's head to a previously independently retained digest.
