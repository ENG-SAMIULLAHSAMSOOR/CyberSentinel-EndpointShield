# Threat Hunting v0.11.1 — analyst workbench

Targeted frontend update for EndpointShield v0.11; the backend and other module files are unchanged.
- Relationship explorer: selected process and sampled parent; candidate socket links only when the existing PID/name association is supported. No automatic attribution or malicious verdict.
- Review first: Office-to-shell or shell-associated global peer leads; other tagged records are contextual. Review levels are not threat severity.
- Search fields: exact PID, exact IP, exact port, process name, parent name, or general search; combine with source, hunt and review filters.
- Live Capture now and optional 15-second capture; up to 12 snapshots in memory. Selecting a history entry preserves it until returning to latest or until the entry expires from the bounded history. These are snapshots, not continuous event capture.
- Pin up to 50 evidence records and enter an analyst note. Demo and live collections remain independent during the current page session. Export includes current evidence, filters, capture summaries, pinned records and note. Export can contain private endpoint information. History and pins are not persistent after page reload.
- The existing loopback-only hunting_lab.py can validate real telemetry without external traffic or privileges.

Install by backing up the existing dashboard directory, extracting the ZIP into the project root, restarting dashboard_server.py on your working port, then opening the private session URL. No additional Python packages or external services are required.
