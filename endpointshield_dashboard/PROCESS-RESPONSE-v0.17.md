# EndpointShield v0.17 — Process Termination & Response Management

Install over v0.16. Stop your existing dashboard, then use the launcher
from the project root:

    .\.venv\Scripts\python.exe .\endpointshield_dashboard\launch_process_response.py --verify

The launcher binds a private loopback port and opens an authenticated webpage.
Keep the terminal open. The verification flag creates an isolated temporary
SQLite ledger, starts a fixed harmless child, requests termination, checks the
actual process exit, and starts another harmless child for manual practice. 
It does not stop any existing system processes. The temporary ledger is
discarded on exit. Normal mode (without --verify) retains local response records.

## Workflow

1. Explicitly authorize launching the built-in Python sleep fixture (10 minutes).
2. Select its managed ID, PID, creation time, and verified running status.
3. Enter a reason and optional incident reference, then explicitly approve
   termination. The server validates the identity and authorization again.
4. The requested action is recorded, then the server invokes termination on its
   own retained child handle and observes the exit within a bounded wait.
   If exit is not observed, the outcome is unverified; no escalation occurs.
5. Review the response ledger, filter by operation, or export metadata as JSON.

Only subprocesses actually launched by this server session are eligible. Existing
processes, system services, the dashboard, and previous-session targets are
outside the action allowlist. The Process Explorer remains read-only. The API
accepts no arbitrary executable, command argument, shell, PID-only action,
process-tree action, or privilege escalation. The optional case reference is a
text identifier, not a database join. The child is a harmless sleeping Python
process, not malware or an attack simulation. A normal server shutdown attempts
to stop remaining owned fixtures; on abnormal shutdown they expire after
their fixed 10-minute duration.

On Windows, terminate is forced rather than graceful. The action is not malware
classification, production-grade endpoint remediation, or remote administration.
The history is stored in %USERPROFILE%\.endpointshield\process-response-v1.sqlite3,
with the latest 500 events retained. It is not encrypted, signed, or tamper-proof.
Prior events are observable, but prior-session targets cannot be controlled.
Protect the local ledger and exports; never publish private telemetry or tokens.

Validation: Python unittest and Node mocked DOM/API tests; actual child process
exit verified in the test environment, not on your Windows machine. 
