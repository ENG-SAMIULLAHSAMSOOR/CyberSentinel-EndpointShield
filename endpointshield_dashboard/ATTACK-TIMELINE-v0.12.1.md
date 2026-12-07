# EndpointShield Attack Timeline v0.12.1 — private live capture repair

This incremental update assumes v0.12 is already installed. It replaces timeline.js,
timeline.html and the UI test, and adds launch_timeline.py. No other dashboard modules
or Git repositories are modified.

From the EndpointShield project directory in Windows PowerShell:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_timeline.py" --verify
```

The launcher starts a new loopback-only server on an available port, obtains its
private token internally, demonstrates a benign TCP listener appearing and disappearing,
and opens the browser directly in Live mode with its evidence filter set if verified.
Leave the terminal open. Omit --verify for ordinary usage. The listener closes
automatically and no real attack or external network traffic is generated.

The timeline uses tab/origin-scoped sessionStorage to recover the token on same-tab
reload. No localStorage, server-side token file, or URL query parameter is used.
The URL fragment is removed after reading it. On HTTP 401, the stored token is cleared,
automatic captures stop, and the dashboard requests a fresh launch. Close browser tabs
after use. Server tokens expire when that server stops. Existing modules retain their
own session handling. Do not share private tokens or live telemetry.

The new launcher starts an independent in-memory ledger; it does not recover old
server sessions or notebooks. Capture coverage remains bounded and can be partial.
A benign validation result is not proof of attack detection.
