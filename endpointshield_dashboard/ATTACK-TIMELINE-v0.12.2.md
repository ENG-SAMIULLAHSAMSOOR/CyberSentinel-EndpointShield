# Attack Timeline v0.12.2 — network capture reliability

Install over v0.12.1 or v0.12. No other modules or Git repositories need changing.

Run the private launcher in Windows PowerShell:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_timeline.py" --verify
```

The timeline now samples up to 4,096 sockets and prioritizes listening sockets
within its bounded sample and transition ledger. Network Connections and
other modules retain their default 1,000-socket limit and ordering.
A truncated timeline sample retains positive observations with partial
comparison confidence. Missing sockets, multiplicity changes and attribution
changes are not reported when either comparison sample is partial. A genuine
unavailable source resets its reference. Partial network coverage also marks
rule comparison partial. No permission elevation or changes to Windows security.

Verification waits briefly and retries both listener-open and listener-closed
captures. It prints source visibility, sampled and total counts, collection
reason and omitted records. PASS requires actual appeared and no-longer-sampled
evidence from the private timeline. PARTIAL or INCONCLUSIVE is not a PASS.
If a positive test record exists, the browser automatically searches the port.
The v0.12.1 private token and live launch recovery are included.

The capture is read-only and uses a benign loopback socket. No attack is performed.
A fresh server starts a fresh ledger.
