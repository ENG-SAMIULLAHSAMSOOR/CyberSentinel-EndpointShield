# CyberSentinel EndpointShield v0.14 — Threat Intelligence

## Installation
Install over v0.13. Stop the old server, unpack the update in the project root,
and start in PowerShell:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_intel.py" --verify
```

The validation launcher holds a harmless local TCP client/server connection open
until Ctrl+C. It uses a session-local loopback indicator, confidence 0, explicitly
labeled BENIGN LAB. PASS requires a real socket from the bounded OS sample.
No remote network calls or malware are involved. If visibility is unavailable,
verification is INCONCLUSIVE, not a successful match.

For normal use without a lab, omit --verify:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_intel.py"
```

Default catalog: endpointshield_dashboard/intel_indicators.local.json.
If absent, the live catalog is empty. No fabricated indicators are supplied.
To explicitly load a local file for this server session:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_intel.py" --feed ".\endpointshield_dashboard\intel-feed-example.json"
```
The example contains documentation-only data, never loaded by default.
Replace with an authorized operator-curated JSON feed (schema version 1).
Each row requires type (ip, sha256 or domain), value, source, label,
confidence (integer 0–100), optional expires_at (ISO timestamp with zone).
Full SHA-256 only; exact normalized IPv4/IPv6; ASCII/punycode domains only,
no URLs/wildcards. Duplicate type/value/source pairs are rejected. Maximum
1,000 indicators / 256 KiB. Validation is all-or-nothing. A SHA-256 of the
source file is displayed; this is not signature verification. Expired values
remain visible but do not match. Provenance and confidence are operator supplied.
No automatic download, network enrichment, blocking or mutation.

## Collection & interpretation
- Current remote peer exact IP matches (up to 4,096 sampled sockets).
- Retained timeline remote peers, only positively observed network events, with
  original references. Matching a historical observation against a currently
  active feed does not establish that the feed was valid at that historical time.
- Completed executable SHA-256 fingerprints using the existing Windows-only
  bounded malware fingerprint collector (not full-disk scanning).
- Domains: searchable catalog/manual lookup only. No DNS event source or
  inference of domains from IPs.
- Exact matches identify evidence associated with a feed entry; they do not
  prove malicious intent. The same entity may be represented in several
  observations or feeds. No matches is not evidence of a clean endpoint.
- Return at most 400 records, with omitted count; capture status is explicit.
- Filter/pivot/select evidence, inspect provenance and expiry, bookmark and
  export JSON. Pinned evidence and notes are browser-memory state; demo and
  live are separate. Exported data contains private endpoint information.
- Local loopback, existing private bearer-token authentication; same-tab token
  recovery uses sessionStorage, cleared on 401. No token sharing.
- Fresh server starts a fresh timeline ledger. Navigation within a single
  authenticated session retains its memory.

This is an independent defensive prototype. No real malicious intelligence feed
is included or claimed to be verified. Keep operator feeds and exported evidence
private, outside version control unless explicitly reviewed.
