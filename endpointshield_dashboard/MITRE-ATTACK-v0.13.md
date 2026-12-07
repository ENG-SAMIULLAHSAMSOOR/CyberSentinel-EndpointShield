# CyberSentinel EndpointShield v0.13 — MITRE ATT&CK workspace

## Start
Install the update over v0.12 or later. From the EndpointShield project root:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\launch_attack.py"
```
The launcher opens a private live session on a free loopback port. Keep its terminal
open. To reuse the current server ledger, use the MITRE ATT&CK sidebar item inside an
authenticated dashboard session after restarting the server with the updated code.
A new server does not inherit previous sessions.

## Capabilities and limitations
- 15 current Enterprise tactic categories, 10 curated candidate technique mappings
  across Execution and Discovery. Remaining tactic categories are explicitly unmapped.
- Current sampled interpreter and discovery-utility process names are contextual,
  not proof of tool execution, command arguments, identity or adversarial behavior.
- The ES-B01 sampled Office-to-shell relationship is a review lead only.
- Retained Attack Timeline process observations and ES-B01 rule evidence are mapped
  when available; their original record ID is preserved for a same-session pivot.
  Snapshots and timeline observations may describe the same process; counts are
  evidence records, not unique attacks or incidents.
- Network sockets, wildcard listeners, generic peer counts, temporary paths, CPU
  usage and FIM file drift do not independently justify technique mapping.
- Coverage health and omitted records are explicit. The server returns up to 400
  records; process sampling is bounded and may be partial. No kernel event history,
  complete MITRE coverage or verified malicious verdict is claimed.
- Filter by tactic, technique, evidence level, source, PID and process. Inspect raw
  evidence, pin up to 50 records, write notes and export private JSON. Demo and
  live state are isolated. Notes and pinned records are browser-session memory.
- The API requires the existing private bearer token and uses the read-only local
  server. The page uses tab-scoped sessionStorage for refresh recovery; it clears
  the token on 401. No external queries, system changes or remote scans.
- Includes the v0.12.2 timeline network sampling and launcher correction.

## Reference sources
Taxonomy checked December 8, 2026:
https://attack.mitre.org/tactics/enterprise/
https://attack.mitre.org/techniques/T1059/
https://attack.mitre.org/techniques/T1033/
https://attack.mitre.org/techniques/T1082/
https://attack.mitre.org/techniques/T1016/
https://attack.mitre.org/techniques/T1049/
https://attack.mitre.org/techniques/T1057/

MITRE ATT&CK is a registered trademark of The MITRE Corporation. This independent
prototype uses reference identifiers and links; it is not endorsed by MITRE.
