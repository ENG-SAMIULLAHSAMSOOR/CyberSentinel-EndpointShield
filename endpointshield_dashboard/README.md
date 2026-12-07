# CyberSentinel EndpointShield — Security Dashboard milestone v0.10

Original frontend implementation of the approved dashboard concept.
Security Dashboard, Live Endpoint Activity, Device Inventory, Agent Management, Process Explorer, Network Connections, Security Alerts, Behavioral Analysis, Malware Detection, Ransomware Detection and File Integrity Monitoring are implemented; other sidebar sections are planned.

## Launch on Windows
Extract the supplied ZIP directly inside the existing EndpointShield project.
The ZIP contains one new folder, `endpointshield_dashboard`. For an update from an earlier v0.x, stop the server, back up the existing endpointshield_dashboard folder and then extract this ZIP over that folder. No files outside the dashboard folder are included.
In the project-root PowerShell terminal:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\dashboard_server.py"
```
The browser opens to the local dashboard. If it doesn't, copy the **private session URL** printed in the terminal into your browser. Do not publish or share it. The URL fragment is removed by the application after it is read; reopening a clean URL without it does not authorize telemetry.

The existing Python environment must have psutil installed (already used by the initial agent).
If the port 8783 is occupied, launch with `--port 8784`.
No administrator privileges, firewall changes, Docker or new services are required.

## What is functional
- Demo mode: KPI cards, generated sample trend, coverage ring, process lineage, severity-coded findings and evidence table.
- Search, time range selection, evidence sort, clickable rows and process nodes, review detail dialogs.
- Live mode: local hostname, process and socket counts, bounded process records, sampled parent relationships and in-memory chart. Samples refresh every 5 seconds. A failed socket read is unavailable, not zero.
- Live Endpoint Activity: synthetic replay or local snapshot comparison, pause/resume/manual sampling, bounded history, process identity comparison (PID + creation time), aggregate socket-count changes, filters, evidence inspector and JSON export. Sampling occurs on request only, not continuously while the page is closed or paused. Changes during a gap may be missed; identity differences are not confirmed process starts/exits. Partial samples are flagged, and truncated samples suppress process deltas.
- Device Inventory: 24 synthetic demo devices with status and platform filters, fleet visualization, resource utilization, and JSON export. Live mode reports one local computer (OS, CPU, RAM, system volume, uptime and snapshot coverage), refreshed every 10 seconds; no remote enrollment or security posture assessment. Unavailable readings remain null.
- Agent Management: synthetic 24-agent fleet or local on-demand collector checks, successful request history (120 samples in memory), telemetry capability matrix, collection durations, status/search filters and diagnostic JSON. Live collection checks occur every 5 seconds while the section is open. These checks do not establish independent agent heartbeat, remote enrollment, or installed service health.
- Process Explorer: read-only local process snapshots bounded to 1000 listed PIDs, sampled parent association with creation-time ordering, identity-aware normalized CPU shares across successive observations, RSS, threads, state, readable executable paths, sorting and filtering, interactive lineage and JSON export. CPU is unavailable until two matching samples exist. Command lines are not collected. Exports can contain sensitive paths/hostnames. No process termination or malicious verdict.
- Network Connections: bounded local INET socket observations (up to 1000 returned records), IPv4/IPv6, TCP state, UDP endpoints, candidate PID/name association, scope classification, filters and evidence export. Includes interactive multi-socket process topology (up to five related sockets), native tuple inspector, protocol mix, ranked remote ports, TCP lifecycle, address scopes, listening-socket pivot and bounded 30-sample session history. History records current bounded socket counts, not traffic, and gaps mark collection failures. Socket source failure is explicitly unavailable. No external contact, packet capture, direction inference, IP reputation, or threat verdict. Exports may contain private IPs and hostname.
- Security Alerts and Behavioral Analysis: five deterministic local snapshot rules covering sampled office-shell lineage, Windows temporary executable paths, measured CPU share, candidate-PID global peer fan-out, and wildcard listeners. Findings are current observations, not confirmed threats. The UI supports evidence inspection, search/priority/review filtering, temporary browser-session triage labels, rule-by-rule coverage, bounded 30-sample history and JSON export. Demo fixtures are separate and live requests occur every 10 seconds only while the module is open and sampling. No active enforcement, persistent alert storage, or attack attribution.
- Malware Detection: Windows-only on-demand read-only executable-path sampling (up to 1000 PIDs, 40 unique paths, 16 MiB per file, 64 MiB total read). Fixed-drive paths only; reparse/symlink paths and unstable files are excluded or marked unavailable. Full SHA-256 only for complete stable reads, first 64 KiB entropy and header observation. Optional local analyst-supplied exact SHA-256 catalog; no default malicious hashes, no remote reputation, no signature/publisher verification, no memory scanner and no automatic response. The harmless in-memory validation lab tests comparison logic separately. Export includes private paths and digests; do not publish live evidence.
- Demo figures are entirely synthetic. No live detection claims, no remote enrollment, no malware scan, no active response or persistence. Live findings are explicitly not evaluated.

The local server is loopback-only, restricts Host and asset paths, requires a per-run random token for telemetry and denies write endpoints. It is not a production multi-user security service. The collector is a separate psutil-based read-only adapter; it does not change the existing agent.

## Tests
```powershell
Push-Location ".\endpointshield_dashboard"
& "..\.venv\Scripts\python.exe" -m unittest -v test_dashboard test_activity test_inventory test_agents test_processes test_network_inventory test_detection test_malware test_native_malware test_ransomware test_fim
Pop-Location
```
Record the Windows validation output before claiming verified platform operation. The frontend can be visually reviewed by opening the dashboard at 127.0.0.1:8783.

## Optional local SHA-256 catalog
The app does not ship a real malware indicator list. To enable exact comparisons, create a local file named `malware_indicators.local.json` in the dashboard folder using this format: `[{"sha256":"<64 hexadecimal characters>","label":"Analyst-supplied label"}]`. Replace the placeholder with a known, authorized hash. The catalog is limited to 200 entries and 64 KiB, rejects duplicates and malformed entries, and is read-only to the dashboard. Keep it private and untracked. An exact match only establishes equality to the supplied hash, not malware classification. No need to configure a catalog to use fingerprint acquisition or the benign lab.


## Native Windows Malware Operations (v0.8.1)
Malware Detection now opens to Native Threat Operations. Live mode collects Windows Defender computer status (Get-MpComputerStatus), the registered Windows Security Center antivirus provider list, a bounded recent Defender Operational record sample (event IDs 1116–1119, up to 100 records in the previous 30 days), and up to 100 Get-MpThreatDetection history records. Sources are independently marked readable or unavailable; the collector has a 35-second total subprocess timeout and returns no invented events. Provider productState is displayed raw. Only an identical reported Detection ID links operational events in the timeline; action records do not establish successful remediation. File Fingerprinting remains available in the second tab and is manual. No elevation, new service, security policy change, remote reputation request, or remediation command is performed. If Defender is passive or third-party AV is installed, the Defender sources may be empty or unavailable, while registered providers may still be visible.

For a real-life but harmless validation on an authorized test computer, use Microsoft's documented EICAR procedure (https://learn.microsoft.com/en-us/defender-endpoint/validate-antimalware). Do not use real malware or disable protection. After the antivirus handles the test file, use Refresh Windows evidence; compare observed source timestamps and detection and action records (where present). This verifies the provider evidence integration, not the accuracy of an independent antivirus engine. If unsupported, record the limitation. The dashboard neither creates nor executes a test file.

References:
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpthreatdetection
- https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus

## Ransomware Detection — scoped live file behavior
This module samples only the dedicated dashboard-local `ransomware_watch` directory, on demand every five seconds while Live mode is open. It does not monitor the whole endpoint or personal documents. Complete stable SHA-256 snapshots are compared; missing paths are not proof of deletion, and unique file identity plus identical content establishes only a candidate rename. Coverage gaps reset the baseline. Caps: 512 entries, 240 files, 1 MiB per file, 16 MiB per capture, depth four. Reparse points, links and incomplete reads are excluded. Three explainable burst thresholds: eight content modifications, three candidate renames, six missing paths per complete comparison. These are heuristic signals, not evidence that ransomware or encryption occurred. No process attribution or response is implemented.
The console retains up to 30 captures in browser memory; export selected and retained evidence as JSON. Sampling pauses when the page is closed or paused; the server compares consecutive successful requests even across pauses, so the interval is not necessarily five seconds. Export can contain private names and hashes. The baseline and history are not durable storage.

### Controlled validation (no malware)
Start the dashboard, then run in another PowerShell terminal from the project root:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\ransomware_lab.py"
```
When the lab prints that 15 disposable documents were created, open Ransomware Detection and switch to Live mode. Pause sampling, click Capture sample and wait for a complete baseline including those 15 files (or previous runs plus 15), then press Enter in the lab terminal. Click Capture sample again while paused. The lab also verifies actual SHA-256 changes independently and prints its result. The lab appends harmless text to 12 fixtures and renames three without encryption or deletion. The next manually captured complete comparison should show the content changes and candidate renames if stable unique file identities are available. Polling can split a burst across intervals; do not claim a match that was not observed. Inspect the historical intervals and export evidence. The script leaves its uniquely named test folder for review. Do not put personal files inside the watch folder. No administrator rights are needed. Windows runtime validation is still required.

### v0.9.2 presentation update
Redesigned the Ransomware Detection page into a SOC investigation workbench: timeline with retained intervals, behavior thresholds, change composition, file fingerprint comparison and searchable evidence inspector. Demo chronology is synthetic; real live sessions contain only actual collected samples. The monitoring engine, lab workflow and all other modules remain unchanged.

## File Integrity Monitoring (v0.10)
A separate fixed, persistent SHA-256 manifest is captured explicitly by the CLI from the dedicated `fim_watch` directory. It is stored locally as `fim_baseline.local.json`, outside the watch directory, with a canonical payload checksum (not a signature or authenticated provenance). The API does not write or replace the baseline. A missing, malformed or checksum-invalid baseline suppresses comparisons. Complete stable scans compare content hashes, timestamps and candidate renames against the baseline, not the preceding sample. A coverage gap suppresses drift conclusions without replacing the baseline. The monitored scope is limited to 240 files, 1 MiB per file, 16 MiB total per capture and depth four. No file contents are exported; exports may contain relative paths and fingerprints. Keep the manifest, watch files, and evidence private and out of Git. UI refreshes every 10 seconds while Live mode runs.

### Controlled validation
Run from the project root in a separate PowerShell terminal:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\fim_lab.py"
```
The lab creates eight new disposable text fixtures and captures the baseline before waiting for input. Open File Integrity > Live mode and verify that the baseline is checksum-verified and no drift is observed. Press Enter in the lab to modify three harmless documents, rename one, change one timestamp, and add one document. Click Verify now. With stable file identities, the new run shows three content modifications, one candidate rename, one metadata-only change, one added path, and three unchanged fixtures (plus any earlier unchanged files). If identity is unavailable, the rename may instead appear as an added and a missing path. All changes remain visible in later complete verifications. No ransomware, encryption or deletion is performed.

For a repeat lab run, the previous baseline is preserved by default. Deliberately accepting a new reference requires `fim_lab.py --replace-baseline`. For manual baseline capture, place only authorized test files in `fim_watch` and run `fim.py`; replacement requires `fim.py --replace-baseline`. Do not use the dedicated folder for personal documents. The baseline and generated files survive server restarts; no automatic cleanup or replacement occurs. Windows runtime and browser appearance require local verification.

## Threat Hunting (v0.11)
A read-only investigation workbench joins bounded local process and INET socket samples. Six hypotheses cover shell processes, globally routable peers, wildcard TCP listeners, loopback TCP listeners, candidate shell/socket associations, and sampled Office-to-shell parent associations. These are analyst leads, not detection verdicts. Socket ownership is only a candidate PID/name match across sequential samples; process creation times protect parent associations in the process inventory. No remote scanning, external queries, commands, packet contents, or remediation. A fresh capture is explicit; the journal retains 12 summaries in browser memory. Export JSON only if authorized, because it may contain local names, IP addresses and ports. Demo records are illustrative and never mixed with live capture rows.

### Controlled local validation
From the project root, run in a separate terminal:
```powershell
& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\hunting_lab.py"
```
Note the printed PID and loopback port. In Threat Hunting select Live mode, then Loopback listeners and filter by port. Inspect the observed TCP LISTEN record. Press Enter in the fixture terminal to close it; Capture now should show its absence from the fresh sample, subject to permissions and collection coverage. This lab uses an ephemeral port bound only to 127.0.0.1. No administrator privilege is required. Windows validation remains necessary.
