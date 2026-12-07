# CyberSentinel EndpointShield — Attack Timeline v0.12

## Architecture
Attack Timeline gathers the existing bounded process, socket, snapshot rule and scoped FIM collectors through the token-authenticated local /api/timeline endpoint. It does not change any protection configuration, run remote queries, or write to a FIM baseline. The first process/socket sample establishes reference state; existing rule matches and integrity differences are recorded as initial observations, not newly occurring events. Later captures compare sampled identities. The initial reference resets after a source gap or FIM baseline change. Process identity is PID plus creation time; process-to-socket or network-rule links are candidate PID/name associations. Socket tuple duplicates are counted as multiplicity; PID reuse is kept separate when a sampled process identity is available; a stable socket tuple whose candidate attribution changes is recorded as an association change, not an opening or closure. File records are linked by path and never attributed to a process. Partial process coverage limits positive comparison; disappearance is suppressed if either sample is partial. Network gaps/truncation and unavailable FIM baselines reset the corresponding comparison reference. All timestamps are UTC observation times, not necessarily the event occurrence time.

## Investigation workflow
- Use Live mode to establish the reference, then Capture now or opt into 10-second auto capture.
- Inspect the multi-source swimlane; choose a capture, source, type, review category or search.
- Select a row to see related observations, confidence, raw evidence, and the entity pivot.
- Pin up to 50 records and add analyst notes. Export JSON privately. Demo and live notebooks are separate. The ledger is in server memory (600 events, 40 capture summaries, at most 100 transition events per source per capture plus coverage records). The chart shows the last 12 captures. Notebook state in browser memory is lost on reload. No claim of tamper-proof forensic storage or confirmed attack attribution.
- Coverage, evicted records and per-source omitted records are displayed; do not interpret absence as proof an attack did not happen. Review is a contextual prioritization category, not confirmed malicious severity.

## Safe live exercise
1. Start server and open Attack Timeline > Live mode. Wait for the first baseline capture.
2. In a separate PowerShell terminal from the project root run:
   `& ".\.venv\Scripts\python.exe" ".\endpointshield_dashboard\timeline_lab.py"`
3. Click Capture now and search the printed port/PID. Inspect new local loopback socket observation and sampled process identity if visible.
4. Press Enter in the fixture terminal; capture again. If the preceding and current process samples are complete, process absence may appear. Socket absence may be observed when network captures are usable. This is not kernel-confirmed termination. The exercise is benign, local-only, with no malware or remote host.
5. Pin evidence and export JSON. Keep private names, paths and addresses local.

The update adds the timeline module, its lab, tests, documentation and navigation links. Existing Threat Hunting v0.11.1 and all other module logic are preserved.
