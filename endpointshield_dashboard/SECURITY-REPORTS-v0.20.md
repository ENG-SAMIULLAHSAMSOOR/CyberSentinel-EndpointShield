# EndpointShield Security Reports v0.20
Install over v0.19. From the existing project root:
`python endpointshield_dashboard/launch_reports.py --verify`

The private report dashboard opens automatically. Keep the terminal open. The verification
launcher compiles a real scoped operations report, verifies its evidence bundle, and uses
temporary report storage. Launch without --verify for persistent archives. Download desired
reports before closing a temporary session.

## Report types
- Operations overview: fresh built-in detection snapshot, retained session timeline, incident
  summaries, custom rule policy versions, latest session rule evaluation, and response registries.
- Incident investigation: exact selected case, its revision, attached evidence, notes, tracked
  actions, incident audit and registry rows with the exact case reference. It does not infer
  links to unrelated records or claim that incident-tracked actions were executed.

Sources report scope, timestamp when recorded, retained count, upstream total when available,
  omitted rows and availability. Partial and not-captured sources are not proof of absence.
  Lab scopes are labeled; incident attachments can additionally carry their own lab flags.
  Severity distributions for detector leads and analyst-assigned cases stay separate.
  Comparisons show retained counts, not attack growth or risk trends.
  Up to 100 records per source, 48 KiB per record, 2 MiB per report, 30 reports per archive.
  Capacity is refused rather than deleting reports. No external upload or response execution.

## Export
Executive PDF is a dependency-free, paginated A4 briefing; unsupported Unicode glyphs may be
replaced in the PDF, while HTML and JSON retain UTF-8. Full evidence is inside the ZIP:
report.pdf, report.html, report.json, evidence.csv and manifest.json. The CSV is a flattened
record register, not the source of truth. The JSON contains hashed source records.
Download the ZIP and verify it offline:
`python endpointshield_dashboard/verify_report.py path-to-downloaded-report.zip`
Optionally pass --expected-sha256 followed by an independently recorded report-body digest.
Do not extract untrusted archives to verify: the verifier reads bounded expected entries only.
SHA-256 detects inconsistency; an unsigned manifest does not certify origin, authenticity or
independent chain of custody. Store exports privately; they may contain endpoint identifiers,
file paths, IP addresses and case notes. No Windows-specific validation performed here.
