# EndpointShield v0.16 — Managed Quarantine

Install over v0.15. Stop the existing server first. Launch from the project root:

    .\.venv\Scripts\python.exe .\endpointshield_dashboard\launch_quarantine.py --verify

This opens a private loopback session using an automatically generated token.
The verification flag creates an isolated temporary workspace, genuinely moves
a harmless text file into its vault, checks SHA-256, recovers a verified copy,
and provides another harmless sample for practicing the controls. The temporary
workspace is removed when the launcher exits. No malware is used.

Omit --verify for the operational local registry. It lives under
%USERPROFILE%\.endpointshield\quarantine-v1. On first launch, the staging,
vault, and recovered directories are created; stage authorized files manually.
Only a simple flat filename is accepted; directories, hardlinks, symlinks,
reparse points, path separators, Windows device names and alternate stream path
syntax are rejected. Maximum default file stream size 32 MiB; maximum 200
records and 512 MiB of registered source bytes (not an absolute disk quota).
No arbitrary file selection, automatic containment, or execution is implemented.

1. Select a staged file, inspect its SHA-256 fingerprint, enter a reason and
   optional incident reference (a text reference, not a database join).
2. Explicitly confirm containment. The file is moved, never executed, into
   vault/<generated ID>/evidence.bin. A fresh fingerprint is checked against
   inspection. A mismatched or incomplete operation is recorded for review.
3. Select a contained item to verify it or authorize recovery. Recovery
   creates an exclusive, neutral-named binary copy in recovered; it retains
   the original vault object and will not overwrite any existing output.
4. Export metadata and operation history as JSON if authorized. No file
   contents are served by HTTP. The database and file objects survive a
   normal restart. Do not publish evidence, database, or private token.

## Limitations and safety

This is a scoped managed-file workflow, not a kernel/antivirus quarantine or
OS isolation boundary. It uses the current user's permissions. A vault file
can still be accessible to that user and to other software with permission,
and a renamed file is not guaranteed inert. Unknown files should never be
executed. SHA-256 checks default stream bytes, not Windows alternate streams,
ACLs or all filesystem metadata. Recovered copies only contain default stream
bytes. The vault is not encrypted or hardened against a hostile concurrent
local writer; do not stage active/moving files or operate multiple instances
against the same managed root. The audit history is not signed or tamper-proof.
A crash can leave pending or review records; preserve files and inspect the
managed folders manually before further recovery. No automatic cleanup,
permanent deletion, arbitrary restore path, endpoint-wide containment, or
process action is implemented.

Tests: Python unittest suite and Node mocked-DOM UI suites. Windows browser
rendering and Windows-specific filesystem behavior require local verification.
