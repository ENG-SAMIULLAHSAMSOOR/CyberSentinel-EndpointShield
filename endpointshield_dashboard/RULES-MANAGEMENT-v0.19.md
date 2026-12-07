# EndpointShield Rules Management v0.19
Install over v0.18.2. Launch from the project root:
`python endpointshield_dashboard/launch_rules.py --verify`

The private dashboard opens automatically. Keep the terminal open. Verification creates a
temporary SQLite repository, tests and activates four predefined review rules, and evaluates
real local process/network snapshots. Verification data and edits in that temporary repository
are discarded when the launcher exits. To retain your own rules, launch without --verify.

## Workflow
1. Choose a starter template or New rule.
2. Set source, severity, name, description and 1–8 conditions with ALL (AND) or ANY (OR).
3. Create a draft. The supplied templates include two synthetic labeled fixtures each.
4. Edit the fixture JSON if needed; use 2–30 cases containing at least one expected true and
   one expected false. Missing fields are allowed; their condition results are unknown.
5. Run tests against the saved revision. Approve activation and enable a passing revision.
6. Run live evaluation. Review per-rule outcome counts, source coverage and evidence.
7. Disable, edit or restore a prior revision as a new draft. Edits and restores require retesting.

Text comparisons are case-insensitive and limited to equality, contains, starts_with, ends_with.
Numeric fields support eq, gt, gte, lt and lte. No script execution, regular expressions or
arbitrary code. ALL returns false if any condition is false, otherwise unknown if missing.
ANY returns true if any condition is true, otherwise unknown if missing.

Process and socket snapshots can be truncated (up to 1,000 records per source) or unavailable.
The 200 retained evidence rows are capped, independent of total matched counts.
Results are manual snapshot review leads, not verified attacks, continuous detection, firewall
actions or changes to the original built-in detection engine. Fixture checks validate
specified behavior, not real-world detection accuracy. The latest evidence stays in memory;
on export JSON may include process names/PIDs and selected socket fields; keep it private.
The persistent repository keeps up to 60 rules, 40 recent revisions per rule, and 250 audit
entries; oldest entries are dropped. No tamper-evident guarantee. Rollback is versioned.
Windows-specific verification must be performed on the user's computer.
