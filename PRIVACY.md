# Privacy model

OIRT is an offline analysis tool for authorized security metadata. No live collector, browser extension, keystroke capture, covert agent, prompt interception, credential collection or external telemetry is included. It neither contacts vendors nor uploads reports.

## Data flow and defaults

1. An operator supplies a local evidence snapshot under a defined security purpose.
2. A bounded adapter reads it in memory. Only allowlisted metadata fields enter matching. Raw source bytes may contain sensitive fields; they are not persisted by the adapter.
3. Device IDs are HMAC-SHA-256 pseudonymized with an operator-controlled key, truncated to 128 bits. The key must contain at least 32 bytes. Distinct devices are counted within each `(service, policy, outcome, evidence)` cell.
4. Cells with fewer than five distinct identifiers are omitted completely by default. Aggregate output contains only eligible cells, the configured threshold, a global suppression boolean, report type/version and limitations text. No source hash, record count, rejected/matched totals, exact time bounds or device tokens are released.
5. The local dashboard accepts only aggregate reports with a threshold of at least five and validates the visible cell counts. It cannot authenticate source data or prove that a supplied JSON file was genuinely aggregated.

## Residual risk

Threshold suppression is a disclosure-reduction measure, not a proof of anonymity. A visible count of five is not a guarantee of five people; aliases or deliberate input manipulation can inflate counts. Service labels and policy labels in visible cells may be sensitive. The suppression boolean reveals that at least one matched small cell existed. Overlapping reports, external knowledge, unusual services, shared devices and repeat queries can enable inference. There is no differential privacy, query budget or protection against an authorized operator rerunning different input subsets. Avoid interactive slicing and public reporting of actual organization data.

The explicit `--include-findings --min-group-size 1` investigation mode releases pseudonymous per-record details, exact timing, totals and a source hash. It is not suppression-protected. A lower aggregate threshold also reduces protection and is refused by the dashboard. HMAC keys should be random, purpose-specific and stored separately; rotating them breaks linkability but does not erase past reports. Keys cannot establish evidence authenticity.

The original `oirt.py` command remains a detailed forensic triage tool, including IP addresses, time information and source basename. Its privacy model has not silently changed. Do not treat its output as an AI aggregate report.

## Operator responsibilities

Document purpose, authorization, scope, permitted viewers and retention before importing real data. Minimize exports upstream. Use stable device identifiers, restricted directories, encryption at rest where appropriate, and an approved deletion process. Consult the responsible privacy/security functions for the actual deployment context. The toolkit does not determine legal basis or establish compliance with GDPR, NIS2, the EU AI Act, employment law or organizational rules.

POSIX outputs are created with mode 0600; broadly accessible POSIX key files are refused by the CLI. Windows mode bits do not enforce user-only ACLs: provision and verify NTFS access controls separately. Local administrators, malware, backups, crash dumps, swap, filesystem shares and browser/OS access remain outside this tool's protection. No secure deletion or automatic retention engine is implemented.

Only synthetic inputs and synthetic demonstration outputs belong in the repository. Never submit production logs, keys, real device names or credentials with issues or contributions.
