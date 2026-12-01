# OIRT AI Security

**Discover Shadow AI. Protect Data. Govern AI Responsibly.**

Version **0.4.0 — experimental**. A local, offline toolkit for authorized defensive log triage and AI-service metadata discovery. It maps selected hostnames and executable names to a configurable catalog and compares them with an operator-defined policy. It does not collect evidence, intercept traffic, inspect prompts, or score employees.

MIT licensed. Python 3.10–3.13; Python standard library only. Windows, macOS and Linux are CI targets. See [validation status](docs/VALIDATION.md) for what has actually been executed.

## Run the synthetic demonstration

From the extracted project directory, using Python 3.10 or later (`python3` may be required on macOS/Linux):

```sh
python keygen.py audit.key
python ai_audit.py examples/demo.csv --key-file audit.key --policy examples/policy.json -o demo-report.json
python dashboard.py demo-report.json -o demo-dashboard.html
python -m unittest discover -s tests -v
```

Open `demo-dashboard.html` in your local browser. It is a self-contained, script-free HTML dashboard with no server, external resources or telemetry. The demo has six synthetic devices in two visible cells and one suppressed small cell. The older `examples/ai_events.csv` intentionally produces an empty summary at the default privacy threshold. Output paths must be new; no command overwrites an existing report or key.

## Privacy defaults

The default report is aggregate-only. Each cell `(service, policy, outcome, evidence)` needs **at least five distinct device identifiers**. Small cells are removed entirely, including service labels and counts. Aggregate reports omit global totals, source hashes, time bounds, record references and device tokens. A global boolean says whether any cell was withheld; it does not count cells. Distinct device counts apply to individual cells and must not be added together.

This reduces disclosure; it is **not anonymization, differential privacy, or a compliance certification**. Device identifiers can be inconsistent, reused or shared. Reports from overlapping populations/windows can still permit inference. Do not publish real organizational exports or reports without a disclosure assessment. See [PRIVACY.md](PRIVACY.md).

An explicit investigation mode preserves v0.3 detailed metadata reporting:

```sh
python ai_audit.py examples/ai_events.csv --key-file audit.key --policy examples/policy.json --include-findings --min-group-size 1 -o investigation-report.json
```

This mode includes exact counts, record references, UTC timestamps where valid, source SHA-256 and HMAC device tokens. It cannot provide small-group protection and is rejected by the dashboard. Use it only with an authorized investigation purpose and restricted access. Reducing the aggregate threshold with `--min-group-size 1` is also an explicit privacy reduction; the dashboard requires at least five.

## Supported offline inputs

| `--input-format` | Accepted export | Metadata used |
| --- | --- | --- |
| `normalized` (default) | UTF-8 CSV using the original OIRT schema | timestamp, device, kind, destination, process, outcome |
| `windows-xml` | Windows Event XML, UTF-8 or BOM-marked UTF-16 | Sysmon 1 (process), 3 (network hostname), 22 (DNS); Security 4688 (process) |
| `defender-network` | Defender XDR `DeviceNetworkEvents` UTF-8 CSV | Timestamp, DeviceId, ActionType, RemoteUrl |
| `defender-process` | Defender XDR `DeviceProcessEvents` UTF-8 CSV | Timestamp, DeviceId, ActionType, FileName |

```sh
python ai_audit.py examples/windows.xml --input-format windows-xml --key-file audit.key --policy examples/policy.json -o windows-report.json
python ai_audit.py examples/defender-network.csv --input-format defender-network --key-file audit.key --policy examples/policy.json -o network-report.json
python ai_audit.py examples/defender-process.csv --input-format defender-process --key-file audit.key --policy examples/policy.json -o process-report.json
```

No native EVTX parser, Defender portal/API connection, live agent, remote acquisition or generic Defender Antivirus export parser is included. Formats must be selected explicitly; no format is guessed. Input is limited to 32 MiB and 100,000 records. Unsupported event IDs/actions are excluded from matching and counted as rejected in investigation reports. See [input specifications](docs/INPUTS.md) for schemas, field mapping and known omissions.

## Configurable catalog and policy

`catalog.json` contains `domains` and `processes` objects mapping lowercase host suffixes or executable base names to service labels. Matching respects DNS label boundaries and uses the longest domain suffix. Process paths are reduced to a base name for matching; signatures and publishers are not verified. This is a starter heuristic catalog preserved from v0.3, not an exhaustive or continuously verified vendor inventory.

```sh
python ai_audit.py examples/demo.csv --catalog catalog.json --policy examples/policy.json --key-file audit.key -o custom-report.json
```

Policy labels are `approved`, `restricted`, `prohibited`, or `unclassified`; absence defaults to `unclassified`. Sample policy is fictional. A metadata match with a prohibited label is a review lead, not a finding of misconduct. Unknown policy service names produce a generic warning.

## Original incident-response triage

The original text-log command remains available:

```sh
python oirt.py examples/sample.log -o triage-report.json
```

It preserves authentication/privilege heuristics, IPv4 observables and scope labels, evidence hashes, line references, summary counts and explicit-zone UTC conversion. Unknown timestamps are not guessed. **This separate legacy command creates detailed forensic output containing IPs and the source basename; AI aggregate suppression does not apply.** Keep its reports restricted. See [migration notes](docs/MIGRATION.md).

## Docker

[Docker instructions](docs/DOCKER.md) cover a non-root image, read-only inputs and execution with networking disabled. No ports are exposed. Docker is optional; the toolkit needs no installed Python packages.

## Boundaries and evidence quality

DNS does not establish a connection. A network match can be background software traffic. An executable name can be spoofed. A failed or blocked request is not successful access. No signal proves prompt submission, human intent, data leakage, installation inventory or legal noncompliance. Counts are input records, not unique sessions; duplicates are not removed. Only cataloged names are detected; IP-only connections, unknown domains and renamed binaries may be missed.

Files are read into memory within configured bounds; this is not a large-scale SIEM. Keep input snapshots stable. Hashes identify the bytes read and do not establish provenance or chain of custody. Local access controls, retention and authorization remain the operator's responsibility.

## Project and publication

See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), [architecture](docs/ARCHITECTURE.md) and [GitHub release checklist](docs/RELEASING.md). The package is prepared for an owner-reviewed repository under `zinks81`; it has not been published by this delivery. No adoption, security impact, vendor partnership, endorsement or Anthropic eligibility is claimed.
