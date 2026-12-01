# Security policy

## Supported scope

Version 0.4.x is experimental. There is no production support SLA or third-party security certification. Only offline, operator-authorized analysis is supported. Detection results require human verification.

## Reporting a vulnerability

Do not put sensitive evidence, exploit payloads against live systems, keys or credentials in a public issue. If this repository has GitHub private vulnerability reporting enabled, use its Security tab to submit a private report. Otherwise, ask the maintainer to establish a private channel in a public issue containing only a non-sensitive summary. No security email address is asserted by this package.

Include the affected version, Python/OS version, a minimal synthetic reproduction, expected/actual behavior and a description of the disclosure impact. Do not publish operational details before a coordinated response. The repository owner must enable a private reporting channel before announcing one.

## Trust boundaries

Input files, catalogs and policies are operator-supplied and may be incorrect or malicious. Parsing is bounded by bytes/records, DTD/entity declarations are refused and the HTML renderer escapes labels. These controls are not a sandbox for hostile files; analyze untrusted evidence in an appropriately restricted environment. Reports are not signed, evidence provenance is not verified, and local users with access can modify them. SHA-256 is available only in investigation/legacy triage output and is not a chain of custody.

No subprocess or shell command is executed by the audit/import/dashboard code. No network access is required by these commands. Docker builds and GitHub Actions use external infrastructure; they are separate from offline report processing. The container base image and workflow actions require regular supply-chain review.
