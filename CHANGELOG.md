# Changelog

## 0.4.0 — 2026-12-01

- Aggregate-only AI reports by default in both CLI and Python API; five distinct devices required per service/policy/outcome/evidence cell.
- Entire small cells withheld, including labels. Aggregate reports omit global totals, source hash, record IDs, timestamps and device tokens.
- Explicit investigation mode retains detailed pseudonymous reporting and evidence hash; requires threshold one and is refused by the dashboard.
- Configurable, validated domain/process catalog preserving the original v0.3 entries; longest suffix and DNS boundary matching retained.
- Offline Windows XML adapter for Sysmon 1/3/22 and Windows Security 4688 with provider binding, DTD/entity rejection and restricted metadata mapping.
- Offline Defender XDR network/process CSV adapters with explicit supported actions and stable DeviceId requirement.
- Bounded AI input parsing; local script-free aggregate HTML dashboard; secure key-generation helper; non-root batch Docker image.
- Regression/privacy/adapter/dashboard tests, cross-platform CI matrix and Docker CI smoke test; English operational, privacy, security and publication documentation.
- Existing oirt.py text triage preserved apart from version metadata. MIT LICENSE retained byte-for-byte.

Breaking behavior changes and migration are documented in docs/MIGRATION.md. Local validation is separate from pending hosted CI in docs/VALIDATION.md.

## 0.3.0 — imported baseline

The supplied OIRT-AI-Security-v0_3.zip contained offline text triage, normalized AI metadata CSV auditing, HMAC device tokens, organization policy labels, optional aggregate output, service-level small-group count suppression, synthetic examples and 19 unit tests. No release date or public publication history has been inferred.
