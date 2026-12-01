# Architecture and disclosure boundaries

```
Operator-authorized local snapshot (no acquisition)
    -> importers.py (32 MiB / 100,000 records; allowlisted metadata)
    -> ai_audit.py (catalog match, policy labels, HMAC device tokens in memory)
    -> per-cell distinct-device threshold
    -> aggregate JSON -> dashboard.py -> local self-contained HTML
```

An explicit separate path emits a sensitive investigation JSON, including pseudonymous records and a source hash. It requires `--include-findings --min-group-size 1` and cannot enter the dashboard. There is no persistent database, HTTP listener, scheduled collection, telemetry endpoint or third-party runtime dependency. Catalogs and policies are configuration, not executable rules.

The original oirt.py text triage is independent and retains detailed IP/authentication/privilege observations. It does not feed the aggregate dashboard.

Inputs are bounded but parsed in memory, including raw bytes before allowlist mapping. There is no streaming-at-scale claim. Unknown provider/event/action values do not receive speculative mappings. Network success/failure comes only from explicitly supported Defender actions; XML outcomes are unknown. Matching does not validate binaries, human use, traffic payloads or data sensitivity.

Reports are created exclusively with no overwrite; POSIX creation mode is 0600. The CLI avoids reflecting parse exceptions/evidence into its error messages. Programmatic API callers must handle exceptions without logging sensitive arguments. On Windows, filesystem ACLs are the operator's responsibility. The source hash identifies bytes read only in investigation mode; aggregates deliberately omit it to reduce linkage.
