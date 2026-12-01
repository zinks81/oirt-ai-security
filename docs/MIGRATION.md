# Migrating from 0.3.0

The original MIT license is unchanged. The original oirt.py forensic text analysis and its tests are preserved; only its version metadata changes. Existing sample logs, normalized CSV and policy remain available.

AI audit defaults intentionally change for privacy:

| v0.3 behavior | v0.4 behavior |
| --- | --- |
| Findings returned unless --aggregate-only | Aggregate-only in CLI and Python API |
| Threshold zero by default in detail mode | Threshold five by default; zero rejected |
| Counts suppressed based on service-wide devices | Entire cells suppressed using devices within each service/policy/outcome/evidence cell |
| Suppressed rows retain identifying labels | Small cells removed; only global boolean retained |
| Global totals/time bounds/hash remain | These fields are absent from aggregate output |
| Detailed API call: audit(path,key,policy) | audit(path,key,policy,1,include_findings=True) |

CLI detailed equivalent: append `--include-findings --min-group-size 1`. This is a deliberate investigation opt-in, not the recommended routine audit mode. `--aggregate-only` is accepted for command compatibility. Existing `--min-group-size 0` invocations must be changed to one or greater. Broadly readable POSIX key files now fail rather than warn; run `chmod 600 audit.key` in an owner-restricted directory.

Summary JSON is versioned by tool_version/report_type. Visible rows now contain `distinct_devices` for that cell; the old `distinct_devices_for_service` and per-row `suppressed` fields are removed. Clients must not expect missing totals or findings to mean zero. Do not add visible counts to infer hidden totals. Device counts across cells overlap.

Detailed findings retain the legacy normalized input row references, policy/evidence/outcome fields, exact time conversion, HMAC tokens and hash. On XML input, record is an event ordinal plus one, not a physical line. Unsupported vendor records are counted as rejected in investigation mode. No adapter claims universal Windows/Defender compatibility.
