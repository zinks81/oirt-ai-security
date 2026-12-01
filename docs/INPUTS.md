# Offline input contract

## Normalized CSV

Required unique headers: `timestamp,device,kind,destination,process,outcome`. UTF-8 (optional BOM), comma-delimited, quoted fields allowed. Extra columns are ignored and never emitted. Malformed row widths and missing device/kind fields are rejected. Valid kinds: `dns`, `proxy`, `connection`, `process`. Unknown outcomes become `unknown`; recognized values: `allowed`, `blocked`, `success`, `failure`, `unknown`. A process row uses only `process` for matching; other kinds use only `destination`.

Timestamps must be ISO 8601 with an explicit UTC offset to be converted; invalid/zoneless values become null in investigation mode and are counted there. No timestamps enter aggregate output. Device strings are case-sensitive after trimming; use a stable, consistently normalized device ID. Distinct devices are not distinct people.

## Windows Event XML

Accept one `Event` in namespace `http://schemas.microsoft.com/win/2004/08/events/event`, or an `Events` wrapper (that namespace or no namespace) containing namespaced events. Do not concatenate bare XML documents. UTF-8 and BOM-marked UTF-16 are supported. DTDs/entities are prohibited. The adapter does not invoke Windows APIs or parse EVTX binaries.

| Provider name (exact) | Event ID | Field | OIRT kind |
| --- | --- | --- | --- |
| Microsoft-Windows-Sysmon | 1 | EventData/Data[@Name='Image'] | process |
| Microsoft-Windows-Sysmon | 3 | EventData/Data[@Name='DestinationHostname'] | connection |
| Microsoft-Windows-Sysmon | 22 | EventData/Data[@Name='QueryName'] | dns |
| Microsoft-Windows-Security-Auditing | 4688 | EventData/Data[@Name='NewProcessName'] | process |

Device: `System/Computer`; timestamp: `System/TimeCreated/@SystemTime`. Missing devices and duplicate named data fields reject a record. Missing match fields produce no match. Other event IDs/providers are unsupported. Windows exports do not contain a stable hardware identity here; Computer values may change or be shared. Outcomes are conservatively `unknown` for all supported XML records. QueryStatus, Initiated, hashes and other fields are not used to infer success. IP-only Sysmon connections do not match domains. Authentication events remain supported by the original text triage, not this AI adapter.

The parser necessarily reads supplied files, which may contain sensitive fields, into bounded memory. CommandLine, User, account fields, event descriptions and payloads are never copied into normalized rows or reports. Minimize exports upstream where possible.

## Defender XDR Advanced Hunting CSV

Choose `defender-network` or `defender-process` explicitly. UTF-8 with optional BOM; exact, unique header spelling; comma-delimited CSV. Timestamp and DeviceId are mandatory columns. DeviceName is not a substitute for DeviceId. Additional columns are ignored.

Network requires ActionType and RemoteUrl. Only `ConnectionSuccess` → `success` and `ConnectionFailed` → `failure` are supported; both map to `connection`. No substring-based action inference is performed. Other actions are excluded, not relabeled as success. Empty RemoteUrl/IP-only observations cannot match. A match does not prove a human initiated the connection.

Process requires ActionType and FileName. Only `ProcessCreated` maps to `process`, with outcome `unknown`. FolderPath, InitiatingProcessFileName, command lines and credentials are not copied. This is observed process creation, not installed-application inventory.

Exports from other Defender tables, locale-specific column aliases, union queries with missing columns and arbitrary Antivirus CSV formats require an adapter extension. Validate schema and actions with synthetic data before using real exports.

## Limits and rejection semantics

Maximum input: 32 MiB of bytes actually read, maximum 100,000 CSV rows/XML events. CSV fields also follow Python csv's default field-size limit (typically 128 KiB). Whole-file parse errors, unsupported encoding, invalid headers, disallowed XML declarations and exceeded limits fail without a report. Well-formed unsupported or malformed individual records are rejected; valid but uncataloged records are unmatched. Exact counts appear only in investigation reports. In aggregate mode a blank summary does not distinguish an empty export from no matches or only suppressed cells.

Record references in investigation mode are one-based data ordinals plus one (the CSV header occupies position one); for XML they are event ordinals plus one, not physical file lines. There is no automatic deduplication, record signature verification or provenance validation.

## Source references

Mapping references checked on 2026-12-01; support remains intentionally narrower than vendor schemas:

- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [DeviceNetworkEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Windows Security event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
