# Validation record — 0.4.0

Prepared on 2026-12-01. Results distinguish local execution from configured future CI. This is a development validation record, not an independent security audit or production certification.

## Executed locally

Host: macOS 27.2.1, Apple Silicon (arm64).

| Check | Result |
| --- | --- |
| Supplied v0.3 baseline on Python 3.12.16 | 19 tests passed |
| v0.4 on Python 3.12.16 | 37 tests passed |
| v0.4 on Python 3.13.18 | 37 tests passed |
| LICENSE against supplied ZIP | Byte-for-byte identical |
| Original oirt.py against supplied ZIP | Identical after version-string change only |
| Original triage tests and three original example files | Byte-for-byte identical |
| Normalized, Windows XML, Defender network/process examples | CLI and API processing verified; source bytes unchanged |
| Synthetic dashboard | Generated; schema, escaping, content policy, rejection of detail/low-threshold inputs tested |
| Distribution | ZIP CRC, member names, SHA-256 manifest and extracted-source tests verified |

Detailed unit-test output is included in `docs/validation/`. The same 37 tests run on two Python versions are not 74 distinct tests. Final extracted-archive test results are included beside the ZIP in the delivery validation file.

Test coverage includes: original authentication/IP/time heuristics; domain boundaries and catalog overrides; HMAC consistency and key separation; explicit investigation mode; per-cell threshold protection including sparse outcomes in a larger service cohort; no hidden group labels/totals/hash/timestamps in default reports; source preservation; XML provider binding, namespaces, duplicate fields, UTF-16, malformed XML and DTD rejection; Defender action allowlists, BOM and missing schema rejection; byte/record limits; exclusive output creation; POSIX permissions; dashboard escaping and CLI behavior. Small synthetic fixtures exercise rejection paths rather than stress-testing the full resource limit.

## Configured but not executed here

- GitHub Actions targets Ubuntu, Windows and macOS with Python 3.10, 3.12 and 3.13 (nine jobs), plus a Linux Docker build/runtime smoke test.
- Hosted CI was not dispatched; no remote repository was created or modified.
- Docker was not available locally, so the image was not built or run here.
- Windows ACL behavior, Linux native execution and Python 3.10 were not locally validated.
- The dashboard was structurally tested; a graphical browser screenshot/layout review was not performed.
- No production vendor exports, live collection, large-scale performance benchmark, third-party penetration test or independent effectiveness evaluation were used.

Before a public release, run all hosted CI jobs, inspect container behavior on the intended filesystem and test minimized authorized export samples. Passing synthetic tests does not establish detection recall/precision, organizational suitability, privacy anonymity or legal compliance.
