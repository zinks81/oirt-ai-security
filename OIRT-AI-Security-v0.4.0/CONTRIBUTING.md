# Contributing

Use synthetic or explicitly sanitized data only. Do not attach real logs, credentials, device IDs, report keys, prompt text or organizational policy details.

Open an issue describing the format/use case and the expected metadata-only behavior. For parser changes, provide a minimal fixture, exact field mapping, primary vendor schema reference, unsupported cases and regression tests. For privacy changes, explain whether totals, labels, timestamps or cross-report comparisons can reveal suppressed populations.

Run `python -m unittest discover -s tests -v` with Python 3.10 or later. CI targets Python 3.10/3.12/3.13 on Linux, Windows and macOS, plus a Linux Docker smoke test. Keep runtime dependencies within the standard library unless a documented design decision justifies a change.

Maintain offline behavior, exclusive file creation, no covert collection and no prompt/content/credential capture. Preserve the MIT license and existing forensic triage behavior. Use plain English documentation; distinguish implemented/tested features from proposals. Do not add badges or adoption claims without verifiable results. Submissions are licensed under the existing MIT license.
