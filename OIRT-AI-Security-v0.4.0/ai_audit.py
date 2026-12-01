"""Offline audit of authorized metadata. Aggregate reports are the default."""
import argparse
import csv
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit
from importers import load_input

__version__ = "0.4.0"
KINDS = {"dns", "proxy", "connection", "process"}
OUTCOMES = {"allowed", "blocked", "success", "failure", "unknown"}
STATUSES = {"approved", "restricted", "prohibited", "unclassified"}
CATALOG_PATH = Path(__file__).with_name("catalog.json")
LIMITATIONS = ("Metadata matches are investigation leads, not proof of human use, prompt submission, "
               "data leakage or policy violations. Counts represent records, not people or sessions. "
               "Device tokens remain pseudonymous. Threshold suppression is not anonymization or "
               "differential privacy; comparisons across overlapping reports can reveal information.")


def load_catalog(path=CATALOG_PATH):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"domains", "processes"}:
        raise ValueError("Catalog must contain domains and processes objects")
    for kind, entries in value.items():
        if not isinstance(entries, dict) or not entries or len(entries) > 10000:
            raise ValueError("Invalid catalog mapping")
        for name, service in entries.items():
            if (not isinstance(name, str) or not isinstance(service, str)
                    or not service.strip() or len(service) > 80
                    or any(ord(c) < 32 for c in service)):
                raise ValueError("Invalid catalog entry")
            if kind == "domains":
                if (name != name.lower() or len(name) > 253 or "." not in name
                        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                   for s in name.split("."))):
                    raise ValueError("Catalog domains must be lowercase ASCII DNS names")
            elif (name != name.lower() or not name.strip() or len(name) > 255
                  or any(c in name for c in "/\\") or any(ord(c) < 32 for c in name)):
                raise ValueError("Catalog processes must be lowercase base names")
    return value


_DEFAULT = load_catalog()
SERVICES, PROCESSES = _DEFAULT["domains"], _DEFAULT["processes"]


def host(value):
    try:
        value = value.strip()
        return (urlsplit(value if "://" in value else "//" + value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def classify(row, catalog=None):
    catalog = catalog or _DEFAULT
    kind = row.get("kind", "").strip().lower()
    if kind == "process":
        name = re.split(r"[/\\]", row.get("process", ""))[-1].strip().lower()
        return catalog["processes"].get(name), "process_name_match"
    if kind in {"dns", "proxy", "connection"}:
        domain = host(row.get("destination", ""))
        for suffix, service in sorted(catalog["domains"].items(), key=lambda item: -len(item[0])):
            if domain == suffix or domain.endswith("." + suffix):
                return service, kind + "_domain_match"
    return None, None


def validate_policy(policy, catalog=None):
    if (not isinstance(policy, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                          or v not in STATUSES for k, v in policy.items())):
        raise ValueError("Invalid policy: expected service names mapped to approved/restricted/prohibited/unclassified")
    catalog = catalog or _DEFAULT
    return sorted(set(policy) - (set(catalog["domains"].values()) | set(catalog["processes"].values())))


def _utc(value):
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except (ValueError, OverflowError):
        return None


def audit(path, key, policy, min_group_size=5, *, include_findings=False,
          catalog=None, input_format="normalized"):
    """Suppress entire cells below k distinct devices, including their labels.

    Detailed output is an explicit investigation mode and cannot claim suppression.
    Raw fields never enter the returned report. Inputs are bounded by load_input.
    """
    if len(key) < 32:
        raise ValueError("Pseudonym key must contain at least 32 bytes")
    if not isinstance(min_group_size, int) or min_group_size < 1:
        raise ValueError("Minimum group size must be >= 1")
    if include_findings and min_group_size != 1:
        raise ValueError("Detailed investigation requires --min-group-size 1; suppression cannot protect findings")
    catalog = catalog or _DEFAULT
    validate_policy(policy, catalog)
    data, rows = load_input(path, input_format)
    counts, cell_devices, findings = Counter(), {}, []
    rejected = total = matched = bad_timestamps = 0
    first = last = None
    for n, row in enumerate(rows, 2):
        total += 1
        if (None in row or any(row.get(k) is None for k in
                              ("timestamp", "device", "kind", "destination", "process", "outcome"))
                or not row["device"].strip() or row["kind"].strip().lower() not in KINDS):
            rejected += 1
            continue
        service, evidence = classify(row, catalog)
        if not service:
            continue
        matched += 1
        device = hmac.new(key, row["device"].strip().encode(), hashlib.sha256).hexdigest()[:32]
        outcome = row["outcome"].strip().lower()
        if outcome not in OUTCOMES:
            outcome = "unknown"
        cell = (service, policy.get(service, "unclassified"), outcome, evidence)
        counts[cell] += 1
        cell_devices.setdefault(cell, set()).add(device)
        if include_findings:
            moment = _utc(row["timestamp"])
            if moment is None:
                bad_timestamps += 1
            else:
                first = moment if first is None or moment < first else first
                last = moment if last is None or moment > last else last
            findings.append({"record": n, "timestamp_utc": moment.isoformat() if moment else None,
                             "device_token": device, "service": service, "policy": cell[1],
                             "outcome": outcome, "evidence": evidence})
    summary = []
    suppressed = False
    for cell, events in sorted(counts.items()):
        distinct = len(cell_devices[cell])
        if distinct < min_group_size:
            suppressed = True
            continue
        service, status, outcome, evidence = cell
        summary.append({"service": service, "policy": status, "outcome": outcome, "evidence": evidence,
                        "events": events, "distinct_devices": distinct})
    report = {"tool_version": __version__, "report_type": "investigation" if include_findings else "aggregate",
              "min_group_size": min_group_size, "suppression_applied": suppressed,
              "summary": summary, "limitations": LIMITATIONS}
    # No exact totals, input hash, time bounds, identities, or hidden group labels in aggregates.
    if include_findings:
        report.update(sha256=hashlib.sha256(data).hexdigest(), records=total, rejected=rejected,
                      matched=matched, unmatched=total-rejected-matched,
                      invalid_or_zoneless_timestamps=bad_timestamps,
                      first_seen_utc=first.isoformat() if first else None,
                      last_seen_utc=last.isoformat() if last else None, findings=findings)
    return report


def write_new(path, text):
    """Never overwrite; POSIX owner-only. Windows requires filesystem ACLs."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("csv", type=Path, help="authorized local export (not a live collector)")
    p.add_argument("--input-format", choices=["normalized", "windows-xml", "defender-network", "defender-process"], default="normalized")
    p.add_argument("--key-file", type=Path, required=True)
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--catalog", type=Path, default=CATALOG_PATH)
    p.add_argument("-o", "--output", type=Path, required=True)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--aggregate-only", action="store_true", help="compatibility flag; already the default")
    modes.add_argument("--include-findings", action="store_true", help="explicit sensitive investigation output; requires k=1")
    p.add_argument("--min-group-size", type=int, default=5, metavar="N")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args()
    try:
        if os.name == "posix" and a.key_file.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            p.error("Key file permissions are too broad; restrict to the owner (chmod 600)")
        catalog = load_catalog(a.catalog)
        policy = json.loads(a.policy.read_text(encoding="utf-8"))
        if validate_policy(policy, catalog):
            print("warning: policy contains service names absent from the catalog", file=sys.stderr)
        report = audit(a.csv, a.key_file.read_bytes(), policy, a.min_group_size,
                       include_findings=a.include_findings, catalog=catalog, input_format=a.input_format)
        write_new(a.output, json.dumps(report, indent=2))
    except (OSError, ValueError, csv.Error):
        # Avoid reflecting sensitive evidence, paths or malformed values into console logs.
        p.exit(1, "Audit failed: check input schema/size, configuration, key and output permissions; output must be new.\n")


if __name__ == "__main__":
    main()
