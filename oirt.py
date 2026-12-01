"""Offline defensive log triage. Findings are leads, not proof of compromise."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

__version__ = "0.4.0"

# Numeric Windows event IDs only count next to an "Event ID" label, so that
# ports, PIDs and other numbers (e.g. "port 4625") do not create findings.
_EID = r"event\s*id\W{0,3}"
RULES = {
    "authentication_failure": re.compile(
        rf"failed password|authentication failure|logon failure|invalid user|{_EID}4625\b", re.I),
    "authentication_success": re.compile(
        rf"accepted password|accepted publickey|{_EID}4624\b", re.I),
    "privilege_activity": re.compile(rf"\bsudo\b|{_EID}4672\b", re.I),
}
# Dotted quad not glued to other word characters or to a further ".digit".
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)(?!\.\d)")
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")
# Classic syslog prefix ("Jan  1 10:00:00"): no year, no zone -> kept raw, never guessed.
SYSLOG = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}")


def ip_scope(ip):
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:  # includes RFC 5737 documentation ranges
        return "private_or_reserved"
    return "global"


def parse_stamp(line):
    """Return (timestamp_utc, timestamp_raw). UTC only when a zone is explicit."""
    match = STAMP.match(line)
    if match:
        try:
            dt = datetime.fromisoformat(match.group().replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).isoformat(), None
        except ValueError:
            pass
        return None, match.group()
    match = SYSLOG.match(line)
    return (None, match.group()) if match else (None, None)


def analyze(path):
    digest = hashlib.sha256()
    events, tag_counts, ip_counts = [], Counter(), Counter()
    count = 0
    with Path(path).open("rb") as source:
        for count, raw in enumerate(source, 1):
            digest.update(raw)
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            tags = [name for name, rule in RULES.items() if rule.search(line)]
            ips = {}
            for candidate in IP.findall(line):
                try:
                    ips[str(ipaddress.ip_address(candidate))] = ip_scope(ipaddress.ip_address(candidate))
                except ValueError:
                    pass
            if not (tags or ips):
                continue
            stamp, raw_stamp = parse_stamp(line)
            tag_counts.update(tags)
            ip_counts.update(ips.keys())
            event = {
                "line": count,
                "timestamp_utc": stamp,
                "tags": tags,
                "ipv4_observables": sorted(ips),
                "ipv4_scopes": {ip: ips[ip] for ip in sorted(ips)},
            }
            if raw_stamp and not stamp:
                event["timestamp_raw_unverified"] = raw_stamp
            events.append(event)
    events.sort(key=lambda e: (e["timestamp_utc"] is None, e["timestamp_utc"] or "", e["line"]))
    return {
        "tool_version": __version__,
        "source": Path(path).name,
        "sha256": digest.hexdigest(),
        "lines": count,
        "summary": {
            "tag_counts": dict(sorted(tag_counts.items())),
            "top_ipv4": [{"ip": ip, "events": n} for ip, n in ip_counts.most_common(10)],
        },
        "events": events,
        "warning": "Heuristic findings only; IP addresses are observables, not confirmed IoCs.",
    }


def write_new(path, text):
    """Create a new file (never overwrite), owner-only permissions."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args()
    if args.output.exists() and args.log.exists() and args.log.samefile(args.output):
        parser.error("Output must differ from evidence file")
    try:
        write_new(args.output, json.dumps(analyze(args.log), indent=2))
    except OSError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
