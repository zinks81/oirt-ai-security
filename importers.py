"""Bounded, offline metadata adapters. No acquisition and no raw export output."""
import csv
import io
from pathlib import Path
import xml.etree.ElementTree as ET

MAX_BYTES = 32 * 1024 * 1024
MAX_RECORDS = 100000
REQUIRED = {"timestamp", "device", "kind", "destination", "process", "outcome"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _csv(data, required):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""))
    fields = reader.fieldnames or []
    if len(fields) != len(set(fields)) or not required.issubset(fields):
        raise ValueError("Missing or duplicate CSV columns")
    result = []
    for row in reader:
        if len(result) >= MAX_RECORDS:
            raise ValueError("Record limit exceeded")
        result.append(row)
    return result


def _row(timestamp="", device="", kind="", destination="", process="", outcome="unknown"):
    return dict(timestamp=timestamp, device=device, kind=kind, destination=destination,
                process=process, outcome=outcome)


def windows_xml(data):
    # Decode explicitly so UTF-16 cannot bypass the DTD/entity prohibition.
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = data.decode('utf-16')
    else:
        text = data.decode('utf-8-sig')
    if '\x00' in text or '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
        raise ValueError("DTD and entities are not supported")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ValueError("Invalid Windows event XML") from None
    if root.tag not in (NS + 'Events', NS + 'Event', 'Events'):
        raise ValueError("Expected Windows Events/Event root")
    events = [root] if root.tag == NS + 'Event' else list(root)
    if len(events) > MAX_RECORDS:
        raise ValueError("Record limit exceeded")
    result = []
    for event in events:
        if event.tag != NS + 'Event':
            raise ValueError("Unsupported XML event namespace")
        system = event.find(NS + 'System')
        if system is None:
            result.append(_row())
            continue
        provider = system.find(NS + 'Provider')
        provider = provider.get('Name', '') if provider is not None else ''
        eid = system.findtext(NS + 'EventID', '')
        device = system.findtext(NS + 'Computer', '')
        time = system.find(NS + 'TimeCreated')
        stamp = time.get('SystemTime', '') if time is not None else ''
        fields = {}
        seen = set()
        allowed = {"Image", "DestinationHostname", "QueryName", "NewProcessName"}
        duplicate = False
        for field in event.findall(NS + 'EventData/' + NS + 'Data'):
            name = field.get('Name', '')
            if name in seen:
                duplicate = True
            seen.add(name)
            if name in allowed:
                fields[name] = field.text or ''
        row = _row(timestamp=stamp, device=device)
        if not duplicate and provider == 'Microsoft-Windows-Sysmon':
            if eid == '1':
                row.update(kind='process', process=fields.get('Image', ''))
            elif eid == '3':
                row.update(kind='connection', destination=fields.get('DestinationHostname', ''))
            elif eid == '22':
                row.update(kind='dns', destination=fields.get('QueryName', ''))
        elif not duplicate and provider == 'Microsoft-Windows-Security-Auditing' and eid == '4688':
            row.update(kind='process', process=fields.get('NewProcessName', ''))
        # Never copy CommandLine, User, hashes, payload, RenderedDescription, etc.
        result.append(row)
    return result


def defender_csv(data, kind):
    if kind == 'defender-network':
        required = {'Timestamp', 'DeviceId', 'ActionType', 'RemoteUrl'}
    else:
        required = {'Timestamp', 'DeviceId', 'ActionType', 'FileName'}
    result = []
    for source in _csv(data, required):
        if None in source or any(source.get(k) is None for k in required):
            result.append(_row())
            continue
        row = _row(timestamp=source['Timestamp'], device=source['DeviceId'])
        action = source['ActionType']
        if kind == 'defender-network':
            outcomes = {'ConnectionSuccess': 'success', 'ConnectionFailed': 'failure'}
            # Explicit mapping only; other Defender actions need a reviewed adapter.
            if action in outcomes:
                row.update(kind='connection', destination=source['RemoteUrl'], outcome=outcomes[action])
        elif action == 'ProcessCreated':
            row.update(kind='process', process=source['FileName'])
        result.append(row)
    return result


def load_input(path, input_format):
    # Bound actual bytes read, even when source grows or stat metadata is misleading.
    with Path(path).open('rb') as source:
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds 32 MiB")
    if input_format == 'normalized':
        rows = _csv(data, REQUIRED)
    elif input_format == 'windows-xml':
        rows = windows_xml(data)
    elif input_format in {'defender-network', 'defender-process'}:
        rows = defender_csv(data, input_format)
    else:
        raise ValueError("Unsupported input format")
    return data, rows
