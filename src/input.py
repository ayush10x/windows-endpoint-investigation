"""Validate the bounded local JSON contract and preserve raw provenance."""
import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

PROVIDER = 'Microsoft-Windows-Sysmon'
CHANNEL = PROVIDER + '/Operational'
LIMIT = 2_000_000
IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,64}')
HEX256 = re.compile(r'[0-9a-f]{64}')
STAMP = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)')
IMAGE = re.compile(r'[A-Za-z]:[/\\][A-Za-z0-9 ._\\/-]+')
MANIFEST_FIELDS = ('case_id family_id split source_id source_ref license_or_permission redistribution_status '
                   'fixture_path sha256 time_start_utc time_end_utc hosts provider_channel sensor_coverage '
                   'evidence_origin derivation_reference').split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + '\n').encode()


def raw_bytes(path):
    with path.open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT, 'input exceeds 2 MB limit')
    return raw


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except RecursionError as exc:
        raise ValueError('JSON nesting exceeds the parser limit') from exc


def invalid_constant(_):
    raise ValueError('non-finite JSON value')


def shape(record, required, optional=''):
    fields = set(required.split())
    require(isinstance(record, dict) and fields <= record.keys() <= fields | set(optional.split()),
            'missing or unsupported fields for: ' + required)


def identifier(value):
    require(isinstance(value, str) and IDENTIFIER.fullmatch(value), 'invalid identifier')
    return value


def text(value):
    require(isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable(), 'invalid text field')
    return value


def digest(value):
    require(isinstance(value, str) and HEX256.fullmatch(value), 'invalid SHA-256 field')


def instant(value):
    require(isinstance(value, str) and STAMP.fullmatch(value), 'timestamp requires explicit UTC offset')
    try:
        resolved = datetime.fromisoformat(value).astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError('timestamp outside supported UTC year range 0002–9998') from exc
    require(2 <= resolved.year <= 9998, 'timestamp outside supported UTC year range 0002–9998')
    return resolved


def utc(value):
    require(2 <= value.year <= 9998, 'generated timestamp outside supported UTC year range 0002–9998')
    return value.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def image(value):
    require(isinstance(value, str) and IMAGE.fullmatch(value), 'unsupported image path')
    canonical = value.replace('/', '\\').lower()
    require(all(part and part == part.rstrip(' .') for part in canonical[3:].split('\\')),
            'unsupported image path segment')
    return canonical


def guid(value):
    return str(UUID(text(value))) if value is not None else None


def interval(start, end):
    bounds = instant(start), instant(end)
    require(bounds[0] < bounds[1], 'invalid time interval')
    return bounds


def change_scope(scope, hosts):
    shape(scope, 'host user start end')
    require(scope['host'] in hosts, 'change lookup host outside inventory')
    text(scope['user'])
    interval(scope['start'], scope['end'])


def deployment(case):
    lookup = case['change_lookup']
    fields = 'id origin complete available_at authority'
    if case['version'] >= 2:
        shape(lookup, fields + ' result_ref scope')
        identifier(lookup['result_ref'])
        change_scope(lookup['scope'], case['hosts'])
    else:
        shape(lookup, fields)
    require(type(lookup['complete']) is bool, 'lookup completeness must be Boolean')
    records = [lookup]
    receipts = case.get('change_receipts', [])
    require(isinstance(receipts, list) and len(receipts) <= 100, 'invalid change search receipts')
    for receipt in receipts:
        shape(receipt, 'id origin case_id lookup_id source_id authority scope searched_at available_at outcome ticket_ids')
        for field in ('case_id', 'lookup_id', 'source_id'):
            identifier(receipt[field])
        instant(receipt['searched_at'])
        change_scope(receipt['scope'], case['hosts'])
        require(receipt['outcome'] in ('complete', 'incomplete'), 'invalid change receipt outcome')
        ids = receipt['ticket_ids']
        require(isinstance(ids, list) and len(ids) <= 2000, 'invalid change receipt ticket IDs')
        require(len(set(map(identifier, ids))) == len(ids), 'duplicate change receipt ticket ID')
        records.append(receipt)
    for ticket in case['tickets']:
        shape(ticket, 'id origin status host user parent image package_sha256 available_at start end')
        interval(ticket['start'], ticket['end'])
        require(ticket['host'] in case['hosts'] and ticket['status'] in ('approved', 'cancelled'),
                'ticket host or status invalid')
        text(ticket['user'])
        image(ticket['image'])
        image(ticket['parent'])
        digest(ticket['package_sha256'])
        records.append(ticket)
    for package in case['packages']:
        shape(package, 'id origin ticket_id host package_sha256 available_at authority')
        identifier(package['ticket_id'])
        require(package['host'] in case['hosts'], 'package record is outside inventory')
        digest(package['package_sha256'])
        records.append(package)
    reference = case['destination_reference']
    shape(reference, 'id origin ip port available_at authority')
    text(reference['ip'])
    require(type(reference['port']) is int and 1 <= reference['port'] <= 65535, 'invalid reference port')
    records.append(reference)
    used = set()
    for record in records:
        require(record['origin'] == 'simulated', 'context records must be labeled simulated')
        item = identifier(record['id'])
        require(item not in used, 'duplicate context record ID')
        used.add(item)
        instant(record['available_at'])
        if 'authority' in record:
            text(record['authority'])


def normalize(case):
    shape(case, 'version case_id export_id origin start end cutoff hosts coverage alert change_lookup '
                'tickets packages destination_reference events', 'change_receipts')
    require(type(case['version']) is int and case['version'] in (1, 2, 3) and case['origin'] == 'synthetic',
            'unsupported version or source origin')
    require(case['version'] == 3 or 'change_receipts' not in case, 'change receipts require schema version 3')
    identifier(case['case_id'])
    identifier(case['export_id'])
    _, end = interval(case['start'], case['end'])
    require(instant(case['cutoff']) >= end, 'initial decision cutoff precedes scope end')
    hosts = case['hosts']
    require(isinstance(hosts, list) and 0 < len(hosts) <= 100, 'invalid host inventory')
    require(len(set(map(identifier, hosts))) == len(hosts), 'duplicate host')
    require(isinstance(case['coverage'], dict) and set(case['coverage']) == set(hosts), 'coverage inventory mismatch')
    for sensors in case['coverage'].values():
        require(isinstance(sensors, dict) and sensors.keys() <= {'1', '3', '22'}, 'unsupported sensor')
        for bounds in sensors.values():
            require(isinstance(bounds, list) and len(bounds) == 2, 'invalid sensor bounds')
            interval(*bounds)
    alert = case['alert']
    shape(alert, 'host record_id parent image')
    require(alert['host'] in hosts and type(alert['record_id']) is int and alert['record_id'] > 0,
            'invalid alert selector')
    image(alert['parent'])
    image(alert['image'])
    for key in ('tickets', 'packages', 'events'):
        require(isinstance(case[key], list) and len(case[key]) <= 2000, 'invalid or oversized ' + key)
    deployment(case)
    rows = {}
    for offset, event in enumerate(case['events']):
        try:
            row = normalize_event(event, case['export_id'], hosts, offset)
            key = row['evidence_id']
            previous = rows.get(key)
            if previous:
                require(previous['row_sha256'] == row['row_sha256'], 'conflicting record identity ' + key)
                previous['raw_locators'].extend(row['raw_locators'])
            else:
                rows[key] = row
        except (ValueError, TypeError) as exc:
            raise ValueError(f'/events/{offset}: {exc}') from exc
    return sorted(rows.values(), key=lambda row: (row['utc'], row['evidence_id']))


def normalize_event(event, export, hosts, offset):
    shape(event, 'Computer Provider Channel EventID EventRecordID UtcTime available_at origin',
          'ProcessGuid ParentProcessGuid Image User Hashes DestinationIp DestinationPort QueryName')
    host, eid, rid = (event[key] for key in ('Computer', 'EventID', 'EventRecordID'))
    require(host in hosts and event['Provider'] == PROVIDER and event['Channel'] == CHANNEL,
            'identity outside configured Sysmon provider/channel/inventory')
    require(type(eid) is int and eid in (1, 3, 22) and type(rid) is int and rid > 0, 'invalid event or record ID')
    require(event['origin'] == 'synthetic', 'unlabeled or unauthorized event origin')
    require(instant(event['available_at']) >= instant(event['UtcTime']), 'availability precedes event time')
    allowed = {1: {'ParentProcessGuid', 'Image', 'User', 'Hashes'},
               3: {'DestinationIp', 'DestinationPort'}, 22: {'QueryName'}}[eid]
    context = {'ParentProcessGuid', 'Image', 'User', 'Hashes', 'DestinationIp', 'DestinationPort', 'QueryName'}
    require(event.keys() & context <= allowed, 'field does not belong to event type')
    for key in ('User', 'DestinationIp', 'QueryName'):
        if key in event:
            text(event[key])
    if 'Hashes' in event:
        digest(event['Hashes'])
    if 'DestinationPort' in event:
        port = event['DestinationPort']
        require(type(port) is int and 1 <= port <= 65535, 'invalid destination port')
    return dict(
        event,
        evidence_id=f'{export}:{host}:{PROVIDER}:{CHANNEL}:{rid}',
        export_id=export,
        raw_locators=[f'/events/{offset}'],
        row_sha256=sha(encoded(event)),
        utc=utc(instant(event['UtcTime'])),
        availability_utc=utc(instant(event['available_at'])),
        process_guid=guid(event.get('ProcessGuid')),
        parent_guid=guid(event.get('ParentProcessGuid')),
        image_normalized=image(event['Image']) if 'Image' in event else None,
    )


def manifest_rows(raw):
    reader = csv.DictReader(raw.decode('utf-8').splitlines(), strict=True)
    require(reader.fieldnames == MANIFEST_FIELDS, 'manifest header does not match schema')
    rows = {}
    families = {}
    for row in reader:
        require(set(row) == set(MANIFEST_FIELDS) and all(row.values()), 'incomplete manifest row')
        case_id = identifier(row['case_id'])
        family = identifier(row['family_id'])
        require(case_id not in rows, 'duplicate case ID')
        split = row['split']
        require(split in ('development', 'reserved-local', 'independent'), 'unsupported split')
        require(families.setdefault(family, split) == split, 'case family crosses a split')
        rows[case_id] = row
    require(bool(rows), 'manifest has no cases')
    return rows


def read_cases(path, selected=None, explicit_input=None):
    manifest_bytes = raw_bytes(path)
    bundles = {}
    for case_id, row in manifest_rows(manifest_bytes).items():
        if selected and selected != case_id:
            continue
        require(row['fixture_path'] == case_id + '.json', 'fixture filename must match case ID')
        source = explicit_input or path.parent / row['fixture_path']
        raw = raw_bytes(source)
        require(sha(raw) == row['sha256'], 'fixture hash mismatch for ' + case_id)
        case = decode(raw)
        records = normalize(case)
        expected = [case['case_id'], case['export_id'], case['start'], case['end'], '|'.join(case['hosts']),
                    PROVIDER + '|' + CHANNEL, case['coverage'], case['origin']]
        actual = [row['case_id'], row['source_id'], row['time_start_utc'], row['time_end_utc'], row['hosts'],
                  row['provider_channel'], decode(row['sensor_coverage'].encode()), row['evidence_origin']]
        require(actual == expected, 'case metadata disagrees with manifest')
        bundles[case_id] = (case, records, row)
    require(bool(bundles), 'no selected case in manifest')
    return bundles, sha(manifest_bytes)
