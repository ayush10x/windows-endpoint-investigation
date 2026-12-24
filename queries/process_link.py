"""Resolve a selected Sysmon process record and its exact GUID parent."""
from datetime import timedelta

from src.input import instant, interval, utc


def visible(rows, start, end, cutoff, export_id):
    return [row for row in rows
            if row['export_id'] == export_id and start <= instant(row['utc']) < end and instant(row['availability_utc']) <= cutoff]


def identifiers(rows):
    return [row['evidence_id'] for row in rows]


def process_link(case, rows, cutoff):
    start, end = interval(case['start'], case['end'])
    in_window = visible(rows, start, end, cutoff, case['export_id'])
    alert = case['alert']
    host = alert['host']
    child = next((row for row in in_window if row['EventID'] == 1 and row['Computer'] == host
                  and row['EventRecordID'] == alert['record_id']), None)
    parents, excluded = [], []
    status = 'child-unavailable'
    lower, upper = None, None
    if child:
        upper = instant(child['utc'])
        lower = max(start, upper - timedelta(minutes=5))
        status = 'parent-guid-unavailable'
        if child['parent_guid']:
            matches = [row for row in in_window if row['EventID'] == 1 and row['Computer'] == host
                       and row['Provider'] == child['Provider'] and row['Channel'] == child['Channel']
                       and row['process_guid'] == child['parent_guid']
                       and row['evidence_id'] != child['evidence_id']]
            parents = [row for row in matches if lower <= instant(row['utc']) < upper]
            excluded = [row for row in matches if row not in parents]
            status = {0: 'parent-unavailable', 1: 'linked'}.get(len(parents), 'ambiguous')
    result = dict(query='process-link/v1', export_id=case['export_id'], target_host=host,
                  target_record_id=alert['record_id'], status=status,
                  window_start_utc=utc(start), window_end_utc=utc(end), cutoff_utc=utc(cutoff),
                  parent_start_utc=utc(lower) if child else None, parent_end_utc=utc(upper) if child else None,
                  child_evidence_id=child['evidence_id'] if child else None,
                  parent_candidates=identifiers(parents), time_excluded_candidates=identifiers(excluded))
    return result, child, parents[0] if len(parents) == 1 else None
