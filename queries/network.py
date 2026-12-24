"""Collect same-host/GUID network and DNS context without any external lookup."""
from src.input import instant
from queries.process_link import identifiers, visible
from queries.scope import covered


def network(case, rows, child, end, cutoff):
    context = {}
    connections = []
    stream = []
    creations = []
    if child and child['process_guid']:
        stream = [row for row in visible(rows, instant(case['start']), end, cutoff, case['export_id'])
                  if row['Computer'] == child['Computer'] and row['process_guid'] == child['process_guid']
                  and row['Provider'] == child['Provider'] and row['Channel'] == child['Channel']]
        creations = [row for row in stream if row['EventID'] == 1]
    for eid in (3, 22):
        status, matches = 'unknown', []
        if child and child['process_guid']:
            start = instant(child['utc'])
            matches = [row for row in stream if row['EventID'] == eid and start <= instant(row['utc'])]
            if matches:
                status = 'observed' if len(creations) == 1 else 'ambiguous'
            elif covered(case, child['Computer'], eid, start, end, cutoff):
                status = 'covered-zero'
        result = dict(status=status, evidence_ids=identifiers(matches) if status == 'observed' else [])
        if status == 'ambiguous':
            result.update(candidate_process_evidence_ids=identifiers(creations),
                          unattributed_event_ids=identifiers(matches))
        context[str(eid)] = result
        if eid == 3 and status == 'observed':
            connections = matches
    return context, connections
