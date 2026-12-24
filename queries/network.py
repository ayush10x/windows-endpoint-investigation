"""Collect same-host/GUID network and DNS context without any external lookup."""
from src.input import instant
from queries.process_link import identifiers, visible
from queries.scope import covered


def network(case, rows, child, end, cutoff):
    context = {}
    connections = []
    for eid in (3, 22):
        status, matches = 'unknown', []
        if child and child['process_guid']:
            start = instant(child['utc'])
            matches = [row for row in visible(rows, start, end, cutoff, case['export_id'])
                       if row['Computer'] == child['Computer'] and row['process_guid'] == child['process_guid']
                       and row['Provider'] == child['Provider'] and row['Channel'] == child['Channel']
                       and row['EventID'] == eid]
            if matches:
                status = 'observed'
            elif covered(case, child['Computer'], eid, start, end, cutoff):
                status = 'covered-zero'
        context[str(eid)] = dict(status=status, evidence_ids=identifiers(matches))
        if eid == 3:
            connections = matches
    return context, connections
