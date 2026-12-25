"""Transparent policy decisions at a recorded decision cutoff."""
from datetime import timedelta

from queries.process_link import identifiers
from src.input import image, instant, interval, utc

VERSION = '1.3'
POLICIES = ('baseline', 'context')
CHANGE_SOURCE = 'simulated-change-register'
CHANGE_AUTHORITY = 'Change desk'
UNCERTAINTY = {'unknown': 'coverage unknown', 'ambiguous': 'process attribution ambiguous'}


def baseline(case, link, child, parent):
    if link['status'] != 'linked' or not child['image_normalized'] or not parent['image_normalized']:
        return 'unknown', ['PROCESS_CHAIN_UNRESOLVED']
    pattern = case['alert']
    if (child['image_normalized'], parent['image_normalized']) == (image(pattern['image']), image(pattern['parent'])):
        return 'review', ['UPDATER_CHILD_PATTERN']
    return 'no-trigger', ['PROCESS_PATTERN_NOT_REPRODUCED']


def scoped_tickets(tickets, lookup_scope, as_of):
    window_start, window_end = interval(lookup_scope['start'], lookup_scope['end'])
    returned = []
    for ticket in tickets:
        start, end = interval(ticket['start'], ticket['end'])
        if (instant(ticket['available_at']) <= as_of
                and (ticket['host'], ticket['user']) == (lookup_scope['host'], lookup_scope['user'])
                and start < window_end and window_start < end):
            returned.append(ticket)
    return returned


def verify_lookup_receipt(case, lookup, event_time, cutoff):
    receipt = next((item for item in case.get('change_receipts', []) if item['id'] == lookup['result_ref']), None)
    if receipt is None:
        return 'CHANGE_RECEIPT_UNAVAILABLE', []
    if (receipt['case_id'], receipt['lookup_id'], receipt['source_id'], receipt['authority'],
            lookup['authority'], receipt['scope'], receipt['outcome']) != (
            case['case_id'], lookup['id'], CHANGE_SOURCE, CHANGE_AUTHORITY,
            CHANGE_AUTHORITY, lookup['scope'], 'complete'):
        return 'CHANGE_RECEIPT_UNVERIFIED', []
    searched = instant(receipt['searched_at'])
    if not event_time <= searched <= instant(receipt['available_at']) <= instant(lookup['available_at']) <= cutoff:
        return 'CHANGE_RECEIPT_TIME_UNVERIFIED', []
    at_search = scoped_tickets(case['tickets'], lookup['scope'], searched)
    returned = {ticket['id'] for ticket in at_search}
    if returned != set(receipt['ticket_ids']):
        return 'CHANGE_RECEIPT_RESULTS_MISMATCH', []
    current = scoped_tickets(case['tickets'], lookup['scope'], cutoff)
    newly_visible = [ticket for ticket in current if ticket['id'] not in returned]
    if newly_visible:
        return 'CHANGE_RECEIPT_STALE', newly_visible
    return None, at_search


def context(case, route, child, connections, sensors, cutoff):
    evidence = []
    if route != 'review':
        code = 'PROCESS_CHAIN_UNRESOLVED' if route == 'unknown' else 'PROCESS_PATTERN_NOT_REPRODUCED'
        return 'pending-evidence', [code], evidence
    if sensors['3']['status'] == 'ambiguous':
        ambiguous = sensors['3']
        evidence.extend(ambiguous['candidate_process_evidence_ids'] + ambiguous['unattributed_event_ids'])
        return 'pending-evidence', ['NETWORK_PROCESS_ATTRIBUTION_AMBIGUOUS'], evidence
    lookup = case['change_lookup']
    reference = case['destination_reference']
    observed_reference = instant(reference['available_at']) <= cutoff
    unexpected = [row for row in connections if observed_reference
                  and (row.get('DestinationIp'), row.get('DestinationPort')) == (reference['ip'], reference['port'])]
    if unexpected:
        evidence.extend(identifiers(unexpected) + [reference['id']])
    if instant(lookup['available_at']) > cutoff or not lookup['complete']:
        return 'pending-evidence', ['CHANGE_LOOKUP_UNAVAILABLE'], evidence
    evidence.append(lookup['id'])
    lookup_scope = lookup.get('scope')
    if not lookup_scope:
        return 'pending-evidence', ['CHANGE_LOOKUP_SCOPE_UNVERIFIED'], evidence
    start, end = interval(lookup_scope['start'], lookup_scope['end'])
    if ((lookup_scope['host'], lookup_scope['user']) != (child['Computer'], child.get('User'))
            or not start <= instant(child['utc']) < end):
        return 'pending-evidence', ['CHANGE_LOOKUP_OUT_OF_SCOPE'], evidence
    event_time = instant(child['utc'])
    issue, returned = verify_lookup_receipt(case, lookup, event_time, cutoff)
    if issue:
        if issue == 'CHANGE_RECEIPT_STALE':
            evidence.extend([lookup['result_ref'], *(ticket['id'] for ticket in returned)])
        return 'pending-evidence', [issue], evidence
    evidence.append(lookup['result_ref'])
    evidence.extend(ticket['id'] for ticket in case['tickets'] if instant(ticket['available_at']) <= cutoff)
    applicable = []
    for ticket in returned:
        start, end = interval(ticket['start'], ticket['end'])
        if (ticket['status'] == 'approved' and start <= event_time < end
                and image(ticket['image']) == child['image_normalized']
                and image(ticket['parent']) == image(case['alert']['parent'])):
            applicable.append(ticket)
    if len(applicable) > 1:
        return 'pending-evidence', ['MULTIPLE_APPLICABLE_CHANGES'], evidence
    if applicable:
        ticket = applicable[0]
        packages = [package for package in case['packages'] if package['ticket_id'] == ticket['id']
                    and package['host'] == child['Computer'] and instant(package['available_at']) <= cutoff]
        evidence.extend(package['id'] for package in packages)
        if unexpected:
            return 'pending-evidence', ['APPROVAL_CONFLICTS_WITH_DESTINATION'], evidence
        if len(packages) == 1 and packages[0]['package_sha256'] == ticket['package_sha256'] == child.get('Hashes'):
            return 'closed-approved', ['DEPLOYMENT_SCOPE_AND_PACKAGE_VERIFIED'], evidence
        return 'pending-evidence', ['PACKAGE_PROVENANCE_UNVERIFIED'], evidence
    if unexpected:
        return 'escalate', ['NO_APPLICABLE_CHANGE', 'UNEXPECTED_CONNECTION_CORROBORATED'], evidence
    reason = 'CONNECTION_COVERAGE_UNKNOWN' if sensors['3']['status'] == 'unknown' else 'NO_CORROBORATING_CONNECTION'
    return 'pending-evidence', ['NO_APPLICABLE_CHANGE', reason], evidence


def decision(case, policy, link, child, parent, scope_result, sensors, connections, manifest, cutoff):
    route, reasons = baseline(case, link, child, parent)
    context_ids = []
    # Baseline uses process evidence; contextual observations never affect its route.
    if policy == 'context':
        route, reasons, context_ids = context(case, route, child, connections, sensors, cutoff)
    telemetry = sensors if policy == 'context' else {}
    unknowns = [f"EID {eid}: {UNCERTAINTY[item['status']]}" for eid, item in telemetry.items()
                if item['status'] in UNCERTAINTY]
    if link['status'] != 'linked':
        unknowns.append(link['status'])
    if scope_result['counts']['unknown']:
        unknowns.append('process scope incomplete')
    result = dict(case_id=case['case_id'], policy=policy, policy_version=VERSION, split=manifest['split'],
                  input_sha256=manifest['sha256'], decision_cutoff_utc=utc(cutoff), route=route,
                  reason_codes=reasons, evidence_ids=sorted(set(link['parent_candidates'] + context_ids +
                      ([link['child_evidence_id']] if child else []))),
                  scope_population=scope_result['requested'],
                  host_classifications={entry['host']: entry['classification'] for entry in scope_result['hosts']},
                  coverage=telemetry, unknowns=unknowns, query_output=f"{case['case_id']}/process-link.json")
    if policy == 'context':
        state = {
            'closed-approved': ('closed', 'low', 'routine', 'high', 'Change desk', 'Keep approval evidence'),
            'pending-evidence': ('open', 'moderate', 'time-boxed', 'limited', 'Endpoint evidence owner',
                                 'Obtain missing process, deployment or network evidence read-only'),
            'escalate': ('open', 'high', 'urgent', 'moderate', 'Incident lead',
                         'Decide whether to authorize the fictional one-host recommendation'),
        }[route]
        lifecycle, severity, priority, confidence, owner, action = state
        lookup = case['change_lookup']
        result['change_lookup'] = lookup if instant(lookup['available_at']) <= cutoff else None
        cited_receipt = next((receipt for receipt in case.get('change_receipts', [])
                              if receipt['id'] in context_ids), None)
        if 'CHANGE_RECEIPT_STALE' in reasons:
            owner = CHANGE_AUTHORITY
            action = 'Rerun the scoped change search and reconcile the newly available tickets'
            result['stale_change_search'] = dict(
                rejected_receipt_id=cited_receipt['id'],
                newly_available_ticket_ids=sorted(ticket['id'] for ticket in case['tickets']
                                                  if ticket['id'] in context_ids),
            )
            cited_receipt = None
        result['change_search_receipt'] = cited_receipt
        result.update(lifecycle=lifecycle, severity=severity, priority=priority, urgency=priority,
                      confidence=confidence, owner=owner, next_action=action,
                      check_in_utc=utc(cutoff + timedelta(minutes=10)),
                      response_state='recommended-simulated' if route == 'escalate' else 'not recommended')
    return result
