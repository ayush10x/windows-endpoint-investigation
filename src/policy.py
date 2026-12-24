"""Transparent policy decisions at a recorded decision cutoff."""
from datetime import timedelta

from queries.process_link import identifiers
from src.input import image, instant, interval, utc

VERSION = '1.0'
POLICIES = ('baseline', 'context')


def baseline(case, link, child, parent):
    if link['status'] != 'linked' or not child['image_normalized'] or not parent['image_normalized']:
        return 'unknown', ['PROCESS_CHAIN_UNRESOLVED']
    pattern = case['alert']
    if (child['image_normalized'], parent['image_normalized']) == (image(pattern['image']), image(pattern['parent'])):
        return 'review', ['UPDATER_CHILD_PATTERN']
    return 'no-trigger', ['PROCESS_PATTERN_NOT_REPRODUCED']


def context(case, route, child, connections, sensors, cutoff):
    evidence = []
    if route != 'review':
        code = 'PROCESS_CHAIN_UNRESOLVED' if route == 'unknown' else 'PROCESS_PATTERN_NOT_REPRODUCED'
        return 'pending-evidence', [code], evidence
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
    applicable = []
    found_tickets = []
    for ticket in case['tickets']:
        if instant(ticket['available_at']) > cutoff:
            continue
        found_tickets.append(ticket['id'])
        start, end = interval(ticket['start'], ticket['end'])
        if (ticket['status'] == 'approved' and ticket['host'] == child['Computer']
                and ticket['user'] == child.get('User') and start <= instant(child['utc']) < end
                and image(ticket['image']) == child['image_normalized']
                and image(ticket['parent']) == image(case['alert']['parent'])):
            applicable.append(ticket)
    evidence.extend(found_tickets)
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
    unknowns = [f'EID {eid}: coverage unknown' for eid, item in telemetry.items() if item['status'] == 'unknown']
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
        result.update(lifecycle=lifecycle, severity=severity, priority=priority, urgency=priority,
                      confidence=confidence, owner=owner, next_action=action,
                      check_in_utc=utc(cutoff + timedelta(minutes=10)),
                      response_state='recommended-simulated' if route == 'escalate' else 'not recommended')
    return result
