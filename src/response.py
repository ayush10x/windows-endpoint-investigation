"""Verify fictional authority and exercise receipts without acting on endpoints."""
from queries.scope import scope
from src.input import identifier, instant, interval, require, shape, text, utc


def modeled(entry, fields):
    return (isinstance(entry, dict) and entry.get('origin') == 'simulated'
            and set(fields.split()) <= entry.keys())


def verified_gap_disposition(case, rows, child, decision, receipt, review, support, scope_cutoff, handoff, reserved_ids):
    fields = 'id receipt_id accepted_by status support_id reference_id connection_evidence_id utc'
    if not modeled(review, fields) or not modeled(
            support, 'id kind source host receipt_id reference_id connection_evidence_id conclusion utc'):
        return None
    destination = case['destination_reference']
    connection_id = review['connection_evidence_id']
    expected = {
        'resolved': ('destination-verification', destination['authority'], 'destination-explained'),
        'risk-accepted': ('risk-acceptance', handoff['lead'], 'residual-risk-accepted'),
    }.get(review['status'])
    if expected is None or not {destination['id'], connection_id} <= set(decision['evidence_ids']):
        return None
    valid_connection = any(
        row['evidence_id'] == connection_id and row['EventID'] == 3 and row['export_id'] == case['export_id']
        and row['Computer'] == child['Computer'] and row['process_guid'] == child['process_guid']
        and (row.get('DestinationIp'), row.get('DestinationPort')) == (destination['ip'], destination['port'])
        for row in rows)
    support_id = identifier(support['id'])
    review_id = identifier(review['id'])
    supported = (
        valid_connection
        and review_id != support_id
        and {review_id, support_id}.isdisjoint(reserved_ids)
        and (review['receipt_id'], review['reference_id'], review['support_id'], review['accepted_by'])
        == (receipt['id'], destination['id'], support_id, handoff['lead'])
        and (support['host'], support['receipt_id'], support['reference_id'], support['connection_evidence_id'])
        == (child['Computer'], receipt['id'], destination['id'], connection_id)
        and (support['kind'], support['source'], support['conclusion']) == expected
        and instant(receipt['utc']) <= instant(support['utc']) <= instant(review['utc'])
        and scope_cutoff <= instant(review['utc']) <= instant(handoff['next_check'])
    )

    if not supported:
        return None
    return dict(status=review['status'], review_id=review_id, reviewed_by=review['accepted_by'],
                reviewed_at_utc=utc(instant(review['utc'])), support_id=support_id, support_type=support['kind'],
                support_source=support['source'], support_conclusion=support['conclusion'],
                connection_evidence_id=connection_id, destination_reference_id=destination['id'],
                receipt_id=receipt['id'])


def verify(case, rows, child, decision, drill, input_hash):
    shape(drill, 'origin case_id recommendation authorization receipt health rescope gap_review',
          'preflight gap_evidence')
    require(drill['origin'] == 'simulated' and drill['case_id'] == case['case_id'] == decision['case_id']
            and decision['input_sha256'] == input_hash, 'invalid exercise record')
    handoff = drill['recommendation']
    shape(handoff, 'id host action lead duty_manager change_owner operator service_owner verifier '
                  'standby workflow approver_due next_check')
    require(text(handoff['duty_manager']) != text(handoff['lead']),
            'lead-owned overdue checks require a separate duty manager')
    text(handoff['change_owner'])
    require(handoff['host'] == case['alert']['host'] and handoff['action'] == 'mock-host-isolation',
            'exercise recommendation outside scope')
    a, p, r, h, s, g = (drill.get(key) for key in ('authorization', 'preflight', 'receipt', 'health', 'rescope', 'gap_review'))
    exercise_ids = [identifier(handoff['id'])]
    exercise_ids.extend(identifier(item['id']) for item in (a, p, r, h, s) if modeled(item, 'id'))
    source_records = [case['change_lookup'], case['destination_reference'],
                      *case['tickets'], *case['packages'], *case.get('change_receipts', [])]
    source_ids = {item['id'] for item in source_records} | {row['evidence_id'] for row in rows}
    require(len(set(exercise_ids)) == len(exercise_ids) and source_ids.isdisjoint(exercise_ids),
            'duplicate exercise evidence ID')
    reserved_ids = source_ids | set(exercise_ids)

    cutoff = instant(decision['decision_cutoff_utc'])
    due, check_in = interval(handoff['approver_due'], handoff['next_check'])
    require(cutoff <= due, 'approval deadline precedes decision')
    standby = identifier(handoff['standby'])
    workflow = text(handoff['workflow'])
    require(standby != handoff['host'], 'standby must be separate from the target')

    authorized = bool(
        decision['route'] == 'escalate'
        and modeled(a, 'id recommendation_id host action approved_by operator utc expires_utc')
        and a['recommendation_id'] == handoff['id']
        and (a['host'], a['action'], a['approved_by'], a['operator'])
        == (handoff['host'], handoff['action'], handoff['lead'], handoff['operator'])
        and cutoff <= instant(a['utc']) <= due and instant(a['utc']) < instant(a['expires_utc']))
    readiness_ok = bool(
        authorized and modeled(p, 'id authorization_id host standby workflow checked_by result utc')
        and (p['authorization_id'], p['host'], p['standby'], p['workflow'], p['checked_by'], p['result'])
        == (a['id'], a['host'], standby, workflow, handoff['service_owner'], 'pass')
        and instant(a['utc']) <= instant(p['utc']) <= due and instant(p['utc']) < instant(a['expires_utc'])
        and (not modeled(r, 'utc') or instant(p['utc']) < instant(r['utc'])))
    receipt_ok = bool(
        readiness_ok and modeled(r, 'id authorization_id preflight_id host action operator result utc')
        and (r['authorization_id'], r['preflight_id'], r['host'], r['action'], r['operator'], r['result'])
        == (a['id'], p['id'], a['host'], a['action'], a['operator'], 'recorded-simulated')
        and instant(r['utc']) < instant(a['expires_utc']))
    health_ok = bool(
        receipt_ok and modeled(h, 'id receipt_id preflight_id host standby workflow checked_by result utc')
        and (h['receipt_id'], h['preflight_id'], h['host'], h['standby'], h['workflow'], h['checked_by'], h['result'])
        == (r['id'], p['id'], r['host'], standby, workflow, handoff['service_owner'], 'pass')
        and instant(r['utc']) <= instant(h['utc']) <= check_in)

    scope_result = None
    scope_ok = False
    if receipt_ok and modeled(s, 'id receipt_id verifier input_sha256 start end cutoff classifications'):
        start, end = interval(s['start'], s['end'])
        scope_cutoff = instant(s['cutoff'])
        if (s['receipt_id'] == r['id'] and s['verifier'] == handoff['verifier'] and s['input_sha256'] == input_hash
                and instant(r['utc']) <= start < end <= scope_cutoff <= check_in):
            scope_result = scope(case, rows, child, start, end, scope_cutoff)
            observed = {entry['host']: entry['classification'] for entry in scope_result['hosts']}
            scope_ok = observed == s['classifications'] and all(value == 'nonmatch' for value in observed.values())
    disposition = None
    if scope_ok and child:
        disposition = verified_gap_disposition(case, rows, child, decision, r, g, drill.get('gap_evidence'),
                                               scope_cutoff, handoff, reserved_ids)
    checks = dict(authorization=authorized, finance_preflight=readiness_ok, receipt=receipt_ok,
                  finance_health=health_ok, observed_rescope=scope_ok, gap_review=disposition is not None)
    tasks = {
        'authorization': (handoff['lead'], due, 'Decide on the exact one-host authorization'),
        'finance_preflight': (handoff['service_owner'], due, 'Hold execution until standby readiness is recorded'),
        'receipt': (handoff['operator'], check_in, 'Verify approved action, preflight, target and receipt time'),
        'finance_health': (handoff['service_owner'], check_in, 'Confirm standby finance close or start recovery review'),
        'observed_rescope': (handoff['verifier'], check_in, 'Get missing process coverage and repeat bounded scope'),
        'gap_review': (handoff['lead'], check_in, 'Record an evidence-linked destination disposition'),
    }
    def overdue_to(owner):
        return handoff['duty_manager'] if owner == handoff['lead'] else handoff['lead']

    outstanding = [dict(check=key, owner=owner, due=utc(deadline), action=action, overdue_to=overdue_to(owner))
                   for key, (owner, deadline, action) in tasks.items() if not checks[key]]
    scope_followups = [
        dict(host=host, owner=handoff['change_owner'], due=utc(check_in),
             action='Validate deployment approval and evidence for this separate path match',
             overdue_to=overdue_to(handoff['change_owner']))
        for host, classification in sorted(decision['host_classifications'].items())
        if host != handoff['host'] and classification == 'match'
    ]
    recovery = None
    if receipt_ok and not health_ok:
        recovery = dict(owner=handoff['service_owner'], decision_owner=handoff['lead'], due=utc(check_in),
                        action='Escalate standby failure, invoke the finance continuity plan, and request a rollback decision')
    role_responsibilities = [
        [handoff['lead'], 'Approve the exact simulated target, action and operator by the approval deadline. '
                         'Set an expiry and own residual risk or recovery decisions.'],
        [handoff['duty_manager'], 'Take over overdue lead-owned checks and assign a revised checkpoint '
                                 'while the case stays open.'],
        [handoff['operator'], 'Verify preflight and document the simulated receipt against the authorization, '
                             'target, action and execution time.'],
        [handoff['service_owner'], 'Prove standby readiness before the action and verify finance close afterward. '
                                  'If the post-action check fails, invoke the fictional finance continuity plan '
                                  'and request a rollback decision from the incident lead.'],
        [handoff['verifier'], 'Repeat the bounded path query after the receipt, obtain missing coverage '
                             'and report by the verification deadline.'],
    ]
    complete = all(checks.values())
    return dict(case_id=case['case_id'], verification_origin='simulated', checks=checks, rescope=scope_result,
                recommendation=dict(host=handoff['host'], action=handoff['action'], owner=handoff['lead']),
                status='verified-simulated' if complete else 'verification-pending',
                lifecycle='closed-simulated' if complete else 'open',
                handoff=dict(approval_due_utc=utc(due), verification_due_utc=utc(check_in),
                             escalation_owner=handoff['lead'], lead_overdue_owner=handoff['duty_manager']),
                execution_eligible=readiness_ok, finance_recovery=recovery, outstanding=outstanding,
                gap_disposition=disposition, scope_followups=scope_followups,
                role_responsibilities=role_responsibilities,
                residual_risk_owner=handoff['lead'])
