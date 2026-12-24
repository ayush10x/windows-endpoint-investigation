"""Verify fictional authority and exercise receipts without acting on endpoints."""
from queries.scope import scope
from src.input import identifier, instant, interval, require, shape, text, utc


def modeled(entry, fields):
    return (isinstance(entry, dict) and entry.get('origin') == 'simulated'
            and set(fields.split()) <= entry.keys())


def supported_gap(case, rows, child, decision, receipt, review, support, scope_cutoff, handoff):
    fields = 'id receipt_id accepted_by status support_id reference_id connection_evidence_id utc'
    if not modeled(review, fields) or not modeled(
            support, 'id kind source host receipt_id reference_id connection_evidence_id conclusion utc'):
        return False
    destination = case['destination_reference']
    connection_id = review['connection_evidence_id']
    expected = {
        'resolved': ('destination-verification', destination['authority'], 'destination-explained'),
        'risk-accepted': ('risk-acceptance', handoff['lead'], 'residual-risk-accepted'),
    }.get(review['status'])
    if expected is None or not {destination['id'], connection_id} <= set(decision['evidence_ids']):
        return False
    valid_connection = any(
        row['evidence_id'] == connection_id and row['EventID'] == 3 and row['export_id'] == case['export_id']
        and row['Computer'] == child['Computer'] and row['process_guid'] == child['process_guid']
        and (row.get('DestinationIp'), row.get('DestinationPort')) == (destination['ip'], destination['port'])
        for row in rows)
    support_id = identifier(support['id'])
    return (
        valid_connection
        and support_id not in decision['evidence_ids']
        and (review['receipt_id'], review['reference_id'], review['support_id'], review['accepted_by'])
        == (receipt['id'], destination['id'], support_id, handoff['lead'])
        and (support['host'], support['receipt_id'], support['reference_id'], support['connection_evidence_id'])
        == (child['Computer'], receipt['id'], destination['id'], connection_id)
        and (support['kind'], support['source'], support['conclusion']) == expected
        and instant(receipt['utc']) <= instant(support['utc']) <= instant(review['utc'])
        and scope_cutoff <= instant(review['utc']) <= instant(handoff['next_check'])
    )


def verify(case, rows, child, decision, drill, input_hash):
    shape(drill, 'origin case_id recommendation authorization receipt health rescope gap_review',
          'preflight gap_evidence')
    require(drill['origin'] == 'simulated' and drill['case_id'] == case['case_id'] == decision['case_id']
            and decision['input_sha256'] == input_hash, 'invalid exercise record')
    handoff = drill['recommendation']
    shape(handoff, 'id host action lead operator service_owner verifier standby workflow approver_due next_check')
    require(handoff['host'] == case['alert']['host'] and handoff['action'] == 'mock-host-isolation',
            'exercise recommendation outside scope')
    a, p, r, h, s, g = (drill.get(key) for key in ('authorization', 'preflight', 'receipt', 'health', 'rescope', 'gap_review'))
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
        receipt_ok and modeled(h, 'receipt_id preflight_id host standby workflow checked_by result utc')
        and (h['receipt_id'], h['preflight_id'], h['host'], h['standby'], h['workflow'], h['checked_by'], h['result'])
        == (r['id'], p['id'], r['host'], standby, workflow, handoff['service_owner'], 'pass')
        and instant(r['utc']) <= instant(h['utc']) <= check_in)

    scope_result = None
    scope_ok = False
    if receipt_ok and modeled(s, 'receipt_id verifier input_sha256 start end cutoff classifications'):
        start, end = interval(s['start'], s['end'])
        scope_cutoff = instant(s['cutoff'])
        if (s['receipt_id'] == r['id'] and s['verifier'] == handoff['verifier'] and s['input_sha256'] == input_hash
                and instant(r['utc']) <= start < end <= scope_cutoff <= check_in):
            scope_result = scope(case, rows, child, start, end, scope_cutoff)
            observed = {entry['host']: entry['classification'] for entry in scope_result['hosts']}
            scope_ok = observed == s['classifications'] and all(value == 'nonmatch' for value in observed.values())
    gaps_ok = bool(scope_ok and child and supported_gap(case, rows, child, decision, r, g, drill.get('gap_evidence'),
                                                         scope_cutoff, handoff))
    checks = dict(authorization=authorized, finance_preflight=readiness_ok, receipt=receipt_ok,
                  finance_health=health_ok, observed_rescope=scope_ok, gap_review=gaps_ok)
    tasks = {
        'authorization': (handoff['lead'], due, 'Decide on the exact one-host authorization'),
        'finance_preflight': (handoff['service_owner'], due, 'Hold execution until standby readiness is recorded'),
        'receipt': (handoff['operator'], check_in, 'Verify approved action, preflight, target and receipt time'),
        'finance_health': (handoff['service_owner'], check_in, 'Confirm standby finance close or start recovery review'),
        'observed_rescope': (handoff['verifier'], check_in, 'Get missing process coverage and repeat bounded scope'),
        'gap_review': (handoff['lead'], check_in, 'Record an evidence-linked destination disposition'),
    }
    outstanding = [dict(check=key, owner=owner, due=utc(deadline), action=action, overdue_to=handoff['lead'])
                   for key, (owner, deadline, action) in tasks.items() if not checks[key]]
    recovery = None
    if receipt_ok and not health_ok:
        recovery = dict(owner=handoff['service_owner'], decision_owner=handoff['lead'], due=utc(check_in),
                        action='Escalate standby failure, invoke the finance continuity plan, and request a rollback decision')
    complete = all(checks.values())
    return dict(case_id=case['case_id'], verification_origin='simulated', checks=checks, rescope=scope_result,
                status='verified-simulated' if complete else 'verification-pending',
                lifecycle='closed-simulated' if complete else 'open',
                handoff=dict(approval_due_utc=utc(due), verification_due_utc=utc(check_in),
                             escalation_owner=handoff['lead']),
                execution_eligible=readiness_ok, finance_recovery=recovery, outstanding=outstanding,
                residual_risk_owner=handoff['lead'])
