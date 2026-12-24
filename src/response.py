"""Verify fictional authority and exercise receipts without acting on endpoints."""
from queries.scope import scope
from src.input import instant, interval, require, shape


def modeled(entry, fields):
    return (isinstance(entry, dict) and entry.get('origin') == 'simulated'
            and set(fields.split()) <= entry.keys())


def verify(case, rows, child, decision, drill, input_hash):
    shape(drill, 'origin case_id recommendation authorization receipt health rescope gap_review')
    require(drill['origin'] == 'simulated' and drill['case_id'] == case['case_id'], 'invalid exercise record')
    w = drill['recommendation']
    shape(w, 'id host action lead operator service_owner verifier approver_due next_check')
    require(w['host'] == case['alert']['host'] and w['action'] == 'mock-host-isolation',
            'exercise recommendation outside scope')
    a, r, h, s, g = (drill[key] for key in ('authorization', 'receipt', 'health', 'rescope', 'gap_review'))
    cutoff = instant(decision['decision_cutoff_utc'])
    due = instant(w['approver_due'])
    authorized = bool(
        decision['route'] == 'escalate' and modeled(a, 'id recommendation_id host action approved_by operator utc expires_utc') and a['recommendation_id'] == w['id']
        and (a['host'], a['action'], a['approved_by'], a['operator']) ==
            (w['host'], w['action'], w['lead'], w['operator'])
        and cutoff <= instant(a['utc']) <= due and instant(a['utc']) < instant(a['expires_utc']))
    receipt_ok = bool(
        authorized and modeled(r, 'id authorization_id host action operator result utc') and r['authorization_id'] == a['id']
        and (r['host'], r['action'], r['operator']) == (a['host'], a['action'], a['operator'])
        and r['result'] == 'recorded-simulated'
        and instant(a['utc']) <= instant(r['utc']) < instant(a['expires_utc']))
    health_ok = bool(
        receipt_ok and modeled(h, 'receipt_id host checked_by result check utc') and h['receipt_id'] == r['id'] and h['host'] == r['host']
        and h['checked_by'] == w['service_owner'] and h['result'] == 'pass'
        and h['check'] == 'Finance close on standby workstation'
        and instant(r['utc']) <= instant(h['utc']) <= instant(w['next_check']))
    scope_result = None
    scope_ok = False
    if receipt_ok and modeled(s, 'receipt_id verifier input_sha256 start end cutoff classifications'):
        start, end = interval(s['start'], s['end'])
        scope_cutoff = instant(s['cutoff'])
        if (s['receipt_id'] == r['id'] and s['verifier'] == w['verifier'] and s['input_sha256'] == input_hash
                and instant(r['utc']) <= start < end <= scope_cutoff <= instant(w['next_check'])):
            scope_result = scope(case, rows, child, start, end, scope_cutoff)
            observed = {entry['host']: entry['classification'] for entry in scope_result['hosts']}
            scope_ok = observed == s['classifications'] and all(value == 'nonmatch' for value in observed.values())
    gaps_ok = bool(
        scope_ok and modeled(g, 'receipt_id accepted_by status assessment utc') and g['receipt_id'] == r['id'] and g['accepted_by'] == w['lead']
        and g['status'] == 'resolved' and bool(g['assessment'])
        and instant(s['cutoff']) <= instant(g['utc']) <= instant(w['next_check']))
    checks = dict(authorization=authorized, receipt=receipt_ok, finance_health=health_ok,
                  observed_rescope=scope_ok, gap_review=gaps_ok)
    complete = all(checks.values())
    owners = {'authorization': w['lead'], 'receipt': w['operator'], 'finance_health': w['service_owner'],
              'observed_rescope': w['verifier'], 'gap_review': w['lead']}
    return dict(case_id=case['case_id'], verification_origin='simulated', checks=checks, rescope=scope_result,
                status='verified-simulated' if complete else 'verification-pending',
                lifecycle='closed-simulated' if complete else 'open',
                outstanding=[dict(check=key, owner=owners[key], due=w['next_check'])
                             for key, passed in checks.items() if not passed],
                residual_risk_owner=w['lead'])
