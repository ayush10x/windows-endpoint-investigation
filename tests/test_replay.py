import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from queries.process_link import process_link
from src.__main__ import replay_case
from src.input import decode, encoded, instant, normalize, raw_bytes, read_cases
from src.response import verify

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'fixtures/manifest.csv'


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundles, _ = read_cases(MANIFEST)

    def use(self, case_id='C002'):
        return copy.deepcopy(self.bundles[case_id])

    def run_case(self, case_id='C002', cutoff=None):
        return replay_case(self.use(case_id), ('baseline', 'context'), cutoff)

    def record(self, case, host, rid):
        return next(row for row in case['events'] if (row['Computer'], row['EventRecordID']) == (host, rid))

    def focus(self, case, rid):
        return self.record(case, case['alert']['host'], rid)

    def test_raw_record_trace_and_out_of_order_events(self):
        files, _, _ = self.run_case()
        link = files['process-link.json']
        self.assertEqual(link['status'], 'linked')
        self.assertTrue(link['parent_candidates'][0].endswith(':101'))
        self.assertTrue(link['child_evidence_id'].endswith(':102'))
        case = self.use()[0]
        for row in files['normalized.json']['rows']:
            for locator in row['raw_locators']:
                raw = case['events'][int(locator.split('/')[-1])]
                self.assertEqual(hashlib.sha256(encoded(raw)).hexdigest(), row['row_sha256'])
        ids = [row['EventRecordID'] for row in files['normalized.json']['rows'] if row['Computer'] == 'LAB-FIN-01']
        self.assertEqual(ids, [101, 102, 106, 105, 301])

    def test_identical_delivery_and_independent_record(self):
        case, rows, _ = self.use()
        parent = self.focus(case, 101)
        case['events'].append(dict(parent))
        dedup = normalize(case)
        self.assertEqual(len(dedup), len(rows))
        self.assertEqual(len(next(row for row in dedup if row['Computer'] == 'LAB-FIN-01'
                                  and row['EventRecordID'] == 101)['raw_locators']), 2)
        case['events'].append(dict(parent, EventRecordID=107))
        link, _, _ = process_link(case, normalize(case), instant(case['cutoff']))
        self.assertEqual(link['status'], 'ambiguous')
        self.assertEqual({item.split(':')[-1] for item in link['parent_candidates']}, {'101', '107'})

    def test_conflicting_identity_fails(self):
        case, _, _ = self.use()
        case['events'].append(dict(self.focus(case, 101), User='LAB\\other'))
        with self.assertRaisesRegex(ValueError, 'conflicting record identity'):
            normalize(case)

    def test_wrong_host_and_wrong_export_are_excluded(self):
        case, rows, _ = self.use()
        parent = next(row for row in rows if row['Computer'] == 'LAB-FIN-01' and row['EventRecordID'] == 101)
        rest = [row for row in rows if row is not parent]
        outside = [dict(parent, export_id='OTHER'), dict(parent, Computer='LAB-FIN-02')]
        link, _, _ = process_link(case, rest + outside, instant(case['cutoff']))
        self.assertEqual(link['status'], 'parent-unavailable')

    def test_missing_guid_and_unknown_alert(self):
        case, _, _ = self.use()
        self.focus(case, 102).pop('ParentProcessGuid')
        link, _, _ = process_link(case, normalize(case), instant(case['cutoff']))
        self.assertEqual(link['status'], 'parent-guid-unavailable')
        case['alert']['record_id'] = 999
        link, _, _ = process_link(case, normalize(case), instant(case['cutoff']))
        self.assertEqual(link['status'], 'child-unavailable')

    def test_parent_window_is_inclusive_start_exclusive_child(self):
        case, _, _ = self.use()
        parent = self.focus(case, 101)
        for timestamp, status in [
            ('2026-01-14T16:00:00Z', 'linked'),
            ('2026-01-14T15:59:59Z', 'parent-unavailable'),
            ('2026-01-14T16:05:00Z', 'parent-unavailable'),
        ]:
            with self.subTest(timestamp=timestamp):
                parent.update(UtcTime=timestamp, available_at=timestamp)
                result, _, _ = process_link(case, normalize(case), instant(case['cutoff']))
                self.assertEqual(result['status'], status)

    def test_utc_normalization_and_invalid_time(self):
        case, _, _ = self.use()
        parent = self.focus(case, 101)
        parent['UtcTime'] = '2026-01-14T21:34:00+05:30'
        normalized = next(row for row in normalize(case) if row['UtcTime'] == parent['UtcTime'])
        self.assertEqual(normalized['utc'], '2026-01-14T16:04:00.000000Z')
        parent['UtcTime'] = '2026-01-14T16:04:00'
        with self.assertRaisesRegex(ValueError, 'explicit UTC offset'):
            normalize(case)

    def test_late_evidence_preserves_original_and_has_inclusive_arrival_cutoff(self):
        initial, initial_decisions, _ = self.run_case('C003')
        earlier, before, _ = self.run_case('C003', '2026-01-14T16:23:59Z')
        actual, after, _ = self.run_case('C003', '2026-01-14T16:24:00Z')
        self.assertEqual(initial['network.json']['3']['status'], 'unknown')
        self.assertEqual(earlier['network.json']['3']['status'], 'unknown')
        self.assertEqual(before['context']['route'], 'pending-evidence')
        self.assertEqual(after['context']['route'], 'escalate')
        self.assertTrue(actual['network.json']['3']['evidence_ids'][0].endswith(':105'))
        self.assertEqual(initial_decisions, self.run_case('C003')[1])

    def test_coverage_zero_describes_only_arrived_records(self):
        case, rows, metadata = self.use('C003')
        case['coverage']['LAB-FIN-01']['3'] = [case['start'], case['end']]
        configured, result, _ = replay_case((case, rows, metadata), ('context',))
        self.assertEqual(configured['network.json']['3']['status'], 'covered-zero')
        self.assertEqual(result['context']['route'], 'pending-evidence')
        later, _, _ = replay_case((case, rows, metadata), ('context',), '2026-01-14T16:24:00Z')
        self.assertEqual(later['network.json']['3']['status'], 'observed')

    def test_late_ticket_and_package_do_not_close(self):
        case, rows, metadata = self.use('C001')
        case['packages'][0]['available_at'] = '2026-01-14T16:23:00Z'
        result = replay_case((case, rows, metadata), ('context',))[1]['context']
        self.assertEqual(result['reason_codes'], ['PACKAGE_PROVENANCE_UNVERIFIED'])
        self.assertEqual(result['route'], 'pending-evidence')

    def test_network_join_fails_closed_on_distinct_local_child_creations(self):
        case, _, manifest = self.use()
        child_row = self.focus(case, 102)
        other = dict(child_row, EventRecordID=103, UtcTime='2026-01-14T16:05:30Z',
                     available_at='2026-01-14T16:05:30Z')
        case['events'].extend([dict(child_row), dict(other, Computer='LAB-FIN-02')])
        _, decisions, _ = replay_case((case, normalize(case), manifest), ('context',))
        self.assertEqual(decisions['context']['route'], 'escalate')

        case['events'].append(other)
        files, decisions, _ = replay_case((case, normalize(case), manifest), ('baseline', 'context'))
        for eid, rid in (('3', '105'), ('22', '106')):
            with self.subTest(eid=eid):
                evidence = files['network.json'][eid]
                self.assertEqual(evidence['status'], 'ambiguous')
                self.assertEqual(evidence['evidence_ids'], [])
                self.assertEqual([item.rsplit(':', 1)[-1] for item in evidence['candidate_process_evidence_ids']],
                                 ['102', '103'])
                self.assertTrue(evidence['unattributed_event_ids'][0].endswith(':' + rid))
        self.assertEqual(decisions['baseline']['route'], 'review')
        self.assertEqual(decisions['context']['route'], 'pending-evidence')
        self.assertEqual(decisions['context']['reason_codes'], ['NETWORK_PROCESS_ATTRIBUTION_AMBIGUOUS'])

    def test_change_lookup_checks_host_account_interval_and_source_version(self):
        self.assertEqual(self.run_case()[1]['context']['change_lookup']['result_ref'], 'CHANGE-SEARCH-C002')
        for field, value in [('host', 'LAB-FIN-02'), ('user', 'LAB\\other'),
                             ('start', '2026-01-14T16:06:00Z'), ('end', '2026-01-14T16:05:00Z')]:
            with self.subTest(field=field):
                case, _, manifest = self.use()
                case['change_lookup']['scope'][field] = value
                _, results, _ = replay_case((case, normalize(case), manifest), ('context',))
                self.assertEqual(results['context']['route'], 'pending-evidence')
                self.assertEqual(results['context']['reason_codes'], ['CHANGE_LOOKUP_OUT_OF_SCOPE'])
                self.assertTrue(any(key.endswith(':105') for key in results['context']['evidence_ids']))

        case, _, manifest = self.use()
        case['change_lookup'].pop('scope')
        with self.assertRaisesRegex(ValueError, 'missing or unsupported'):
            normalize(case)
        case['version'] = 1
        case['change_lookup'].pop('result_ref')
        _, legacy, _ = replay_case((case, normalize(case), manifest), ('context',))
        self.assertEqual(legacy['context']['reason_codes'], ['CHANGE_LOOKUP_SCOPE_UNVERIFIED'])

    def test_scope_uses_observed_child_and_preserves_missing_as_unknown(self):
        files, result, _ = self.run_case('C006')
        self.assertEqual(result['baseline']['route'], 'no-trigger')
        self.assertTrue(files['scope.json']['indicator'].endswith('inventoryworker.exe'))
        self.assertEqual(files['scope.json']['counts'], dict(match=1, nonmatch=1, unknown=0))
        case, rows, manifest = self.use('C006')
        case['alert']['record_id'] = 999
        files, _, _ = replay_case((case, rows, manifest), ('context',))
        self.assertIsNone(files['scope.json']['indicator'])
        self.assertEqual(files['scope.json']['counts'], dict(match=0, nonmatch=0, unknown=2))

    def test_extreme_as_of_fails_without_traceback(self):
        for value in ('0001-01-01T00:00:00+01:00', '9999-12-31T23:59:59Z'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / 'output'
                result = subprocess.run([sys.executable, '-m', 'src', 'replay', '--case', 'C002',
                                         '--as-of', value, '--out', str(out)],
                                        cwd=ROOT, text=True, capture_output=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn('timestamp outside supported UTC year range', result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertFalse(out.exists())

    def test_search_window_excludes_its_end(self):
        case, _, meta = self.use()
        late = self.focus(case, 105)
        late.update(UtcTime=case['end'], available_at=case['cutoff'])
        files, verdict, _ = replay_case((case, normalize(case), meta), ('context',))
        self.assertEqual(files['network.json']['3']['status'], 'covered-zero')
        self.assertEqual(files['network.json']['22']['status'], 'observed')
        self.assertEqual(verdict['context']['route'], 'pending-evidence')

    def test_malformed_or_oversized_input_fails(self):
        with self.assertRaisesRegex(ValueError, 'duplicate JSON'):
            decode(b'{"a": 1, "a": 2}')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'oversize.json'
            path.write_bytes(b' ' * 2_000_001)
            with self.assertRaisesRegex(ValueError, '2 MB'):
                raw_bytes(path)
        case, _, _ = self.use()
        self.focus(case, 102)['Image'] = 'C:/Example/../Unexpected.exe'
        with self.assertRaisesRegex(ValueError, 'unsupported image path'):
            normalize(case)

    def test_missing_required_field_and_manifest_hash_fail(self):
        case, _, _ = self.use()
        self.focus(case, 102).pop('UtcTime')
        with self.assertRaisesRegex(ValueError, 'missing or unsupported'):
            normalize(case)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'C002.json'
            source.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'fixture hash mismatch'):
                read_cases(MANIFEST, 'C002', explicit_input=source)

    def test_scope_counts_indicator_and_missing_image(self):
        case, _, metadata = self.use()
        same = self.record(case, 'LAB-FIN-02', 202)
        same['Image'] = same['Image'].upper().replace('\\', '/')
        files, _, _ = replay_case((case, normalize(case), metadata), ('context',))
        scope = files['scope.json']
        self.assertEqual((scope['requested'], scope['observed'], scope['fully_covered']), (3, 2, 2))
        self.assertEqual(scope['counts'], dict(match=2, nonmatch=0, unknown=1))
        self.assertTrue(scope['hosts'][1]['evidence_ids'][0].endswith(':202'))
        same.pop('Image')
        changed = replay_case((case, normalize(case), metadata), ('context',))[0]['scope.json']
        self.assertEqual(changed['counts'], dict(match=1, nonmatch=0, unknown=2))
        self.assertTrue(changed['hosts'][1]['missing_image_fields'])

    def test_partial_scope_still_keeps_observed_match(self):
        case, rows, manifest = self.use()
        case['coverage']['LAB-FIN-02']['1'][0] = '2026-01-14T16:03:00Z'
        result = replay_case((case, rows, manifest), ('context',))[0]['scope.json']['hosts'][1]
        self.assertEqual(result['classification'], 'match')
        self.assertFalse(result['process_coverage'])

    def test_benign_comparator_wrong_host_and_expired_time(self):
        good = self.run_case('C001')[1]
        wrong = self.run_case('C002')[1]
        expired = self.run_case('C005')[1]
        self.assertEqual(good['baseline']['route'], wrong['baseline']['route'])
        self.assertEqual(good['context']['route'], 'closed-approved')
        self.assertIn('PKG-001', good['context']['evidence_ids'])
        self.assertEqual(wrong['context']['route'], 'escalate')
        self.assertEqual(expired['context']['reason_codes'], ['NO_APPLICABLE_CHANGE', 'NO_CORROBORATING_CONNECTION'])

    def test_exact_hash_and_covered_zero_vs_unknown(self):
        self.assertEqual(self.run_case('C001')[0]['network.json']['3']['status'], 'covered-zero')
        self.assertEqual(self.run_case('C003')[0]['network.json']['3']['status'], 'unknown')
        case, _, meta = self.use('C001')
        self.focus(case, 102)['Hashes'] = '1' * 64
        result = replay_case((case, normalize(case), meta), ('context',))[1]['context']
        self.assertEqual(result['reason_codes'], ['PACKAGE_PROVENANCE_UNVERIFIED'])

    def exercise(self):
        case, rows, meta = self.use()
        _, decisions, child = self.run_case()
        drill = json.loads((ROOT / 'reports/escalation/exercise.json').read_text())

        def check(model):
            return verify(case, rows, child, decisions['context'], model, meta['sha256'])

        return case, drill, check

    def test_response_requires_exact_receipt_health_scope_and_gap(self):
        _, drill, check = self.exercise()
        initial = check(drill)
        self.assertEqual(initial['status'], 'verification-pending')
        self.assertEqual(initial['rescope']['counts'], dict(match=0, nonmatch=2, unknown=1))
        self.assertEqual([item['check'] for item in initial['outstanding']], ['observed_rescope', 'gap_review'])
        self.assertTrue(initial['checks']['finance_preflight'])
        self.assertEqual(initial['handoff']['approval_due_utc'], '2026-01-14T16:31:00.000000Z')
        self.assertEqual(initial['handoff']['verification_due_utc'], '2026-01-14T16:32:00.000000Z')
        for section, field, replacement, failed in [
            ('authorization', 'host', 'LAB-FIN-02', 'authorization'),
            ('receipt', 'host', 'LAB-FIN-02', 'receipt'),
            ('receipt', 'preflight_id', 'OTHER', 'receipt'),
            ('receipt', 'utc', '2026-01-14T16:27:00Z', 'receipt'),
            ('health', 'result', 'fail', 'finance_health'),
            ('health', 'standby', 'LAB-OTHER', 'finance_health'),
            ('rescope', 'input_sha256', '0' * 64, 'observed_rescope'),
        ]:
            with self.subTest(section=section, field=field):
                altered = copy.deepcopy(drill)
                altered[section][field] = replacement
                evidence = check(altered)
                self.assertFalse(evidence['checks'][failed])
                self.assertEqual(evidence['lifecycle'], 'open')
                if failed == 'finance_health':
                    self.assertEqual(evidence['finance_recovery']['owner'], 'Finance service owner')
                    self.assertEqual(evidence['finance_recovery']['decision_owner'], 'Incident lead')
                    self.assertEqual(evidence['finance_recovery']['due'], '2026-01-14T16:32:00.000000Z')
        altered = copy.deepcopy(drill)
        altered['health'].pop('checked_by')
        self.assertFalse(check(altered)['checks']['finance_health'])
        altered = copy.deepcopy(drill)
        altered['rescope'] = None
        self.assertFalse(check(altered)['checks']['observed_rescope'])

    def test_missing_failed_or_late_finance_preflight_holds_execution(self):
        _, drill, check = self.exercise()
        for field, value in [('result', 'fail'), ('standby', 'LAB-OTHER'), ('utc', '2026-01-14T16:24:00Z'),
                             ('utc', '2026-01-14T16:25:00Z'), ('utc', '2026-01-14T16:28:00Z'),
                             ('checked_by', 'Endpoint operator')]:
            with self.subTest(field=field, value=value):
                altered = copy.deepcopy(drill)
                altered['preflight'][field] = value
                result = check(altered)
                self.assertFalse(result['execution_eligible'])
                self.assertFalse(result['checks']['receipt'])
                self.assertEqual(result['lifecycle'], 'open')
        drill.pop('preflight')
        self.assertFalse(check(drill)['execution_eligible'])

    def test_completed_scope_requires_evidence_linked_gap_review(self):
        case, drill, check = self.exercise()
        case['coverage']['LAB-FIN-03']['1'] = ['2026-01-14T16:24:00Z', '2026-01-14T16:30:00Z']
        drill['rescope']['classifications']['LAB-FIN-03'] = 'nonmatch'
        drill['gap_review']['status'] = 'resolved'
        drill['gap_review']['assessment'] = 'Generic close note.'
        self.assertTrue(check(drill)['checks']['observed_rescope'])
        self.assertFalse(check(drill)['checks']['gap_review'])

        source = 'LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:'
        drill['gap_review'].update(support_id='DEST-CHECK-C002', reference_id='NET-002',
                                   connection_evidence_id=source + '105')
        drill['gap_evidence'] = dict(
            origin='simulated', id='DEST-CHECK-C002', kind='destination-verification',
            source='Network service owner', host='LAB-FIN-01', receipt_id='RCPT-C002',
            reference_id='NET-002', connection_evidence_id=source + '105',
            conclusion='destination-explained', utc='2026-01-14T16:30:00Z',
        )
        for section, field, value in [('gap_evidence', 'connection_evidence_id', source + '106'),
                                      ('gap_review', 'connection_evidence_id', source + '106'),
                                      ('gap_evidence', 'reference_id', 'NET-OTHER'),
                                      ('gap_evidence', 'receipt_id', 'RCPT-OTHER'),
                                      ('gap_evidence', 'source', 'Endpoint operator'),
                                      ('gap_review', 'accepted_by', 'Endpoint operator'),
                                      ('gap_review', 'utc', '2026-01-14T16:33:00Z')]:
            with self.subTest(section=section, field=field):
                altered = copy.deepcopy(drill)
                altered[section][field] = value
                self.assertEqual(check(altered)['lifecycle'], 'open')
        self.assertTrue(all(check(drill)['checks'].values()))
        self.assertEqual(check(drill)['status'], 'verified-simulated')

        drill['gap_review']['status'] = 'risk-accepted'
        self.assertFalse(check(drill)['checks']['gap_review'])
        drill['gap_evidence'].update(kind='risk-acceptance', source='Incident lead', conclusion='residual-risk-accepted')
        self.assertTrue(check(drill)['checks']['gap_review'])

    def test_cli_refuses_overwrite_and_replays_without_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'one'
            command = [sys.executable, '-m', 'src', 'replay', '--manifest', str(MANIFEST), '--out', str(out)]
            first = subprocess.run(command, cwd=ROOT, capture_output=True, check=True)
            self.assertEqual(first.stdout, b'replay: wrote 38 files\n')
            failed = subprocess.run(command, cwd=ROOT, capture_output=True)
            self.assertEqual(failed.returncode, 1)
            self.assertIn(b'output directory already exists', failed.stderr)
            fresh = Path(tmp) / 'two'
            subprocess.run([*command[:-1], str(fresh)], cwd=ROOT, capture_output=True, check=True)
            self.assertEqual(sorted(p.relative_to(out) for p in out.rglob('*.json')),
                             sorted(p.relative_to(fresh) for p in fresh.rglob('*.json')))
            for file in out.rglob('*.json'):
                self.assertEqual(file.read_bytes(), (fresh / file.relative_to(out)).read_bytes())
            pinned = json.loads((fresh / 'context.json').read_text())
            self.assertEqual(len(pinned['decisions']), 9)
            self.assertTrue(all('expected_route' not in item for item in pinned['decisions']))


if __name__ == '__main__':
    unittest.main()
