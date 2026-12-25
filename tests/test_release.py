import csv
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.copy = Path(self.tmp.name) / 'candidate'
        shutil.copytree(ROOT, self.copy, ignore=shutil.ignore_patterns('.git', '.DS_Store', '__pycache__', 'out'))

    def validate(self):
        return subprocess.run([sys.executable, '-m', 'src', 'validate', '--reference', 'evidence',
                               '--out', 'out/validate'], cwd=self.copy, text=True, capture_output=True)

    def reject(self, relative, changed, diagnostic):
        path = self.copy / relative
        original = path.read_text()
        self.assertNotEqual(changed, original)
        try:
            path.write_text(changed)
            result = self.validate()
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(diagnostic, result.stderr)
        finally:
            path.write_text(original)

    def test_validate_rejects_stale_report_and_amendment(self):
        summary = 'reports/cases/C002/summary.md'
        memo = 'reports/escalation/manager-memo.md'
        amendment = 'reports/cases/C003/amendment.md'
        mutations = [
            (memo, 'CHG-002 covered LAB-FIN-02.', 'CHG-002 covered LAB-FIN-02. Isolate LAB-FIN-02.',
             'frozen artifact mismatch'),
            (summary, 'recommendation for LAB-FIN-01.', 'recommendation for LAB-FIN-02.',
             'frozen artifact mismatch'),
            (memo, '| Incident lead | Approve the exact', '| Endpoint operator | Approve the exact',
             'stale response role responsibilities'),
            (memo, '| Duty incident manager | Take over', '| Endpoint operator | Take over',
             'stale response role responsibilities'),
            (memo, 'Take over overdue lead-owned checks', 'Delegate overdue lead-owned checks to the operator',
             'stale response role responsibilities'),
            (memo, 'isolation of LAB-FIN-01 only', 'isolation of LAB-FIN-02 only', 'stale response decision request'),
            (memo, 'Request Incident lead approval', 'Request Endpoint operator approval', 'stale response decision request'),
            (memo, 'of LAB-FIN-01 only.', 'of LAB-FIN-01 only.\\n\\nIsolate LAB-FIN-02 instead.',
             'stale response decision request'),
            (summary, '2 match · 0 nonmatch', '3 match · 0 nonmatch', 'stale scope'),
            (summary, '· Incident lead · check-in', '· Endpoint operator · check-in', 'stale lifecycle'),
            (summary, '`verification-pending`', '`verified-simulated`', 'stale exercise verification'),
            (memo, '`verification-pending`', '`verified-simulated`', 'stale exercise verification'),
            (memo, 'observed_rescope | Verification analyst', 'observed_rescope | Endpoint operator',
             'stale response follow-up'),
            (memo, '**Verification deadline:** `2026-01-14T16:32:00', '**Verification deadline:** `2026-01-14T16:33:00',
             'stale response handoff deadline'),
            (memo, 'gap_review | Incident lead | 2026-01-14T16:32', 'gap_review | Incident lead | 2026-01-14T16:33',
             'stale response follow-up'),
            (memo, 'destination disposition | Duty incident manager', 'destination disposition | Incident lead',
             'stale response follow-up'),
            (memo, 'LAB-FIN-02 | Change desk', 'LAB-FIN-02 | Endpoint operator',
             'stale separate endpoint follow-up'),
            (memo, 'LAB-FIN-02 | Change desk | 2026-01-14T16:32', 'LAB-FIN-02 | Change desk | 2026-01-14T16:33',
             'stale separate endpoint follow-up'),
            (amendment, 'T16:24:00.000000Z | escalate', 'T16:24:00.000000Z | closed-approved',
             'stale C003 amendment'),
            (amendment, 'T16:24:00.000000Z', 'T16:25:00.000000Z', 'stale C003 amendment'),
            (amendment, 'escalate | Incident lead', 'escalate | Endpoint operator', 'stale C003 amendment'),
            (amendment, 'T16:34:00.000000Z', 'T16:35:00.000000Z', 'stale C003 amendment'),
            ('evidence/C003/amended-context.json', '"route": "escalate"', '"route": "pending-evidence"',
             'stale C003 amended'),
        ]
        trailing = (self.copy / memo).read_text() + '\nThe Endpoint operator owns the separate endpoint check.\n'
        self.reject(memo, trailing, 'unchecked text after report table')
        for relative, old, new, expected in mutations:
            with self.subTest(relative=relative, old=old):
                self.reject(relative, (self.copy / relative).read_text().replace(old, new, 1), expected)

    def test_pin_inventories_reject_missing_duplicate_extra_and_bad_hash(self):
        for name in ('scenario-freeze', 'policy-pin', 'prediction-freeze'):
            relative = f'evaluation/{name}.sha256'
            original = (self.copy / relative).read_text()
            first, rest = original.split('\n', 1)
            for changed, expected in [
                ('', 'incomplete pin inventory'),
                (rest, 'incomplete pin inventory'),
                (original + first + '\n', 'duplicate pin entry'),
                (original + hashlib.sha256((self.copy / 'README.md').read_bytes()).hexdigest()
                 + '  README.md\n', 'unexpected pin entry'),
                ('0' * 64 + original[64:], 'frozen artifact mismatch'),
            ]:
                with self.subTest(name=name, expected=expected):
                    self.reject(relative, changed, expected)

    def test_only_redistribution_metadata_can_drift_from_frozen_manifest(self):
        frozen = self.copy / 'evaluation/manifest-at-freeze.csv'
        pin = self.copy / 'evaluation/scenario-freeze.sha256'
        original = frozen.read_bytes()
        original_pin = pin.read_text()

        def change(field, value):
            with frozen.open(newline='') as stream:
                reader = csv.DictReader(stream)
                rows, fields = list(reader), reader.fieldnames
            rows[0][field] = value
            with frozen.open('w', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=fields, lineterminator='\n')
                writer.writeheader()
                writer.writerows(rows)
            pin.write_text(original_pin.replace(hashlib.sha256(original).hexdigest(),
                                               hashlib.sha256(frozen.read_bytes()).hexdigest()))

        for field, value in [('family_id', 'NEW'), ('split', 'reserved-local'), ('sha256', '0' * 64),
                             ('case_id', 'C011')]:
            with self.subTest(field=field):
                change(field, value)
                result = self.validate()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertRegex(result.stderr, 'frozen case drift|case IDs differ|family crosses')
                frozen.write_bytes(original)
                pin.write_text(original_pin)

        change('redistribution_status', 'Publication review complete')
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)
