import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def test_validate_rejects_stale_report_and_amendment(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / 'candidate'
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns('.git', '.DS_Store', '__pycache__', 'out'))
            summary = copy / 'reports/cases/C002/summary.md'
            amendment = copy / 'evidence/C003/amended-context.json'
            mutations = [
                (summary, '2 match · 0 nonmatch', '3 match · 0 nonmatch', 'stale scope'),
                (summary, '· Incident lead · check-in', '· Endpoint operator · check-in', 'stale lifecycle'),
                (summary, '`verification-pending`', '`verified-simulated`', 'stale exercise verification'),
                (copy / 'reports/escalation/manager-memo.md', '`verification-pending`',
                 '`verified-simulated`', 'stale exercise verification'),
                (amendment, '"route": "escalate"', '"route": "pending-evidence"', 'stale C003 amended'),
            ]
            for target, old, new, expected in mutations:
                with self.subTest(target=target, expected=expected):
                    original = target.read_text()
                    changed = original.replace(old, new, 1)
                    self.assertNotEqual(changed, original)
                    target.write_text(changed)
                    result = subprocess.run([sys.executable, '-m', 'src', 'validate',
                                             '--reference', 'evidence', '--out', 'out/validate'],
                                            cwd=copy, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(expected, result.stderr)
                    target.write_text(original)
