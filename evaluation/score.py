"""Score already-frozen predictions against separately supplied route expectations."""
import argparse
import csv
import io
import sys
from collections import Counter
from pathlib import Path

from src.input import decode, encoded, raw_bytes, require, sha

ROUTES = ('closed-approved', 'pending-evidence', 'escalate')
TRIGGERS = ('review', 'no-trigger', 'unknown')


def keyed(rows):
    indexed = {row['case_id']: row for row in rows}
    require(len(indexed) == len(rows), 'duplicate case IDs in scoring inputs')
    return indexed


def score(baseline, context, expected):
    require(baseline['policy'] == 'baseline' and context['policy'] == 'context', 'policy identity mismatch')
    require(baseline['manifest_sha256'] == context['manifest_sha256'], 'policies do not share a manifest')
    left, right, labels = (keyed(rows) for rows in (baseline['decisions'], context['decisions'], expected))
    require(left.keys() == right.keys() == labels.keys(), 'scoring case sets differ')
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer, lineterminator='\n')
    writer.writerow(['case_id', 'split', 'baseline', 'expected_context', 'actual_context', 'correct', 'mismatch',
                     'reason_codes', 'evidence_ids', 'policy_version', 'decision_cutoff_utc', 'rationale'])
    counts = {}
    for key, result in sorted(right.items()):
        before, label = left[key], labels[key]
        expected_route, route, trigger = label['expected_route'], result['route'], before['route']
        require(expected_route in ROUTES and route in ROUTES and trigger in TRIGGERS, 'unsupported scoring route')
        for field in ('case_id', 'split', 'input_sha256', 'decision_cutoff_utc', 'policy_version'):
            require(result[field] == before[field], f'different prediction identity: {key}/{field}')
        correct = expected_route == route
        split = result['split']
        group = counts.setdefault(split, dict(cases=0, correct=0, baseline=Counter(), context=Counter(), flows=Counter()))
        group['cases'] += 1
        group['correct'] += int(correct)
        group['baseline'][trigger] += 1
        group['context'][route] += 1
        group['flows'][f'{trigger} → {route}'] += 1
        writer.writerow([key, split, trigger, expected_route, route, str(correct).lower(),
                         '' if correct else f'{expected_route}→{route}', '|'.join(result['reason_codes']),
                         '|'.join(result['evidence_ids']), result['policy_version'], result['decision_cutoff_utc'],
                         label['rationale']])
    for group in counts.values():
        group['mismatches'] = group['cases'] - group['correct']
        group['baseline_eligible'] = group['cases'] - group['baseline']['unknown']
        group['baseline'] = {route: group['baseline'][route] for route in TRIGGERS}
        group['context'] = {route: group['context'][route] for route in ROUTES}
    return dict(evaluation='non-blind local' if 'reserved-local' in counts else 'scenario evaluation',
                baseline_metric='review workload among determinate trigger results',
                groups=counts, manifest_sha256=baseline['manifest_sha256']), buffer.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--freeze', type=Path, required=True,
                        help='two sha256sum entries labeled baseline.json and context.json')
    parser.add_argument('--predictions', type=Path, required=True)
    parser.add_argument('--expected', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    try:
        entries = [line.split() for line in args.freeze.read_text().splitlines()]
        require(all(len(entry) == 2 for entry in entries) and len(entries) == 2, 'invalid prediction freeze')
        frozen = {Path(name).name: digest for digest, name in entries}
        require(set(frozen) == {'baseline.json', 'context.json'}, 'freeze must contain both policies')
        predictions = {}
        for name, digest in frozen.items():
            data = raw_bytes(args.predictions / name)
            require(sha(data) == digest, 'prediction freeze mismatch for ' + name)
            predictions[name] = decode(data)
        expected = decode(raw_bytes(args.expected))
        summary, ledger = score(predictions['baseline.json'], predictions['context.json'], expected)
        args.out.mkdir(parents=True, exist_ok=False)
        (args.out / 'results.json').write_bytes(encoded(summary))
        (args.out / 'ledger.csv').write_text(ledger)
        print(f'scored {len(expected)} frozen case predictions')
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
