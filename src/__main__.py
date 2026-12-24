"""Offline command line for the Sysmon-shaped investigation."""
import argparse
import csv
import sys
from pathlib import Path

from queries.network import network
from queries.process_link import process_link
from queries.scope import scope
from src.input import decode, encoded, instant, interval, raw_bytes, read_cases, require
from src.policy import POLICIES, decision
from src.response import verify
from src.validation import validate

DEFAULT_MANIFEST = Path('fixtures/manifest.csv')


def replay_case(bundle, policies, as_of=None):
    case, rows, manifest = bundle
    cutoff = instant(as_of or case['cutoff'])
    start, end = interval(case['start'], case['end'])
    link, child, parent = process_link(case, rows, cutoff)
    scoped = scope(case, rows, child, start, end, cutoff)
    sensors, connections = network(case, rows, child, end, cutoff)
    files = {'normalized.json': dict(fixture=manifest['fixture_path'], fixture_sha256=manifest['sha256'], rows=rows),
             'process-link.json': dict(link, input_sha256=manifest['sha256']),
             'scope.json': dict(scoped, input_sha256=manifest['sha256']),
             'network.json': dict(sensors, input_sha256=manifest['sha256'])}
    decisions = {
        policy: decision(case, policy, link, child, parent, scoped, sensors, connections, manifest, cutoff)
        for policy in policies
    }
    return files, decisions, child


def command(args):
    bundles, digest = read_cases(args.manifest, getattr(args, 'case', None), getattr(args, 'input', None))
    files = {}
    if args.action == 'ingest':
        return {Path(case_id) / 'normalized.json': dict(fixture=row['fixture_path'], fixture_sha256=row['sha256'],
                                                        rows=records)
                for case_id, (_, records, row) in bundles.items()}
    active = POLICIES if args.action != 'replay' or args.policy == 'both' else (args.policy,)
    decisions = {policy: [] for policy in active}
    for case_id, bundle in bundles.items():
        outputs, results, child = replay_case(bundle, active, getattr(args, 'as_of', None))
        for policy in active:
            decisions[policy].append(results[policy])
        if args.action in ('scope', 'process-link'):
            return {Path(case_id) / f'{args.action}.json': outputs[f'{args.action}.json']}
        if args.action == 'response':
            case, rows, manifest = bundle
            record = decode(raw_bytes(args.exercise))
            result = verify(case, rows, child, results['context'], record, manifest['sha256'])
            return {Path(case_id) / 'response.json': result}
        for name, value in outputs.items():
            files[Path(case_id) / name] = value
    for policy, rows in decisions.items():
        files[Path(f'{policy}.json')] = dict(policy=policy, manifest_sha256=digest, decisions=rows)
    if args.action == 'validate':
        files[Path('validation.json')] = validate(args.manifest, bundles, files, args.reference)
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    for action in ('ingest', 'process-link', 'scope', 'replay', 'validate', 'response'):
        sub = actions.add_parser(action)
        sub.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST)
        sub.add_argument('--out', type=Path, required=True, help='new output directory')
        if action in ('ingest', 'process-link', 'scope', 'response'):
            sub.add_argument('--case', required=True)
        if action == 'ingest':
            sub.add_argument('--input', type=Path)
        if action in ('process-link', 'scope', 'replay'):
            sub.add_argument('--as-of', help='optional separately saved decision cutoff')
        if action == 'replay':
            sub.add_argument('--case')
            sub.add_argument('--policy', choices=(*POLICIES, 'both'), default='both')
        if action == 'response':
            sub.add_argument('--exercise', type=Path, required=True)
        if action == 'validate':
            sub.add_argument('--reference', type=Path, help='compare the pinned local release artifacts')
    args = parser.parse_args(argv)
    try:
        require(not args.out.exists() and not args.out.is_symlink(), 'output directory already exists')
        files = command(args)
        args.out.mkdir(parents=True, exist_ok=False)
        for name, value in sorted(files.items()):
            target = args.out / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(encoded(value))
    except (OSError, ValueError, TypeError, KeyError, csv.Error) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    print(f'{args.action}: wrote {len(files)} files')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
