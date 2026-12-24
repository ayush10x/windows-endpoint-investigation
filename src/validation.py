"""Cross-check release evidence, report references, and the public local replay."""
import re
from pathlib import Path
from urllib.parse import unquote

from src.input import encoded, raw_bytes, require, sha

MARKDOWN_LINK = re.compile(r'(?<!!)\[[^\]\n]+\]\(([^)\s]+)\)')
REPORT_ID = re.compile(r'`(LAB-X[^\x60]+)`')
CASE_REPORTS = {
    f'reports/cases/{case_id}/{name}.md': case_id
    for case_id in ('C001', 'C002', 'C003') for name in ('summary', 'appendix')
}
CASE_REPORTS['reports/escalation/manager-memo.md'] = 'C002'


def trace(bundles, files):
    cases = {policy: {row['case_id']: row for row in files[Path(policy + '.json')]['decisions']}
             for policy in ('baseline', 'context')}
    for case_id, (case, rows, manifest) in bundles.items():
        evidence = {row['evidence_id']: row for row in rows}
        contexts = {record['id'] for record in [case['change_lookup'], case['destination_reference'],
                                                *case['tickets'], *case['packages']]}
        for row in rows:
            for locator in row['raw_locators']:
                raw = case['events'][int(locator.rsplit('/', 1)[-1])]
                require(sha(encoded(raw)) == row['row_sha256'], 'invalid row locator ' + locator)
        for policy in cases:
            row = cases[policy][case_id]
            require(row['input_sha256'] == manifest['sha256'] and
                    set(row['evidence_ids']) <= evidence.keys() | contexts, 'invalid decision trace')
            require(Path(row['query_output']) in files, 'missing query output')
        scope = files[Path(case_id) / 'scope.json']
        require(sum(scope['counts'].values()) == scope['requested'], 'inconsistent scope population')
        for host in scope['hosts']:
            for item in host['evidence_ids']:
                require(evidence[item]['Computer'] == host['host'], 'scope evidence crosses hosts')
    return cases['context']


def validate_reports(root, cases, files, verified_response):
    link_count = 0
    report_count = 0
    for markdown in sorted(root.rglob('*.md')):
        if any(part.startswith('.') or part in ('out', 'private') for part in markdown.relative_to(root).parts):
            continue
        source = markdown.read_text()
        for link in MARKDOWN_LINK.findall(source):
            if '://' in link or link.startswith(('#', 'mailto:')):
                continue
            target = (markdown.parent / unquote(link.split('#', 1)[0])).resolve()
            require(target.is_relative_to(root.resolve()) and target.exists(),
                    f'broken link in {markdown.relative_to(root)}: {link}')
            link_count += 1
        relative = markdown.relative_to(root).as_posix()
        if relative not in CASE_REPORTS:
            continue
        report_count += 1
        case_id = CASE_REPORTS[relative]
        case = cases[case_id]
        require(f"`{case_id} · {case['route']}`" in source.splitlines(), f'stale case route in {relative}')
        link = files[Path(case_id) / 'process-link.json']
        normalized = files[Path(case_id) / 'normalized.json']
        scope = files[Path(case_id) / 'scope.json']['counts']
        evidence = {row['evidence_id'] for row in normalized['rows']}
        cited = set(REPORT_ID.findall(source))
        require(cited <= evidence, f'stale evidence identifier in {relative}')
        handoff = (f"**Scenario status:** `{case['lifecycle']}` · cutoff `{case['decision_cutoff_utc']}`"
                   f" · {case['owner']} · check-in `{case['check_in_utc']}`")
        require(handoff in source.splitlines(), f'stale lifecycle, cutoff, owner or check-in in {relative}')
        line = f"**Scope:** {scope['match']} match · {scope['nonmatch']} nonmatch · {scope['unknown']} unknown"
        require(line in source.splitlines(), f'stale scope in {relative}')
        if markdown.name in ('summary.md', 'appendix.md'):
            pair = {link['child_evidence_id'], *link['parent_candidates']}
            require(pair <= cited, f'missing process evidence in {relative}')
        if case_id == 'C002' and markdown.name in ('summary.md', 'manager-memo.md'):
            state = f"**Exercise verification:** `{verified_response['status']}`"
            require(state in source.splitlines(), f'stale exercise verification status in {relative}')
    require(report_count == len(CASE_REPORTS), 'required case summary, appendix or manager memo missing')
    return link_count, report_count


def validate(manifest, bundles, files, reference=None):
    cases = trace(bundles, files)
    count = reports = links = 0
    if reference:
        from src.__main__ import replay_case
        from src.input import decode
        from src.response import verify

        root = reference.resolve().parent
        require((root / 'fixtures/manifest.csv').resolve() == manifest.resolve(),
                'release-reference validation requires the release manifest')
        for path, candidate in files.items():
            published = reference / path
            if published.is_file():
                require(raw_bytes(published) == encoded(candidate), f'stale replay snapshot: {path}')
                count += 1
        for case_id in ('C001', 'C002', 'C003'):
            for name in ('normalized.json', 'process-link.json', 'scope.json', 'network.json'):
                require((reference / case_id / name).is_file(), 'required case evidence is missing')
        require(count >= 14, 'required replay evidence snapshots are missing')
        case, rows, row = bundles['C002']
        _, _, child = replay_case(bundles['C002'], ('context',))
        drill = decode(raw_bytes(root / 'reports/escalation/exercise.json'))
        checked = verify(case, rows, child, cases['C002'], drill, row['sha256'])
        require(raw_bytes(reference / 'C002/response.json') == encoded(checked), 'stale response exercise')
        amendment, amended_decisions, _ = replay_case(bundles['C003'], ('context',), '2026-01-14T16:24:00Z')
        amendment_file = dict(policy='context', manifest_sha256=files[Path('context.json')]['manifest_sha256'],
                              decisions=[amended_decisions['context']])
        require(raw_bytes(reference / 'C003/amended-context.json') == encoded(amendment_file),
                'stale C003 amended contextual decision')
        require(raw_bytes(reference / 'C003/amended-network.json') == encoded(amendment['network.json']),
                'stale C003 amended network evidence')

        for name in ('scenario-freeze', 'policy-pin', 'prediction-freeze'):
            for line in (root / f'evaluation/{name}.sha256').read_text().splitlines():
                digest, relative = line.split(maxsplit=1)
                target = (root / relative).resolve()
                require(target.is_relative_to(root) and sha(raw_bytes(target)) == digest,
                        f'frozen artifact mismatch: {relative}')
        for policy in ('baseline', 'context'):
            require(raw_bytes(reference / f'{policy}.json') ==
                    encoded(files[Path(f'{policy}.json')]), 'stale scored predictions')
        from evaluation.score import score
        with_predictions = {policy: files[Path(f'{policy}.json')] for policy in ('baseline', 'context')}
        expected = decode(raw_bytes(root / 'evaluation/expectations.local.json'))
        summary, ledger = score(with_predictions['baseline'], with_predictions['context'], expected)
        require(raw_bytes(root / 'evaluation/results.json') == encoded(summary), 'stale score results')
        require(raw_bytes(root / 'evaluation/ledger.csv') == ledger.encode(), 'stale score ledger')
        links, reports = validate_reports(root, cases, files, checked)
    return dict(cases=len(bundles), exact_replay_snapshots=count, checked_reports=reports,
                checked_relative_links=links, input_trace='verified', result='pass')
