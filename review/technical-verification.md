# Technical verification

Offline replay and validation commands are in the [runbook](../docs/runbook.md). Isolated release testing uses the same files intended for publication. Generated temporary output is excluded from Git.

| Check | Actual output |
|---|---|
| Process join / scope | `process-link: wrote 1 files` and `scope: wrote 1 files`; C002 records 101/102, two matches and one unknown |
| Full replay | `replay: wrote 38 files`; both policy JSON files equal the published evidence snapshots byte for byte |
| Scoring | `scored 9 frozen case predictions`; generated CSV and result JSON equal the published files |
| Exercise replay | `response: wrote 1 files`; C002 evidence exercise status verification-pending |
| Validation | `validate: wrote 39 files`; 9 cases, 7 required reports, 14 standard snapshots plus separate response and amendment comparisons |
| Unittest | `Ran 20 tests` · `OK`; input integrity, process and scope edges, response and stale report cases |

## Material implementation checks

The first filter draft implicitly relied on the caller to isolate exports. The query now filters an explicit export ID before joining or scoping. Both policy decisions remained byte-identical. Regression checks use a second host, a second export, exact boundaries and two distinct candidate records sharing a GUID.

For C003, event time alone would include the connection in the initial case. The cutoff rule keeps the initial route pending at 16:21 UTC and creates a separate escalation at 16:24 UTC. [Amendment](../reports/cases/C003/amendment.md)

Reviewer mutation retests changed scope counts, owner, the C002 exercise state in each report and the C003 amendment route. Each mutation returns exit 1. Fresh unmodified replay still passes.

## Staged tree and history review

Reviewed only the new standalone project. Staged contents contain source, tests, documentation, synthetic fixtures and their derived outputs. The release screen checks path boundaries, ignored files, binary/credential file suffixes, private-key blocks, common token prefixes, local user paths and email addresses in committed content. Screening is limited to these patterns and the reviewed project bytes.

## Public access check

Unauthenticated requests returned HTTP 200 for the repository, [escalation case](../reports/cases/C002/summary.md), [replay instructions](../docs/runbook.md) and [walkthrough](../demo/walkthrough.md). Independent human replay and the timed-reader check remain pending.
