# Technical verification

Offline replay and validation commands are in the [runbook](../docs/runbook.md). Isolated release testing uses the same files intended for publication. Generated temporary output is excluded from Git.

| Check | Actual output |
|---|---|
| Process join / scope | `process-link: wrote 1 files` and `scope: wrote 1 files`; C002 records 101/102, two matches and one unknown |
| Full replay | `replay: wrote 38 files`; both policy JSON files equal the published evidence snapshots byte for byte |
| Scoring | `scored 9 frozen case predictions`; generated CSV and result JSON equal the published files |
| Exercise replay | `response: wrote 1 files`; C002 evidence exercise status verification-pending |
| Validation | `validate: wrote 39 files`; 9 cases, 8 required reports, 14 standard snapshots plus separate response and amendment comparisons |
| Unittest | `Ran 32 tests` · `OK`; added coverage for ambiguous child creation, change-search scope, finance preflight, evidence-backed closure, checksum inventories and amended report claims |

## Material implementation checks

The first filter draft implicitly relied on the caller to isolate exports. The query now filters an explicit export ID before joining or scoping. Both policy decisions remained byte-identical. Regression checks use a second host, a second export, exact boundaries and two distinct candidate records sharing a GUID.

For C003, event time alone would include the connection in the initial case. The cutoff rule keeps the initial route pending at 16:21 UTC and creates a separate escalation at 16:24 UTC. [Amendment](../reports/cases/C003/amendment.md)

Reviewer mutation retests changed scope counts, owner, the C002 exercise state in each report and the C003 amendment route. Each mutation returns exit 1. Fresh unmodified replay still passes.

## Staged tree and history review

Reviewed the staged source, tests, documentation, synthetic fixtures and derived outputs. The release screen checks path boundaries, ignored files, binary/credential file suffixes, private-key blocks, common token prefixes, local user paths and email addresses in committed content. Screening is limited to these patterns and the reviewed project bytes.

## Public access check

Unauthenticated requests returned HTTP 200 for the repository, [escalation case](../reports/cases/C002/summary.md), [replay instructions](../docs/runbook.md) and [walkthrough](../demo/walkthrough.md). Independent human replay and the timed-reader check remain pending.

## Hardening regressions

- A second distinct process creation with the same local GUID causes the network attribution to be marked ambiguous. Identical event deliveries and off-host GUID matches leave the unique attribution intact.
- A complete change search for the wrong host, account or interval keeps the decision pending, even when connection evidence is available.
- Missing, failed or late standby readiness prevents a valid simulated receipt. A failed post-action health check assigns recovery owners. Complete scope plus a generic gap note still leaves the case open.
- An empty checksum inventory, duplicate or unexpected pin, or altered artifact fails validation. The archived case IDs, family, split and fixture digests must agree with the release manifest. The amendment's route, both UTC fields and owner and the memo's outstanding tasks are checked against replay.

## Search receipt and handoff retest

- Complete v3 search receipts must resolve to the approved fictional register and match the search window and returned ticket IDs. An early or stale result leaves the case pending.
- The response distinguishes explained destination evidence from accepted residual risk. It carries the review and support record IDs for a completed disposition. The published exercise remains open.
- Release validation verifies the separate deployment task and overdue routing. Simulated lead-owned timeouts go to the Duty incident manager.
- Generated contextual deadlines use the same UTC year bounds as parsed input.

## Decision audit and memo verification

- At the cutoff when a new in-scope ticket arrives, a stale-search decision retains the rejected receipt and the new ticket IDs, clears the verified receipt field, and gives the Change desk a search refresh. The preceding cutoff preserves the earlier route and excludes the future ticket.
- Exercise records use distinct IDs. A gap review or supporting record cannot reuse a source ID or another exercise record's ID. The collision regression keeps C002 open even with complete re-scope and otherwise valid proof.
- The executive memo has one checked decision request and one checked table for separate matched-endpoint tasks. The response supplies the recommendation target, action, and owner. Mutating the request, appending contradictory decision prose in that section, or altering follow-up ownership fails release validation.

The C002 summary and executive memo are also pinned as complete released files. Canonical checks run before digest checks so scope and ownership changes report the affected field. A prose-only change outside the checked sections fails until the report is intentionally reviewed and re-pinned.
