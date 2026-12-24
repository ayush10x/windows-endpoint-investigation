# C003 · evidence and audit appendix

`C003 · pending-evidence`

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Endpoint evidence owner · check-in `2026-01-14T16:31:00.000000Z`

## Timeline and chain

All rows shown here are synthetic. Provider `Microsoft-Windows-Sysmon`; channel `Microsoft-Windows-Sysmon/Operational`. Locate each JSON pointer in the [raw fixture](../../../fixtures/C003.json). Use the [normalized evidence](../../../evidence/C003/normalized.json) for original UTC strings, modeled arrival times, raw locators and canonical row digests.

| UTC | Evidence ID | Host / EID | Raw pointer | Observed field | Use in analysis |
|---|---|---|---|---|---|
| 2026-01-14T16:04:00Z | `LAB-X003:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` | LAB-FIN-01 / 1 | `/events/3` | `C:\Program Files\ExampleFinance\Updater.exe` | Creation record available for GUID correlation |
| 2026-01-14T16:05:00Z | `LAB-X003:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102` | LAB-FIN-01 / 1 | `/events/2` | `C:\ProgramData\ExampleFinance\CheckWorker.exe` | Creation record available for GUID correlation |

`101` parent `ProcessGuid=00000000-0000-0000-0000-000000000065` → `102` child `ParentProcessGuid=00000000-0000-0000-0000-000000000065`; child's own `ProcessGuid=00000000-0000-0000-0000-000000000066`. Both source IDs and the exact earlier UTC join window appear in the [executed query result](../../../evidence/C003/process-link.json). Process lifetime and intent are unknown.

## Competing explanations and corroboration

CHG-003 names LAB-FIN-02 and LAB\deploy-svc for the same approval window. LOOKUP-003 is available at 16:18 UTC. The connection and DNS event times precede 16:21, but their modeled arrival is 16:24 UTC. At the original cutoff the relevant channel coverage is unconfirmed, and evidence arriving later can support an amended route. EID 3 and EID 22 are both unknown at 16:21 UTC. See the separately saved amendment for the 16:24 UTC cutoff. [Network result](../../../evidence/C003/network.json).

## Scope and handoff

**Scope:** 2 match · 0 nonmatch · 1 unknown

[Scope predicate source](../../../queries/scope.py) and [executed scope](../../../evidence/C003/scope.json). Predicate: normalized absolute child image path. Case window: [16:00, 16:20) UTC on 14 January. The hit establishes path occurrence within this export. Package identity or authorization on another endpoint needs separate evidence.

Endpoint evidence owner requests read-only sensor coverage and same-process network evidence for LAB-FIN-01, plus any corrected deployment record, by 16:31 UTC. Update the case as a separate revision when additional evidence arrives. [Return to one-page summary](summary.md).

## Audit trail

- Fixture SHA-256 `f410cf5de08dad35279c415c34a0910d3cc7e9dd90b7f8bf9e4db81098cf70e0` is pinned in the [manifest](../../../fixtures/manifest.csv). Fictional originals need no redaction. No real Windows credentials, command lines or IOC lookups were used.
- [Exact parent predicate](../../../queries/process_link.py), [baseline](../../../evidence/baseline.json), [context decision](../../../evidence/context.json), [per-case score](../../../evaluation/ledger.csv) and [command log](../../../evidence/README.md).
- Revision 1 at the scenario cutoff. [Original and amended decision record](amendment.md). [Review findings](../../../review/reviewer-findings.md).
