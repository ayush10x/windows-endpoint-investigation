# C002 · evidence and audit appendix

`C002 · escalate`

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Incident lead · check-in `2026-01-14T16:31:00.000000Z`

## Timeline and chain

All rows shown here are synthetic. Provider `Microsoft-Windows-Sysmon`; channel `Microsoft-Windows-Sysmon/Operational`. Locate each JSON pointer in the [raw fixture](../../../fixtures/C002.json). Use the [normalized evidence](../../../evidence/C002/normalized.json) for original UTC strings, modeled arrival times, raw locators and canonical row digests.

| UTC | Evidence ID | Host / EID | Raw pointer | Observed field | Use in analysis |
|---|---|---|---|---|---|
| 2026-01-14T16:04:00Z | `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` | LAB-FIN-01 / 1 | `/events/5` | `C:\Program Files\ExampleFinance\Updater.exe` | Creation record available for GUID correlation |
| 2026-01-14T16:05:00Z | `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102` | LAB-FIN-01 / 1 | `/events/4` | `C:\ProgramData\ExampleFinance\CheckWorker.exe` | Creation record available for GUID correlation |
| 2026-01-14T16:06:00Z | `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:106` | LAB-FIN-01 / 22 | `/events/2` | `package-check.invalid` | DNS query attributed by child GUID |
| 2026-01-14T16:07:00Z | `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:105` | LAB-FIN-01 / 3 | `/events/3` | `192.0.2.44:443` | Connection attributed by child GUID |

`101` parent `ProcessGuid=00000000-0000-0000-0000-000000000065` → `102` child `ParentProcessGuid=00000000-0000-0000-0000-000000000065`; child's own `ProcessGuid=00000000-0000-0000-0000-000000000066`. Both source IDs and the exact earlier UTC join window appear in the [executed query result](../../../evidence/C002/process-link.json). Process lifetime and intent are unknown.

## Competing explanations and corroboration

CHG-002 covers LAB-FIN-02 and LAB\deploy-svc from 15:50 through immediately before 16:15 UTC. The target’s child ran at 16:05 UTC on LAB-FIN-01. LOOKUP-002 links to the fictional change register receipt CHANGE-SEARCH-C002. The authorized Change desk search ran at 16:17 UTC and became available at 16:18 UTC. It covers LAB-FIN-01, LAB\deploy-svc, and [16:00, 16:20) UTC. The pinned receipt returned zero tickets for that scope. CHG-002 remains visible as separate evidence for LAB-FIN-02. The separately modeled NET-002 reference lists 192.0.2.44:443; EID 3 links that observed destination to the child. A matching scope path on another endpoint does not extend change or response approval. EID 22 records a query for `package-check.invalid` at 16:06. EID 3 records a connection to `192.0.2.44:443` at 16:07. Both join on the child GUID. These records establish two distinct observed actions in the fixture, with exposure and compromise unknown. [Network result](../../../evidence/C002/network.json).

## Scope and handoff

**Scope:** 2 match · 0 nonmatch · 1 unknown

[Scope predicate source](../../../queries/scope.py) and [executed scope](../../../evidence/C002/scope.json). Predicate: normalized absolute child image path. Case window: [16:00, 16:20) UTC on 14 January. The hit establishes path occurrence within this export. Package identity or authorization on another endpoint needs separate evidence.

Incident lead decides by 16:31 UTC on the one-host fictional containment recommendation for LAB-FIN-01. Finance service owner owns the standby close workflow. Verification analyst must resolve the unknown host and report back by 16:32 UTC. See the [manager memo](../../escalation/manager-memo.md). [Return to one-page summary](summary.md).

## Audit trail

- Fixture SHA-256 `aa048601e45cbe46b343ca9d18e784164f43ebb20b63c18c980a9e6c56c1b2e3` is pinned in the [manifest](../../../fixtures/manifest.csv). Fictional originals need no redaction. No real Windows credentials, command lines or IOC lookups were used.
- [Exact parent predicate](../../../queries/process_link.py), [baseline](../../../evidence/baseline.json), [context decision](../../../evidence/context.json), [per-case score](../../../evaluation/ledger.csv) and [command log](../../../evidence/README.md).
- Revision 1 at the scenario cutoff. [Review findings](../../../review/reviewer-findings.md).
