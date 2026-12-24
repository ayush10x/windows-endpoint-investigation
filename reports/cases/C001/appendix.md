# C001 · evidence and audit appendix

`C001 · closed-approved`

**Scenario status:** `closed` · cutoff `2026-01-14T16:21:00.000000Z` · Change desk · check-in `2026-01-14T16:31:00.000000Z`

## Timeline and chain

All rows shown here are synthetic. Provider `Microsoft-Windows-Sysmon`; channel `Microsoft-Windows-Sysmon/Operational`. Locate each JSON pointer in the [raw fixture](../../../fixtures/C001.json). Use the [normalized evidence](../../../evidence/C001/normalized.json) for original UTC strings, modeled arrival times, raw locators and canonical row digests.

| UTC | Evidence ID | Host / EID | Raw pointer | Observed field | Use in analysis |
|---|---|---|---|---|---|
| 2026-01-14T16:04:00Z | `LAB-X001:LAB-FIN-02:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` | LAB-FIN-02 / 1 | `/events/1` | `C:\Program Files\ExampleFinance\Updater.exe` | Creation record available for GUID correlation |
| 2026-01-14T16:05:00Z | `LAB-X001:LAB-FIN-02:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102` | LAB-FIN-02 / 1 | `/events/0` | `C:\ProgramData\ExampleFinance\CheckWorker.exe` | Creation record available for GUID correlation |

`101` parent `ProcessGuid=00000000-0000-0000-0000-000000000065` → `102` child `ParentProcessGuid=00000000-0000-0000-0000-000000000065`; child's own `ProcessGuid=00000000-0000-0000-0000-000000000066`. Both source IDs and the exact earlier UTC join window appear in the [executed query result](../../../evidence/C001/process-link.json). Process lifetime and intent are unknown.

## Competing explanations and corroboration

CHG-001 covers LAB-FIN-02, LAB\deploy-svc and [15:50, 16:15) UTC on 14 January. PKG-001 is a separate fictional release-side record, available at 16:03 UTC. Its package SHA-256 matches both the ticket’s expected digest and the selected child’s `Hashes` field. The simulated package verification supports approval on this host only. Both EID 3 and EID 22 return covered zero during the child window. The closure depends on matched approval and package verification. [Network result](../../../evidence/C001/network.json).

## Scope and handoff

**Scope:** 2 match · 0 nonmatch · 1 unknown

[Scope predicate source](../../../queries/scope.py) and [executed scope](../../../evidence/C001/scope.json). Predicate: normalized absolute child image path. Case window: [16:00, 16:20) UTC on 14 January. The hit establishes path occurrence within this export. Package identity or authorization on another endpoint needs separate evidence.

Change desk retains the approval and package verification with the case. The scenario check-in is 16:31 UTC. Reopen if the release record is challenged or new evidence shows an out-of-scope host, time or package. [Return to one-page summary](summary.md).

## Audit trail

- Fixture SHA-256 `f694182e79f083076a969083a13dbea7e6002a4272f4c69d4f533fc399a474c9` is pinned in the [manifest](../../../fixtures/manifest.csv). Fictional originals need no redaction. No real Windows credentials, command lines or IOC lookups were used.
- [Exact parent predicate](../../../queries/process_link.py), [baseline](../../../evidence/baseline.json), [context decision](../../../evidence/context.json), [per-case score](../../../evaluation/ledger.csv) and [command log](../../../evidence/README.md).
- Revision 1 at the scenario cutoff. [Review findings](../../../review/reviewer-findings.md).
