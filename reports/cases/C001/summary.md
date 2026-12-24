# Approved finance updater activity

`C001 · closed-approved`

**Scenario status:** `closed` · cutoff `2026-01-14T16:21:00.000000Z` · Change desk · check-in `2026-01-14T16:31:00.000000Z`

**Alert and review:** A-C001 · revision 1 · as of 14 January 2026, 16:21 UTC (scenario cutoff) · closed; not recommended. The alert selector is the designated Sysmon EID 1 record for LAB-FIN-02. The trigger is `process-link/v1`; detection arrival and historical analyst review time are unavailable. Account `LAB\deploy-svc`.

**Finding:** The updater created the alert child on LAB-FIN-02. The in-scenario change record and independent release record agree on the approved host, account, window and observed package hash.

**Process evidence:** Parent at 16:04 UTC `LAB-X001:LAB-FIN-02:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` → child at 16:05 UTC `LAB-X001:LAB-FIN-02:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102`. The bounded same-host, same-export join found one earlier matching parent GUID. [Executed link](../../../evidence/C001/process-link.json) · [raw fixture](../../../fixtures/C001.json).

**Scope:** 2 match · 0 nonmatch · 1 unknown

The scope is limited to the 16:00–16:20 UTC observed window. LAB-FIN-01 and LAB-FIN-02 matched; LAB-FIN-03 coverage is unknown. [Executed scope table](../../../evidence/C001/scope.json).

**Assessment:** Low severity and high confidence in the scenario approval decision because two references agree with event fields. An unexpected process can resemble an approved updater. The chain alone sent the baseline to review, while CHG-001 and PKG-001 independently supply the authorization and package checks required for closure. A repeat outside scope or a package mismatch would reopen the case. The fictional asset supports the end-of-day finance close. Actual service disruption and data exposure are unknown in replay.

**Next action:** Change desk retains the approval and package verification with the case. The scenario check-in is 16:31 UTC. Reopen if the release record is challenged or new evidence shows an out-of-scope host, time or package.

**Separate follow-up:** LAB-FIN-01 record 202 and the approved LAB-FIN-02 record 102 show the same child path and observed SHA-256. CHG-001 applies only to LAB-FIN-02. The **Change desk** must verify LAB-FIN-01 deployment scope by **16:31 UTC**. The **Endpoint evidence owner** must collect or confirm LAB-FIN-03 process coverage by **16:32 UTC**. Keep both follow-ups open. [Raw observations](../../../fixtures/C001.json) · [Scope evidence](../../../evidence/C001/scope.json)

[Evidence and audit appendix](appendix.md) · [Source coverage and permission](../../../docs/sources.md) · Synthetic events and simulated context.
