# Updater activity pending connection evidence

`C003 · pending-evidence`

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Endpoint evidence owner · check-in `2026-01-14T16:31:00.000000Z`

**Alert and review:** A-C003 · revision 1 · as of 14 January 2026, 16:21 UTC (scenario cutoff) · open; not recommended. The alert selector is the designated Sysmon EID 1 record for LAB-FIN-01. The trigger is `process-link/v1`; detection arrival and historical analyst review time are unavailable. Account `LAB\deploy-svc`.

**Finding:** The updater created the alert child on LAB-FIN-01. The ticket covers LAB-FIN-02 and the as-of replay lacks available connection and DNS evidence for the selected host.

**Process evidence:** Parent at 16:04 UTC `LAB-X003:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` → child at 16:05 UTC `LAB-X003:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102`. The bounded same-host, same-export join found one earlier matching parent GUID. [Executed link](../../../evidence/C003/process-link.json) · [raw fixture](../../../fixtures/C003.json).

**Scope:** 2 match · 0 nonmatch · 1 unknown

The scope is limited to the 16:00–16:20 UTC observed window. LAB-FIN-01 and LAB-FIN-02 matched; LAB-FIN-03 coverage is unknown. [Executed scope table](../../../evidence/C003/scope.json).

**Assessment:** Moderate possible workflow impact, time-boxed priority and limited confidence in a final disposition. A deployment scope error or unexpected activity remain plausible. The change desk result does not establish which explanation applies. This matched counterpart keeps the initial case pending because the connection record arrives after the decision cutoff. The fictional asset supports the end-of-day finance close. Actual service disruption and data exposure are unknown in replay.

**Next action:** Endpoint evidence owner requests read-only sensor coverage and same-process network evidence for LAB-FIN-01, plus any corrected deployment record, by 16:31 UTC. Update the case as a separate revision when additional evidence arrives.

[Evidence and audit appendix](appendix.md) · [Source coverage and permission](../../../docs/sources.md) · Synthetic events and simulated context.
