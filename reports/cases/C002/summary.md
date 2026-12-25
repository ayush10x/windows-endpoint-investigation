# Unexpected updater activity on the finance close workstation

`C002 · escalate`

**Finding:** The updater launched a process on LAB-FIN-01 that connected to the destination flagged in the fictional network reference. CHG-002 covers LAB-FIN-02 only. Escalate LAB-FIN-01 to the Incident lead for a simulated containment decision.

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Incident lead · check-in `2026-01-14T16:31:00.000000Z`

**Alert and review:** A-C002 · revision 1 · 14 January 2026. See the separate post-receipt exercise for later scenario evidence. The alert selector is the designated Sysmon EID 1 record for LAB-FIN-01. The trigger is `process-link/v1`; detection arrival and historical analyst review time are unavailable. Account `LAB\deploy-svc`.

**Exercise verification:** `verification-pending`

**Process evidence:** Parent at 16:04 UTC `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:101` → child at 16:05 UTC `LAB-X002:LAB-FIN-01:Microsoft-Windows-Sysmon:Microsoft-Windows-Sysmon/Operational:102`. The bounded same-host, same-export join found one earlier matching parent GUID. [Executed link](../../../evidence/C002/process-link.json) · [raw fixture](../../../fixtures/C002.json).

**Scope:** 2 match · 0 nonmatch · 1 unknown

The scope is limited to the 16:00–16:20 UTC observed window. LAB-FIN-01 and LAB-FIN-02 matched; LAB-FIN-03 coverage is unknown. [Executed scope table](../../../evidence/C002/scope.json).

**Cross-host comparison:** LAB-FIN-01 record 102 and LAB-FIN-02 record 202 share the same child path and observed SHA-256. CHG-002 covers LAB-FIN-02 only. EID 3 record 105 supplies the corroborating connection on LAB-FIN-01 and supports escalating that host. [Raw events and change records](../../../fixtures/C002.json) · [Executed network query](../../../evidence/C002/network.json)

**Assessment:** High workflow severity, urgent routing and moderate confidence in escalation based on corroborated activity and the impact of a possible finance-close disruption. An approved rollout is plausible because LAB-FIN-02 has the same process path and is listed on the ticket. The change desk search covers the alert host and finds no applicable approval. The same-process connection to the independently listed destination raises the case above a scope mismatch alone. The fictional asset supports the end-of-day finance close. Actual service disruption and data exposure are unknown in replay.

**Next action:** Incident lead decides by 16:31 UTC on the one-host fictional containment recommendation for LAB-FIN-01. Finance service owner owns the standby close workflow. Verification analyst must resolve the unknown host and report back by 16:32 UTC. See the [manager memo](../../escalation/manager-memo.md).

[Evidence and audit appendix](appendix.md) · [Source coverage and permission](../../../docs/sources.md) · Synthetic events and simulated context.
