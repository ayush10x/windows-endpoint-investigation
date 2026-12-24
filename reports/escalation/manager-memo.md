# Decide on a one-host finance containment rehearsal

`C002 · escalate`

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Incident lead · check-in `2026-01-14T16:31:00.000000Z`

**Scope:** 2 match · 0 nonmatch · 1 unknown

**Exercise verification:** `verification-pending`

**Initial decision at 16:21 UTC.** Urgent request for the incident lead to decide by 16:31 UTC whether to authorize simulated isolation of LAB-FIN-01. The [alert summary](../cases/C002/summary.md) and [case appendix](../cases/C002/appendix.md) document the evidence available as of 16:21 UTC on 14 January 2026.

The updater created a child on LAB-FIN-01, and that child recorded a connection to the destination listed by the fictional Network service owner. The approved deployment references LAB-FIN-02. The separate scope query found the path on two hosts and could not establish coverage for LAB-FIN-03. [Initial scope](../../evidence/C002/scope.json)

The lab asset represents the end-of-day finance close workstation. Current workflow disruption, exposure and compromise are unknown. The fictional risk is interruption of the close or continuing unexpected endpoint activity. A read-only request alone leaves the corroborated activity unresolved during the decision window. Recommend one-host isolation in the exercise with a standby close workflow. A wider intervention exceeds the evidence, and the second match needs separate validation.

| Role | Scenario responsibility |
|---|---|
| Incident lead | Authorizes the exact target, action and operator with an expiry. Accepts any residual risk after verification or keeps case open. |
| Endpoint operator | Records fictional receipt linked to the authorization, target, action and execution time. |
| Finance service owner | Verifies finance close on the standby workstation and owns service continuity. |
| Verification analyst | Re-runs the bounded path query after the receipt. Compares receipt, fallback and scope against their owner or source. Reports at 16:32 UTC. |

**Post-receipt review at 16:31 UTC.** The fictional receipt matches the approved host and the standby health check passed. The 16:24–16:30 UTC scope repeat has two covered nonmatches and one unknown (LAB-FIN-03). Keep open. Verification analyst obtains coverage and repeats the scope check. Incident lead evaluates the unresolved destination evidence by the same check-in. Close the exercise only after exact receipt and health verification, complete scope and accepted gap review. Reopen for a mismatched receipt, failed finance fallback, new hit, lost coverage or new corroboration. [Fictional approval, receipt and health records](exercise.json) · [executed verification](../../evidence/C002/response.json)
