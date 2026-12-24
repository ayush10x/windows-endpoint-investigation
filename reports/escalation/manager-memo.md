# Decide on a one-host finance containment rehearsal

`C002 · escalate`

**Scenario status:** `open` · cutoff `2026-01-14T16:21:00.000000Z` · Incident lead · check-in `2026-01-14T16:31:00.000000Z`

**Scope:** 2 match · 0 nonmatch · 1 unknown

**Exercise verification:** `verification-pending`

**Approval deadline:** `2026-01-14T16:31:00.000000Z`

**Verification deadline:** `2026-01-14T16:32:00.000000Z`

**Initial decision at 16:21 UTC.** Request incident lead approval for simulated isolation of LAB-FIN-01 only. CHG-002 covered LAB-FIN-02. EID 3 record 105 connects the selected LAB-FIN-01 child to the destination recorded in NET-002. The path query found two hosts with matching child images and one host with unknown coverage. [Alert summary](../cases/C002/summary.md) · [Case appendix](../cases/C002/appendix.md) · [Initial scope](../../evidence/C002/scope.json)

The asset represents end-of-day finance close. Workflow disruption, exposure and compromise are unknown. A read-only request alone leaves the unexpected activity unresolved during the decision window. Any simulated isolation requires the Finance service owner to demonstrate that LAB-FIN-STANDBY can complete and reconcile the finance close before execution. Hold the exercise if readiness is missing, late or failed. The Change desk separately validates the LAB-FIN-02 match by the verification deadline. The simulated authorization covers LAB-FIN-01.

| Role | Scenario responsibility |
|---|---|
| Incident lead | Approve the exact simulated target, action and operator by the approval deadline. Set an expiry and own residual risk or recovery decisions. |
| Duty incident manager | Take over overdue lead-owned checks and assign a revised checkpoint while the case stays open. |
| Endpoint operator | Verify preflight and document the simulated receipt against the authorization, target, action and execution time. |
| Finance service owner | Prove standby readiness before the action and verify finance close afterward. If the post-action check fails, invoke the fictional finance continuity plan and request a rollback decision from the incident lead. |
| Verification analyst | Repeat the bounded path query after the receipt, obtain missing coverage and report by the verification deadline. |

**Post-receipt review at 16:31 UTC.** The standby readiness, receipt and post-action health evidence passed. The repeat query has two covered nonmatches and one unknown, LAB-FIN-03, in the 16:24–16:30 UTC window. Keep the case open. Closing the exercise requires complete scope plus a dated incident-lead disposition tied to the original connection, the destination reference and new supporting evidence or explicit risk acceptance. A completed response carries the disposition and its record IDs. Reopen for an invalid receipt, failed standby checks, a new hit, lost coverage or new corroboration. [Exercise record](exercise.json) · [Executed verification](../../evidence/C002/response.json)

## Outstanding verification

| Check | Owner | Due (UTC) | Action | Escalate overdue to |
|---|---|---|---|---|
| observed_rescope | Verification analyst | 2026-01-14T16:32:00.000000Z | Get missing process coverage and repeat bounded scope | Incident lead |
| gap_review | Incident lead | 2026-01-14T16:32:00.000000Z | Record an evidence-linked destination disposition | Duty incident manager |

## Other matched endpoints

| Host | Owner | Due (UTC) | Action | Escalate overdue to |
|---|---|---|---|---|
| LAB-FIN-02 | Change desk | 2026-01-14T16:32:00.000000Z | Validate deployment approval and evidence for this separate path match | Incident lead |
