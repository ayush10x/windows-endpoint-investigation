# Walk through the endpoint investigation

Follow the C002 evidence from an updater alert to a recommendation to isolate one workstation in the simulation.

## Start with the alert

Open the [C002 summary](../reports/cases/C002/summary.md). An updater launched an unexpected child process on a fictional workstation used for the end-of-day finance close. The analyst has three possible decisions: close as approved activity, request more evidence, or escalate.

## Trace the process link

Find record 102 in the [raw fixture](../fixtures/C002.json), then open the [process-link output](../evidence/C002/process-link.json). The child’s parent GUID matches the earlier record 101 on the same host and within the same export.

## Use scope and evidence to explain the decision

Open the [scope output](../evidence/C002/scope.json) and the [network output](../evidence/C002/network.json). Two hosts show the same executable path and one lacks confirmed coverage. The change approval covers LAB-FIN-02. The child process on LAB-FIN-01 connected to the destination flagged in the fictional network reference. That match supports asking the incident lead to approve simulated containment for LAB-FIN-01 alone.

## End with the handoff

Use the [manager memo](../reports/escalation/manager-memo.md) and [response output](../evidence/C002/response.json). The simulated receipt, standby readiness, and post-action finance check pass. The Verification analyst still needs to check the endpoint with unknown coverage. The Incident lead owns the destination-evidence review. Those two checks are required before closure.
