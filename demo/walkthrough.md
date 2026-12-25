# Walk through the endpoint investigation

Use the C002 case to show how a suspicious process chain becomes a scoped recommendation for a simulated response.

## Start with the alert

Open the [C002 summary](../reports/cases/C002/summary.md). A fictional finance workstation needs to finish its close, and an updater launched an unexpected child process. Explain the three possible decisions: close as approved activity, request more evidence, or escalate.

## Trace the process link

Find record 102 in the [raw fixture](../fixtures/C002.json), then open the [process-link output](../evidence/C002/process-link.json). Show how the child’s parent GUID matches the earlier record 101 on the same host and within the same export.

## Use scope and evidence to explain the decision

Open the [scope output](../evidence/C002/scope.json) and the [network output](../evidence/C002/network.json). Two hosts match the image path and one lacks confirmed coverage. The change approval covers LAB-FIN-02. The linked connection on LAB-FIN-01 supports asking the incident lead to approve simulated containment for that host alone.

## End with the handoff

Use the [manager memo](../reports/escalation/manager-memo.md) and [response output](../evidence/C002/response.json). The simulated receipt and standby check pass. The Verification analyst still needs to check the endpoint with unknown coverage. The Incident lead owns the destination-evidence review. Explain why those open items keep the case open.
