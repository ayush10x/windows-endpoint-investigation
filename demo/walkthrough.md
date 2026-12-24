# Walkthrough script

Recording pending. The script is about 130 words. Estimated 70–85 seconds including brief pauses to point at evidence links.

**0–15 seconds · start with the question.** A mock finance workstation needs to finish the end-of-day close. Its updater launched an unexpected child. The L1 question is whether to close as approved activity, ask for evidence, or escalate one host for approval.

**15–35 seconds · show [record 102](../fixtures/C002.json) and [link output](../evidence/C002/process-link.json).** This fictional Sysmon-shaped process record provides the child’s parent GUID. The exact query finds one earlier record with that GUID on the same host and export, record 101.

**35–60 seconds · show [scope](../evidence/C002/scope.json) and the [case](../reports/cases/C002/summary.md).** Two hosts match the path. The approval applies to LAB-FIN-02. LAB-FIN-01 also has a linked connection to the destination listed by a separate fictional reference. That corroboration supports urgent escalation.

**60–85 seconds · show [verification](../evidence/C002/response.json).** The exercise receipt matches LAB-FIN-01, and the finance standby check passes. The scope repeat still has one unknown endpoint. The verifier owes a new scope check and the incident lead must review the gap, so the simulated case stays open.
