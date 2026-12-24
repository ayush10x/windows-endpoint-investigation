# Interview guide

## Explain the investigation

- **EID 1** records process creation. **EID 3** records a process-associated connection when the sensor emits it. **EID 22** records a DNS query, including unsuccessful queries. Configuration affects what a sensor emits. [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- **Identity and order.** EventRecordID needs export, host and provider/channel context. The child’s parent GUID must match one earlier parent row in the bounded query. PIDs can be reused over time, so a PID-only source such as 4688 would need separate host and process-lifetime constraints. Use offset-aware dates and treat uncertain clock order as a gap. [Microsoft Security 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- **Read the exact query.** Select the EID 1 child by host and record ID. Constrain event time to the case window and availability to its decision cutoff. Filter parent candidates by the same export, host and stream; match `ProcessGuid` to the child’s `ParentProcessGuid` and insist on one candidate in the earlier five-minute window. [Query](../queries/process_link.py)
- **Alert versus incident.** An alert is a review trigger. Escalation requests a decision from the incident lead. Recorded activity and high urgency can coexist with limited confidence or unknown impact.
- **Scope and indicator.** Normalize the full image path for comparison and retain the raw value. A fully covered zero is bounded by the query and available sensors. A host with incomplete coverage is unknown. An image path match does not establish provenance. [Scope](../evidence/C002/scope.json)
- **Deployment and coverage.** Compare independent change and package evidence to observed host/account/time/image. Missing material corroboration leaves a time-boxed evidence request. Separate event time from availability. [Comparator](../reports/cases/C001/appendix.md) · [amendment](../reports/cases/C003/amendment.md)
- **Decision fields.** Severity reflects potential consequence, priority/urgency governs ownership deadlines, confidence reflects evidence quality, and lifecycle stays open when required checks remain unresolved. A recommendation still requires authority. Finance continuity belongs to the service owner. [Manager memo](../reports/escalation/manager-memo.md)
- **Evaluation and provenance.** Related scenarios stay in one family. The same inputs feed both policies, with scoring only after prediction freeze. Synthetic local reserve counts describe the pack. A real export needs permission, exact provenance, redaction review and separate source/derivative hashes. [Evaluation](../evaluation/README.md) · [sources](sources.md)

## Self-study exercises

1. Locate C002 child and parent in the raw file. Rebuild the link and explain why the same GUID on another host is insufficient.
2. Rerun scope. Explain the requested population, the two matches and the scope unknown.
3. Compare CHG-001 and CHG-002 against their selected alert hosts. Interpret the package check.
4. Explain why C003’s initial and amended routes differ and why revision 1 remains in the scored replay.
5. Draft a four-line handoff identifying the decision owner, exact simulated action, finance fallback and open verification condition.

[Answer key for later use](interview-answers.md)

**30-second draft.** This SOC L1 work sample follows a synthetic updater alert from a process creation record to a scoped escalation decision. The process query verifies a parent relationship in a bounded time window. The replay compared two policies across nine local synthetic cases. Its main escalation stays open because one endpoint’s post-action scope is unknown.

**90-second draft.** The investigation starts with a fictional Sysmon process-creation record. It identifies the image and account but leaves intent and deployment approval open. A bounded query matches its parent GUID against an earlier creation record on the same host and export. A separate scope query checks the same image path across endpoints. The main replay finds the path on two endpoints. Deployment approval applies to the other endpoint, and a connection linked to the finance workstation’s child matches an independent fictional destination reference. That supports escalation to the incident lead for a one-host response decision. The exercise receipt and finance fallback pass, with re-scope still open due to an unknown endpoint. The replay covers nine synthetic cases, including three reserved non-blind scenarios.
