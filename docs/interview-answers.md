# Self-study answer key

1. [C002 process output](../evidence/C002/process-link.json) links parent record 101 at 16:04 UTC to child 102 at 16:05 UTC on LAB-FIN-01, export LAB-X002. The matched GUID is the parent’s process GUID. A different host or export breaks the join.
2. [Scope](../evidence/C002/scope.json) requests three endpoints. Two are observed with full EID 1 coverage and match the path. LAB-FIN-03 is known inventory with unconfirmed coverage, so the query cannot claim a nonmatch for it.
3. [C001](../reports/cases/C001/appendix.md) has exact host, user, time and package alignment. [C002](../reports/cases/C002/appendix.md) uses a similarly scoped ticket, but it applies to the other host. The separately corroborated connection supports escalation.
4. In [C003](../reports/cases/C003/amendment.md) the connection arrived at 16:24 UTC, after the original 16:21 cutoff. Preserve the original decision, then issue a separate amendment using the available connection and destination reference.
5. Use the [manager memo](../reports/escalation/manager-memo.md). Incident lead decides on one fictional host; Endpoint operator supplies the linked receipt; Finance service owner checks the standby close; Verification analyst owes the scope update and reports the gap by 16:32 UTC.
