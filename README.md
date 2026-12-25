# Windows endpoint investigation and escalation

An updater launches an unexpected child process on a fictional finance workstation. This SOC L1 work sample shows how to decide whether to close as an approved update, request evidence, or escalate a scoped response for approval.

**Main case:** Two endpoints show the same executable path and one has unknown coverage. The evidence supports recommending simulated containment for LAB-FIN-01 only. The exercise remains open while coverage and destination evidence are unresolved.

**Local result:** The context policy matched all nine authored synthetic scenarios, including three non-blind reserve cases.

**Limit:** Real Sysmon export, blind evaluation and independent human replay are pending.

[Escalation case](reports/cases/C002/summary.md) · [Offline replay](docs/runbook.md) · [Self-paced C002 walkthrough](demo/walkthrough.md)

## Evidence and results

| Case | Context route | Decision evidence |
|---|---|---|
| [C001](reports/cases/C001/summary.md) | Closed · approved | Exact host, account and timing plus independent package verification in the scenario |
| [C002](reports/cases/C002/summary.md) | Escalate · open | Wrong-host ticket and a linked connection matching the fictional destination reference |
| [C003](reports/cases/C003/summary.md) | Pending · open | A corroborating record arrived after the original decision cutoff |

The baseline sent 6 of 7 cases with determinate trigger results to review and returned 2 unknowns across all 9 cases. The context routes were 2 approved, 2 escalated and 5 pending. Use the [per-case ledger](evaluation/ledger.csv) and [score breakdown](evaluation/results.json) for the development and reserve denominators. These outcomes measure coverage of authored scenarios.

## Replay and validate

Python **3.13**, standard library only. From the repository root, use new output directories:

```sh
python3.13 -m src replay --out out/replay
python3.13 -m src validate --reference evidence --out out/validate
python3.13 -m unittest discover -s tests -v
```

The replay writes both policy decisions and per-case normalized, process-link, scope and network JSON. Validation compares pinned inputs, exact report evidence, scoring and response checks. See [executed outputs and evidence IDs](evidence/README.md).

[Architecture](docs/architecture.md) · [Source and data terms](docs/sources.md) · [Manager memo](reports/escalation/manager-memo.md) · [Release gates](review/gate-ledger.md) · [Interview guide](docs/interview-guide.md)

The fixtures are locally authored fictional records. Code license selection is pending.
