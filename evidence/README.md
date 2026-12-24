# Evidence index

Artifacts are synthetic outputs. Use the manifest fixture hashes and normalized JSON-pointer locators to trace every source row.

| Case | Raw | Exact output |
|---|---|---|
| C001 · approved comparator | [JSON](../fixtures/C001.json) | [normalized](C001/normalized.json), [process](C001/process-link.json), [scope](C001/scope.json), [network](C001/network.json) |
| C002 · escalation | [JSON](../fixtures/C002.json) | [normalized](C002/normalized.json), [process](C002/process-link.json), [scope](C002/scope.json), [network](C002/network.json), [simulated verification](C002/response.json) |
| C003 · missing evidence | [JSON](../fixtures/C003.json) | [normalized](C003/normalized.json), [process](C003/process-link.json), [scope](C003/scope.json), [network](C003/network.json), [amended decision](C003/amended-context.json) |

Exact predicates: [parent join](../queries/process_link.py), [host scope](../queries/scope.py), [network context](../queries/network.py). [Baseline output](baseline.json), [context output](context.json), [prediction freeze](../evaluation/prediction-freeze.sha256), [evaluation ledger](../evaluation/ledger.csv). The [runbook](../docs/runbook.md) supplies actual commands and the [technical retest](../review/technical-verification.md) records observed output.
