# Offline replay

Run from the root of a clean copy with Python 3.13. Use a new output directory per command. Inputs stay read-only. Exit 0 means the command completed, 1 means input or validation failed, and argparse uses 2 for invalid arguments.

```sh
python3.13 -m src ingest --case C002 --input fixtures/C002.json --out out/ingested
python3.13 -m src process-link --case C002 --out out/link
python3.13 -m src scope --case C002 --out out/scope
python3.13 -m src replay --policy both --manifest fixtures/manifest.csv --out out/replay
python3.13 -m src response --case C002 --exercise reports/escalation/exercise.json --out out/response
python3.13 -m src validate --manifest fixtures/manifest.csv --reference evidence --out out/validated
python3.13 -m unittest discover -s tests -v
```

| Output | Expected result |
|---|---|
| `out/link/C002/process-link.json` | C002 LAB-FIN-01, EID 1 parent record 101, child 102, one matching GUID before child |
| `out/scope/C002/scope.json` | 3 requested, 2 observed and covered, 2 match, 0 nonmatch, 1 unknown |
| `out/replay/baseline.json`, `context.json` | Shared manifest, 9 decisions each. C002 review → escalate; C001 closed-approved, C003 pending-evidence |
| `out/replay/C002/network.json` | EID 3 record 105 and EID 22 record 106, separate evidence types |
| `out/response/C002/response.json` | Authorization, standby preflight, receipt and finance health pass. Unknown re-scope and unresolved destination disposition leave the exercise open. The output identifies the Duty incident manager for overdue lead-owned reviews and the Change desk for the separate LAB-FIN-02 task |
| `out/validated/validation.json` | Verified input trace, complete pin inventories, amendment and handoff reconciliation |

Use [the fixture map](../fixtures/manifest.csv) to match case and source IDs. Presence in an input file is distinct from availability at the cutoff. The normalized table includes late rows for provenance, while the executed query and decision show which rows were available.

To reproduce the late review separately, run:

```sh
python3.13 -m src replay --case C003 --as-of 2026-01-14T16:24:00Z --out out/amended
python3.13 -m evaluation.score --freeze evaluation/prediction-freeze.sha256 --predictions out/replay --expected evaluation/expectations.local.json --out out/scored
```

Compare the amendment with [the original and later cutoff](../reports/cases/C003/amendment.md). The scorer loads expectations after checking prediction hashes. The replay has no expectation-file argument. For permission review and genuine Windows input, see [sources](sources.md).
