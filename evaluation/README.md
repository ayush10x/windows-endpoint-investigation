# Local scenario evaluation

The [freeze](scenario-freeze.sha256) pins the registered contract, source manifest and authored expected routes. The manifest pins each source’s exact bytes. Each family stays within one split. Six cases are development and three are separately reserved local cases with one approved, one actionable and one indeterminate expectation. The same suspect/approved host pair and missing-source counterpart are grouped in development family F01. The reserve is non-blind.

The [policy pin](policy-pin.sha256) covers the replay/scorer and manifest. The [prediction freeze](prediction-freeze.sha256) covers the two exact policy outputs before scoring. The scorer loaded the [expectations](expectations.local.json) separately. The [ledger](ledger.csv) retains all routes, reasons and evidence IDs. [Results](results.json) distinguish process-review workload and contextual routes.

| Split | Baseline review / determinate | Baseline unknown | Context exact match | Context routes (approved / escalate / pending) |
|---|---:|---:|---:|---:|
| Development | 4 / 5 | 1 | 6 / 6 | 1 / 1 / 4 |
| Local reserve | 2 / 2 | 1 | 3 / 3 | 1 / 1 / 1 |

No mismatch occurred in the frozen authored pack. The [regression and review record](../review/technical-verification.md) documents the material late-evidence and scope checks. The [independent holder protocol](holder.md) remains available, with verification blocked pending an independent holder.
