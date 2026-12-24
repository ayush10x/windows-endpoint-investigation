# Independent evaluation protocol

**Status:** No independent holder or case delivery has been recorded.

1. Before the independent run, a peer outside the implementation picks at least three opaque case IDs with separate scenario families and actionable, benign and indeterminate expected routes. Use [the JSON contract](../docs/methodology.md) and the [manifest header](../fixtures/manifest.csv) with split `independent`. Keep related source chains and variants in one family. Hold all inputs, labels and route rationale outside the repository. Send a timestamped manifest hash and a family-overlap attestation only.
2. Within the peer’s private workspace, generate a random salt with a local system utility. Store it with exact label bytes containing `case_id`, `expected_route` and `rationale`. Before tuning, combine salt bytes followed by exact label bytes and publish only their SHA-256. Preserve exact bytes. The labels and salt never go into the replay input directory.
3. Pin the build and scorer. The holder runs the input-only manifest privately in a directory with no accessible label path, or gives the pinned runner only unlabeled approved files. Run `python3.13 -m src replay --manifest <input-only-manifest> --out <new-run>` once. Capture runtime and UTC, and hash `baseline.json` and `context.json` immediately into a separate freeze receipt.
4. After freezing predictions the holder reveals salt and exact expectations to the scorer and confirms the manifest hash. Recompute and check both commitments before running `python3.13 -m evaluation.score --predictions <run> --freeze <freeze> --expected <labels> --out <new-score>`. Retain actual route, reasoning, mismatch, review workload and owner; pick a new set for any new blind claim after policy changes.
5. Before distributing any result, review source shareability and agree on the minimum evidence that can be published. Document the holder’s actual contribution and mismatch adjudication separately from local artifact review.

## Return this review packet

- Pinned release revision, replay version, UTC and permission boundary.
- Counts by family and split, plus a statement that held families and ground truth were kept separate from development.
- Timestamped input manifest commitment and salted label commitment.
- Frozen prediction digests and actual per-case review/route results.
- Mismatches with their adjudication and what can be published. The release owner records only the result actually returned.
