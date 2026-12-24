# Replay contract

The policy and scenario material for this hardening release is versioned separately. The frozen contract is preserved [separately](../evaluation/methodology-at-freeze.md). Time bounds and owners are on the fictional scenario clock.

## Record identity and time

JSON v3 carries case/export identifiers, inventory, coverage, selected record identity, process pattern, separate fictional change and destination references, and a list of Sysmon-shaped records. The manifest maps each case to exact bytes, source/export, origin, host inventory and channel state. The replay accepts synthetic v1, v2 and v3 records. Legacy lookups lack a verifiable v3 search receipt and remain pending where the contextual route depends on the lookup. A real export requires reviewed field mapping and acquisition evidence first.

| Raw field | Meaning and handling |
|---|---|
| `Computer`, `Provider`, `Channel`, `EventRecordID` | Together with export ID, identify a row. Host matching is exact against inventory labels. Provider/channel are fixed to the Sysmon export. |
| `EventID` | 1 process creation, 3 network connection, 22 DNS query. |
| `UtcTime`, `available_at` | Preserve original offset-bearing time and normalize to UTC. Availability is separately modeled and inclusive at cutoff. UTC years 0002–9998 are supported. Missing offsets, invalid times, arrivals before event time, and cutoffs that would produce an out-of-range contextual deadline fail explicitly. |
| `ProcessGuid`, `ParentProcessGuid` | Normalize to canonical GUID. Missing GUID explicitly prevents the applicable join. PID is outside the schema. |
| `Image`, `User`, `Hashes` | Image and account remain original. Image predicate uses ASCII lowercase exact absolute drive path with slash normalization. No basename, path traversal, symlink or environment expansion. A fictional SHA-256 image identifier is compared independently for package provenance. |
| `DestinationIp`, `DestinationPort`, `QueryName` | Optional evidence only from the relevant connection or DNS record. Addresses and names are inert. DNS does not establish a connection. |
| `origin` | Synthetic for each row. Separate ticket, reference, approval and action records are explicitly simulated. |

Each normalized row keeps the original time and event fields, evidence ID, canonical row digest, and zero-based original JSON array locations. Identical deliveries combine locators. Conflicts under the same export/host/provider/channel/record identity fail. Separate IDs stay separate, even when GUIDs match. Parse limits and exact schema checks reject malformed inputs; command lines are outside the selected schema. Fixture and learner hashes are separate.

## Correlation and scope

- Event window is `[start,end)` in UTC and records must be available by decision cutoff. Parent is unique, same export/host/stream, GUID-linked, strictly earlier and at most five minutes before the child. Equal times and inverted order do not support a link. The fictional clock has no skew correction. Review possible skew or gaps rather than guessing. The bounds constrain observation, not actual process lifetime.
- Network/DNS is associated by same export/host/stream and child GUID at or after child creation and before the query end. Record presence, covered zero, ambiguity, or telemetry unknown separately by EID. If distinct process creation records share the selected GUID in the same stream, expose those IDs and withhold attribution of the attached network events. Coverage must span the entire relevant interval for a zero. A covered zero describes records returned as of the cutoff. Sensor coverage does not certify collector delivery completeness. When delivery uncertainty is material, request collector confirmation or wait for a documented delivery watermark.
- Scope is a separate EID 1 predicate over the selected record’s observed child image. The expected rule image only controls baseline triggering. C006 searches the observed InventoryWorker path even though the alert expected a CheckWorker path. Without a selected child image, endpoint classifications stay unknown. Inventory is the requested population. A hit establishes a match even with partial coverage. A nonmatch needs full coverage and a cutoff reaching the end of the requested interval. Otherwise classify unknown. Report both covered and observed endpoints, and retain evidence IDs. A hit does not confer scope authorization.

## Decisions and split

Baseline observes process only. A verified matching chain triggers review. A resolved nonmatching chain yields no-trigger. An unresolved chain yields unknown. The context model evaluates the same case and cutoff:

1. Approved closure needs a reproduced trigger, one approved deployment reference in scope (host, user, time, parent and image), and one independent package verification matching the approved package digest and observed image digest by cutoff. A conflicting or ambiguously attributed destination observation blocks closure when it creates an unresolved evidence conflict.
2. Escalate when the trigger is reproduced, a complete simulated change lookup has a verified search receipt for the selected host, account and event time with no applicable approval, and the child's observed EID 3 destination exactly matches a separate fictional destination exclusion reference. A ticket disagreement alone is insufficient.
3. Pending covers remaining cases, with explicit reason codes and an evidence owner/deadline. An observed process or connection alone establishes neither compromise nor actual finance impact.

A lookup's result reference must resolve to a separate simulated receipt pinned with the fixture. The replay checks the case and lookup IDs, the exact scope, the approved source and authority, a complete outcome, and the ordering of event, search, receipt availability, lookup availability and decision cutoff. The receipt's returned IDs must match scoped ticket records visible at search time. A relevant ticket that becomes visible by decision time invalidates the search as stale and sends the case to pending. This verifies provenance inside the simulation.

Severity estimates plausible workflow impact, priority/urgency governs check-in, confidence describes the quality of the evidence for the disposition. Lifecycle and response exercise state are independent of the policy. A later cutoff creates a separately saved result. Historical replay retains the original cutoff and files.

Development includes the matched update, wrong-host and missing-context counterparts in one family, plus separate ambiguity, time and trigger cases. Three reserved local families have independent scenarios and are non-blind. Expected routes stay in a scorer-only input. Both prediction files are pinned before scoring. Interpret per-case results and counts as scenario coverage. The independent peer may use the separate holder protocol.

## Simulated response

Verify standby readiness for the named finance workflow after authorization and before the receipt. A missing or failed check holds eligibility. A post-receipt health failure keeps the exercise open and assigns a recovery decision. The incident lead can resolve the outstanding destination question with a structured, dated disposition that links the original EID 3 observation, destination reference, receipt and separate simulated supporting evidence. Explicit residual-risk acceptance uses its own typed record. Free-text notes and path nonmatches cannot establish resolution.

When the gap review passes, the response records whether evidence resolved the destination question or the lead accepted residual risk. It retains the review, support, connection, destination and receipt IDs. Overdue lead-owned checks route to the Duty incident manager. Each other initial path match has a separate deployment check with its own owner and deadline.
