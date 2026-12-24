# Reviewer findings

Architecture and artifact checks cover readability, evidence traceability and response verification. Independent human review remains pending.

| ID | Role / severity | Finding and required change | Acceptance check | Initial disposition |
|---|---|---|---|---|
| REC-02 | Recruiter / high | First-screen measured result, strong case, quickstart, demo and clear telemetry limit. | Paths resolve, actual untutored human result tied to release candidate. | Architecture pass, human check pending |
| REC-03 | Recruiter / medium | Time a 60–90s trace through raw/link/scope/decision and mark recording status. | Script matches evidence and ends with verification gap. | Pending artifact check |
| SOC-A01 | Analyst / high | `docs/methodology.md` and exact join need arrival cutoff, UTC boundary, skew and ambiguity rules. | IDs, visibility, UTC and late-evidence regressions. | Conditional fail resolved in contract, pending retest |
| SOC-A02 | Analyst / high | Scope needs inventory vs observed/covered and full-window channel coverage. | Check two scoped hosts, an unknown host, and covered zero vs unavailable. | Conditional fail resolved in contract, pending retest |
| SOC-A03 | Analyst / medium | Pin family split, predictions and identical inputs. Count baseline workload separately. | Frozen local results and scorer-only expected labels. | Pending artifact check |
| SOC-A04 | Analyst / medium | Comparator must align exact deployment scope and provenance; preserve history. | Summary → output → normalized/raw IDs, alternate-cutoff test and handoff owner/due. | Pending artifact check |
| CISO-01 | Security manager / high | Approval, receipt, fallback, re-scope and gap checks must be exact, with owners and residual risk. | Wrong host, failed health and incomplete scope remain open. | Conditional architecture pass, pending retest |
| CISO-02 | Security manager / high | Source-level permission and separate synthetic, real and release gates. | Trace manifest and clean local release check; genuine telemetry and human approval remain blocked. | Conditional architecture pass, pending artifact check |
| CISO-03 | Security manager / medium | Possible finance impact and alternatives require evidence and scope limits. | Memo names pending owner/due and never extends recommendation based on a second path match alone. | Pending artifact check |

## Artifact review and retest

Artifact retesting used the [pinned release policy](../evaluation/policy-pin.sha256). The independent peer and timed-reader checks remain pending.

| Finding | Built artifact and challenge | Fix and observed retest | Disposition |
|---|---|---|---|
| REC-02 | First screen explains the investigation and links to the case, replay and walkthrough. | Documented commands ran successfully and first-screen links resolved. | PASS for work sample · human cold read PENDING |
| REC-03/05 | Script omitted incident lead’s open gap review; workload wording could blur a non-trigger. | Script now names both owners and estimates time. README says 6 of 7 cases with determinate trigger results; all first-screen links resolved. | PASS for script · recording PENDING |
| SOC-A01/A03 | Analyst ran the test suite and reproduced the exact nine-row ledger in a clean copy. | Verified export/host, UTC, availability, baseline distinction and split pins. | PASS · independent holder BLOCKED |
| SOC-A02 · medium follow-up | Bounded coverage can still produce a zero before a queued event reaches the collector. | Contract limits covered zero to records returned at cutoff; test shows C003’s delayed event appears at the later cutoff. | PASS for synthetic contract |
| SOC-A04 · high | Disposable copy with false scope and amended route previously passed validation. | Required report paths and status/cutoff/owner/UTC/scope fields reconciled; replayed amendment compared byte for byte. Negative regressions reject drift. | PASS after reviewer retest |
| CISO-01/03 | Initial lead ask was mixed with later fictional receipt; narrower scope and unknown impact were supported. | Memo now separates initial 16:21 review and later 16:31 exercise. Exact receipt and fallback pass while the case stays open for re-scope and gap review. | PASS for fictional decisions |
| CISO-04 · high | Canonical response was checked independently of the summary and memo status. | Both case documents use checked response status. Altering either to verified-simulated is rejected. Reviewer reran 20 tests successfully. | PASS after reviewer retest |
| CISO-02 | Permission and stages needed an explicit local/synthetic release boundary. | Source page and active manifest record fixture publication scope. Original manifest remains in the pre-implementation freeze; route predictions and score ledger remained identical. | PASS for source disclosure · see separate privacy and public checks |

## Release hardening follow-up

| Finding | Change | Retest |
|---|---|---|
| Child process GUID shared by two creation rows | Preserve candidate IDs and withhold network attribution. Keep a route that requires that evidence pending. | A second local creation blocks the C002 escalation in the regression variant. Duplicate delivery and a matching off-host GUID preserve the valid route. |
| Unscoped change lookup | Record the searched host, account, interval and result reference. Keep unscoped legacy inputs pending when the lookup is needed. | Wrong host, account and interval all remain pending despite a linked connection. |
| Free-text simulated closure and missing preflight | Require a dated, linked destination disposition and standby readiness before fictional execution. Assign recovery when post-action health fails. | Placeholder and unrelated evidence leave the case open. Valid corroboration or typed risk acceptance permits simulated closure only after the other checks pass. |
| Incomplete release pins and unchecked amendment prose | Require exact pin inventories, frozen manifest invariants, and agreement with the canonical amendment and response handoff. | Missing, altered, duplicated and unrelated entries fail. Changing the amendment route, times or owner and changing response owners or deadlines also fail. |
| Unclear indicator and handoff scope | Document that host scope uses the observed child image. Surface matching path and digest separately from approval. Give C001 follow-ups and C002 verification deadlines explicit owners. | C006 and missing-child checks cover indicator selection. The C002 memo reconciles to the generated response. |
| First-screen result and outside checks | Put C002 scope and single-host recommendation in the first screen and identify the walkthrough as a script. | Local links checked. Timed cold read, unbriefed peer replay, independently held cases and an authorized real export remain pending. |
