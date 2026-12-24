# Sources and permission

| Source | Review | Use |
|---|---|---|
| Authorized Windows lab export | A suitable Sysmon export, collection/configuration notes and permission to share are pending. | Blocked. Preferred input is a single bounded JSON derivative with stable record IDs and separate hashes for original and derivative. |
| [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) | Repository lists GPL-3.0 and both benign and malicious datasets. A pinned, comparably instrumented updater/comparator pair, required source fields, and file-specific treatment were unverified in this source review. | Candidate for a future evidence review. No data acquired or copied. |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Repository lists Apache-2.0. This collection describes attack datasets. A matching approved updater comparator, exact fields, and applicable terms for a specific pair were unverified. | Candidate for a future evidence review. No data acquired or copied. |
| [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) | Official documentation for process creation, network and DNS event semantics. | Background reference. |
| Fictional local fixture and learner record | Authored for this exercise. All event rows, tickets and response records are fictional and contain no third-party log bytes. | The synthetic fixtures are included with the public project. Code license selection remains pending. |

For a real-source review, bring an authorized, access-controlled export and separately sourced comparator or documented change ground truth. Supply capture UTC bounds, offset handling, coverage by host/channel, collection configuration, available fields, export/collector IDs, provenance, and explicit derivative redistribution status. Keep original bytes and any mapping outside the project, hash exact originals and derivatives, and preserve record locators before redaction. Mask only values that can be safely replaced while preserving correlations. Share acquisition instructions and use the separate synthetic replay if real bytes cannot be redistributed.

Microsoft documents a separate [Security 4688 schema](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688). Its PID/lifetime fallback is outside this Sysmon-shaped implementation.
