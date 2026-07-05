# Third-party threat data policy

[Türkçe](third-party-data-policy.tr.md)

Ergenekon does not use third-party engines as its product engine. Hashes, rules,
metadata, and classifications from suitable sources are inputs to our own validation
and compilation pipeline.

## Acceptance requirements

No record enters the release database without these fields:

- Source name and source record identifier.
- Acquisition time and first/last-seen time.
- License or terms-of-use decision.
- Transformation pipeline version.
- Confidence level and validation evidence.
- Ability to revoke and locate every derived record from the source entry.

## Separate storage layers

1. `raw`: The source response without modification; never distributed to clients.
2. `staged`: Normalized records that pass schema and license checks.
3. `verified`: Records that pass automated and, when required, human review.
4. `release`: Package compiled to the Ergenekon format and signed offline.

## Source rules

- MalwareBazaar API credentials never enter the client; commercial-use terms are verified before release.
- ClamAV data is imported only for allowed signature types and terms; the ClamAV engine is not executed.
- A public YARA rule is not automatically redistributable; the license of every ruleset is tracked separately.
- Data with unclear licensing or no reliable revocation path cannot enter a release package.

## Malware samples

Real malware files are not stored in this source repository. The research environment
is an isolated system with separate network, access, retention, and destruction policies.
