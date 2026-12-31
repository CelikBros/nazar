# Third-party threat data policy

[Türkçe](third-party-data-policy.tr.md)

**Decision of 30 December 2026.** ClamAV runs as a separate, low-privilege program beside
Nazar; the engine is not linked into Nazar. Stage 1 of the [roadmap](roadmap.en.md)
evaluated this, and after its written report the project owner decided "continue" on the same
day. So far this exists in development builds and, since 31 December 2026, in an unpublished
trial installer for a few named people, which carries the unchanged official programs with their
licences; no release contains a third-party engine. This decision replaces the rule "Nazar does not use
third-party engines as its product engine".

- **Independence:** Engines are attached so that they can be replaced; if ClamAV becomes
  unavailable, the product must stand. Nazar's own signed database (`.etdb`) and data
  pipeline continue as the second, independent line.
- **Signatures:** Nazar does not redistribute ClamAV signatures. They are fetched on the
  user's device from the official source with the official program `freshclam`, and only after
  the person has agreed; see [signature updates](engine-integration.en.md#signature-updates).

For the `.etdb` line, hashes, rules, metadata, and classifications from suitable sources
are inputs to our own validation and compilation pipeline. The acceptance requirements and
storage layers below apply to that line.

The complete collector, builder, external-signing, and publication boundary is defined
in the [threat-data production pipeline](threat-data-pipeline.en.md).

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
4. `release`: Package compiled to the Nazar format and signed offline.

## Source rules

- MalwareBazaar and ThreatFox credentials never enter the client. Their example source
  records remain disabled and pending until a commercial provider agreement explicitly
  covers internal storage, transformation, original/derived redistribution, retention,
  and delivery inside signed endpoint update packages.
- ClamAV remains `review_required`/`pending`: no ClamAV database record enters a release
  until explicit commercial-use, derived-indicator, original-data redistribution, and
  derived-data redistribution rights for the selected material and distribution model
  are documented and approved. The ClamAV engine runs as a separate program in development
  builds only, and Nazar does not redistribute ClamAV signatures.
- A public YARA rule is not automatically redistributable; the license and attribution
  obligations of every repository and rule override are tracked separately.
- Data with unclear licensing or no reliable revocation path cannot enter a release package.

## Current acquisition decisions

| Source | Engineering gate | Required action |
|---|---|---|
| [ClamAV signatures](https://docs.clamav.net/manual/Signatures.html) | `pending_legal` | Obtain written Cisco/Talos database extraction plus original/derived redistribution rights; engine licensing is not treated as database licensing. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/) and [ThreatFox](https://threatfox.abuse.ch/api/) | `pending_contract` | Buy the appropriate commercial access and add an explicit OEM/endpoint redistribution clause under the [provider terms](https://abuse.ch/terms-of-use/). |
| [ReversingLabs YARA rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | `conditional_review` | Preserve the repository's MIT notice and separately license every sample/data source used for validation. |
| [Neo23x0 signature-base](https://github.com/Neo23x0/signature-base) | `conditional_review` | Enforce DRL attribution and every per-rule license override. |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `oss_review` | Keep out of a proprietary combined rule package until the GPLv2 distribution model is approved. |

These are fail-closed engineering states based on public provider text, not legal advice
or a substitute for the signed agreement and its recorded digest.

## Malware samples

Real malware files are not stored in this source repository. The research environment
is an isolated system with separate network, access, retention, and destruction policies.
