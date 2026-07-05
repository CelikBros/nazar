# Ergenekon threat model

[Türkçe](threat-model.tr.md)

## Protected assets

- User files, identity, and network traffic.
- Integrity of scan decisions.
- Integrity of Agent and threat database updates.
- Signing keys and third-party data-source credentials.
- Quarantine records and local security events.

## Untrusted inputs

- Every scanned file, directory, archive, and file name.
- Every IPC message sent by the frontend.
- Every data package and metadata field downloaded from the network.
- Third-party rules, hashes, classifications, and file-type labels.
- File and network events received from the operating system.

## Primary threats and controls

| Threat | Required control |
| --- | --- |
| A malicious file crashes a parser | Bounded reads, overflow checks, fuzzing, and process isolation |
| The frontend abuses Agent authority | Allowlisted commands, schema validation, identity checks, and least privilege |
| Another local user connects to IPC | Per-user channel ACL and session authentication |
| A forged threat database update | Pinned root public key, package signature, and rollback protection |
| The database is downgraded | Monotonic versioning and last-known-good version storage |
| Third-party data is poisoned | Provenance, staging quarantine, multi-source validation, and revocation lists |
| A false positive causes data loss | Report-only first phase; no deletion without reversible quarantine |
| GUI supply-chain compromise | Locked dependencies, audits, no remote content, and narrow Tauri capabilities |

## Privacy assumption

Local scanning is the default. File content or hashes do not leave the device unless
the user explicitly enables a documented cloud feature.

## Out-of-scope claims

The first vertical slice does not provide complete endpoint protection, zero-day
detection, automatic remediation, firewall, or VPN. The interface does not present
those features as active.
