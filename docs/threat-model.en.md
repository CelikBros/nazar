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
| A forged threat database update | Pinned root public key, package signature, and service-owned rollback state |
| The database is downgraded | Service-owned high-watermark plus digest-bound active and fallback package identities |
| Third-party data is poisoned | Provenance, staging quarantine, multi-source validation, and revocation lists |
| A false positive causes data loss | Report-only first phase; no deletion without reversible quarantine |
| GUI supply-chain compromise | Locked dependencies, audits, no remote content, and narrow Tauri capabilities |

## Rollback-protection boundary

Current builds keep user-owned database state in separate `demo`, `preview`, and
`stable` stores. Development accepts only the harmless demo package that matches both
the built-in demo public key and the exact pinned package digest. Preview and stable
builds require an externally supplied, build-selected public key that is not the demo
key. The implementation does not guarantee that preview and stable use different keys;
that remains an external release-policy decision.

Within the selected channel store, the preview rejects a candidate whose
`releaseSequence` does not exceed the signed active package, provided that store
remains intact. This is not protection against deletion or replacement of the active
package or release-state files by a same-user process, an administrator/root attacker,
or a rollback of the complete disk, backup, or virtual-machine snapshot.

The production design requires the privileged service to own a persistent high-watermark
and bind it to the exact digests of the authorized active and fallback packages. Missing,
corrupt, or inconsistent state must fail closed and report protection as unavailable;
the Agent must not reconstruct trust from arbitrary package files or silently start with
an empty database.

## Privacy assumption

Local scanning is the default. File content or hashes do not leave the device unless
the user explicitly enables a documented cloud feature.

## Out-of-scope claims

The first vertical slice does not provide complete endpoint protection, zero-day
detection, automatic remediation, firewall, or VPN. The interface does not present
those features as active.
