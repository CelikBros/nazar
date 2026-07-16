# Ergenekon threat database update trust design

[Türkçe](threat-database-update-trust.tr.md)

> **Status:** This document is a production design target, not a description of a
> completed protection layer. The current desktop flow keeps demo, preview, and stable
> state in separate user-owned stores. Development uses the built-in demo key and
> accepts only the exact package digest pinned in the build; preview/stable builds
> require an externally supplied, build-selected public key that is not the demo key.
> It does not yet implement the metadata roles, threshold policy, protected release
> state, or privileged service boundary defined below.

## Purpose and invariants

The Ergenekon `.etdb` package remains the signed, versioned threat-data artifact used by
the scan engine. Production update metadata adds repository authentication, freshness,
key rotation, and exact target selection around that artifact; it does not replace or
silently rewrite the `.etdb` format.

The production design has these invariants:

1. A downloaded file is data, never authority. Only a trust chain beginning at the
   installer-embedded root may authorize an update.
2. Both the update metadata and the `.etdb` package are verified before activation.
3. Metadata identifies the exact package bytes by target path, length, and SHA-256
   digest. The digest is calculated before parsing or reserialization.
4. The package's strict canonical-schema and Ed25519 verification remain mandatory.
   Metadata values for the Ergenekon version and `releaseSequence` must agree with the
   verified package.
5. Signing private keys, third-party credentials, and raw collection pipelines never
   exist in client software.
6. Only the privileged Ergenekon service may change trusted roots, accepted metadata,
   the active/fallback package identities, or the release high-watermark.
7. Missing, corrupt, expired, inconsistent, or ambiguously recovered update state never
   authorizes a package.

The production repository client should use a conformant, independently reviewed TUF
implementation and repository format. An Ergenekon-specific approximation must not be
called TUF-compatible unless it passes the applicable specification and interoperability
tests.

## Two verification layers

### Ergenekon payload layer

The existing `.etdb` format and its domain-separated Ed25519 signature provide a
content-level security boundary. Strict parsing rejects unknown fields, duplicate
hashes, noncanonical record ordering, invalid signatures, and package limits as defined
in the [package-format document](threat-database-format.en.md).

Production metadata authorizes the exact `.etdb` file rather than only its internal
version number. Package-signing key rotation must be authorized by already trusted
update metadata, for example through a signed package-key policy referenced by the
target metadata. A key included only inside an untrusted package is never a trust root.

### Repository metadata layer

The production repository uses the TUF role separation below. Role metadata is signed,
versioned, and expires.

| Role | Responsibility | Key posture |
| --- | --- | --- |
| `root` | Authorizes role keys, thresholds, algorithms, and future root versions | Offline, independently held threshold keys |
| `targets` | Authorizes exact `.etdb` paths, lengths, digests, and Ergenekon release attributes | Threshold policy isolated from the online repository |
| `snapshot` | Binds one coherent set of target-metadata versions and digests | Separate online signing authority |
| `timestamp` | Binds the latest snapshot and gives clients short-lived freshness evidence | Separate, frequently rotated online key and short expiry |

Delegated targets roles may later separate stable, preview, emergency, or platform
channels. A delegation may narrow authority; it must not expand the authority granted by
its parent role.

Consistent snapshot naming and exact metadata references prevent files from different
repository states from being mixed into one accepted update. Metadata expiration limits
freeze attacks, but depends on a trustworthy clock and an explicit offline-use policy.

## Thresholds and root rotation

High-impact roles use threshold signatures held in independent security domains. Root
keys remain offline. Targets signing may be automated only behind separated release
controls and protected key storage. Snapshot and timestamp keys are distinct online
roles so compromise of one role does not grant root authority. Exact threshold values,
custodians, recovery shares, hardware storage, and ceremony records are production
release requirements and have not yet been selected or implemented.

Starting from the currently trusted root version `N`, the client accepts root version
`N+1` only after it verifies:

- the old root's required threshold over the new root;
- the new root's own required threshold over itself;
- an exact sequential version increase with no skipped version; and
- schema, algorithm, and expiration policy.

The client repeats that procedure one version at a time and durably records the highest
trusted root version. It never replaces trust because a server merely advertises a newer
key. Revocation or threshold changes therefore travel through a chain authorized by the
previous root as well as the incoming root.

## Verification order

For each refresh, the privileged service performs this order:

1. Load the protected local state and currently trusted root.
2. Apply every available root update sequentially, verifying old and new thresholds.
3. Fetch and verify non-rollback, non-expired `timestamp` metadata.
4. Fetch the exact `snapshot` version referenced by `timestamp`; verify its signature,
   version, length, digest, and expiration.
5. Fetch the exact `targets` metadata referenced by `snapshot`; verify its signature,
   version, length, digest, expiration, and delegation boundaries.
6. Select the `.etdb` target authorized for the configured channel and verify its exact
   path, length, and SHA-256 digest.
7. Strictly parse and verify the package's internal signature and compare its declared
   version and `releaseSequence` with the target metadata.
8. Construct the proposed release state and begin the durable activation transaction.

A failure at any step rejects the candidate. Network responses, redirects, mirrors, the
desktop UI, and the download process cannot reorder or bypass these checks.

## Protected release state

The privileged service owns a persistent release state containing at least:

- state schema version and generation;
- trusted root version and exact root-metadata digest;
- highest accepted versions of timestamp, snapshot, and targets metadata;
- highest accepted Ergenekon `releaseSequence`;
- exact active and optional fallback package identities;
- accepted package-signing policy identifier and digest; and
- current activation transaction identifier and phase, if a transaction is open.

Each package identity contains the target path, byte length, SHA-256 digest of the exact
`.etdb` bytes, internal version, and `releaseSequence`. The fallback is therefore a
specific previously verified object, not any file named `previous.etdb`.

The state directory and update operations are writable only by the privileged service;
the desktop user and network-facing fetcher receive no direct write access. Platform
adapters must provide restrictive ACLs/ownership, atomic replacement primitives, file
and parent-directory synchronization, and tests for their durability guarantees. A
plain checksum detects accidental damage but is not authentication against an attacker
who can rewrite both the state and checksum.

Service ownership protects against unprivileged processes, not an administrator/root or
offline disk attacker. Protection against rollback of the complete disk, backup, or
virtual-machine snapshot additionally requires a platform-backed monotonic value,
sealed storage, or independently fresh server evidence. That stronger boundary is a
production security decision and is not implemented by the current preview.

## Activation and crash recovery

Activation is a journaled transaction whose durable record identifies both the complete
pre-activation state and the proposed post-activation state by digest:

1. **Prepare:** Write the candidate, its verified metadata set, and the transaction
   journal to private staging files. Synchronize the files and directory. Re-read and
   re-verify them from disk.
2. **Publish:** Atomically publish the exact candidate object without deleting the
   committed active/fallback objects. Record and synchronize the new transaction phase.
3. **Commit state:** Atomically commit a new release-state generation that points to the
   new active object and the exact prior active object as fallback. Preserve the release
   high-watermark. Synchronize the state and parent directory.
4. **Clean up:** Mark the transaction complete, then remove only unreferenced staging or
   obsolete objects.

After a crash, the service verifies the protected state, journal, metadata, and every
referenced package digest before loading a database:

- A prepared but unpublished candidate may be discarded or reverified and resumed.
- A published but uncommitted candidate may be committed only when the complete
  journaled post-state still verifies; otherwise the exact pre-state is restored.
- A committed generation is used only when its active and fallback references match the
  exact on-disk bytes; cleanup may then continue idempotently.
- A missing journal, conflicting generation, digest mismatch, or state that cannot be
  proven as either the complete pre-state or complete post-state makes database
  protection unavailable and enters recovery-only mode.

Recovery never reconstructs trust by scanning the directory for plausible packages and
never silently creates an empty database.

## Explicit rollback policy

Rollback is a separate authenticated service operation, not a side effect of accepting
an older download. The initial production policy authorizes only the exact fallback
identity already committed in protected state.

Before rollback, the service re-verifies the fallback digest, length, package signature,
and metadata lineage. The operation requires an explicitly authorized local request and
creates an audit event with the caller, reason, source identity, destination identity,
and result. Active and fallback identities are exchanged transactionally, but the
highest accepted `releaseSequence` and metadata versions never decrease. A later normal
update must exceed the preserved high-watermark.

Transaction recovery may restore the pre-activation state after an interrupted commit;
that is not authority to select an arbitrary older release. Publisher-directed emergency
downgrade outside the exact stored fallback would require a separately threat-modeled,
short-lived, threshold-signed recovery authorization. It is outside this design's first
production gate and must not be inferred from ordinary targets metadata.

## Fail-closed behavior

| Condition | Required behavior |
| --- | --- |
| Candidate hash, length, signature, schema, or release attributes differ | Reject candidate; keep the exact committed active package |
| Metadata is expired, rolled back, frozen, or internally inconsistent | Reject activation and report update protection as stale or unavailable |
| Network or mirror is unavailable | Keep a coherent committed active package; make no freshness claim |
| Protected state is missing, corrupt, or inconsistent with package bytes | Load neither an arbitrary package nor an empty database; enter recovery-only mode |
| Active or recorded fallback identity does not match disk | Treat the committed release set as inconsistent and require trusted recovery |
| Rollback request names anything except the exact authorized fallback | Reject and audit the request |

An already committed active package may continue scanning during a temporary network
failure under an explicit product freshness policy, provided its protected identity
still matches. Expired repository metadata never authorizes a new activation. The UI
must distinguish “last verified database still active,” “updates stale,” and “database
protection unavailable.”

## Current implementation gap and production gate

The current preview provides strict `.etdb` verification, staging, activation,
interrupted-file-operation recovery, and fallback swapping within separate user-owned
`demo`, `preview`, and `stable` stores. A development build accepts only a package
that matches both the built-in demo public key and the pinned exact package digest.
A preview or stable build selects an externally supplied public key at build time and
rejects the development demo key. The implementation does not require preview and
stable to use different keys. Rollback comparison still depends on the intact signed
active package and selected public key in that channel's store.

It does **not** currently provide TUF metadata verification, threshold signatures,
expiration/freshness enforcement, sequential root rotation, a privileged service-owned
digest-bound release state, platform-backed anti-rollback, or the production signing
ceremony. These controls must not be presented as active protection.

The production update boundary is complete only after:

- the selected TUF client passes official and Ergenekon negative/interoperability tests;
- root, targets, snapshot, timestamp, and package-key ceremonies and incident procedures
  are reviewed and exercised;
- rollback, freeze, mix-and-match, arbitrary-installation, corrupted-state, and key-
  compromise tests fail safely;
- activation survives forced termination and power-loss tests at every transaction
  phase on Windows, Linux, and macOS;
- service ownership and installer ACL policies are verified on every platform; and
- the UI and telemetry report every degraded, stale, rollback, and recovery-only state
  without claiming protection that is unavailable.

## References

- [The Update Framework specification](https://theupdateframework.github.io/specification/)
- [Ergenekon threat database package format](threat-database-format.en.md)
- [Ergenekon threat model](threat-model.en.md)
