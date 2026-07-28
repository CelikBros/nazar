# Nazar threat database package format

[Türkçe](threat-database-format.tr.md)

## Purpose

The client never loads downloaded or locally stored threat data into the scan engine
without signature verification. JSON is only the transport container; the signature is
calculated over a defined binary canonical representation of the fields.

The `.etdb` suffix is the frozen, brand-neutral v1 **Endpoint Threat Database**
container identifier. Nazar retains it so signed update targets, active/previous store
paths, and rollback evidence remain compatible. A different suffix requires a new
format version and an explicit dual-read migration.

## Package fields

- `formatVersion`: package schema; the current value is `1`.
- `releaseSequence`: a monotonically increasing release identifier consumed by the
  rollback policy; the number alone does not prove that a package is the latest release.
- `version`: the user-visible version identifier.
- `createdAtUnix`: UTC Unix timestamp.
- `records`: signature records in strictly increasing SHA-256 order.
- `signature`: the 128-character lowercase hexadecimal form of a 64-byte Ed25519 signature.

Every record carries a SHA-256 value, Nazar signature identifier, threat name,
source identifier, and source record identifier. Unknown JSON fields, duplicate hashes,
noncanonical record order, and oversized packages are rejected.

## Signature verification

Canonical data begins with the frozen legacy-v1
`ergenekon-threat-database-v1` domain separator. The Nazar rename intentionally does
not alter these signed bytes; a new domain requires a new format version. Numbers are
big-endian and strings are length-prefixed UTF-8. The client performs strict
Ed25519 verification using only the public key pinned into the selected release build.
The private key and signing operation remain outside the client repository.

The offline builder's canonical build identity independently begins with the frozen
legacy-v1 `ergenekon-database-build-v1` ASCII domain followed by one NUL byte (`0x00`).
It binds deterministic build evidence; changing it requires a new model/canonical
format version and regenerated evidence.

## Local package lifecycle

A verified package is first written to a private temporary file in the channel-scoped
user-owned store (`demo`, `preview`, or `stable`), synchronized to disk, and published
as `staged.etdb`. It is verified again from disk before activation. The current
`active.etdb` is preserved as `previous.etdb`; interrupted move operations are
recovered on the next open. An explicit rollback swaps the active and previous packages
within that same channel store to return to the previously active release.

## Current boundary

The desktop interface can select and verify a signed package, activate it into the
release-channel-scoped local store, and restart the Agent with the active database.
Development builds use the built-in demo public key and accept only the exact harmless
demo package whose package SHA-256 is pinned. Preview and stable builds require an
externally supplied, build-selected public key that differs from the demo key and fail
to build when that condition is not met. The implementation does not require preview
and stable to use different keys; that separation and production key lifecycle remain
release-policy responsibilities.

The verifier calculates SHA-256 over the exact accepted `.etdb` bytes. Protocol version
4 reports that digest and `releaseSequence` in Agent health and repeats the immutable
database identity in every completed scan report; the desktop enables scanning only
when the Agent and local store report the same exact package identity. This closes an
identity ambiguity in the preview and binds a result to the database that performed
the scan, but does not make its user-owned state a protected anti-rollback boundary.

The preview rejects a non-increasing candidate relative to the signed active package
only while the user-owned store remains intact. It has no independently protected
high-watermark. Deleting or replacing the active package or release-state files can
therefore remove this comparison point. The preview does not protect against a process
running as the same user, an administrator/root attacker, or a rollback of the complete
store and state through a disk, backup, or virtual-machine snapshot.

Production requires a privileged-service-owned persistent state that binds the highest
accepted release sequence to the exact digests of the authorized active and fallback
packages. A missing, corrupt, or inconsistent state must make database protection fail
closed instead of silently loading an arbitrary older package or an empty database.
The complete production target is defined in the
[update trust design](threat-database-update-trust.en.md).
