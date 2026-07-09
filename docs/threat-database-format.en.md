# Ergenekon threat database package format

[Türkçe](threat-database-format.tr.md)

## Purpose

The client never loads downloaded or locally stored threat data into the scan engine
without signature verification. JSON is only the transport container; the signature is
calculated over a defined binary canonical representation of the fields.

## Package fields

- `formatVersion`: package schema; the current value is `1`.
- `releaseSequence`: a number that increases with every release and prevents rollback attacks.
- `version`: the user-visible version identifier.
- `createdAtUnix`: UTC Unix timestamp.
- `records`: signature records in strictly increasing SHA-256 order.
- `signature`: the 128-character lowercase hexadecimal form of a 64-byte Ed25519 signature.

Every record carries a SHA-256 value, Ergenekon signature identifier, threat name,
source identifier, and source record identifier. Unknown JSON fields, duplicate hashes,
noncanonical record order, and oversized packages are rejected.

## Signature verification

Canonical data begins with the `ergenekon-threat-database-v1` domain separator.
Numbers are big-endian and strings are length-prefixed UTF-8. The client performs strict
Ed25519 verification using only a pinned root public key. The private key and signing
operation remain outside the client repository.

## Local package lifecycle

A verified package is first written to a private temporary file, synchronized to disk,
and published as `staged.etdb`. It is verified again from disk before activation. The
current `active.etdb` is preserved as `previous.etdb`; interrupted move operations are
recovered on the next open. An explicit rollback swaps the active and previous packages
to return to the last-known-good release.

## Current boundary

The desktop interface can select and verify a signed package, activate it into the
local store, and restart the Agent with the active database. This development preview
uses a development trust root; production public-key management must be handled in
the release process. The Windows directory ACL and an operating-system-protected
persistent record of the last accepted release sequence are not implemented yet.
Current rollback protection uses the signed active package and the minimum sequence
supplied by the caller.
