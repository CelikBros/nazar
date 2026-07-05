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

## Current boundary

Package parsing, canonicalization, signature validation, and monotonic sequence checks
are implemented. Atomic activation and local last-known-good rollback are the next
implementation step.
