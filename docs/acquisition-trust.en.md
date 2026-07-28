# Threat-data acquisition trust contract

[Türkçe](acquisition-trust.tr.md)

## Scope

This contract authenticates the hand-off from a private collector to Nazar's
isolated threat-data infrastructure. It does not download provider data, expose an API
credential field, execute a provider engine or rule, classify an artifact as malicious,
or authorize a client release. Real collectors, raw provider data, samples,
object-store credentials, and signing keys remain outside this repository.

The repository contains only a networkless verifier, harmless synthetic fixtures, and
the PostgreSQL schema contract needed by the private deployment.

## Trust chain

1. An offline root signs a versioned collector-key registry.
2. The registry binds each collector key to an exact canonical source/license-policy
   digest, source, stream, adapter ID/version, adapter-configuration digest, data class,
   and allowed internal store namespace.
3. A collector signs an acquisition envelope with a stream sequence and the previous
   envelope digest.
4. Before storage resolution, the networkless verifier checks the root-signed registry,
   current key status, exact source/license-policy digest, bindings, stream checkpoint,
   and envelope signature. Only a private authorized capability exposes the object
   reference to the resolver.
5. The verifier then streams the resolved artifact and checks its exact length and
   SHA-256. The future private ingestion transaction must record the verified object and
   advance the `(collector, stream)` checkpoint atomically. The data remains
   review-required.

Collector authentication proves only which collector attested to the bytes. It is not
evidence that the bytes or their labels are correct or malicious.

## Canonical signatures

Collector registries, acquisition envelopes, and canonical source-policy snapshots use
separate domain-separated encodings. Integers are big-endian; strings and arrays are
length-prefixed; options and enums have fixed discriminants; maps and floating-point
values are absent from the signed binary formats. JSON whitespace or field order cannot
change their identity. Ed25519 signatures are verified strictly, and key IDs are
derived from the raw public-key SHA-256 rather than chosen by the sender.

The collector registry has its own monotonically increasing sequence, previous-registry
digest, validity window, and pinned-root checkpoint. A stale, expired, incorrectly
signed, or rollback registry fails closed.

Acquisition wire v1 also freezes the exact collector-registry domain
`ergenekon-collector-key-registry-v1` and acquisition-envelope domain
`ergenekon-acquisition-envelope-v1`. Each ASCII domain is followed by one NUL byte
(`0x00`) before the canonical fields. They are compatibility identities rather than
current product branding; altering either requires a new acquisition wire version and
newly signed artifacts.

### Source-policy canonical v1

The exact v1 byte order uses the frozen legacy domain
`ergenekon-source-registry-v1`. The Nazar rename intentionally preserves these signed
bytes; changing the domain requires a new schema version. It is followed by schema
`u16`, source count `u32`, every canonicalized
source, license-decision count `u32`, then every canonicalized license decision. A
source is `source_id`, `display_name`, state `u8`, priority `u16`, adapter count and
each `(tool_id, version)`, then data-class count and each class `u8`. A decision is
`decision_id`, `source_id`, terms SHA-256, state `u8`, rights count and each right
`u8`, `valid_from u64`, optional `valid_until`, `decided_at u64`, `approver_id`,
`evidence_reference`, and optional `supersedes`.

All integer and count fields are unsigned big-endian. UTF-8 strings use a `u32` byte
length. Options use `0` for absent or `1` followed by the value. Sources sort by
`(source_id, release_priority)`; decisions by `decision_id`; adapters, data classes,
and rights sort by their model order. State codes are source
`active=1, disabled=2, revoked=3` and license
`pending=1, approved=2, rejected=3, suspended=4, expired=5`. Data-class codes are
`exact_sha256=1, file_pattern=2, network_indicator=3, metadata=4`; right codes follow
the declared model order from `internal_storage=1` through `commercial_use=6`.

The checked-in harmless source-policy vector hashes to
`693e986a8bdf0677c1daa17a4534c92a0844f08e7b4306b15b0995a1a69caa18`. A Rust
golden-vector test and the independently signed synthetic collector registry both pin
this value, so a signer/verifier codec drift fails the build.

## Replay and fork resistance

Sequence state belongs to `(collector_id, stream_id)`, not to a signing key, so key
rotation cannot reset a stream.

- Genesis is sequence `1` with no previous envelope digest.
- Every later envelope is exactly `current + 1` and names the current head digest.
- An exact current registry or envelope retry is accepted as an idempotent replay and
  must not append a second row. The newly generated verification time/receipt is an
  audit attempt, not a replacement for the first accepted receipt. Persistence must
  retrieve the original acceptance by its canonical envelope identity. Retrying the
  original database call requires byte-for-byte reuse of its idempotency key, registry
  digests, verification IDs/times, and receipt object. Lower sequences, same-sequence
  different digests, gaps, and alternate previous digests are rejected.
- Verification against an in-memory checkpoint is not a production replay boundary.
  PostgreSQL must lock and compare the stream head in the same transaction that appends
  the acquisition and advances the checkpoint.

## Raw-object boundary

Envelopes carry opaque store, object, and immutable version identifiers rather than a
URL, filesystem path, bucket endpoint, or credential. They are never resolved directly
from unverified JSON. Metadata verification first returns a private capability whose
store is authorized by the root-signed stream policy; the private orchestrator resolves
only that capability through trusted configuration. Artifact verification then streams
the opened reader, enforces bounds, and requires exact SHA-256 and length equality.

The provider's raw record ID is also forbidden in an envelope. The collector must
derive `upstream_record_id` as `hmac-sha256.<64 lowercase hex>` with a protected,
source-scoped key; the raw identifier remains only in the higher-classification raw
store. This syntactic gate rejects URLs and query tokens and prevents the verifier from
copying them into an immutable receipt. HMAC key provisioning and rotation remain a
production collector responsibility.

PostgreSQL stores metadata and provenance only. Raw provider responses and samples live
in separately controlled, versioned, WORM-capable object storage. ETag is never treated
as a content-integrity proof. Database acceptance requires a successful object
verification record.

## PostgreSQL contract

The first migration contains only the acquisition-ledger slice: raw blob metadata,
opaque object replicas, verification events, signed acquisition envelopes, and stream
heads. Evidence tables are append-only. A narrow transaction function serializes each
stream and rejects replay, fork, gap, broken-chain, unverified-object, and conflicting
idempotency attempts.

The checked-in SQL is a deployment contract, not a local threat database. Production
roles, RLS policies, KMS/storage configuration, backups, signed ledger checkpoints, and
the remaining catalog/normalization/validation/release schemas belong to the isolated
server deployment and must pass their own security review.

The CLI emits one unsigned, networkless preflight receipt. The receipt is evidence, not
acceptance authority: production must deliver it through an authenticated in-process
verifier/gateway boundary and bind its exact object digest in the atomic ledger
transaction. A signed receipt or independently signed ledger checkpoint remains a
production gate. The live preflight command uses the system clock and accepts no
caller-selected time. The separate fixed-time command marks its output as historical
audit only; that output is never eligible for live transactional acceptance.

Every receipt carries a machine-readable persistence directive.
`historical_audit_only` is emitted for every operator-time audit, replay or not, and a
gateway must reject it as live input. For a system-clock result, `append_candidate`
still requires the private atomic transaction. `lookup_existing_acceptance` means the
envelope is already the stream head: the gateway must return the first committed row
and receipt, or write the new verification to a future separate attempt-audit table;
it must never overwrite or masquerade as the immutable first acceptance.

## Remaining production gates

- Provision offline root and collector keys in approved HSM-backed workflows.
- Provision and rotate separate source-scoped HMAC keys for record-ID surrogates.
- Authenticate and authorize the collector registry distribution itself.
- Protect and monitor the production gateway clock; a local CLI system clock is not a
  substitute for trusted server time.
- Deploy mTLS collector gateways and a single authoritative transactional ledger.
- Configure immutable object versions, retention, destruction, and malware-sample
  isolation.
- Add signed ingestion receipts or externally signed ledger checkpoints.
- Add a narrow authenticated existing-acceptance lookup endpoint, trusted receipt-object
  resolver, and separate append-only verification-attempt audit relation; do not grant
  the writer broad ledger `SELECT` access.
- Define a root-signed per-stream maximum acquisition/attestation age policy; v1 checks
  timestamp relationships and current key/license state but intentionally permits
  authorized historical backlog.
- Bind normalized observations to the acquisition envelope/receipt in a new model-schema
  version; the current normalized-indicator v1 is not silently changed.
- Add subject digests to validation decisions before production label claims.
- Complete provider contracts and redistribution decisions before normalization or
  release.
