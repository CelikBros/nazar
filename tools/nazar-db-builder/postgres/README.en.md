# PostgreSQL acquisition ledger — first production slice

[Türkçe](README.tr.md)

> **Status:** This is a metadata-only evidence foundation. It is not yet a live
> collector, source/license registry, threat-intelligence database, object
> registration service, or production storage deployment.

> **Compatibility identity:** The `ergenekon_acquisition` schema and its role prefix
> are frozen PostgreSQL v1 identifiers, not current product branding. Do not rewrite
> migration 0001 or rename this namespace in place: its function bodies, grants, and
> deployed append-only evidence require a reviewed forward migration.

## What migration 0001 provides

`migrations/0001_acquisition_ledger.sql` creates:

- bounded content identities in `raw_blob`; PostgreSQL never stores provider
  responses, malware samples, signed envelopes, or verification-receipt bytes;
- opaque immutable-object handles in `object_replica`;
- append-only digest, length, and external-evidence results in
  `object_verification`;
- an append-only acquisition ledger with two deliberately separate chains;
- a locked checkpoint per `(collector_id, stream_id)`; and
- a transactional `append_acquisition_envelope` security boundary.

SHA-256 values are exactly 64 lowercase ASCII hexadecimal characters. Ed25519
signatures are exactly 128. Opaque identifiers accept only bounded ASCII letters,
digits, `.`, `_`, and `-`. This syntax excludes separators and control characters
used by URLs and paths; it is not semantic secret detection. Only internally issued
opaque handles are permitted. Never copy a provider bucket, key, version, credential,
or other secret value into these fields. A separate privileged service resolves the
handles to real storage locations.

## Three verified objects per acquisition

Every acquisition binds three distinct, non-empty, successfully verified objects:

1. the exact `provider_payload` artifact;
2. the stored `collector_envelope`; and
3. the stored `verified_acquisition_receipt` emitted by the Rust verifier.

Each object is bound by SHA-256, byte length, `store_id`, content-addressed
`object_id`, immutable `version_id`, verifier identity, verification time at
microsecond Unix precision, and an external evidence digest.
`compute_object_replica_evidence_hash` commits those fields with a domain-separated
encoding. The resulting commitment and the individual immutable snapshots enter the
ledger-entry hash. `raw_blob.recorded_at` and `object_replica.recorded_at` are
operational registration timestamps, not authoritative evidence time. UUID references
and object-store ETags are never treated as cryptographic identities.

A row labelled `verified` cannot be registered unless its observed digest and
length exactly match `raw_blob`. The append function resolves and checks all three
records again. An idempotent replay re-resolves them and compares them with the
ledger snapshots before returning the prior result.

The SQL replay is a retry of the original transaction, not a fresh verification
attempt. It requires the exact original idempotency key, registry digests,
verification IDs/times, and receipt object. If the Rust verifier reports
`lookup_existing_acceptance`, the gateway must query and return that original row and
receipt. A newly generated verification time or receipt belongs in a future separate
append-only verification-attempt audit relation; it must not be presented as replay of
the immutable first acceptance. The gateway must fail closed on
`historical_audit_only`; an operator-time receipt is never accepted by this live path.

Object storage and PostgreSQL cannot share one atomic transaction. The intended
saga is:

1. write bytes under immutable versioning/Object Lock;
2. independently read back and verify digest, length, and version;
3. register blob, replica, and verification evidence through a future restricted
   API; and
4. invoke the append function in one database transaction.

Orphan object versions must be quarantined and handled by a separate retention
workflow. Migration 0001 intentionally does not expose the production registration
API.

## Signed envelope chain versus database chain

The following values are different by design:

- `canonical_envelope_sha256`: digest of the exact canonical bytes signed by the
  collector;
- `envelope_blob_sha256`: digest of the stored envelope object; and
- `entry_hash`: PostgreSQL's domain-separated internal evidence-record hash.

The collector's signed chain uses `previous_envelope_sha256` and
`canonical_envelope_sha256`. Genesis has a null signed parent. PostgreSQL's internal
chain uses a database-derived `previous_entry_hash`; genesis uses the all-zero hash.
A caller can supply the signed parent but can never supply the internal parent.
Foreign keys, sequence shape constraints, uniqueness, a one-child index, and the
locked checkpoint reject gaps, forks, broken parents, envelope replay, and conflicting
idempotency reuse.

Each entry also binds the canonical collector-registry digest, canonical
source-registry digest, verified time, artifact identity, all three object-evidence
commitments, collection completion time, signature schema version, key ID, signature,
and the database principal that attested verification. Signature schema version `1`
is the only accepted version. Completion time may be at most 300 seconds ahead of
verified time, matching the Rust clock-skew rule without overflow-prone addition.

`pgcrypto` calculates hashes only; it does **not** verify Ed25519. A pinned-key Rust
gateway must verify the collector signature and receipt fields before calling the
append function. `signature_verified_by` is derived from PostgreSQL `session_user`,
not accepted as a caller argument. The writer login therefore represents a trusted
attestation boundary.

The current `VerifiedAcquisition` receipt is stored and hash-bound but is not itself
signed. A signed verifier receipt and independently signed/WORM checkpoint publication
remain production gates; this migration does not claim to provide them.

## Checkpoint and tamper boundary

The mutable checkpoint stores both the latest signed-envelope digest and the latest
internal entry hash. Before every fresh append or replay, the function locks it,
locates the immutable head row, rebuilds all three domain-separated replica-evidence
commitments from their store/object/version/verifier/time snapshots, and recomputes
the entry hash. It fails closed if any commitment, head hash, or checkpoint value
disagrees. Runtime roles receive no direct checkpoint-table privilege.

Append-only triggers and revoked privileges protect past evidence from accidental
mutation and from non-writer runtime roles. A compromised trusted writer cannot rewrite
old rows, but it can forge future append arguments because PostgreSQL deliberately does
not verify Ed25519. Production therefore requires mTLS gateway authentication, process
and database-role isolation, signed verifier receipts, and an external auditor. These
controls still cannot make PostgreSQL immutable against the table owner, migration
role, superuser, host administrator, or storage rollback. Production must export
checkpoints to an independently controlled WORM/transparency target and sign them
offline or with an HSM.

## Applying and testing

The migration requires PostgreSQL and the trusted `pgcrypto` extension. Apply it to
a new disposable database, then run the test as the schema owner:

```powershell
psql --set ON_ERROR_STOP=1 --dbname nazar_test --file tools/nazar-db-builder/postgres/migrations/0001_acquisition_ledger.sql
psql --set ON_ERROR_STOP=1 --dbname nazar_test --file tools/nazar-db-builder/postgres/tests/0001_acquisition_ledger_test.sql
```

The test refuses a non-empty schema and rolls back all fixtures. It covers genesis,
the next append, replay after head advancement, registry binding, the separate signed
and internal chains, receipt/object/version evidence, checkpoint damage, the +300
second clock-skew boundary, signature schema rejection, invalid digests and handles,
false verification, replay conflicts, fork, gap, broken parent, unverified objects,
owner-level snapshot-tamper simulations for all three replica commitments, and
update/delete/truncate guards on the object-evidence relations.

## Production verification gates not covered by migration 0001

- Build an offline/full-chain auditor that walks genesis to head, recomputes every
  entry hash and all three replica commitments, and cross-checks the base verification
  relations.
- Add deployment CI that creates the dedicated `NOLOGIN` owner and proves the writer
  has only the intended `EXECUTE` path and zero direct table-write privileges.
- For every role that may create schema objects in forward migrations, install and test
  `ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` under that
  role; a one-time migration-role setting does not cover other creators.
- Add a two-session PostgreSQL race suite for same-stream next-sequence,
  byte-identical idempotent retry, and conflicting retry cases.

Until these gates pass, the migration is an integration contract rather than a
production authorization service.

## Runtime roles and grants

Create deployment roles outside this migration:

- `ergenekon_acquisition_owner`: narrow `NOLOGIN` owner of schema and functions;
- `ergenekon_acquisition_migrator`: temporary DDL authority only;
- `ergenekon_acquisition_writer`: dedicated trusted verification-gateway login; and
- `ergenekon_acquisition_auditor`: read-only evidence access.

The owner of every `SECURITY DEFINER` function must be the narrow `NOLOGIN` owner,
not a superuser or runtime login. The functions pin `search_path` to
`pg_catalog, ergenekon_acquisition, pg_temp` and schema-qualify security-sensitive
objects. Runtime roles must not receive `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`,
`REPLICATION`, ownership, or direct table writes. `PUBLIC` receives no schema, table,
function, sequence, or domain access.

Minimal writer grants, after deployment roles exist, are:

```sql
GRANT USAGE ON SCHEMA ergenekon_acquisition
    TO ergenekon_acquisition_writer;
GRANT USAGE ON TYPE
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.ed25519_signature_hex,
    ergenekon_acquisition.opaque_id
    TO ergenekon_acquisition_writer;
GRANT EXECUTE ON FUNCTION ergenekon_acquisition.append_acquisition_envelope(
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    bigint,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.sha256_hex,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.sha256_hex,
    bigint,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.opaque_id,
    uuid,
    uuid,
    uuid,
    bigint,
    text,
    integer,
    ergenekon_acquisition.opaque_id,
    ergenekon_acquisition.ed25519_signature_hex
) TO ergenekon_acquisition_writer;
```

Never grant the writer direct `INSERT`, `UPDATE`, `DELETE`, or `TRUNCATE`. Authenticate
the gateway with its dedicated database login or certificate; never derive authority
from a caller-controlled custom session setting.

## Deliberately outside this slice

- provider/source definitions and license decisions;
- adapter authorization and the signed collector-key registry;
- production object registration and source-scoped RLS;
- a narrow authenticated `lookup_existing_acceptance` API, trusted receipt-object
  resolver, and separate append-only verification-attempt audit relation;
- normalized indicators, validation, allowlists, and revocations;
- release snapshots, build lineage, external signing, and TUF metadata;
- retention and destruction workflows; and
- signed verifier receipts and external checkpoint publication.

Add these through forward-only migrations without rewriting migration 0001 evidence.
Do not implement replay lookup by granting the writer broad table `SELECT` access.
