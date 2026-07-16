# Ergenekon threat-data production pipeline

[Türkçe](threat-data-pipeline.tr.md)

> **Status:** This document defines the data and trust boundaries of the first
> exact-SHA-256 production slice. It does not claim that a production feed,
> signing service, or automatic client update service is operating.

## Objective

Third-party intelligence may inform Ergenekon's databases, but a downloaded feed is
never a client database by itself. Every released record must pass a fail-closed source
and rights decision, normalization, provenance validation, malicious/benign review,
release controls, deterministic compilation, and cryptographic signing.

The current `.etdb` version contains exact SHA-256 detections only. MD5, SHA-1, byte
patterns, YARA rules, URLs, domains, IP addresses, certificates, and behavioral
features require their own reviewed conversion and package formats; they must not be
silently coerced into the exact-hash format.

## End-to-end flow

```text
private collectors and isolated research systems
                    |
                    v
      immutable raw objects + acquisition metadata
                    |
                    v
          staged normalized source assertions
                    |
                    v
       verified records + allowlist/revocation gates
                    |
                    v
   deterministic ergenekon-db-builder (no network/key)
                    |
                    +--> unsigned release manifest and eligibility audit
                    +--> canonical external-signing request
                    |
                    v
          external offline or HSM-backed signer
                    |
                    v
      signed .etdb payload + unsigned assembly receipt
                    |
                    v
     TUF targets/snapshot/timestamp publication
                    |
                    v
   privileged updater verifies TUF and .etdb again
```

### 1. Private collection

Collectors authenticate to approved providers using a server-side secret manager.
They run outside the desktop/client repository and never send provider credentials to
the GUI, Agent, `.etdb` package, build report, or source registry. Raw responses and
malware samples are stored only in isolated, access-controlled infrastructure under
separate retention and destruction policies.

Every acquisition records an immutable object digest, source identifier, upstream
record identifier, adapter version, acquisition time, and any available first/last-seen
times. A collector does not decide that a record is eligible for release.

The current command-line importer rejects acquisition times more than five minutes in
the future and rechecks the source's current license head, but its operator-supplied
timestamp is not an authenticated collector envelope. Production acquisition therefore
still requires a trusted-clock, authenticated, append-only collector record. The
networkless contract for that boundary is defined in the
[acquisition trust contract](acquisition-trust.en.md).

### 2. Source and rights registry

The registry is the authoritative build input for source state, allowed data classes,
a versioned adapter allowlist, deterministic provenance priority, and versioned rights
decisions.
An approved decision must bind the reviewed terms by SHA-256 and grant every right
required by that build, including commercial use, creation of derived indicators, and
redistribution of both upstream material and the derived client package where
applicable. Exact upstream hashes can remain provider data after normalization, so an
Ergenekon release requires both `redistribute_original` and `redistribute_derived`;
neither right is inferred from the other.

`pending`, `rejected`, `suspended`, `expired`, disabled, and revoked sources fail the
release gate. Paying for access does not by itself prove transformation or
redistribution rights; the reviewed agreement and decision record do.

**ClamAV remains `review_required`/`pending`.** No ClamAV record may enter an Ergenekon
release until explicit commercial, derived-work, and redistribution rights for the
selected database material and distribution model are documented and approved. The
ClamAV engine and foreign bytecode are not part of this pipeline.

### 3. Normalized and verified records

The first schema accepts strict, unknown-field-denying SHA-256 records. A record binds
its detection identity and classification to one or more source observations, exact
raw-artifact digests, license-decision identifiers, a versioned validation decision,
confidence in integer basis points, evidence references, and auditable allowlist or
revocation controls. First/last-seen values carry an explicit status and reason so an
unknown upstream time is not confused with a missing field.

Only an `accepted_malicious` decision that meets the explicit release policy is
eligible. An active allowlist or revocation excludes the record. Conflicting evidence
or broken control history fails closed rather than selecting a convenient result.

### 4. Deterministic builder boundary

`tools/ergenekon-db-builder` is an offline/server-side build component. It deliberately
has no feed downloader, network client, malware execution path, or private-key signing
API. Its inputs are an explicit registry snapshot, normalized verified records, and a
release specification whose version, sequence, and time are supplied by the release
orchestrator. The deterministic `compile` path does not consult the wall clock or infer
a release sequence. The separate ClamAV importer consults local time only for its coarse
future-date guard described above.

The builder validates eligibility, canonicalizes and sorts all collections, rejects
duplicate or conflicting identities, emits the `.etdb` payload, and creates a manifest
and eligibility audit. Identical canonical inputs produce identical unsigned payload
and signing bytes, independent of input order. The manifest and eligibility audit are
currently validated builder outputs, but the `.etdb` signature does not authenticate
them.

The audit retains all contributing observations even though `.etdb` v1 carries one
deterministically selected primary `SourceReference`. This audit is retained in the
release system so a source record or license decision can locate every derived release.
Each entry also binds the selected observation and license-decision identifiers, while
every contributing observation records its own source/license eligibility outcome and
reason. Indicator-level allowlist, revocation, and validation outcomes remain on the
entry rather than being misrepresented as source-level decisions.

### 5. External signing and assembly

The builder prepares domain-separated canonical bytes and their digest for an external
signer. The Ed25519 private key remains in an offline ceremony or approved HSM-backed
service and is never accepted by the builder, desktop, Agent, or this repository.

The Ed25519 signature covers only the domain-separated canonical `DatabasePayload`.
Assembly accepts only the returned signature and public key, verifies them, serializes
the signed `.etdb`, and verifies the final package again with the same client verifier.
The assembly receipt records the exact package SHA-256, release sequence, record count,
and signer public-key fingerprint, but that receipt is currently an unsigned audit
artifact and must not be treated as a cryptographic binding.

Commands that publish two files use the request, receipt, or import report as the final
completion marker. Consumers must ignore an orphan signing input, package, or candidate
file when its marker is absent. Output files are synchronized before atomic publication;
on Windows, however, parent-directory power-loss durability is not claimed because the
current implementation cannot synchronize that directory entry.

### 6. Publication and client update

An internally signed `.etdb` is not yet authorized for installation. Production
publication also binds the exact package length and digest through TUF roles. The
privileged updater verifies fresh TUF metadata, the exact target bytes, the internal
`.etdb` signature, and protected anti-rollback state before activation. See the
[update trust design](threat-database-update-trust.en.md).

Before provenance can be claimed as cryptographically bound to a release, a separately
signed release attestation or TUF-authenticated custom metadata must bind the manifest
digest to that exact target length and digest. This binding is not implemented by the
current `.etdb` signature or assembly receipt.

## Repository and storage boundary

Only source code, documentation, and harmless synthetic fixtures belong in this
repository. Local working directories named `threat-data/raw`, `threat-data/staged`,
`threat-data/verified`, and `threat-data/release` are ignored as a last-resort safety
net, not as a storage or access-control mechanism. Real data belongs in managed
databases and object storage outside the checkout.

The example registry and JSONL record under `tools/ergenekon-db-builder/examples` are
synthetic contracts. Their hashes, decisions, observations, and evidence are not a
real feed, malware sample, legal approval, or production release authorization.

The current Rust I/O layer rejects links and Windows reparse points found during path
preflight, but it is not yet a hostile-directory, handle-relative no-follow guarantee.
Until OS-specific no-follow opens and race tests exist, the builder must run in an
owner-only workspace whose parent directories are not writable by untrusted users.

## Production gates still required

- Provider contracts and decision evidence reviewed for the intended distribution.
- Authenticated collectors, immutable raw-object storage, and append-only provenance.
- Fixed malicious and benign validation corpora with false-positive release gates.
- Durable source-record-to-release indexing and tested emergency revocation.
- Independently controlled offline/HSM signing ceremony and key rotation.
- A separately signed release attestation or TUF-authenticated custom metadata that
  binds the manifest digest to the exact published target.
- OS-specific handle-relative/no-follow input and output operations with hostile-path
  race tests on Windows, Linux, and macOS.
- TUF repository roles, freshness enforcement, privileged activation, and protected
  anti-rollback state.
- Scale testing against `.etdb` v1's package, record-count, and client-memory limits.
