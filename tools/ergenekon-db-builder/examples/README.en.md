# Synthetic database-builder examples

[Türkçe](README.tr.md)

These files demonstrate the strict source-registry and normalized SHA-256 contracts.
They contain no real malware sample, threat-feed record, credential, contractual
approval, or production signing key.

`synthetic-fixture` is the only approved example source. Its hashes and evidence are
invented test values. The ClamAV, MalwareBazaar, and ThreatFox entries are deliberately
disabled and `pending`; their all-zero terms digests are explicit placeholders, not
digests of reviewed terms. Their data remains ineligible until commercial,
derived-indicator, original-data redistribution, and derived-data redistribution rights
for the intended material and delivery model are documented and approved.

From the repository root, compile the synthetic unsigned bundle with:

```powershell
cargo run -p ergenekon-db-builder -- compile --registry tools/ergenekon-db-builder/examples/source-registry.example.json --policy tools/ergenekon-db-builder/examples/release-policy.example.json --build tools/ergenekon-db-builder/examples/build-spec.example.json --indicators tools/ergenekon-db-builder/examples/normalized.synthetic.jsonl --out target/synthetic-bundle.json
```

The command performs no network access and no signing. It creates a new file and
refuses to overwrite an existing output; remove or rename the synthetic output before
running the example again. The external-signing steps require a separate test public
key and signer and are intentionally not supplied by these examples.

The separate [harmless acquisition fixture](acquisition/README.en.md) exercises the
offline-root collector registry, source-policy binding, collector envelope, and exact
artifact verification. It contains signatures and public keys only; no private key.
