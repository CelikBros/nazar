# Harmless acquisition verification fixture

[Türkçe](README.tr.md)

This directory proves the networkless collector-registry and acquisition-envelope
contract end to end. Every identity, timestamp, license decision, signature, and
artifact byte is synthetic. It contains no provider data, malware sample, credential,
private key, production approval, or reusable trust root.

The envelope's record identity is a synthetic `hmac-sha256` surrogate. Production
collectors must derive the same field with a protected, source-scoped HMAC key and keep
the raw provider record ID outside immutable envelopes and receipts.

The fixed verification time is deliberate so the signed fixture remains reproducible.
It is not permission to backdate a production verification. A production gateway must
use its trusted clock, protect both checkpoints, and persist the receipt through the
authenticated atomic ingestion transaction.

The artifact keeps its original pre-Nazar bytes because its digest is bound into the
signed envelope. It is a historical compatibility fixture, not current product branding.

From the repository root, run:

```powershell
cargo run -p nazar-db-builder -- verify-acquisition-audit --collector-registry tools/nazar-db-builder/examples/acquisition/collector-registry.synthetic.json --collector-registry-checkpoint tools/nazar-db-builder/examples/acquisition/collector-registry-checkpoint.none.json --collector-root-public-key tools/nazar-db-builder/examples/acquisition/root-public-key.hex --source-registry tools/nazar-db-builder/examples/acquisition/source-registry.synthetic.json --acquisition-envelope tools/nazar-db-builder/examples/acquisition/acquisition-envelope.synthetic.json --acquisition-checkpoint tools/nazar-db-builder/examples/acquisition/acquisition-checkpoint.none.json --artifact tools/nazar-db-builder/examples/acquisition/artifact.synthetic.txt --audit-at-unix 1700000100 --out target/acquisition-receipt.synthetic.json
```

The output is explicitly marked as an operator-supplied historical audit. It is a
preflight receipt, not a live database-acceptance input, database commit, malware
classification, or authorization to release data. The normal `verify-acquisition`
command accepts no caller-selected time and uses the system clock. Both commands refuse
to overwrite an existing output.
