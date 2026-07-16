# Development scan fixture

[Türkçe](README.tr.md)

This directory contains a harmless, reproducible end-to-end test fixture for the
Ergenekon development preview. It is not malware, a threat feed, or a production
signature package.

## Contents

- `sample-scan-file.txt`: plain text with no harmful behavior.
- `development-sample-1.etdb`: an Ed25519-signed development database containing
  exactly the SHA-256 hash of that text file.

## Manual verification

The preferred path in a development build is **Run harmless test scan** on Home or
Scan. The application verifies the exact pinned package, keeps it in the isolated demo
store, materializes the harmless text under its cache directory, restarts the Agent,
and runs the real scan chain. A different active database is never replaced silently.

The repository-assisted path remains available:

1. Start the desktop application with `npm.cmd run tauri dev`.
2. In **Threat database**, select and activate `development-sample-1.etdb`.
3. Open **Scan**, select `sample-scan-file.txt`, and start a scan.
4. The result must report one known match named `Development.Sample.Detection`.

The package is signed by the public development trust root embedded in the preview.
That key is intentionally not a production trust root; anyone can reproduce this
fixture. The development client therefore pins the exact package SHA-256 and uses a
separate demo store. Preview and stable builds require a different externally supplied
public key. Do not distribute this package as threat intelligence and do not use it to
make a protection claim.
