# Current Ergenekon development status

[Türkçe](status.tr.md)

Last updated: July 12, 2026

## Completed foundation

- M0 architecture, threat model, roadmap, and third-party data policy.
- Rust workspace and `core`, `protocol`, `agent`, and `threat-db` crate boundaries.
- Versioned local IPC with a 64 KiB bound and session-token authentication.
- Agent health, file/directory scan, and active-scan cancellation commands.
- Streaming SHA-256 plus file-size, file-count, directory-depth, and reparse-point/symlink controls.
- In-memory threat index using exact SHA-256 matching.
- Signed package reader with canonical data representation, provenance, and Ed25519 `verify_strict` validation.
- Rejection of older packages through a monotonic release sequence.
- Staging, second verification, activation, interrupted-operation recovery, and last-known-good rollback for verified packages.
- Protected owner DACL, peer-process PID query, and user-SID matching for the Windows named pipe.
- A separate `ergenekon-ipc-client` crate and expected Agent PID validation from the Tauri side.
- Tauri sidecar preparation; before development and packaging, the Agent binary is copied under the target-triple sidecar name.
- Desktop Agent status plus native file and folder selection.
- Desktop-managed background scan lifecycle with polling and a user-requested Agent cancellation flow.
- Rate-limited live scan counters for files seen, files scanned, and scanned bytes; no misleading percentage is shown for unknown directory totals.
- Desktop selection, verification, local-store activation of a signed `.etdb` package, followed by Agent restart with the active database.
- A harmless, signed development fixture that proves package activation and an exact-hash detection end to end.

## Verified behavior

The local Windows Agent has answered a health request over real IPC and scanned the
repository `README.md` file. Because the default development database is empty, this
result only proves that the hash was calculated and no known match existed; it does
not claim that the file is safe. An automated end-to-end test also activates the
harmless development fixture and verifies that scanning its paired text file produces
the expected exact-hash detection.

## Work in progress

- An operating-system-protected persistent record of the last accepted release sequence.
- An installer-managed allowed-user SID policy for the future privileged service.
- Incremental directory-result display in the UI.
- Production threat-database signing public-key release management and removal of the development trust root.

## Areas that do not provide protection yet

Real-time protection, automatic quarantine, firewall, VPN, cloud reputation, and the
behavior engine have not been implemented.
