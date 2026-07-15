# Current Ergenekon development status

[Türkçe](status.tr.md)

Last updated: July 15, 2026

## Completed foundation

- M0 architecture, threat model, roadmap, and third-party data policy.
- Rust workspace and `core`, `protocol`, `agent`, and `threat-db` crate boundaries.
- Versioned local IPC with a 64 KiB bound and session-token authentication.
- Agent health, file/directory scan, and active-scan cancellation commands.
- Streaming SHA-256 plus file-size, file-count, directory-depth, and reparse-point/symlink controls.
- In-memory threat index using exact SHA-256 matching.
- Signed package reader with canonical data representation, provenance, Ed25519
  `verify_strict` validation, and SHA-256 identity over the exact package bytes.
- A networkless `ergenekon-db-builder` boundary with strict source/license and
  normalized-indicator contracts, deterministic release preparation, and an external
  signing interface that accepts no private key. This is build infrastructure, not a
  production feed or signing service; see the
  [threat-data production pipeline](threat-data-pipeline.en.md).
- A bounded, networkless ClamAV `.hsb` SHA-256 importer that preserves exact artifact
  provenance and produces review-required candidates only. Legacy hashes, wildcard
  records, pattern signatures, bytecode, and CVD/CLD unpacking remain outside this
  adapter, and the example ClamAV source stays disabled pending explicit rights.
- Rejection of non-increasing packages relative to the intact active-store release sequence.
- Staging, second verification, activation, interrupted-operation recovery, and a
  store-level last-known-good rollback primitive for verified packages. Agent restart
  failure is not yet an end-to-end automatic rollback transaction.
- Protected owner DACL, peer-process PID query, and user-SID matching for the Windows named pipe.
- A separate `ergenekon-ipc-client` crate and expected Agent PID validation from the Tauri side.
- Tauri sidecar preparation; before development and packaging, the Agent binary is copied under the target-triple sidecar name.
- Desktop Agent status plus native file and folder selection.
- Desktop-managed queued, running, completed, cancelled, and failed scan states, with polling and a user-requested Agent cancellation flow.
- Rate-limited live scan counters for files seen, files scanned, and scanned bytes; no misleading percentage is shown for unknown directory totals.
- Desktop selection, verification, local-store activation of a signed `.etdb` package, followed by Agent restart with the active database.
- IPC protocol v3 Agent health reports the active package `releaseSequence` and exact
  package SHA-256 identity in addition to its version and signature count.
- A harmless, signed development fixture that proves package activation and an exact-hash detection end to end.
- A v3 desktop command center with fixed Home and Scan workspaces, one primary action contextual to the current state, and a functional Roadmap workspace that separates working operations from planned product modules.
- A versioned product catalog that keeps the M0–M7 security gates, threat database, detection depth, real-time protection, quarantine, firewall, VPN, activity scope, and Ergenekon intelligence visible without presenting any planned module as active protection.
- No page-level scrolling on Home, Scan, or Roadmap at the supported minimum `980x680` viewport; long scan results scroll within their own panel.
- The user interface describes the current method explicitly as exact SHA-256 known-hash matching; a no-match result is not converted into a claim that a file is safe.
- Stable, localized summary labels for scan issues and errors; affected paths remain in the results, while raw error codes and lower-layer messages appear only under Technical details. Incomplete, cancelled, or limit-truncated scans are not presented as green success states.
- An honest user-facing readiness model that distinguishes status checks, missing database setup, on-demand scan readiness, degraded state, and an unavailable Agent; scan actions stay disabled until the running Agent reports the same nonzero database version, signature count, `releaseSequence`, and exact package SHA-256 identity as the activated local package.
- A tightened desktop content security policy without inline-style permission and with object, frame, form, and base-URI restrictions.
- Explicit, idempotent Agent sidecar shutdown when the Tauri application exits.
- A Vite-independent standalone desktop build command using the embedded production frontend.
- Windows, Linux, and macOS continuous-integration jobs for formatting, sidecar preparation, Rust tests, Clippy, and the frontend build.

## Verified behavior

The local Windows Agent has answered a health request over real IPC and scanned the
repository `README.md` file. Because the default development database is empty, this
result only proves that the hash was calculated and no known match existed; it does
not claim that the file is safe. An automated end-to-end test also activates the
harmless development fixture and verifies that scanning its paired text file produces
the expected exact-hash detection. All 89 non-Tauri Rust tests and workspace Clippy
checks pass. On this Windows host, the 12 Tauri unit tests are currently blocked before
test execution by a local WebView2 test-loader entry-point error; the optimized
standalone application still builds, opens with the Vite port closed, and terminates
its Agent sidecar on a normal window close.

## Work in progress

- A privileged-service-owned persistent release state that protects the package digest
  identity now carried end to end; the current user-owned preview store is not a
  complete anti-rollback boundary. The production target is documented in the
  [update trust design](threat-database-update-trust.en.md).
- An installer-managed allowed-user SID policy for the future privileged service.
- Incremental directory-result display in the UI.
- Diagnosis or CI reproduction of the local Windows WebView2 Tauri-test loader failure.
- Production threat-database signing public-key release management and removal of the development trust root.
- Private collectors, managed raw/verified storage, approved real-source rights
  decisions, an offline/HSM signer, and TUF-backed publication.

## Areas that do not provide protection yet

Real-time protection, automatic quarantine, firewall, VPN, cloud reputation, and the
behavior engine have not been implemented.
