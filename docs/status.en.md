# Current Nazar development status

[Türkçe](status.tr.md)

Last updated: 31 December 2026

## Direction decision

The project's direction was decided on 30 December 2026; the purpose, stages, and risks
are in the [roadmap](roadmap.en.md). Stage 1, the ClamAV experiment outside the product, was
completed on the same day, and the project owner decided to continue. Stage 2, attaching the
engine, was completed and merged on the same day as well. Stage 3, signature updates, was
completed on 31 December. What both have added is listed below. Everything related to ClamAV exists for development only: nothing of it is
shipped to users, and it is not protection.

## Completed foundation

- M0 architecture, threat model, roadmap, and third-party data policy.
- Rust workspace and `core`, `protocol`, `agent`, and `threat-db` crate boundaries.
- Versioned local IPC v8 with a 64 KiB bound, session-token authentication, and bounded
  operations. A scan that reaches its time or file limit returns an incomplete report.
- Agent health, file/directory scan, and active-scan cancellation commands.
- Streaming SHA-256 plus file-size, file-count, directory-depth, monotonic total-duration,
  and reparse-point/symlink controls.
- In-memory threat index using exact SHA-256 matching.
- Signed package reader with canonical data representation, provenance, Ed25519
  `verify_strict` validation, and SHA-256 identity over the exact package bytes.
- A networkless `nazar-db-builder` boundary with strict source/license and
  normalized-indicator contracts, deterministic release preparation, and an external
  signing interface that accepts no private key. This is build infrastructure, not a
  production feed or signing service; see the
  [threat-data production pipeline](threat-data-pipeline.en.md).
- A bounded, networkless ClamAV `.hsb` SHA-256 importer that preserves exact artifact
  provenance and produces review-required candidates only. Legacy hashes, wildcard
  records, pattern signatures, bytecode, and CVD/CLD unpacking remain outside this
  adapter, and the example ClamAV source stays disabled pending explicit rights.
- A networkless, offline-root-signed collector registry and acquisition-envelope
  verification contract with exact source, license, adapter, stream, object, length,
  and digest binding. Collector authentication does not mark data as malicious or
  release-approved; see the
  [acquisition trust contract](acquisition-trust.en.md).
- A fixed binary source/license-policy signature codec with a checked-in golden vector,
  bounded O(n log n) license-chain validation, strict `hmac-sha256` upstream-record
  surrogates, and fail-closed persistence directives that distinguish live candidates,
  existing-acceptance lookup, and operator-time historical audits.
- A metadata-only PostgreSQL acquisition-ledger migration and integration test that
  reject replay, fork, sequence gaps, broken previous hashes, unverified objects,
  conflicting idempotency keys, path-shaped object handles, and runtime mutation.
- Head verification rebuilds all three object-replica commitments from immutable
  snapshots before rehashing the ledger head; PostgreSQL 18 integration tests include
  owner-level trigger-bypass tampering. The pinned CI service is configured to run this
  contract on every change.
- Builder output publication is atomic and no-replace on Windows, including an
  adversarial two-publisher race test.
- Rejection of non-increasing packages relative to the intact active-store release sequence.
- Staging, second verification, activation, interrupted-operation recovery, and a
  store-level last-known-good rollback primitive for verified packages. Agent restart
  failure is not yet an end-to-end automatic rollback transaction.
- Protected owner DACL, peer-process PID query, and user-SID matching for the Windows named pipe.
- A separate `nazar-ipc-client` crate and expected Agent PID validation from the Tauri side.
- Tauri sidecar preparation; before development and packaging, the Agent binary is copied under the target-triple sidecar name.
- Desktop Agent status plus native file and folder selection.
- Desktop-managed queued, running, completed, cancelled, timed-out, and failed scan
  states, with polling and a user-requested Agent cancellation flow.
- Rate-limited live scan counters for files seen, files scanned, and scanned bytes; no misleading percentage is shown for unknown directory totals.
- Desktop selection, verification, local-store activation of a signed `.etdb` package, followed by Agent restart with the active database.
- IPC protocol v8 Agent health reports the active package `releaseSequence` and exact
  package SHA-256 identity in addition to its version and signature count. Every
  completed scan report carries the same immutable Agent-session database snapshot, so
  result provenance does not depend on a pre-scan frontend status snapshot.
- A 15-minute semantic scan budget reserved before Agent startup, a 3-second
  control-operation limit, a 10-second response-idle limit, 25 seconds in which the
  report may still arrive, and a 5-second scan transport grace. The Agent receives only the remaining semantic budget.
- Deadline-safe IPC transport: Unix uses nonblocking I/O; Windows uses overlapped
  `ReadFile`/`WriteFile`, `GetOverlappedResultEx`, and exact-operation `CancelIoEx`.
  Partial frames and write offsets survive retries, and successful paths recheck expiry.
- A sender-timestamped desktop watchdog enforces the reservation-origin 900-second
  boundary with its 25 seconds for the report, a bounded 5-second transport closeout, and the idle boundary.
  Queued events are drained before wall-clock expiry. Unresolved cancellation IPC
  blocks new work, every uncertain scan transport result stops only the exact Agent PID
  plus process generation, and kill failure blocks replacement without reporting
  success.
- A harmless, signed development fixture that proves package activation and an exact-hash detection end to end.
- A development-only, one-click harmless scan that embeds the signed fixture and sample
  but still uses the real database verification, Agent restart, IPC, and scan path.
- Development builds accept general file/folder scan commands at the native Tauri boundary
  only while the content engine is ready; builds of other channels hand the Agent no engine
  settings. The managed harmless-sample cache is bounded to eight
  exact-name files without touching unrelated entries.
- Channel-separated database trust stores. Development accepts only the exact pinned
  harmless package; preview and stable builds require an externally supplied,
  non-development public key at build time.
- The pinned development package identity is rechecked by both desktop status loading
  and the Agent, so replacing `active.etdb` with another package signed by the public
  demo key fails closed.
- An atomic database-update-to-scan handoff plus immutable per-result provenance for
  the harmless demo. The desktop result adds the build-selected trust mode, while the
  completed Agent report authoritatively supplies database version, signature count,
  release sequence, and exact package SHA-256.
- A packaged Windows GUI smoke harness that uses an isolated development-only runtime
  data root, performs two real harmless scans, verifies database/Agent identity and
  fixed-shell overflow, then verifies clean desktop and Agent shutdown.
- A soft, fixed desktop command center with Home and Scan workspaces, one primary
  action contextual to the current state, and functional Security, Network & Privacy,
  Nazar Intelligence, Activity Center, and Roadmap catalog pages.
- A versioned product catalog that keeps the M0–M7 security gates, threat database, detection depth, real-time protection, quarantine, firewall, VPN, activity scope, and Nazar Intelligence visible without presenting any planned module as active protection.
- A build-time-complete mapping of every user-facing capability into one of four visible
  product areas; removing a promised capability from the interface fails TypeScript.
- No page-level scrolling on Home, Scan, product-area catalogs, or Roadmap at the
  supported minimum 980x680 viewport; long results scroll within their own panel.
- A bilingual [desktop interface contract](interface-design.en.md) that defines the
  native layout, accessibility requirements, originality boundary, and the rule that
  M7 AI plans must never appear as active protection.
- A persistent development-preview disclosure that states active endpoint protection is
  unavailable, while distinguishing a running Agent from actual product protection.
- Runtime build provenance showing the semantic version, deterministic Git/local build
  identifier, release channel, build profile, and platform; CI also prevents Cargo,
  npm, and Tauri version drift.
- The user interface describes the current method explicitly as exact SHA-256 known-hash matching; a no-match result is not converted into a claim that a file is safe.
- Stable, localized summary labels for scan issues and errors; affected paths remain in the results, while raw error codes and lower-layer messages appear only under Technical details. Incomplete, cancelled, or limit-truncated scans are not presented as green success states.
- An honest user-facing readiness model that distinguishes status checks, missing database setup, on-demand scan readiness, degraded state, and an unavailable Agent; scan actions stay disabled until the running Agent reports the same nonzero database version, signature count, `releaseSequence`, and exact package SHA-256 identity as the activated local package.
- Native file/folder scan commands enforce the same readiness rule independently of
  the frontend. An incomplete identity is rejected before the native picker opens;
  after selection, the Agent generation reverified under the database-change guard is
  pinned through reservation and IPC dispatch. A completed report is rejected unless
  it carries the same version, release sequence, package SHA-256, and signature count,
  and only its bound Agent generation is stopped on mismatch.
- Detection and unscanned-item lists in completed scans initially show eight entries;
  each list reveals independently in controlled, progressively larger batches,
  announces the remaining count live, and moves keyboard focus to completion status
  when its final button disappears. The 4,096-entry report limit is reachable in 13
  reveal actions, with no action adding more than 512 entries.
- A tightened desktop content security policy without inline-style permission and with object, frame, form, and base-URI restrictions.
- Explicit, idempotent Agent sidecar shutdown when the Tauri application exits.
- A Vite-independent standalone desktop build command using the embedded production frontend.
- Windows, Linux, and macOS continuous-integration jobs for formatting, sidecar preparation, Rust tests, Clippy, and the frontend build.

### Added by stage 2 (development only)

Details and limits are in [scan engine integration](engine-integration.en.md).

- An engine boundary (`nazar-engine`) with a ClamAV 1.5.5 adapter: one confined scanner process
  per scan, program files checked against a pinned manifest, and a run accepted as complete only
  with proof. There is a manifest only for Windows x64, so ClamAV can be used only there today.
- A coverage inspector (`nazar-coverage`) that recognises containers and checks the structure of
  ZIP archives without decompressing them. It reports, among others, encrypted and ZIP64 entries,
  unsupported compression, truncated archives, data hidden between entries, and archives inside
  files of another kind. It does not notice damaged compressed data in a well-formed archive.
- Closed gaps in which an incomplete examination could look complete: names that Windows would
  change, NTFS data streams, files exchanged with their time restored, signature files that are
  empty or change during the run, and more findings than are kept for a file. A subfolder that
  cannot be listed is now a gap instead of the end of the scan, and the Agent removes run
  directories that a killed Agent left behind.
- An IPC report that keeps coverage, finding, and action apart: five coverage classes, an
  overall level computed only by the Agent, and an action list that is always empty.
- Agent orchestration of the exact-hash engine, the coverage inspector, and the optional content
  engine, including detection of files that change during the scan. Without a configured engine
  the overall coverage is `unverified` at best, and no file counts as `examined`.
- The desktop's result screen shows coverage, finding, and action separately and names files that
  were not fully examined.

### Added by stage 3 (development only)

- A signature store with an updater: official signatures are fetched by `freshclam`, verified by the
  scanner on a copy, and put in place in one step; the previous ones are kept.
- The Agent scans with the store, updates it on request, reports state and result over IPC v8, and
  goes back when the engine cannot load the signatures. Updates never hold up a scan.
- The desktop keeps the consent and the schedule. Its screens ask for the consent, show the date, age,
  and state of the signatures, and start, cancel, and switch off updates in Turkish and English.
- The home page warns about signatures older than seven days, and a scan result names the date of the
  signatures it used. Old signatures never block a scan.
- What was broken on purpose and still works: an Agent killed in every phase of an update, servers that
  cut, stall, refuse, redirect, or never end, signature files changed by hand, a wrong clock, two Agents
  on one store, and twenty updates in a row. The Agent, its scanner, and its updater end with a desktop
  that was killed.
- The tests use a server on the same machine and the screens were checked with substituted answers.
- On 31 December 2026 a first update from the official server was started from the window on Windows:
  consent, download, proof with the scanner, and activation took about half a minute, and a scan of the
  harmless sample then ran with those signatures. Fetching only a changed part from the official server
  has not been tried yet.

### Added by stage 4 (development and trial installer only)

- A result screen that states coverage in numbers. It names the files that could not be examined, why, and
  what can be done. For a file that matched there is no advice that would open or run it.
- A scan history: one file per scan with its beginning, its end, the chosen path, and the report. Interrupted
  and unreadable records are shown as such. The records stay on this computer, in the user's local application
  data; they are not encrypted, so other programs of the same user can read them.
- The history is on from the beginning; it can be deleted one by one or as a whole, and switched off. At most
  500 scans are kept. Records older than 90 days are deleted when Nazar starts or after a scan. Because a clock
  can be wrong, deletion takes two looks a day apart; when Nazar is not opened for long, a record can stay longer.
- A report as a text file. File names and paths are left out unless the user adds them; the preview is the very
  text that is saved. Nazar sends the report nowhere.
- An unpublished, unsigned [trial installer](engine-integration.en.md#trial-installer-for-windows) for Windows.
- **Known gaps:** a scan ends after 15 minutes or 100,000 files, so a large folder is examined only in part, and the
  scan cannot be continued later. Files that the cloud program takes off the computer during the scan can still be
  downloaded, and the drive of a cloud program that looks like an ordinary disk is not recognised
  ([details](engine-integration.en.md#files-that-lie-only-in-the-cloud)). Microsoft WebView2, which draws the window, opens connections of its own that Nazar does not ask for.

### Added by stage 4a (development only)

- A [quick scan](engine-integration.en.md#the-quick-scan) on Windows: Downloads, what starts with the system,
  Desktop, the person's temporary files, and the files of the running programs, in at most ten minutes. The result
  says of each place how many files were examined, left out, or not reached. At best it says that no match was
  found in the quick scan, never that the computer is clean.
- USB sticks and memory cards are offered by name on the scan page. External hard disks are not among them; they
  are scanned with "Choose a folder".
- Files that lie only in the cloud are left alone, counted on their own, and named as a number in the result.
  Before a scan of a network drive or of a cloud program's drive the desktop asks, because files may be downloaded.
- A scan that reaches the time or file limit shows everything done until then and says how many files are missing.
  Findings are kept. The content engine works in parts, so a stop loses the examination of one part at most.
- The scan history keeps these notes and says which scans were quick scans. Records written before stay readable.
- **Known gaps of the quick scan:** it does not look at services, scheduled tasks, memory, loaded libraries, or
  browser extensions, nor at files of other kinds such as pictures, films, and plain text. It cannot see the files
  of programs that run with higher rights; it only counts them. A startup entry that cannot be
  resolved makes the result incomplete, on some computers every time; one that is empty or names a file that does not
  exist only gets counted. A large Downloads folder is not
  finished in its time; the newest files come first. The time shares and the size limit rest on measurements on one
  computer. It was run once on a real computer; the division of the time was corrected after that and has not
  been tried there again. The list of sticks has not been tried with a real one. On Linux and macOS there is neither.

## Verified behavior

The local Windows Agent has answered a health request over real IPC and scanned the
repository `README.md` file. Because an empty database cannot recognize threats, that
result only proves hashing and transport; it does not claim that the file is safe. The
packaged Windows GUI smoke test activates the exact pinned harmless fixture, scans
two separately materialized copies through the real database, Agent, IPC, and UI chain,
and receives the expected exact-hash demo detection both times. It also verifies that
the fixed shell does not overflow, the activated database, Agent health, and completed
scan result report the same package identity, the desktop exits with code 0, and the
Agent terminates. This proves the harmless fixture's transport and identity chain, not
real-malware coverage or endpoint protection.

The complete verification run of July 2026 passed: the Rust and Tauri tests, workspace Clippy
with warnings denied, the frontend production build, the interface contract, the packaged GUI
smoke test, the PostgreSQL 18.4 migration/integration suite, the harmless acquisition CLI
fixture, and `npm audit` (zero reported vulnerabilities). The test counts recorded then are no
longer current, because stages 2 and 3 have added tests.

On 30 December 2026 the tests of the new crates and of the Agent passed on Windows with the GNU
toolchain and in continuous integration on Linux and macOS. The tests with the real ClamAV run
only where the engine is present: they passed on a Windows development machine and do not run in
continuous integration. They use harmless signatures and files of our own and prove the reporting
of gaps and failures, not the detection of malware. The packaged GUI smoke test described above
passed with IPC v7 on 31 December 2026 on the same machine, without a content engine.

The local Windows GNU Tauri test executable needs the generated
Common Controls v6 resource linked explicitly; this was applied only to the test run
and removed from the product build script afterward.

## Work in progress

- Stages 4–8, up to quarantine, have not started; their order and completion
  gates are in the [roadmap](roadmap.en.md).
- A privileged-service-owned persistent release state that protects the package digest
  identity now carried end to end; the current user-owned preview store is not a
  complete anti-rollback boundary. The production target is documented in the
  [update trust design](threat-database-update-trust.en.md).
- An installer-managed allowed-user SID policy for the future privileged service.
- Stream in-progress directory-scan results into the UI before the scan completes.
  Controlled disclosure of completed reports is now implemented.
- OS-specific cancellable file I/O for finer-grained recovery inside the scanner. The
  current process-isolated watchdog stops the bound Agent if a blocking filesystem call
  does not return.
- Adding a checked-in convenience command for the local Windows GNU Common Controls test
  resource linkage; the underlying Tauri tests passed with that explicit test-only
  linkage in July 2026.
- Preview/stable threat-database signing-key release management. The reproducible
  development root is confined to the pinned harmless package and isolated demo store.
- Private collectors, managed raw/verified storage, approved real-source rights
  decisions, production runtime roles and RLS, an offline/HSM signer, externally signed
  ledger checkpoints, and TUF-backed publication. The checked-in verifier and SQL are
  contracts for that isolated deployment, not a live feed service.

## Areas that do not provide protection yet

Real-time protection, automatic quarantine, firewall, VPN, cloud reputation, and the
behavior engine have not been implemented.
