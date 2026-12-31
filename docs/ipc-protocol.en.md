# Nazar local IPC protocol

[Türkçe](ipc-protocol.tr.md)

This document defines the local communication contract between the desktop application
and the separate Nazar Agent process.

## Current transport

The Agent uses a cross-platform local-socket abstraction. On Windows, this layer runs
over a local named pipe. Endpoint names are restricted to the `nazar-` prefix,
lowercase ASCII letters, digits, and hyphens.

## Message framing

- Every message is single-line UTF-8 JSON terminated by a newline.
- The maximum frame is 64 KiB; larger messages are rejected without buffering the complete input.
- Every request carries a protocol version, bounded request identifier, and session token.
- Unknown, malformed, or unsupported messages are rejected with closed error codes.
- Error responses never return file content, tokens, or sensitive system details.

## Session authentication

The session token is the 64-character lowercase hexadecimal representation of 32 random
bytes. The desktop launcher generates a new token for every Agent session. The Tauri
client also validates the expected process identifier for the sidecar. This check cannot work
on macOS, where a local-socket client cannot learn the process identifier of its peer. The Agent
validates the token with a comparison suitable for constant-time checking.

The Windows named pipe is created with a protected DACL that grants no general access
outside SYSTEM, administrators, and the object owner. The peer process identifier from
the connection is opened and its user SID is compared with the Agent user. Effective
user identifiers are compared on Unix platforms.

This model is for the user-privileged Agent. A future privileged system service will not
reuse the channel until installation establishes a separate policy of allowed user SIDs.

## Protocol version 8

- `health`: returns Agent, protocol, platform, and active database status. A verified
  active package is identified by version, signature count, `releaseSequence`, and the
  SHA-256 digest of the exact `.etdb` bytes. An empty development database reports no
  release sequence or package digest. `contentEngine` reports the engine that examines
  file content: `state` is `not_configured`, `checking`, `ready`, `no_signatures` (the engine is
  in order, but there are no signatures yet), or `unavailable`, and `identity` (engine id, program
  version, signature sources, `signatureGeneration`, `signaturesBuiltAt`) is present only in
  `ready`. `signatures` is described under [signature updates](#signature-updates).
- `scan_path`: starts a bounded file or directory scan, emits zero or more
  `scan_progress` responses on the same authenticated connection, then returns a
  completion report or a closed error code. A completed report carries the immutable
  Agent-session database snapshot used for that scan: `databaseVersion`,
  `signatureCount`, `databaseReleaseSequence`, and `databasePackageSha256`. The request
  also carries `maxDurationMs`; the Agent accepts only values from 1 through 900,000 and
  never lets the client raise its own 15-minute cap. A scan that reaches the time or file limit still
  returns a report, always `incomplete`. With `expectedSignatureGeneration` the
  Agent scans with exactly that generation or answers `signature_generation_gone`.
- `scan_quick`: starts a [quick scan](engine-integration.en.md#the-quick-scan). It carries `scanId`, `maxDurationMs` (at most
  600,000), and `expectedSignatureGeneration`, and no path: the Agent alone decides where it looks. Progress, report,
  and cancellation are those of `scan_path`. On Linux and macOS the answer is `quick_scan_unavailable`.
- `cancel_scan`: triggers the cancellation token of an active scan over a separate IPC connection.
- `start_signature_update`: starts an update and answers at once with `signature_update_started`:
  `run`, a number that counts up from the start of the Agent, and `alreadyRunning`. Without
  `agreed: true` it is refused with `signature_update_not_agreed` before anything else is looked at.
- `cancel_signature_update`: ends a running update a moment later; `wasActive` says whether there
  was one.

The quick scan was added to version 8 without a new number, because the desktop and its Agent are always delivered
together. A request of any other protocol version, version 7 included, is answered with
`unsupported_protocol`.

### Scan report

The report keeps coverage, finding, and action apart. A finding never hides a gap, and a
gap never hides a finding. Besides the target, the database identity, and the counters
`filesSeen`, `filesScanned`, and `bytesScanned` it carries:

- `engines[]`: `id` (`nazar-hash` or `clamav`), `programVersion`, `signatureSources[]`
  (`name`, `identity`), `signatureGeneration`, `signaturesBuiltAt` (the newest build date), and
  `status`: `ran`, `not_configured`, `unavailable`, `failed`, or
  `timed_out`. An engine that finished properly and reported errors only about single files
  has `ran`; those files are not examined. A scan can need several runs of the engine; the status is the
  first one that is not `ran`.
- `coverageCounts`: the number of files per class. The sum equals `filesSeen`. From best to
  worst, and the worst observation about a file wins:
  - `examined`: the content engine processed the file, and no gap was noticed.
  - `structureVerified`: a ZIP archive whose structure hides nothing from the engine. This
    is a statement about structure, not about content.
  - `coverageUnverified`: a container Nazar recognises but cannot inspect, a file with an
    archive inside it, or an inspection that could not be finished. When `clamav` is
    `not_configured`, or `unavailable` before it started, only hashes were compared, and no file
    is in a better class than this one.
  - `partiallyExamined`: a part is known to be left out, for example encrypted or ZIP64
    entries, a damaged archive, a RAR archive, additional NTFS data streams, or an exceeded
    engine limit.
  - `notExamined`: unreadable, changed during the scan, with a name that cannot be opened
    safely, not reached before the time limit, or without a properly ended run of the engine.
- `scanNotes[]`: `code` and `count`, for what concerns the scan as a whole and not a single named file. Codes:
  - `time_limit`: the time ran out; `count` files were not examined because of it.
  - `file_limit`: the list of files was cut at `count` files.
  - `engine_stopped`: the engine was given up after failures; `count` files after that were only compared by hash.
  - `signatures_changed`: the signatures were not the same during the whole scan; `count` files are not
    examined because of it.
  - `cloud_only_files`, `cloud_only_folders`: they lie only in the cloud and were left alone. They are not
    in `filesSeen` and not in `coverageCounts`.
  - `other_kind`, `too_large`, `unseen_programs`: only in a quick scan. Files left out because of their kind, which are
    not in `filesSeen`; files left out because of their size, which are `notExamined`; and running programs whose file
    Windows did not show.
- `scope`: `quick` for a quick scan; absent for a chosen place. The target is empty in a quick scan. The desktop refuses a
  report of another scope than it asked for.
- `places[]`: only in a quick scan, one entry for each place in the order of the scan: `place` (`downloads`, `startup`,
  `desktop`, `temporary`, `programs`), `counts` (the classes; over all places they add up to `coverageCounts`), `notReached`
  and `tooLarge` (both part of `notExamined`), `otherKind` and `cloudOnly` (both beside the counts), `withoutEffect`
  (startup entries, not files, that are empty or name a file that does not exist; absent when there is none), and `complete`,
  which is `false` when the place could not be looked through in full.
- `entriesWithoutEffect[]`: the names of the entries that `withoutEffect` counts; absent when there is none. They are no
  gap and change neither `overallCoverage` nor `complete`.
- `fileListComplete`: `false` when the list of files was cut by the time or by the file limit. Then `filesSeen` is
  not the number of all files in the chosen place.
- `overallCoverage`: `incomplete` if any file is partially or not examined, the selection of
  files was cut short or skipped something, a list was cut, a configured engine did not
  complete, or there is a note other than the two about the cloud, `other_kind`, and `unseen_programs`; otherwise
  `unverified` if any file is `coverageUnverified`, there is one of these four notes, the scan is a quick scan, or no content engine is configured; otherwise `no_known_gap`. The Agent alone computes it. A client must not
  show a result as better, and `no_known_gap` does not mean that the files are safe.
- `findings[]`: `path`, `sha256`, `engineId`, `ruleName`.
- `coverageIssues[]`: `path`, `source` (`nazar` or the engine id), `code`. The codes are
  `additional_streams`, `depth_limit_reached`, `entry_unavailable`, `file_changed`,
  `file_too_large`, `file_unavailable`, `link_or_reparse_point_skipped`, `metadata_unavailable`,
  `unsupported_file_type`, `damaged_archive`, `embedded_archive`, `encrypted_content`,
  `inconsistent_archive`, `inspection_failed`, `limit_exceeded`, `unsupported_compression`, `unsupported_container`,
  `zip64_entry`, `changed_during_scan`, `engine_error`, `engine_interrupted`,
  `engine_no_result`, `engine_skipped`, `unreadable`, `unsupported_path`, and, only in a quick scan, `network_place`,
  `startup_entry_without_file`, and `startup_entry_unclear`. For the last two `path` names the entry of the registry or the
  shortcut, never its command line. A container that
  is only `coverageUnverified` because of its type is counted but not listed.
  `additional_streams` and `unsupported_path` can also name a folder: its own streams were not
  read, or it was not entered. `entry_unavailable` names a folder that could not be listed
  completely; the scan goes on without it.
- `actions[]`: always empty, with `actionPolicy` `report_only`: nothing was changed on the
  computer.
- `reportTruncated`: `findings` or `coverageIssues` lack entries because of the limit of
  4,096 entries or of the frame size, or because an engine had more findings for one file than
  the 64 that are kept. Findings are kept first. The coverage counts stay exact.

Names inside archives never appear in a report. When the content engine is configured but was
found unusable before the scan, the classes describe only what the exact-hash engine and the
structure check did, and `overallCoverage` is `incomplete`.

### Content engine

The Agent reads absolute directories from its environment; they are listed under
[configuration](engine-integration.en.md#configuration). With none of them, or with the signature
store alone, the engine is `not_configured`; with only some, or with an invalid one, it is `unavailable`, and the
Agent's log names the setting without its value. The program files are verified in the
background after the start, so `health` is answered at once. A scan requested during that
check waits within its own time budget, and every scan verifies the engine again. `health`
describes the check made after the start, the report describes the scan itself.

### Signature updates

Progress and result of an update are read from `health`, not sent on the connection that started
it. The desktop asks for health anyway, an update can last many minutes, and it must survive the end
of a connection. All times are seconds since 1970. There are only numbers and closed codes: no free
text, path, address, or identifier. Fields without a value are `null`.

| Field of `signatures` | Content |
|---|---|
| `updates` | `available`, or why not: `checking`, `engine_not_configured`, `engine_unavailable`, `developer_folder`, `updater_missing`, `store_unavailable` |
| `activity` | `idle`, `checking`, `downloading`, `waiting_for_scan`, `verifying`, `activating`, `going_back` |
| `generation`, `databases[]` | The active generation and, for `main`, `daily`, and `bytecode`, `version` and `builtAt`; at most three |
| `lastProvenCheck` | When it was last proved that nothing newer than the signatures in use was offered |
| `lastSuccess` | When an update last brought new signatures |
| `lastFailure` | `code` and `at` |
| `waitUntil` | The server is not asked before this time; computed for every answer |
| `clockProblem` | `before_build_date` or `ran_backwards`, by the clock at the time of the answer |
| `notices[]` | `fell_back`, `state_lost`, `state_not_saved`, `leftovers_remain` |
| `lastResult` | The last update since the start of the Agent: `run`, `outcome` (`updated`, `updated_not_newest`, `already_current`, `waiting`, `failed`), `failure`, `at` |
| `wentBack` | A scan could not load the generation: `outcome` (`previous`, `none_left`, `kept`, `failed`) and `at` |

The failure codes are `offline`, `connection_failed`, `server_refused`, `server_error`,
`patch_unavailable`, `damaged_data`, `lower_version`, `refused_generation`, `not_enough_space`,
`cancelled`, `timed_out`, `updater_not_trusted`, `scanner_failed`, `busy`, `store_failed`, and
`unknown`.

A second start while an update runs is answered with the `run` of that update. When updates are not
`available`, a start is answered with `signature_update_unavailable`; while the Agent goes back to
earlier signatures, with `agent_busy`.

**Health and scan.** The desktop binds a report to the engine identity it saw when it reserved the
scan, and an update may put other signatures in place in between. The desktop therefore sends the
generation it saw. If that generation is gone, the Agent answers `signature_generation_gone` at once and
looks at the engine in the background; `contentEngine.state` is `checking` until then. The desktop
reads health until this has ended, at most 30 seconds, and asks once more, within the same time budget and only if nothing but the signatures has changed. A report that
does not match the identity is still refused, and a cancellation in between is not lost.

Agent log lines and error responses contain no scanned file paths.

The Agent creates a monotonic deadline when it accepts `scan_path` or `scan_quick`, includes
registration and progress-callback time in that budget, and passes only the remaining
time to the scanner. Cancellation is checked before timeout, so an explicit user
cancellation remains distinct. The Agent ends the work before the deadline, by a tenth of the
time and at most 20 seconds, and uses the rest for the report. Only when the time was over before the
chosen place could be looked at does it answer `scan_timed_out`. Neither is ever converted into a clean result.

## Operation deadlines and recovery

The client starts one absolute operation deadline before connecting. Control requests
are bounded to 3 seconds. A scan is bounded to the 900,000 ms Agent budget, 600,000 ms for a quick scan, plus 25,000 ms in which
a report may still arrive and a 5,000 ms transport grace period. Connection and request-write phases also have 250 ms and
1-second client-side bounds where the operating-system transport can expose a retryable
state. Waiting for the next response is limited to 10 seconds; validated progress
resets only this idle limit and never the absolute operation deadline.

On Unix, request writes and response reads use a nonblocking stream; partial frame bytes
and exact write offsets survive retries. Windows leaves the accepted pipe mode unchanged
and issues overlapped `ReadFile`/`WriteFile` operations on the existing
`FILE_FLAG_OVERLAPPED` handle. `GetOverlappedResultEx` waits only for the remaining
deadline; on timeout, `CancelIoEx` targets that exact operation and its completion is
drained before the buffer, event, or overlapped state is released. Every retry,
successful I/O, completed frame, and final response rechecks the absolute deadline.

The desktop reserves the 900,000 ms scan deadline (600,000 ms for a quick scan), the 25,000 ms for the report, and the 5,000 ms
transport grace before Agent health/start work. The Agent is told only the first of them. The semantic
deadline of the desktop is the end of the second, so that a report written at the limit is not thrown away. Dispatch, progress, and completion events carry
their sender's monotonic timestamp. The watchdog drains already-queued events before
using consumer wall-clock time, so scheduler delay neither extends the 10-second idle
budget nor rejects a timely queued completion. An event at or beyond the semantic
deadline is timed out even while the IPC client retains only the bounded transport
grace needed to close the operation.

Cancellation intent is persisted before cancellation IPC, takes precedence over every
later worker result, and keeps new scans and database updates blocked while that IPC is
unresolved. Every non-authoritative scan-client error stops only the exact Agent PID
plus process generation bound to the scan. Readiness cleanup, stale health results, and
shutdown use the same generation fence. A kill failure blocks a replacement Agent and
is never reported as a successful recovery.

The completed report is the authoritative scan provenance boundary. Its database
identity comes from the Agent instance that performed the scan, not from a frontend
status value captured before the request. Optional identity fields are absent when no
verified package is active. These fields identify the exact database used; they do not
claim that the database is comprehensive, that a non-match is safe, or that real-time
malware protection is active. The checked-in development fixture remains harmless test
data only.

Each progress response includes the scan identifier, target, current path when known, in a quick scan the current `place`,
files seen, files scanned, and scanned bytes. The Agent rate-limits these events to at
most one every 100 milliseconds for each active request. Counters are observational,
not an estimated percentage: directory scans do not know their final file count before
they finish. After the last file was hashed, the Agent inspects archives and runs the
content engine; during that time it repeats the last counters every second, with the file it
is working on when known, so that the 10-second idle limit is not reached while the engine
silently loads its signatures. The Agent registers at most two concurrent scans.
