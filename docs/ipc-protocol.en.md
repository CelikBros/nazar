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

## Protocol version 6

- `health`: returns Agent, protocol, platform, and active database status. A verified
  active package is identified by version, signature count, `releaseSequence`, and the
  SHA-256 digest of the exact `.etdb` bytes. An empty development database reports no
  release sequence or package digest. `contentEngine` reports the engine that examines
  file content: `state` is `not_configured`, `checking`, `ready`, or `unavailable`, and
  `identity` (engine id, program version, signature sources) is present only in `ready`.
- `scan_path`: starts a bounded file or directory scan, emits zero or more
  `scan_progress` responses on the same authenticated connection, then returns a
  completion report or a closed error code. A completed report carries the immutable
  Agent-session database snapshot used for that scan: `databaseVersion`,
  `signatureCount`, `databaseReleaseSequence`, and `databasePackageSha256`. The request
  also carries `maxDurationMs`; the Agent accepts only values from 1 through 900,000 and
  never lets the client raise its own 15-minute cap.
- `cancel_scan`: triggers the cancellation token of an active scan over a separate IPC connection.

A request of any other protocol version, version 5 included, is answered with
`unsupported_protocol`.

### Scan report

The report keeps coverage, finding, and action apart. A finding never hides a gap, and a
gap never hides a finding. Besides the target, the database identity, and the counters
`filesSeen`, `filesScanned`, and `bytesScanned` it carries:

- `engines[]`: `id` (`nazar-hash` or `clamav`), `programVersion`, `signatureSources[]`
  (`name`, `identity`), and `status`: `ran`, `not_configured`, `unavailable`, `failed`, or
  `timed_out`. An engine that finished properly and reported errors only about single files
  has `ran`; those files are not examined.
- `coverageCounts`: the number of files per class. The sum equals `filesSeen`. From best to
  worst, and the worst observation about a file wins:
  - `examined`: no gap was noticed.
  - `structureVerified`: a ZIP archive whose structure hides nothing from the engine. This
    is a statement about structure, not about content.
  - `coverageUnverified`: a container Nazar recognises but cannot inspect, a file with an
    archive inside it, or an inspection that could not be finished.
  - `partiallyExamined`: a part is known to be left out, for example encrypted or ZIP64
    entries, a damaged archive, a RAR archive, additional NTFS data streams, or an exceeded
    engine limit.
  - `notExamined`: unreadable, changed during the scan, with a name that cannot be opened
    safely, or without an engine result.
- `overallCoverage`: `incomplete` if any file is partially or not examined, the selection of
  files was cut short or skipped something, a list was cut, or a configured engine did not
  complete; otherwise `unverified` if any file is `coverageUnverified` or no content engine
  is configured; otherwise `no_known_gap`. The Agent alone computes it. A client must not
  show a result as better, and `no_known_gap` does not mean that the files are safe.
- `findings[]`: `path`, `sha256`, `engineId`, `ruleName`.
- `coverageIssues[]`: `path`, `source` (`nazar` or the engine id), `code`. The codes are
  `additional_streams`, `depth_limit_reached`, `entry_unavailable`, `file_changed`,
  `file_too_large`, `file_unavailable`, `link_or_reparse_point_skipped`, `metadata_unavailable`,
  `unsupported_file_type`, `damaged_archive`, `embedded_archive`, `encrypted_content`,
  `inconsistent_archive`, `inspection_failed`, `limit_exceeded`, `unsupported_compression`, `unsupported_container`,
  `zip64_entry`, `changed_during_scan`, `engine_error`, `engine_interrupted`,
  `engine_no_result`, `engine_skipped`, `unreadable`, and `unsupported_path`. A container that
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

The Agent reads the absolute directories `NAZAR_CLAMAV_ENGINE_DIR`, `NAZAR_CLAMAV_DB_DIR`,
and `NAZAR_CLAMAV_TEMP_DIR` from its environment. With none of them the engine is
`not_configured`; with only some, or with an invalid one, it is `unavailable`, and the
Agent's log names the setting without its value. The program files are verified in the
background after the start, so `health` is answered at once. A scan requested during that
check waits within its own time budget, and every scan verifies the engine again. `health`
describes the check made after the start, the report describes the scan itself.

Agent log lines and error responses contain no scanned file paths.

The Agent creates a monotonic deadline when it accepts `scan_path`, includes
registration and progress-callback time in that budget, and passes only the remaining
time to the scanner. Cancellation is checked before timeout, so an explicit user
cancellation remains distinct. A duration breach returns `scan_timed_out` without a
completion report; it is never converted into a no-match or clean result.

## Operation deadlines and recovery

The client starts one absolute operation deadline before connecting. Control requests
are bounded to 3 seconds. A scan is bounded to the 900,000 ms Agent budget plus a 5,000
ms transport grace period. Connection and request-write phases also have 250 ms and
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

The desktop reserves the 900,000 ms semantic scan deadline and its 5,000 ms transport
grace before Agent health/start work. Dispatch, progress, and completion events carry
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

Each progress response includes the scan identifier, target, current path when known,
files seen, files scanned, and scanned bytes. The Agent rate-limits these events to at
most one every 100 milliseconds for each active request. Counters are observational,
not an estimated percentage: directory scans do not know their final file count before
they finish. After the last file was hashed, the Agent inspects archives and runs the
content engine; during that time it repeats the last counters every second, with the file it
is working on when known, so that the 10-second idle limit is not reached while the engine
silently loads its signatures. The Agent registers at most two concurrent scans.
