# Ergenekon local IPC protocol

[Türkçe](ipc-protocol.tr.md)

This document defines the local communication contract between the desktop application
and the separate Ergenekon Agent process.

## Current transport

The Agent uses a cross-platform local-socket abstraction. On Windows, this layer runs
over a local named pipe. Endpoint names are restricted to the `ergenekon-` prefix,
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
client also validates the expected process identifier for the sidecar. The Agent
validates the token with a comparison suitable for constant-time checking.

The Windows named pipe is created with a protected DACL that grants no general access
outside SYSTEM, administrators, and the object owner. The peer process identifier from
the connection is opened and its user SID is compared with the Agent user. Effective
user identifiers are compared on Unix platforms.

This model is for the user-privileged Agent. A future privileged system service will not
reuse the channel until installation establishes a separate policy of allowed user SIDs.

## Protocol version 5

- `health`: returns Agent, protocol, platform, and active database status. A verified
  active package is identified by version, signature count, `releaseSequence`, and the
  SHA-256 digest of the exact `.etdb` bytes. An empty development database reports no
  release sequence or package digest.
- `scan_path`: starts a bounded file or directory scan, emits zero or more
  `scan_progress` responses on the same authenticated connection, then returns a
  completion report or a closed error code. A completed report carries the immutable
  Agent-session database snapshot used for that scan: `databaseVersion`,
  `signatureCount`, `databaseReleaseSequence`, and `databasePackageSha256`. The request
  also carries `maxDurationMs`; the Agent accepts only values from 1 through 900,000 and
  never lets the client raise its own 15-minute cap.
- `cancel_scan`: triggers the cancellation token of an active scan over a separate IPC connection.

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
they finish. The Agent registers at most two concurrent scans.
