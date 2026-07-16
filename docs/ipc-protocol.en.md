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

## Protocol version 4

- `health`: returns Agent, protocol, platform, and active database status. A verified
  active package is identified by version, signature count, `releaseSequence`, and the
  SHA-256 digest of the exact `.etdb` bytes. An empty development database reports no
  release sequence or package digest.
- `scan_path`: starts a bounded file or directory scan, emits zero or more
  `scan_progress` responses on the same authenticated connection, then returns a
  completion report or a closed error code. A completed report carries the immutable
  Agent-session database snapshot used for that scan: `databaseVersion`,
  `signatureCount`, `databaseReleaseSequence`, and `databasePackageSha256`.
- `cancel_scan`: triggers the cancellation token of an active scan over a separate IPC connection.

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
