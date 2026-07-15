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

## Protocol version 3

- `health`: returns Agent, protocol, platform, and active database status. A verified
  active package is identified by version, signature count, `releaseSequence`, and the
  SHA-256 digest of the exact `.etdb` bytes. An empty development database reports no
  release sequence or package digest.
- `scan_path`: starts a bounded file or directory scan, emits zero or more
  `scan_progress` responses on the same authenticated connection, then returns a
  completion report or a closed error code.
- `cancel_scan`: triggers the cancellation token of an active scan over a separate IPC connection.

Each progress response includes the scan identifier, target, current path when known,
files seen, files scanned, and scanned bytes. The Agent rate-limits these events to at
most one every 100 milliseconds for each active request. Counters are observational,
not an estimated percentage: directory scans do not know their final file count before
they finish. The Agent registers at most two concurrent scans.
