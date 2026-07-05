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
bytes. The future desktop launcher generates a new token for every Agent session. The
Agent validates it with a comparison suitable for constant-time checking.

An explicit Windows user ACL and peer-process identity check for the named pipe have not
yet been implemented. The current channel is therefore a development foundation and is
not considered sufficient for a privileged system service.

## Protocol version 1

The only implemented command is `health`. Its response contains the Agent version,
protocol version, and platform. Scan commands will be added as a separate protocol change.
