# Initial Ergenekon architecture

[Türkçe](architecture.tr.md)

This document defines the boundaries of the first desktop foundation. A planned
module is never presented as implemented or providing protection.

## Components

### Desktop UI

The unprivileged user interface built with Tauri 2, React, and TypeScript. It
loads no remote web content and grants no shell, file-system, or URL-opening access
to the frontend. File selection is performed by a Rust command through the native
operating-system dialog.

### Tauri bridge

The narrow command boundary between the interface and Rust. The current version
reads dashboard state, reads Agent health, and manages a user-selected file or folder
scan. A scan runs as a desktop-managed background job so the frontend can poll its
lifecycle and request cancellation without spawning processes itself. The Agent
sidecar is started from Rust; the frontend does not run shell commands. The frontend
makes no security decisions. The Agent supplies rate-limited live counters for files
seen, files scanned, and bytes scanned. The UI never presents those counters as a
percentage because a directory's final size is not known before traversal completes.

### Ergenekon Agent

The future standalone service boundary for scanning, real-time protection, quarantine,
firewall, and VPN operations. It will not be embedded in the Tauri process. In the first
vertical slice the Agent runs as a separate process with user privileges. M3 introduces
a narrower privileged database-update authority before other platform protection
features; the user Agent must not choose that authority's trust root or store path. The
desktop currently connects to the preview Agent with a per-session random token and an
expected process ID.

### Threat database

The signed, versioned, and rollback-capable Ergenekon threat database. Raw
third-party data will not be delivered directly to clients. The desktop interface
activates only `.etdb` packages verified with a public key into the local store;
the first preview uses a development trust root that must be replaced before a
production release.
The production metadata, protected state, activation, and rollback boundary is defined
in the [threat database update trust design](threat-database-update-trust.en.md).
The private-collector, deterministic-build, external-signing, and publication boundary
is defined in the [threat-data production pipeline](threat-data-pipeline.en.md).
The offline-root collector registry, signed acquisition envelope, replay chain, and
metadata-only storage boundary are defined in the
[threat-data acquisition trust contract](acquisition-trust.en.md).

## Security invariants

1. The GUI never runs with administrator or root privileges.
2. The frontend stores no secrets, signing keys, or third-party API keys.
3. IPC messages are schema-bound, narrow, and validated by the service.
4. Updates are cryptographically verified before they are applied.
5. The interface never claims protection while the engine is inactive.
6. Operating-system-specific privileged code stays outside the shared UI layer.
7. The private key used to sign the threat database never exists in client software.
8. No new cryptographic VPN protocol is invented; audited standards are used.

## Repository boundaries

The desktop application, shared Rust core, and Agent live in this repository.
Data collection jobs that require API keys, raw malware samples, and offline signing
keys do not. This repository may contain the networkless database-builder contracts and
harmless synthetic fixtures, but never provider credentials, real feed snapshots,
malware samples, or private signing operations. Clients receive only
provenance-tracked, compiled, and cryptographically verifiable Ergenekon data packages.

## Platform direction

- Windows: Rust user-mode service, followed by minifilter and WFP integration.
- macOS: Rust core with Endpoint Security and Network Extension bridges.
- Linux: Rust systemd service with fanotify and nftables integration.
