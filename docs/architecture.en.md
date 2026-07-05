# Initial Ergenekon architecture

[Türkçe](architecture.tr.md)

This document defines the boundaries of the first desktop foundation. A planned
module is never presented as implemented or providing protection.

## Components

### Desktop UI

The unprivileged user interface built with Tauri 2, React, and TypeScript. It
loads no remote web content and has no shell, file-system, or URL-opening access.

### Tauri bridge

The narrow command boundary between the interface and Rust. The current version
only reads language-neutral dashboard state. The frontend makes no security
decisions.

### Ergenekon Agent

The future standalone system service for scanning, real-time protection,
quarantine, firewall, and VPN operations. It will not be embedded in the Tauri
process.

### Threat database

The signed, versioned, and rollback-capable Ergenekon threat database. Raw
third-party data will not be delivered directly to clients.

## Security invariants

1. The GUI never runs with administrator or root privileges.
2. The frontend stores no secrets, signing keys, or third-party API keys.
3. IPC messages are schema-bound, narrow, and validated by the service.
4. Updates are cryptographically verified before they are applied.
5. The interface never claims protection while the engine is inactive.
6. Operating-system-specific privileged code stays outside the shared UI layer.

## Platform direction

- Windows: Rust user-mode service, followed by minifilter and WFP integration.
- macOS: Rust core with Endpoint Security and Network Extension bridges.
- Linux: Rust systemd service with fanotify and nftables integration.
