# Ergenekon development roadmap

[Türkçe](roadmap.tr.md)

This roadmap defines implementation order and the completion gate for each phase.
A phase is not presented as a product capability until the security gates before it
have passed.

Planned capabilities remain visible in the application's Roadmap workspace, but
they are not presented as working controls, active protection, or completed product
capabilities before their security gates have passed.

## First usable vertical slice

The first target is a file selected in the GUI being scanned by a separate Ergenekon
Agent process, producing a real result from a signed test database, with cancellation
support. Real-time protection, firewall, and VPN work do not begin before this target
is complete.

## M0 — Contracts and trust boundaries

- Fix the architecture, threat model, and third-party data policy.
- Version IPC messages and define size and timeout limits.
- Use Windows as the first working platform while keeping the shared core portable.

Completion gate: every trust boundary has matching meaning in Turkish and English documentation.

## M1 — Rust core and Agent

- `ergenekon-core`: scan domain model and file-scan orchestration.
- `ergenekon-protocol`: language-neutral, versioned IPC data types.
- `ergenekon-agent`: the Agent process that runs separately from the GUI.
- `ergenekon-threat-db`: threat database reading and verification layer.

Completion gate: the Agent answers a health request and safely rejects malformed and unknown IPC messages.

## M2 — First real scan

- Stream files and calculate SHA-256.
- Apply size, depth, duration, and reparse-point/symlink limits to file and directory scans.
- Report queued, scanning, completed, cancelled, and failed states. Bind every
  completed report to the immutable Agent-side identity of the database that performed
  the scan.
- Use exact SHA-256 matching for the first detection primitive.

Completion gate: a synthetic test signature is detected, a clean test file stays clean,
a scan can be cancelled, and a monotonic total-duration deadline is enforced across the
end-to-end scan path so that exceeding it produces an explicit failed state.

Current state: the M2 gate is satisfied in the v0.1.0 development line. Exact-hash
detection, non-match behavior, cancellation, a monotonic 15-minute Agent scan budget,
bounded IPC response waits, explicit timeout reporting, and PID-plus-generation Agent recovery are
tested. The capability remains a limited on-demand preview; completing M2 does not
complete the production database, detection-depth, real-time protection, quarantine,
firewall, or VPN gates.

## M3 — Signed threat database

- Create an Ergenekon package format containing a version, creation time, provenance, and signature count.
- Sign packages with an Ed25519 key that remains outside client software.
- Implement the `staging -> verification -> activation -> rollback` update flow.

Production completion gate: a modified or incorrectly signed package, a normal update
below the protected high-watermark, or package bytes not authorized by their exact
digest cannot be activated. An explicit rollback may select only the protected fallback
identity and never lowers the high-watermark. The current user-owned preview does not
pass this production gate; see the [update trust design](threat-database-update-trust.en.md).

## M4 — Desktop integration

- Provide local file and folder selection through a secure native dialog.
- Show real progress, cancellation, results, Agent status, and the completed report's
  authoritative database identity.
- Do not claim that a detected object was removed or cleaned before quarantine exists.

Completion gate: the UI accurately presents every successful and failed Agent state
and never substitutes a pre-scan frontend snapshot for completed-result provenance.

## M5 — Detection depth

- Build Ergenekon's own byte-pattern matching engine.
- Add PE, ELF, and Mach-O parsing plus archive and document analysis.
- Convert suitably licensed external inputs into an internal representation instead of executing foreign rules directly.
- Make false-positive, miss-rate, and performance benchmarks release gates.

## M6 — Platform protection

1. Windows real-time protection and quarantine.
2. Linux `fanotify` sensor and systemd service.
3. macOS Endpoint Security bridge.
4. Shared policy engine and firewall adapters, beginning with Windows WFP.
5. VPN management built on an audited protocol.

Each platform module ships with its own threat model, privilege review, performance test, and rollback plan.

## M7 — Ergenekon intelligence

- Static and behavioral feature extraction.
- Local heuristic scoring and optional cloud reputation.
- A provenance-aware dataset with measured label quality.
- A model gate using fixed benign and malicious validation sets before release.

Machine learning is not presented as a protection layer until a measurable data and test foundation exists.
