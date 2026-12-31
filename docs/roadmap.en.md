# Nazar development roadmap

[Türkçe](roadmap.tr.md)

This roadmap defines implementation order and the completion gate for each phase.
A phase is not presented as a product capability until the security gates before it
have passed.

Planned capabilities remain visible in the application's Roadmap workspace, but
they are not presented as working controls, active protection, or completed product
capabilities before their security gates have passed.

## Purpose

> "For a world where honest people can live safely and without worry: security that is
> open, verifiable, and dependent on no one."

Target: an open-source endpoint protection platform that institutions can run on their
own servers. The first users are individuals managing their own computer; institutions
follow on the same core.

First principle: the program never shows protection it does not provide, and an
incomplete scan is never shown as a complete one. Every result keeps three things apart:

- **Coverage:** what could be examined.
- **Finding:** what was observed.
- **Action:** what was done.

## Direction decision — 30 December 2026

1. **Scan engine (conditional).** To reach real threat data by the shortest path, ClamAV
   will be evaluated as a **separate, low-privilege program** running beside Nazar; it
   will not be linked into Nazar. Stage 1 is an experiment outside the product. After
   its written report, the project owner decides "continue" or "stop". Nothing about
   ClamAV is in the product today.
2. **Independence.** ClamAV is a start, not the foundation. Engines are attached so that
   they can be replaced; if ClamAV becomes unavailable, the product must stand. Nazar's
   own signed threat database (`.etdb`) and its data pipeline are not abandoned: they
   continue as the second, independent line, at lower priority until release 0.2.
3. **Signatures.** Nazar does not redistribute ClamAV signatures. If stage 1 passes,
   signatures are fetched on the user's device from the official source; whether the
   terms allow this is read in stage 1. Details are in the
   [third-party data policy](third-party-data-policy.en.md).
4. **License.** Nazar stays under MPL-2.0. Shipping ClamAV, which is licensed under
   GPLv2, as a separate program is reviewed in stage 1. This is an engineering position,
   not legal advice.
5. **First systems.** Windows 11 x64 and one Ubuntu LTS x64 release. macOS keeps building
   in continuous integration, but nothing is promised for it yet.

The M0–M7 sections below remain in force as the technical security gates; stages 0–8 show
the working order and remove none of those gates.

> **Note:** This direction decision defers Nazar's own detection engine, described in M5;
> it is not cancelled. The in-app roadmap catalog will be aligned with this decision when
> stage 2 changes the product. The M5 bullet about converting external inputs "instead of
> executing foreign rules directly" describes Nazar's own engine; it does not apply to ClamAV,
> which runs separately with its own signatures.

## Stages to release 0.2

Release 0.2 is a closed preview and arrives in stage 5, for Windows 11 x64 only; stages 6–8 follow it. Each
stage ends with the project owner's "continue".

| # | Stage | What is done | Done when |
|---|---|---|---|
| 0 | Decisions written down | Roadmap, data policy, status document, contribution guide, and security-reporting guide are updated | The Turkish and English documents say the same thing |
| 1 | ClamAV experiment | Outside the product, on the command line: harmless EICAR test file, password-protected archive, very large archive, engine crash. Time and memory are measured; license and signature-download terms are read | The written report and the project owner's "continue" or "stop" are given |
| 2 | Attaching the engine | The Agent runs the engine with low privilege as a separate process. The report separates coverage, finding, and action. If the engine stops, the result is "incomplete" | None of password-protected archive, timeout, or engine crash shows as a complete scan |
| 3 | Signature updates | Signatures are fetched on the device from the official source. The last successful check and signature version are visible; offline scans use the last verified signatures | A corrupt or half-downloaded update does not break the working installation |
| 4 | Result screen and history | The screen states coverage plainly, such as "11 of 12 files examined". History stays on the device; file paths and user names can be removed from an exported report | Four of five trial users recognize an incomplete scan without help |
| 4a | Choosing what to scan | The main button is a quick scan: the places where threats most often lie and start. Scanning a chosen place also covers a drive and a USB stick. How long a whole disk takes is measured | The quick scan shows where it looked and where it did not, and the measurement of a whole disk is reported |
| 5 | Release 0.2 (Windows) | Installer, code signing, third-party license notices; false alarms counted on 1,000 harmless files | The harmless test alert comes from Nazar's own chain; no incomplete scan shows as complete; a default scan opens no outbound connection other than signature updates; the false-alarm count and the time and memory measurements are reported |
| 6 | Ubuntu | The same flow is verified end to end on Ubuntu | The same sample folder gives the same result on both systems |
| 7 | Folder change tracking | A baseline of a chosen folder is recorded; later checks show added, changed, and deleted files | The baseline never changes without the user's approval |
| 8 | Quarantine and restore | Done only with the user's approval | All of 100 harmless files return without loss and no existing file is overwritten |

**State on 31 December 2026:** stages 0–3 are done; stages 2 and 3 are for development only, see
[scan engine integration](engine-integration.en.md). Signature updates have worked once from the
official server. Stage 4 is built and only waits
for the trial with five people. Of stage 4a the quick scan and the list of USB sticks are built for development and still
have to be tried on a real computer; the measurement of a whole disk is open. Stages 5–8 have not started. The direction decision above is kept as it was written before stage 1.

**Order changed on 31 December 2026:** Windows comes first. Release 0.2 and Ubuntu changed places, so
that people outside the project can try the program earlier; Ubuntu is not given up.

**Stage 4a added on 31 December 2026:** it is done before the trial with five people in stage 4. Scanning the whole
computer is decided only after the measurement. Scanning from the file manager, drag and drop, and scheduled
scans come later; real-time protection comes after release 0.2.

No dates are promised: any date given before stage 1's measurements would be a guess.

## Institution path

The following is planned; none of it exists today. It is taken up after release 0.2, in
this order:

1. Silent/bulk installation and settings an administrator can lock.
2. A management center that runs on the institution's own server.
3. Signature distribution inside the institution, including networks closed to the
   internet.
4. A tamper-evident activity record and exportable reports for audits.
5. Quarantine and real-time protection.
6. The network side (firewall): the last and largest piece of work.

## Independence track: Nazar's engine reads the ClamAV database

Decision of 30 December 2026. Stage 2 starts with the ClamAV engine; beside it, Nazar's own
engine learns step by step to read the ClamAV database that the device fetches from the
official source. This makes "ClamAV is a start, not the foundation" concrete. Nazar does
not redistribute the database.

Stage 1 unpacked and counted the database (3.63 million signatures fetched with ClamAV 1.5.5):

| Step | Signature type | Approximate count | Difficulty |
|---|---|---|---|
| Today | Exact SHA-256 identity of a file | 228 | Ready |
| 1 | Exact MD5 identity of a file | 542 thousand | Easy |
| 2 | Section identities of program files | 2.67 million | Medium: needs program-file parsing |
| 3 | Pattern and logical rules; opening archives and documents | 430 thousand | Hard: the real engine work of M5 |

Share of count is not share of protection: most signatures in the daily update are of the
step 3 kind. This track starts after stage 2 and does not hold back release 0.2. The
dependency is on the data, not the engine: on both paths the ClamAV project produces the
signatures; independence in data is the job of Nazar's own signed database (`.etdb`) line.

## Deferred

These remain visible as "planned"; none of them works today: real-time protection,
firewall, VPN, Nazar Intelligence (AI), a second engine (YARA-X), and Nazar's own
detection engine.

## Main risks

- **The engine's "OK" does not mean "examined".** Stage 1 showed that ClamAV silently skips some
  content. Nazar's own coverage check answers this, with known limits: damaged compressed data
  inside a well-formed archive and gaps inside nested archives are not noticed.
- **Memory and start-up time.** Stage 1 measured about 1 GB of memory during a scan and about
  9–13 seconds to load the signatures. Two scans at once need this memory twice, which can be too
  much for a small computer. Scan speed on an idle machine has not been measured.
- **Signature usage terms.** The terms may not allow fetching on the device; they are
  therefore read in stage 1, before anything is added to the product.
- **The operating system's own protection.** It may catch the test file before Nazar
  does. Tests are built around this; such a result is not counted as Nazar's detection.
- **A hostile archive that crashes the engine.** This is why the engine runs in a
  separate, low-privilege process; a crash means an incomplete scan.

## First usable vertical slice

The first target is a file selected in the GUI being scanned by a separate Nazar
Agent process, producing a real result from a signed test database, with cancellation
support. Real-time protection, firewall, and VPN work do not begin before this target
is complete.

## M0 — Contracts and trust boundaries

- Fix the architecture, threat model, and third-party data policy.
- Version IPC messages and define size and timeout limits.
- Use Windows as the first working platform while keeping the shared core portable.

Completion gate: every trust boundary has matching meaning in Turkish and English documentation.

## M1 — Rust core and Agent

- `nazar-core`: scan domain model and file-scan orchestration.
- `nazar-protocol`: language-neutral, versioned IPC data types.
- `nazar-agent`: the Agent process that runs separately from the GUI.
- `nazar-threat-db`: threat database reading and verification layer.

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
bounded IPC response waits, an incomplete report at the time limit, and PID-plus-generation Agent recovery are
tested. The capability remains a limited on-demand preview; completing M2 does not
complete the production database, detection-depth, real-time protection, quarantine,
firewall, or VPN gates.

## M3 — Signed threat database

- Create a Nazar package format containing a version, creation time, provenance, and signature count.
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

- Build Nazar's own byte-pattern matching engine.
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

## M7 — Nazar Intelligence

- Static and behavioral feature extraction.
- Local heuristic scoring and optional cloud reputation.
- A provenance-aware dataset with measured label quality.
- A model gate using fixed benign and malicious validation sets before release.

Machine learning is not presented as a protection layer until a measurable data and test foundation exists.
