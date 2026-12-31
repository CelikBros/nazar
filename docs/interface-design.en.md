# Nazar desktop interface contract

[Türkçe](interface-design.tr.md)

Status: implemented foundation, July 28, 2026; new look, December 30, 2026

## Objective

Nazar should feel like a calm native security console, not a vertically stacked
website. Competitive products may inform usability research, but their trade dress,
illustrations, icons, wording, and screen composition are not copied. The interface
has a neutral light and a neutral dark theme, flat surfaces, framed panes of one level,
and a single blue accent. Green, amber, and red only state a condition. Gradients, glow,
and decorative graphics are not used.

The interface must communicate product truth before marketing:

- every page permanently identifies the application as a development preview with no
  active endpoint protection;
- a visible capability is not necessarily active protection;
- working, in-development, next, planned, and unscoped states are distinct;
- a known-hash miss is never described as proof that a file is safe;
- Nazar Intelligence remains an M7 plan until its measurement gate passes.

The running local Agent is described as running, not as proof that the product is
protecting the device. A signed database may unlock the limited, user-initiated exact
SHA-256 scan preview. In development builds a ready content engine (ClamAV) unlocks file
and folder scans. The green state mark on Home says only that a scan can be started, not
that the device is protected. Real-time protection, automatic response, firewall, VPN,
quarantine, and AI protection remain unavailable.

Development builds expose one guided **Run harmless test scan** action. It may activate
only the exact pinned demo package and scans a harmless embedded text through the real
Agent path. The action is always labelled as an engine test, never as malware
protection. Demo, preview, and stable database stores are isolated. The development
channel uses the pinned demo key and exact package digest; preview/stable builds fail
at build time without an externally supplied public key that differs from the demo key.
Whether preview and stable use different keys is an external release-policy decision,
not a guarantee made by the current implementation.

For a completed scan, technical provenance is rendered from the Agent's IPC report,
not reconstructed from frontend state captured before the scan. The result shows coverage,
findings, and actions separately, and the screen never raises the coverage the Agent
reported. It may also show
the database version, signature count, release sequence, exact package SHA-256, and the
desktop build's trust mode. In the development flow those values must identify the
exact pinned harmless fixture. They establish traceability only and must never be
presented as real-malware coverage, a safety verdict, or active protection.

The quick scan is the one filled button of the scan page and, once a scan can be started, of Home. Beneath it stands
what it looks at. Its result names the quick scan in the title, never uses the green mark, and shows a table with a row for each
place: examined, not examined and why, left alone. Below it stands what a quick scan never looks at. History, the
exported report, and the opened record say the same.

## Information architecture

| Area | User-facing capabilities | Current presentation |
| --- | --- | --- |
| Home | State, primary action, components, last scan | Fixed overview |
| Scan | Quick scan, USB sticks by name, file and folder scan, engine state, result | Two panes; the result scrolls inside its own |
| Security | On-demand scan, threat database, detection depth, real-time protection, quarantine | One catalog page with a truthful state per capability |
| Network & Privacy | Firewall and VPN | Planned capabilities, linked to their roadmap evidence |
| Nazar Intelligence | Signature, static, behavior, reputation, and measured ML correlation | M7 planned; never shown as active AI protection |
| History | The scans on this computer, their results, and the exported report | List and opened record; can be deleted and switched off |
| Roadmap | M0 through M7 gates and technical foundations | Complete catalog and dependencies |

src/productRoadmap.ts is the single user-facing catalog. A TypeScript build-time guard
fails if any promised user capability is removed from the four product areas. The
backend dashboard snapshot remains runtime evidence; it does not define the complete
product promise.

## AI boundary

Nazar is designed to become AI-assisted, not AI-dependent. The planned decision
stack combines deterministic signatures and rules, static features, behavior signals,
optional reputation, and measured machine-learning output. A model must expose its
evidence and confidence and must not autonomously delete a file. Early response policy
should prefer review or reversible quarantine when evidence is uncertain.

The interface therefore labels the intelligence area M7 · Planned. Planned
items are grey; they must not imply that an AI protection engine is running.

## Desktop layout contract

- The application shell owns the viewport and the document body does not scroll at the
  supported desktop size.
- The default Tauri window is 1180x760; the supported minimum is 980x680.
- A dense-height layout reduces spacing and card dimensions before enabling document
  scrolling. The height fallback begins only below the supported desktop envelope.
- Long scan results, technical diagnostics, roadmap modules, and large capability
  collections may scroll inside their bounded panel.
- Detection and unscanned-item lists in completed scans start with eight entries and
  reveal independently in controlled, progressively larger batches, adding no more
  than 512 entries per action. Each list announces its visible, total, and remaining
  counts live, keeps the reveal control visible, and transfers keyboard focus to
  visible completion status when the final button is removed.
- Sidebar navigation remains fixed and exposes every product area without a long list
  of disabled pseudo-controls.
- Narrow browser previews use an off-canvas sidebar and a one-column fallback.

## Version and build identity

Every build exposes the semantic application version, a deterministic build identifier,
the release channel, build profile, and platform. The build identifier is an explicit
release override, the Git commit identity, or the honest local fallback when source
control metadata is unavailable. Cargo, npm, and Tauri version values must match in CI.
Timestamps are not used as identity because they reduce reproducibility.

## Accessibility and security

Keyboard focus movement, visible focus styles, ARIA current/pressed/live semantics,
reduced-motion behavior, forced-color markers, local-only assets, and the strict Tauri
content security policy remain required. Planned rows navigate to evidence or roadmap
details instead of presenting a nonfunctional toggle.

The visible scan-button state is guidance only; the trust boundary is the native
command. It compares the active package and Agent identity before opening the picker
and again under a guard after selection, pins the verified Agent generation through
dispatch, and requires the completed report to carry the same database and content
engine identity. In development builds a scan also runs without an installed database while
the content engine is ready; the Agent must then report no database either.

## Verification

The current gate includes the strict TypeScript/Vite production build, the interface and
brand contract checks, the pure result pagination boundary test, and a standalone Tauri smoke test at the default window
size. A future frontend test milestone should
add mocked-IPC unit tests, role-based keyboard tests, and screenshot/overflow checks at
1180x760 and 980x680. The result headline test (`npm run test:scan-headline`) is run
locally for now; CI does not run it yet.
