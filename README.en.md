# Nazar

[Türkçe](README.tr.md)

> "For a world where honest people can live safely and without worry: security that is
> open, verifiable, and dependent on no one."

Target: an open-source endpoint protection platform that institutions can run on their own
servers.

Nazar is an open source cybersecurity platform for Windows, macOS, and Linux.
This repository currently contains the first desktop foundation of the product.

## Current foundation

- Tauri 2 desktop shell
- Unprivileged React and TypeScript user interface
- Built-in Turkish and English interface infrastructure
- Fixed desktop command center with Security, Network & Privacy, Nazar
  Intelligence, and Activity Center product areas
- A single typed catalog that prevents promised user capabilities from disappearing
  from the interface
- Persistent development-preview/no-active-protection disclosure and traceable
  version, build, channel, profile, and platform metadata
- Language-neutral, typed status model provided by Rust
- Separate Nazar Agent process and versioned local IPC protocol
- First bounded file/directory scan core with SHA-256 matching
- Development-only one-click harmless detection through the real signed-database and
  Agent chain; this is an engine test, not malware protection
- Development only: content scanning through a separately run ClamAV engine, today only on
  Windows; no engine is shipped with Nazar, and this is not protection
- Nazar's own coverage check, which reports what could not be examined separately from what was
  found; it checks the structure of ZIP archives, not their content
- Build-channel-separated database trust stores; preview/stable builds cannot fall
  back to the reproducible development demo root
- On Windows a quick scan of the places where threats usually arrive or start, and USB sticks offered by name
- Native file or folder selection, background scan state, and user-requested scan cancellation
- Rate-limited live counters for files and bytes scanned, without an invented completion percentage
- Strict Content Security Policy with no remote content
- Minimal capability without shell, file system, or URL opener permissions
- Honest setup state for modules that are not active yet

## Project documents

- [Initial architecture](docs/architecture.en.md)
- [Development roadmap](docs/roadmap.en.md)
- [Desktop interface contract](docs/interface-design.en.md)
- [Threat model](docs/threat-model.en.md)
- [Scan engine integration](docs/engine-integration.en.md)
- [Local IPC protocol](docs/ipc-protocol.en.md)
- [Threat database package format](docs/threat-database-format.en.md)
- [Threat database update trust design](docs/threat-database-update-trust.en.md)
- [Threat-data production pipeline](docs/threat-data-pipeline.en.md)
- [Threat-data acquisition trust contract](docs/acquisition-trust.en.md)
- [Current development status](docs/status.en.md)
- [Third-party threat data policy](docs/third-party-data-policy.en.md)
- [Development scan fixture](examples/development/README.en.md)
- [Contribution guide](CONTRIBUTING.en.md)
- [Security-reporting guide](SECURITY.en.md)

## Security boundary

The Tauri process is only the user interface. Privileged operations such as the
scanning engine, real-time protection, firewall, and VPN will run in a separate
Nazar Agent process in later phases. The interface will reach that service
through narrow and validated local IPC messages.

The PostgreSQL acquisition ledger is only the metadata and provenance contract for
the private threat-data backend. It is not bundled with the Nazar desktop application,
installed on user devices, or contacted by the client while scanning files.

## Development

```powershell
npm install
npm.cmd run tauri dev
```

Keep this terminal open while testing the development build. The debug executable
uses the Vite server at `http://localhost:1420` and is not a standalone artifact.

To build a standalone desktop executable with the interface embedded:

```powershell
npm.cmd run desktop:standalone
.\target\release\nazar.exe
```

### Release-channel database trust

Development builds default to `NAZAR_RELEASE_CHANNEL=development` and the
demo-only key/package pin, so both variables may remain unset for local development.
For a preview or stable release build, select the channel and its public key before
building:

```powershell
$env:NAZAR_RELEASE_CHANNEL = "preview" # or "stable"
$env:NAZAR_DATABASE_PUBLIC_KEY_HEX = "<64-hex-character-Ed25519-public-key>"
npm.cmd run desktop:standalone
```

`NAZAR_DATABASE_PUBLIC_KEY_HEX` is a 32-byte Ed25519 public key encoded as
64 hexadecimal characters. Preview/stable builds fail when it is missing, invalid, or
equal to the development demo key. Never place the corresponding private key in the
repository or client build.

Pre-rename build environment names are rejected rather than silently falling back to
the development channel. Release automation must use the `NAZAR_*` names above.

### Pre-1.0 identity reset

The rename changes the desktop bundle identifier to `com.celikbros.nazar`. There was
no supported production upgrade path or GitHub release before this identity reset, so
earlier development installations are treated as a separate application and their app
data is not copied automatically. Re-select a signed database in Nazar; do not copy an
old store without verification. The saved UI language is migrated once when available.

## Verification

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

On Windows, build the packaged desktop target and run two harmless demo scans
through the real GUI and Agent chain with:

```powershell
npm.cmd run desktop:verify
```

The smoke harness sets the development-only `NAZAR_SMOKE_DATA_ROOT` so the
database store and harmless samples are forced under its random temporary run
directory. It also redirects `APPDATA`, `LOCALAPPDATA`, WebView2 data, and process
temporary files. It removes only the validated smoke directory and never deletes or
renames normal Nazar/Tauri application data.

## Documentation standard

File and folder names are in English. Explanatory documents are maintained as
matching Turkish (`*.tr.md`) and English (`*.en.md`) versions.

## License

The source code is released under the [Mozilla Public License 2.0](LICENSE).
