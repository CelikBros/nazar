# Ergenekon

[Türkçe](README.tr.md)

Ergenekon is an open-core cybersecurity platform for Windows, macOS, and Linux.
This repository currently contains the first desktop foundation of the product.

## Current foundation

- Tauri 2 desktop shell
- Unprivileged React and TypeScript user interface
- Built-in Turkish and English interface infrastructure
- Fixed desktop command center with Security, Network & Privacy, Ergenekon
  Intelligence, and Activity Center product areas
- A single typed catalog that prevents promised user capabilities from disappearing
  from the interface
- Persistent development-preview/no-active-protection disclosure and traceable
  version, build, channel, profile, and platform metadata
- Language-neutral, typed status model provided by Rust
- Separate Ergenekon Agent process and versioned local IPC protocol
- First bounded file/directory scan core with SHA-256 matching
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
- [Local IPC protocol](docs/ipc-protocol.en.md)
- [Threat database package format](docs/threat-database-format.en.md)
- [Threat database update trust design](docs/threat-database-update-trust.en.md)
- [Threat-data production pipeline](docs/threat-data-pipeline.en.md)
- [Threat-data acquisition trust contract](docs/acquisition-trust.en.md)
- [Current development status](docs/status.en.md)
- [Third-party threat data policy](docs/third-party-data-policy.en.md)
- [Development scan fixture](examples/development/README.en.md)

## Security boundary

The Tauri process is only the user interface. Privileged operations such as the
scanning engine, real-time protection, firewall, and VPN will run in a separate
Ergenekon Agent process in later phases. The interface will reach that service
through narrow and validated local IPC messages.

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
.\target\release\ergenekon.exe
```

## Verification

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Documentation standard

File and folder names are in English. Explanatory documents are maintained as
matching Turkish (`*.tr.md`) and English (`*.en.md`) versions.

## License

The source code is released under the [Mozilla Public License 2.0](LICENSE).
