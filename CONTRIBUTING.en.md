# Contributing to Nazar

[Türkçe](CONTRIBUTING.tr.md)

## First principle

The program never shows protection it does not provide, and an incomplete scan is never
shown as a complete one. Code, interface text, and documents follow this principle.

## Before you start

- Open an issue describing the goal before a larger change. The working order is in the
  [roadmap](docs/roadmap.en.md).
- Do not open issues for vulnerabilities; follow the [security guide](SECURITY.en.md).

## Build and check

To run the development build:

```powershell
npm install
npm.cmd run tauri dev
```

Before submitting a change:

```powershell
npm.cmd run build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

On Windows, to test the packaged desktop target with harmless demo scans:

```powershell
npm.cmd run desktop:verify
```

Tests that need the real ClamAV engine run only when the `NAZAR_CLAMAV_*` settings are present;
otherwise each prints that it did not run (visible with `cargo test -- --nocapture`) and still
counts as passed. See [scan engine integration](docs/engine-integration.en.md). Never add real
malware or the EICAR test file to the repository.

Details are in the [README](README.en.md).

## Repository rules

- Explanatory documents are kept as Turkish (`*.tr.md`) and English (`*.en.md`) pairs.
  Update both together; they must carry the same meaning.
- Do not put passwords, keys, credentials, real threat feeds, or real malware samples in
  the repository. Use harmless test files only.
- Third-party data or rules need a known source and license; see the
  [data policy](docs/third-party-data-policy.en.md).

## License

Contributions are accepted under the project's license, the
[Mozilla Public License 2.0](LICENSE).
