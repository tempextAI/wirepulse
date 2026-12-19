# Contributing to WirePulse

Keep changes focused on one observable outcome. State the expected behavior, the current behavior, and the smallest test that proves the change. Report security issues privately using [SECURITY.md](SECURITY.md).

## Engineering Standards

- **Rust 2024:** Keep `unsafe_code = "forbid"` in `wirepulse`, `wirepulse-core`, `wirepulse-engine`, and `wirepulse-dashboard`. Any C-ABI binding code belongs strictly inside `crates/opentui-term-sys`.
- **Typed errors, zero panics:** Avoid `unwrap`, `expect`, `panic!`, `todo!`, and `unimplemented!` in production and test code.
- **Decoupled engine:** Keep HTTP measurement logic in `wirepulse-engine` independent of terminal rendering. Preserve clean headless builds with `--no-default-features`.
- **Offline, loopback-only tests:** Cover success, cancellation, and failure paths using loopback HTTP fixtures and temporary SQLite databases. Never contact a live speed-test provider in automated tests.
- **Zero surprise traffic:** Never add automatic startup checks, background telemetry, or built-in update services.
- **License hygiene:** Verify dependency licenses against [deny.toml](deny.toml). Preserve [LICENSE](LICENSE), [NOTICE](NOTICE), and files under `third-party-notices/`.

## Local Verification

Pure-source headless verification (requires only stable Rust and crates.io dependencies):

```sh
cargo fmt --all -- --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test --no-default-features
cargo clippy -p wirepulse-core -p wirepulse-engine --all-targets --no-default-features -- -D warnings
cargo test -p wirepulse-core -p wirepulse-engine --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc -p wirepulse-core -p wirepulse-engine --no-deps --no-default-features
```

Full interactive dashboard verification (after unpacking the verified `opentui-term-abi` archive for your target triple):

```sh
export OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
```

See [guides/opentui-abi.md](guides/opentui-abi.md) for prebuilt library checksum verification and layout details.

## Commits and Pull Requests

- Use Conventional Commits with concise subjects (50 characters or fewer), such as `fix(engine): cap regional upload echo replies`.
- Record user-visible changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
- Scrub personal paths, real IP addresses, credentials, and private history from examples and test fixtures (use RFC 5737 TEST-NET addresses `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`).
