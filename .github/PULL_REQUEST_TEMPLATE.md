## Summary

Describe the observable change and why it is needed.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --no-default-features --all-targets -- -D warnings`
- [ ] `cargo test --no-default-features`
- [ ] If building with the prebuilt OpenTUI C-ABI static library: `cargo test --workspace --all-features`
- [ ] No live external speed-test traffic was sent by automated tests (loopback fixtures and temporary databases only)
- [ ] Updated `CHANGELOG.md` under `[Unreleased]` for user-visible changes
