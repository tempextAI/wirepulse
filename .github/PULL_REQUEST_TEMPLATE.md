## Linked Issue

Closes #<!-- Required for non-trivial changes. For small bug fixes, state the bug briefly. -->

## Summary

Describe the observable behavior change, why it is needed, and the smallest test proving it.

## AI Assistance Disclosure

- [ ] No AI/LLM tools were used, OR
- [ ] AI/LLM tools contributed to this PR, and I personally read, understand, and locally verified every changed line.

## Verification

Paste or summarize the exact offline test result you ran locally:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --no-default-features --all-targets -- -D warnings`
- [ ] `cargo test --no-default-features`
- [ ] If touching `wirepulse-dashboard` or `opentui-term-sys`: `cargo test --workspace --all-features`
- [ ] No live external speed-test traffic was sent by automated tests (loopback fixtures and temporary databases only)
- [ ] No unrequested edits to `LICENSE`, `NOTICE`, `third-party-notices/`, `Cargo.lock`, or `.github/workflows/`
- [ ] Updated `CHANGELOG.md` under `[Unreleased]` for user-visible changes
