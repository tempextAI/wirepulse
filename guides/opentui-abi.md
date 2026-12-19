# Building WirePulse with `opentui-term-abi`

WirePulse separates its measurement engine, history storage, and CLI (`wirepulse-core`, `wirepulse-engine`, `wirepulse`) from terminal rendering (`wirepulse-dashboard`).

## Two source build modes

| Build mode | Command | Binary dependency required | Safety posture |
| --- | --- | --- | --- |
| **Pure-source headless CLI** | `cargo build --release --no-default-features` | None (100% `crates.io`) | `#![forbid(unsafe_code)]` across all crates |
| **Full interactive TUI** | `OPENTUI_TERM_ABI_DIR=... cargo build --release` | Prebuilt `opentui-term-abi` v1 static library | `unsafe` isolated strictly inside `crates/opentui-term-sys` |

Prebuilt WirePulse release binaries already link the full interactive OpenTUI dashboard statically. You only need `opentui-term-abi` when compiling the interactive TUI from source.

## Why a C-ABI static library

Rust does not guarantee a stable `.rlib` ABI across compiler versions or feature graphs. `opentui-term-abi` exports 25 synchronous, panic-safe `extern "C"` functions defined in [crates/opentui-term-sys/include/opentui_term_abi.h](../crates/opentui-term-sys/include/opentui_term_abi.h) with all internal symbols localized. Any Rust compiler meeting the workspace MSRV (`1.89+`) links `libopentui_term_abi.a` (or `opentui_term_abi.lib`) statically into a single self-contained executable with zero runtime shared-library dependencies.

## Verifying and linking the prebuilt library

1. Download `opentui-term-abi-v1.0.0-<target>.tar.gz` (or `.zip` on Windows) and `SHA256SUMS.txt` from the matching WirePulse release.
2. Verify the archive digest before extracting:

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
# Linux:
sha256sum -c --ignore-missing SHA256SUMS.txt
```

3. Extract the archive into `vendor/opentui-term-abi/` (stripping the outer archive folder) or point Cargo at the extracted folder via `OPENTUI_TERM_ABI_DIR`:

```sh
mkdir -p vendor/opentui-term-abi
tar -xzf opentui-term-abi-v1.0.0-aarch64-apple-darwin.tar.gz \
  -C vendor/opentui-term-abi --strip-components=1
cargo build --release --locked
```

Or extract anywhere and pass the extracted directory directly:

```sh
tar -xzf opentui-term-abi-v1.0.0-aarch64-apple-darwin.tar.gz
OPENTUI_TERM_ABI_DIR="$PWD/opentui-term-abi-v1.0.0-aarch64-apple-darwin" \
  cargo build --release --locked
```

`crates/opentui-term-sys/build.rs` never downloads files during `cargo build`. If the static library is missing for the active target triple, the build fails with explicit instructions to either supply `OPENTUI_TERM_ABI_DIR` or pass `--no-default-features`.

## License boundary

See [third-party-notices/opentui-term-abi-LICENSE.txt](../third-party-notices/opentui-term-abi-LICENSE.txt) for the binary redistribution terms covering the prebuilt `opentui-term-abi` archive. Compiling with `--no-default-features` excludes `opentui-term-sys` and `wirepulse-dashboard` completely.
