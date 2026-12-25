# Installation Guide

WirePulse ships standalone prebuilt executables for macOS, Linux, Windows, and FreeBSD, plus clean source builds via Cargo. Every release includes a verified `SHA256SUMS.txt` manifest.

## 1. Quick install (prebuilt binaries)

### macOS / Linux — Homebrew tap

```sh
brew install tempextAI/tap/wirepulse
wirepulse --doctor --offline
```

### macOS / Linux / FreeBSD — Checksum-verified `curl` installer

```sh
curl -fsSLO https://raw.githubusercontent.com/tempextAI/wirepulse/v1.3.0/packaging/install.sh
sh install.sh
wirepulse --doctor --offline
```

### macOS — Universal DMG or tarball

1. Download `WirePulse-v1.3.0-macos-universal.dmg` (or `wirepulse-v1.3.0-aarch64-apple-darwin.tar.gz` / `wirepulse-v1.3.0-x86_64-apple-darwin.tar.gz`) and `SHA256SUMS.txt` from the [Releases](https://github.com/tempextAI/wirepulse/releases) page.
2. Verify the SHA-256 digest:

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

3. For the `.tar.gz` archive, extract and place `wirepulse` on your `PATH`:

```sh
tar -xzf wirepulse-v1.3.0-aarch64-apple-darwin.tar.gz
install -m 0755 wirepulse-v1.3.0-aarch64-apple-darwin/wirepulse /usr/local/bin/wirepulse
wirepulse --doctor --offline
```

For the `.dmg`, open the disk image and copy `wirepulse` into `/usr/local/bin` (or run the included `install-macos.sh` script). Public macOS release DMGs are Developer ID signed and Apple notarized before publication.

### Linux (`x86_64` and `aarch64`, static `musl` or `gnu`)

Choose `musl` for a static binary without glibc version requirements (useful on Alpine or minimal containers), or `gnu` for standard glibc systems (`glibc 2.28+`).

```sh
# Example: static x86_64 Linux binary
ARCH="x86_64-unknown-linux-musl"   # or aarch64-unknown-linux-musl / *-gnu
curl -fsSLO "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/wirepulse-v1.3.0-${ARCH}.tar.gz"
curl -fsSLO "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt

tar -xzf "wirepulse-v1.3.0-${ARCH}.tar.gz"
mkdir -p "$HOME/.local/bin"
install -m 0755 "wirepulse-v1.3.0-${ARCH}/wirepulse" "$HOME/.local/bin/wirepulse"
wirepulse --doctor --offline
```

### Windows (`x86_64`)

#### Scoop

```powershell
scoop bucket add tempext https://github.com/tempextAI/scoop-bucket
scoop install tempext/wirepulse
wirepulse --doctor --offline
```

#### Manual `.zip` download (PowerShell)

> **Unsigned Windows interim build:** `wirepulse.exe` in `v1.3.0` is not Authenticode-signed yet while Windows code signing is being provisioned. Windows SmartScreen will display an unrecognized-app warning. Always verify the `.zip` SHA-256 hash against `SHA256SUMS.txt` before extracting.

```powershell
$ver = "1.3.0"
$zip = "wirepulse-v$ver-x86_64-pc-windows-gnu.zip"
Invoke-WebRequest "https://github.com/tempextAI/wirepulse/releases/download/v$ver/$zip" -OutFile $zip
Invoke-WebRequest "https://github.com/tempextAI/wirepulse/releases/download/v$ver/SHA256SUMS.txt" -OutFile SHA256SUMS.txt

# Verify SHA-256 digest before extracting
$expected = (Select-String -Path SHA256SUMS.txt -Pattern ([regex]::Escape($zip))).Line.Split()[0].ToLower()
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "Checksum mismatch: expected $expected, got $actual" }

Expand-Archive $zip -DestinationPath "$env:LOCALAPPDATA\WirePulse" -Force
# Add "$env:LOCALAPPDATA\WirePulse\wirepulse-v$ver-x86_64-pc-windows-gnu" to your User PATH.
```

Windows Terminal is recommended for full 24-bit color and Unicode box drawing; use `--no-unicode` or `--no-color` in legacy consoles.

### FreeBSD (`x86_64`)

```sh
ARCHIVE="wirepulse-v1.3.0-x86_64-unknown-freebsd.tar.gz"
fetch "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/${ARCHIVE}"
fetch "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/SHA256SUMS.txt"
EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f { print $1; exit }' SHA256SUMS.txt)"
sha256 -c "$EXPECTED" "$ARCHIVE"
tar -xzf "$ARCHIVE"
install -m 0755 wirepulse-v1.3.0-x86_64-unknown-freebsd/wirepulse /usr/local/bin/wirepulse
```

### `cargo-binstall`

```sh
cargo binstall wirepulse
```

### Checksum-verifying installer scripts

Both [packaging/install.sh](../packaging/install.sh) (macOS, Linux, FreeBSD) and [packaging/install.ps1](../packaging/install.ps1) (Windows) download the archive plus `SHA256SUMS.txt`, verify the SHA-256 checksum locally, and abort on any mismatch before installing.

## 2. Build from source

Requires Rust `1.89+` (Rust 2024 edition) and a C compiler for bundled SQLite (`rusqlite`).

### Option A — Pure-source headless CLI (zero binary dependencies)

Builds completely from `crates.io` with `#![forbid(unsafe_code)]` across every crate:

```sh
cargo install wirepulse --locked --no-default-features
wirepulse --doctor --offline
wirepulse run --offline --dry-run
```

### Option B — Full interactive TUI from source (`opentui-term-abi`)

Download and verify the prebuilt `opentui-term-abi` C static library for your platform (see [guides/opentui-abi.md](opentui-abi.md)), then build:

```sh
OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi-v1.3.0-<target> cargo install wirepulse --locked
wirepulse --offline --no-save
```

## 3. Shell completions and manual page

Generate completions directly from the installed binary:

```sh
# Zsh (macOS / Linux)
mkdir -p ~/.zsh/completions
wirepulse completions zsh > ~/.zsh/completions/_wirepulse

# Bash
wirepulse completions bash > ~/.local/share/bash-completion/completions/wirepulse

# Fish
wirepulse completions fish > ~/.config/fish/completions/wirepulse.fish

# PowerShell
wirepulse completions powershell > wirepulse.ps1
```

Install the manual page (Unix):

```sh
mkdir -p ~/.local/share/man/man1
wirepulse --man > ~/.local/share/man/man1/wirepulse.1
man wirepulse
```

## 4. Verify your installation offline

Run these read-only checks to confirm the installation without transferring any speed-test data:

```sh
wirepulse version
wirepulse --doctor --offline
wirepulse config show --offline
wirepulse routes --offline
wirepulse run --offline --dry-run --size 50
```

## 5. Uninstall

Remove the `wirepulse` binary from your install path (or run `brew uninstall wirepulse` / `scoop uninstall wirepulse`). Local history and configuration live solely in `~/.wirepulse/` (or `%USERPROFILE%\.wirepulse\` on Windows) and are never removed automatically:

```sh
rm -rf ~/.wirepulse
```
