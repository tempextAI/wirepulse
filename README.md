![WirePulse](assets/banner.svg)

`v1.9.0` · `Apache-2.0` · `Rust 2024 · MSRV 1.89+` · `259 workspace tests` · `201 headless tests` · `0 copyleft-only dependencies` · `6.99 MB macOS arm64 binary`

WirePulse measures terminal latency, jitter, throughput, and latency under load alongside credential-free AI endpoint quality (`transport_qos`), model verification, on-demand `models.dev` catalogue updates, and a read-only-by-default stdio MCP server. Opening the dashboard or querying models offline never transfers test data or creates files. You choose the route, IP family, and payload budget before every live run, keep results in local SQLite only when you approve, and enforce network budgets in scripts and AI agents with JSON, NDJSON streams, MCP tools, and CI/SLA exit codes.

[Demo and Screenshots](#demo-and-screenshots) · [Agent Verification & MCP](#agent-verification-and-mcp) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Verified Footprint](#verified-footprint) · [Installation](#installation) · [Getting Started](#getting-started) · [Models & Agents](guides/models-and-agents.md) · [MCP Guide](guides/mcp.md) · [Rust SDK](guides/sdk.md) · [Releases](guides/releases.md) · [CLI Reference](guides/cli.md) · [Privacy & Storage](guides/privacy-and-storage.md) · [Verification](#verification)

---

## Demo and Screenshots

All captures below show the real `wirepulse` binary running offline against 12 synthetic SQLite runs (`192.0.2.x` RFC 5737 test addresses) and an RFC 2606 `--targets-json` feed. Zero live network data is shown.

### Interactive Walkthrough

![Animated walkthrough of WirePulse cycling through the interactive dashboard, agent CLI and MCP tools, route picker, payload budget selector, run insights, run details, latency trends, providers, models, model specifications, and WCAG AA themes](assets/demo.gif)

### Visual Tour — Every Dashboard Mode

**Interactive Dashboard (`114 × 36`, `default`, `Manual save`)** — Selected download (`349.28 Mbps`) is `8.4%` above the median of 11 prior matching runs. Paired download and upload braille plots scale independently alongside full `Route` and `Size` history columns.

![Main WirePulse dashboard with latency, download, and upload cards, paired braille speed trends, connection profile, and history table](assets/dashboard.png)

| Mode | Preview |
| --- | --- |
| **Compact Layout (`80 × 24`)**<br>Sparklines replace full braille charts while keeping metrics, profile, and history controls on screen. | ![Compact 80x24 WirePulse dashboard with dual sparklines](assets/dashboard-compact.png) |
| **Minimum Terminal (`40 × 12`)**<br>Single-column metrics, active payload budget, and core shortcuts fit inside the minimum `40 × 12` layout without clipping. | ![Minimum 40x12 WirePulse terminal layout showing metrics, payload budget, and shortcuts](assets/dashboard-narrow.png) |
| **Run Insights (`I`)**<br>Same-route personal baseline (`vs med`), directional hosts, transfer durations, accounted bytes, loaded latency (`+12.0 ms` down / `+71.0 ms` up), and best/median/worst history ranges. | ![Run insights modal showing personal baseline, loaded latency deltas, and history ranges](assets/dashboard-insights.png) |
| **Route Picker (`E`)**<br>Compare direct Cloudflare against six regional Hetzner + LibreSpeed routes with an offline local time-zone suggestion and zero discovery probes. | ![Route picker modal listing Cloudflare and six regional routes with a local time-zone hint](assets/dashboard-routes.png) |
| **Run Details (`Enter`)**<br>Scrollable diagnostics and connection profile for any saved or just-completed unsaved test. | ![Run details overlay displaying full profile and timing diagnostics](assets/dashboard-details.png) |
| **Latency & Jitter Trends (`T`)**<br>Switch idle trend plots between speed (Mbps) and round-trip latency plus jitter (ms). | ![WirePulse dashboard switched to paired latency and jitter trend charts](assets/dashboard-latency.png) |
| **Privacy Mode (`P`)**<br>Redacts ISP, location, public IP, LAN IP, VPN, edge, and route hints across cards, profile panels, and history. | ![WirePulse dashboard in privacy mode with identifiers redacted and PRIVATE badge](assets/dashboard-privacy.png) |
| **Providers (`N`)**<br>On-demand edge transport probe overlay supporting built-in presets, custom `probe_sets`, and `--targets-json`. Opening sends zero packets. | ![Providers overlay listing synthetic endpoints in offline preview mode](assets/dashboard-providers.png) |
| **Phase Waterfall & SSE Burst Strip (`F`)**<br>Stacked `[DNS][TCP][TLS][TTFB]` phase breakdown with matching Unicode/ASCII legends, `--no-color` badges, live `P` privacy redaction, and SSE proxy-buffering verdict (`BUFFERED`/`SMOOTH`) from `40 × 12` up. Opening sends zero packets. | Uses offline cached probe timings (`N` → `R` to refresh) |
| **Provider Models (`N` → `Enter`)**<br>Browse models with context window, max output, per-million token pricing, and capability tags. | ![Provider models overlay showing model IDs, context windows, pricing, and capabilities](assets/dashboard-models.png) |
| **Model Specifications (`N` → `Enter` → `Enter`)**<br>Scrollable specification sheet with full token limits, cache pricing, reasoning effort levels, and modalities. | ![Model specifications overlay showing full token limits, pricing, and reasoning parameters](assets/dashboard-model-detail.png) |
| **Agent CLI & Stdio MCP (`models` · `mcp`)**<br>Offline model filtering (`models list`), explicit on-demand refresh previews (`models refresh --dry-run`), AI edge verification (`models verify`), and zero-dependency JSON-RPC 2.0 MCP tool discovery. | ![Terminal capture showing wirepulse models list, models refresh dry-run, models verify dry-run, and stdio MCP tool discovery](assets/cli-models-agent.png) |
| **Accessible Mode (`--no-color --no-unicode`)**<br>Monochrome ASCII frames and inverse selection indicators for `NO_COLOR` terminals, serial consoles, and screen readers. | ![Accessible monochrome ASCII WirePulse dashboard with --no-color and --no-unicode](assets/dashboard-accessible.png) |

**Eight WCAG AA Themes (`C`)** — Every built-in palette (`default`, `catppuccin`, `dracula`, `tokyo-night`, `nord`, `gruvbox`, `solarized-dark`, `solarized-light`) is tested to maintain `>= 4.5:1` text contrast across base, panel, active card, and selection surfaces in 24-bit color. See the [Themes Guide](guides/themes.md) for contrast ratios and color settings.

![Four WirePulse themes side by side: default, catppuccin, tokyo-night, and solarized-light](assets/themes-gallery.png)

---

## Agent Verification and MCP

![WirePulse agent workflow diagram showing MCP clients, policy gates, local 0600 caches, and opt-in endpoint probes](assets/agent-mcp-flow.svg)

| Surface | Behavior |
| --- | --- |
| **Offline model filtering (`wirepulse models list`)** | Filters local `~/.wirepulse/models-cache.json`, OpenCode caches, `~/.wirepulse/models.json`, or `--targets-json` feeds by `--provider`, `--query`, `--min-context`, `--max-input-cost`, `--reasoning`, `--tools`, `--structured`, and `--open-weights` with zero network traffic. |
| **On-demand catalogue refresh (`wirepulse models refresh`)** | Downloads `https://models.dev/api.json` (`16 MiB` cap, `15 s` timeout, anonymous GET, zero redirects) and writes `~/.wirepulse/models-cache.json` atomically (`0600`, symlink refusal). Preview with `--dry-run`; blocked with exit `3` under `--offline` or `--no-save`. |
| **Endpoint QoS + model verification (`wirepulse models verify`)** | Pairs single-resolve SSRF-pinned edge probes (DNS, TCP, TLS, HEAD, warm RTT, `p95`, `p99`, loss, `--hops`, `0–100` `transport_qos`) with matching verified model specs (`measures_inference: false`, zero API keys). |
| **Multi-account AI quotas & routing (`accounts`, `quota`, `route recommend`)** | Track multi-account slots and active quota headroom across 10 provider families (`google`, `anthropic`, `openai`, `xai`, `github`, `muse`, `kimi`, `alibaba`, `ollama`, `mistral`) via Tier-1 read-only CLI delegation, symlink-checked `~/.gemini/google_accounts.json`, and an atomic `0600` non-secret registry (`~/.wirepulse/accounts.json`), with Prometheus quota gauges and composite `route recommend` scoring. Zero tokens or API keys are ever read. |
| **Zero-credential local inference radar (`wirepulse local-probe`)** | Discovers Ollama (`/api/ps`, `/api/tags`) and OpenAI-compatible MLX/oMLX/llama.cpp (`/v1/models`) models, VRAM residency, and warm TTFT on loopback (`127.0.0.1:{11434,8080,8000}`) or opt-in `--allow-lan` private/CGNAT/ULA hosts with single-resolve DNS pinning and `--prometheus` gauges. |
| **Offline tiered cost estimator (`wirepulse models estimate`)** | Estimates per-turn and multi-agent multi-turn USD spend offline from local tiered pricing metadata (`inputTokensAbove` / context tiers, prompt cache reads/writes) and ranks cheaper capability-matching alternatives with zero network traffic. |
| **Zero-credential MCP handshake & schema-tax probe (`wirepulse mcp-probe`)** | Measures Streamable HTTP (`--url`) or explicitly authorized local stdio (`--stdio ... --allow-exec`) MCP server `initialize`/`ping`/`tools/list` latency, `Mcp-Session-Id` presence, dirty stdout bytes, and estimated tool-schema prompt token tax. |
| **Declarative diagnostic playbooks (`wirepulse playbook`)** | Runs `.wirepulse.toml` or JSON check suites (`statusline`, `history_sla`, `tls`, `proto`, `ws`, `path`, `local_probe`, `mcp_http`) and emits JUnit XML or SARIF 2.1.0 scorecards for CI pipelines. |
| **Stdio MCP server (`wirepulse mcp`)** | Zero-dependency JSON-RPC 2.0 server (`64 KiB` line cap, 23 tools) exposing 13 read-only offline tools (`speed_routes`, `speed_history`, `speed_stats`, `speed_doctor`, `speed_statusline`, `speed_card`, `speed_diff`, `models_list`, `models_estimate`, `playbook_validate`, `accounts_list`, `quota_status`, `routing_recommend`) by default and 10 fail-closed opt-in network tools (`endpoint_probe`, `sse_probe`, `models_verify`, `models_refresh`, `tls_audit`, `proto_probe`, `local_probe`, `ws_probe`, `path_probe`, `mcp_probe`) behind `--allow-probes` and `--allow-refresh`, with operator `--privacy` enforced as a floor across tools. |

See [Model Verification & Agents](guides/models-and-agents.md), [Stdio MCP Guide](guides/mcp.md), and the [Rust SDK Guide](guides/sdk.md).

---

## Capabilities

| Capability | Behavior |
| --- | --- |
| **Zero surprise transfers** | Startup, `routes`, `history`, `config show`, `support-summary`, `--dry-run`, and `--doctor --offline` send zero network packets. |
| **Explicit payload budgets** | Choose `25/10`, `50/20`, or `100/25` MB presets before starting a test. Cancel immediately with `Esc` or `Ctrl-C`. |
| **Multi-route testing & opt-in ranking** | Direct Cloudflare plus six regional routes (`hil`, `ash`, `nbg1`, `fsn1`, `hel1`, `sin`) pairing Hetzner download hosts with nearby LibreSpeed upload hosts (15 MB upload cap, 64 KiB reply cap), plus opt-in `routes --probe` (`RouteLatencyGrant`, 4 tiny 0/1-byte probes per route sorted fastest first). |
| **Latency under load, RPM & bufferbloat** | Press **L** or pass `--loaded-latency` on direct Cloudflare to measure bufferbloat (`A+`–`F` Waveform grade and Apple `networkQuality`-style working RPM) with up to 10 zero-byte probes per transfer direction. |
| **Directional & bounded watch runs** | Pass `--download-only` or `--upload-only` to skip the opposite transfer phase, or `--watch <10..=3600> --iterations <1..=100>` for bounded repeat soak runs with interruptible sleep and aggregate summaries. |
| **Offline history statistics** | Run `wirepulse history stats` (or MCP `speed_stats`) for offline `min`, `p50`, `p95`, `max`, `mean`, `stddev`, and per-route medians redacted under `--privacy`. |
| **Edge transport, TLS, H2/QUIC, WS, path & SSE probes** | Run `wirepulse probe` or press **N** for DNS/TCP/TLS/HDR phase splits and `0–100` `transport_qos`, `wirepulse tls <URL>` for TLS version, cipher, ALPN, negotiated KEX group (`X25519`/`secp256r1`/`secp384r1` under the default cross-platform `ring` backend, plus ML-KEM detection when using an ML-KEM crypto provider), leaf SHA-256, and `--resumption`, `wirepulse proto <URL> [--quic-udp]` for RFC 9113 HTTP/2 `SETTINGS` and stateless UDP/443 QUIC reachability, `wirepulse ws <URL>` for RFC 6455 WebSocket upgrade and masked PING/PONG jitter (with `peer serve /__ws` loopback echo), `wirepulse path <URL> [--doh]` for Happy-Eyeballs IPv4/IPv6 racing and opt-in DoH Anycast drift, or `wirepulse sse <URL>` for SSE proxy-buffering detection with zero body retention. |
| **Offline Pulse Cards, A/B diff & statusline** | Generate privacy-safe WCAG AA Markdown/SVG/ANSI/JSON proof cards (`wirepulse card`, [examples/wirepulse-action.yml](examples/wirepulse-action.yml)), isolate local/proxy/edge regressions offline (`wirepulse diff`), and render a zero-packet prompt pill (`wirepulse statusline`) for Starship, tmux, and Zellij. |
| **Multi-stream, peer, W3C trace & Prometheus** | Split fixed `25/50/100` MB budgets across `--streams 1..=8`, test LAN/Tailscale links with foreground TTL-bounded `peer serve` + `run --peer <URL>`, attach W3C `--traceparent` / `--trace-file`, and emit zero-dependency OpenMetrics with `--prometheus`. |
| **Personal baselines & insights** | Compare any run against 3–20 earlier runs sharing identical hosts and payload budgets (`vs med`), without mixing unrelated routes. |
| **Manual-save SQLite history** | Automatic saving is off by default. Press **W** then **Enter** to save one run, use `--save` for automatic writes, or `--no-save` to block all writes. Deletions scrub pages with `PRAGMA secure_delete = ON` and `VACUUM`. See [Privacy & Storage](guides/privacy-and-storage.md). |
| **CI / SLA assertions** | Gate scripts with `--min-down`, `--min-up`, `--max-ping`, `--max-jitter`, and `--max-loaded-delta` (exit code `1` on breach). |
| **Automation & diagnostics** | Export filtered history (`--since`, `--until`, `--route`, `--offset`) as JSON, NDJSON, CSV, or `--csv --csv-full`. Stream live progress with `--ndjson --stream`, select `--ipv4`/`--ipv6`, inspect settings provenance with `config show`, audit proxy/CA/dual-stack state with `doctor --agent-env --dual-stack`, and redact bug reports with `support-summary`. |

---

## Architecture

```mermaid
flowchart LR
    T["Interactive TUI\n(wirepulse-dashboard)"] --> C["CLI & Controller\n(wirepulse)"]
    S["Scripts & CI\n(JSON / NDJSON / SLA)"] --> C
    C <--> H[("SQLite History\n(~/.wirepulse/history.db)")]
    C -->|"Explicit start"| G["Single-Use Grant\n(wirepulse-core)"]
    G --> E["HTTP Transfer Engine\n(wirepulse-engine)"]
    E --> P["Cloudflare or\nRegional Route"]
    E -->|"watch progress"| T
    T --> ABI["Versioned C-ABI Staticlib\n(opentui-term-sys)"]

    classDef local fill:#B5E8FFFF,color:#111418,stroke:#4292B5
    classDef measure fill:#AFF4DDFF,color:#111418,stroke:#35987E
    classDef abi fill:#DCCBFFFF,color:#111418,stroke:#8975BA
    class T,C,S,H local
    class G,E,P measure
    class ABI abi
```

All measurement, storage, core SDK, and dashboard logic enforces `#![forbid(unsafe_code)]`. Raw C-ABI bindings live strictly inside `crates/opentui-term-sys`, and compiling with `--no-default-features` excludes the dashboard and binary library entirely.

---

## Verified Footprint

Measured locally on macOS `arm64` (release build with full OpenTUI dashboard and Phase-Waterfall/SSE Burst Strip linked statically, bundled SQLite, TLS, model verification, offline multi-agent tiered cost estimator, RPM/bufferbloat grading, directional runs, history stats, route latency probing, bounded watch, multi-stream transfers, W3C `traceparent`, Prometheus export, SSE cadence probe, LAN peer server with `/__ws`, multi-account AI discovery/quotas/routing, TLS/HTTP2/QUIC/WS/path/MCP/local-inference probes, declarative JUnit/SARIF playbooks, Pulse Cards, A/B diff, statusline, and 23-tool stdio MCP server, `opt-level = "s"`, `lto = "fat"`, `strip = "symbols"`, `0` embedded host-path strings): **6,991,552 bytes** on disk (`6.99 MB`).

| Command (`--offline`) | Output bytes | Median wall time |
| --- | ---: | ---: |
| `version` | 145 | 12.62 ms |
| `doctor` | 349 | 15.12 ms |
| `config show --json` | 2,101 | 17.10 ms |
| `routes --json` | 2,297 | 20.20 ms |

```mermaid
xychart-beta
    title "WirePulse offline command latency (macOS arm64, median of 11 runs)"
    x-axis [version, doctor, config-show, routes]
    y-axis "Median ms" 0 --> 25
    bar [12.62, 15.12, 17.10, 20.20]
```

---

## Installation

See the complete [Installation Guide](guides/install.md) for platform checksums, macOS notarization details, Windows PowerShell setup, shell completions, manual page installation, and uninstall steps.

### Supported Prebuilt Binaries (`v1.9.0`)

Every release ships standalone binaries (full interactive TUI included) alongside `SHA256SUMS.txt`:

| Platform | Target triple | Archive |
| --- | --- | --- |
| macOS Universal (Apple Silicon + Intel) | `universal-apple-darwin` | `WirePulse-v1.9.0-macos-universal.dmg` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `wirepulse-v1.9.0-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `x86_64-apple-darwin` | `wirepulse-v1.9.0-x86_64-apple-darwin.tar.gz` |
| Linux `x86_64` (static, zero glibc deps) | `x86_64-unknown-linux-musl` | `wirepulse-v1.9.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux `aarch64` (static, zero glibc deps) | `aarch64-unknown-linux-musl` | `wirepulse-v1.9.0-aarch64-unknown-linux-musl.tar.gz` |
| Linux `x86_64` (glibc) | `x86_64-unknown-linux-gnu` | `wirepulse-v1.9.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux `aarch64` (glibc) | `aarch64-unknown-linux-gnu` | `wirepulse-v1.9.0-aarch64-unknown-linux-gnu.tar.gz` |
| Windows `x86_64` (unsigned interim `.zip`; verify `SHA256SUMS.txt`) | `x86_64-pc-windows-gnu` | `wirepulse-v1.9.0-x86_64-pc-windows-gnu.zip` |
| FreeBSD `x86_64` | `x86_64-unknown-freebsd` | `wirepulse-v1.9.0-x86_64-unknown-freebsd.tar.gz` |

### Installers & Package Managers

```sh
# macOS / Linux — Homebrew tap
brew install tempextAI/tap/wirepulse

# Any platform — prebuilt full-TUI binary via cargo-binstall
cargo binstall wirepulse

# macOS / Linux / FreeBSD — checksum-verified curl installer
curl -fsSLO https://raw.githubusercontent.com/tempextAI/wirepulse/v1.9.0/packaging/install.sh
sh install.sh
```

```powershell
# Windows — Scoop bucket
scoop bucket add tempext https://github.com/tempextAI/scoop-bucket
scoop install tempext/wirepulse

# Windows — checksum-verified PowerShell installer
Invoke-WebRequest https://raw.githubusercontent.com/tempextAI/wirepulse/v1.9.0/packaging/install.ps1 -OutFile install.ps1
pwsh -File install.ps1
```

### Build from Source

Requires Rust `1.89+` (Rust 2024 edition) and a C compiler for bundled SQLite:

```sh
# Pure-source headless CLI from crates.io (zero binary dependencies, zero unsafe)
cargo install wirepulse --locked --no-default-features

# Full interactive TUI linked against verified prebuilt opentui-term-abi C staticlib
# See guides/opentui-abi.md for checksum verification and per-target archives
OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi-v1.9.0-<target> cargo install wirepulse --locked
```

---

## Getting Started

Start with offline previews that transfer zero data and write zero files:

```sh
wirepulse --doctor --offline
wirepulse routes --offline
wirepulse routes --probe --dry-run --offline
wirepulse config show --offline
wirepulse run --offline --dry-run --size 50 --route hil --ipv4
wirepulse run --offline --dry-run --size 50 --loaded-latency
wirepulse run --offline --dry-run --download-only --watch 30 --iterations 3
wirepulse --offline history stats --json
wirepulse --offline --no-save
```

Run a live measurement only when you are ready to transfer your chosen data budget:

```sh
# Launch the interactive dashboard (press S for size, E for route, R to run, W to save)
wirepulse

# Run one CLI test and stream live NDJSON progress over IPv4
wirepulse run --size 25 --ipv4 --ndjson --stream | python3 examples/ndjson_stream_parse.py

# Gate a CI or network health check against SLA thresholds (exit 1 on breach)
./examples/sla_gate.sh

# Probe API or registry edge transport latency (DNS/cold/warm HEAD, zero API keys)
wirepulse probe --preset dev --count 5 --max-ping 150

# Add a bounded hop trace and transport quality score for AI provider endpoints
wirepulse probe --preset ai --count 10 --hops

# Filter saved history, export full diagnostics CSV, or print a redacted bug-report block
wirepulse --offline history 20 --since 2026-12-01 --route hil --csv --csv-full
wirepulse --offline support-summary
```

### Dashboard Keyboard Controls

| Key | Action |
| --- | --- |
| `R` / `Esc` | Start a test or cancel an active transfer. |
| `S` | Cycle payload presets (`25/10`, `50/20`, `100/25` MB) while idle. |
| `E` | Open the route picker (`Enter` selects without running, `Esc` cancels). |
| `N` | Open the Providers view to probe API endpoints on demand and browse models (`Enter` opens models, `Tab` switches sets, `Esc` closes). |
| `F` | Open the Phase-Waterfall `[DNS][TCP][TLS][TTFB]` and SSE Burst Strip modal offline (`↑`/`↓` to browse, `P` toggles privacy, `N` switches to Providers, `Esc`/`F` closes). |
| `L` | Toggle latency under load (direct Cloudflare only). |
| `I` | Open run insights (`↑`/`↓` to scroll, `Esc` to close). |
| `Enter` | Inspect full details of the selected or unsaved run (`PageUp`/`PageDown` to scroll). |
| `↑`/`↓`, `j`/`k`, `g`/`G` | Browse saved history (`Home`/`End`, `PageUp`/`PageDown` supported). |
| `T` | Toggle between speed trends and latency/jitter trends. |
| `P` | Toggle privacy mode (hides network identifiers and route hints). |
| `C` | Cycle through the eight WCAG AA color themes. |
| `W` | Save the completed unsaved result (`Enter` confirms, `Esc` cancels). |
| `D` / `X` | Delete one row (`--save`) or clear view/history after confirmation. |
| `?` / `Q` / `Ctrl-C` | Toggle shortcuts overlay or quit. |

### Rust SDK

Embed `wirepulse-core` without pulling in terminal dependencies:

```rust
use std::time::Duration;
use wirepulse_core::{Grant, IpFamily, Route, payload};

fn main() -> Result<(), String> {
    let (down, up) = payload(50).map_err(|err| err.to_string())?;
    println!("Planned transfer: {down} MB down, {up} MB up");
    let _grant = Grant::for_route(50, true, false, Duration::from_secs(60), Route::Hillsboro)?
        .with_ip_family(IpFamily::V4);
    Ok(())
}
```

To print the planned transfer for every route and size or exercise `ProbeGrant`, `CatalogRefreshGrant`, `ModelFilter`, and `compute_transport_qos` offline without sending traffic, run the bundled SDK examples:

```sh
cargo run --example budget_preview -p wirepulse-core --no-default-features
cargo run --example agent_model_probe -p wirepulse-core --no-default-features
```

See the full [Rust SDK & Developer Guide](guides/sdk.md).

---

## Modular Feature Matrix

| Build command | Features | Binary deps | What it verifies |
| --- | --- | --- | --- |
| `cargo test --no-default-features --locked` | None (headless CLI + SDK + engine) | None | Pure-source build from `crates.io` alone with `#![forbid(unsafe_code)]` |
| `OPENTUI_TERM_ABI_DIR=... cargo test --workspace --all-features --locked` | `tui` (default) | Prebuilt `opentui-term-abi` v1 staticlib | Full interactive OpenTUI dashboard, render/WCAG tests, input pump, and CLI |
| `cargo test --doc -p wirepulse-core --locked` | None | None | Runnable rustdoc examples for `Grant`, `Route`, `IpFamily`, and `payload` |
| `cargo test -p wirepulse-engine --no-default-features --locked` | None | None | Loopback HTTP measurement engine and TLS root isolation |

---

## Developer Links

[Installation Guide](guides/install.md) · [Rust SDK Guide](guides/sdk.md) · [Stdio MCP Guide](guides/mcp.md) · [Models & Agents](guides/models-and-agents.md) · [Release Notes](guides/releases.md) · [CLI Reference](guides/cli.md) · [Privacy & Storage](guides/privacy-and-storage.md) · [Endpoint Probes](guides/probes.md) · [CI & SLA Guide](guides/ci-sla.md) · [Themes Guide](guides/themes.md) · [OpenTUI C-ABI Build Guide](guides/opentui-abi.md) · [NDJSON Stream Example](examples/ndjson_stream_parse.py) · [SLA Gate Example](examples/sla_gate.sh) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

---

## Verification

All automated tests run strictly offline using temporary SQLite databases and loopback HTTP fixtures (zero live speed-test traffic):

```sh
# Headless pure-source verification (zero binary libraries required)
cargo fmt --all -- --check
cargo clippy --no-default-features --all-targets -- -D warnings
cargo test --no-default-features --locked
cargo test --doc -p wirepulse-core --locked

# Full workspace verification (with verified opentui-term-abi archive)
OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi cargo clippy --workspace --all-targets --all-features -- -D warnings
OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi cargo test --workspace --all-features --locked
RUSTDOCFLAGS="-D warnings" OPENTUI_TERM_ABI_DIR=/path/to/opentui-term-abi cargo doc --workspace --no-deps --all-features
cargo deny --offline check
```

Verified locally on macOS `arm64`: **247 workspace tests passed (0 failed)** across `wirepulse`, `wirepulse-core`, `wirepulse-engine`, and `wirepulse-dashboard`, **197 headless tests passed (0 failed)** under `--no-default-features`, zero Clippy warnings, `0` leaked strings in release binary and C-ABI static library, and clean `cargo deny` across all locked `crates.io` crates.

---

## Legal Notices

WirePulse derives from [BLIP](https://github.com/picogeeks/blip) 0.6.3 (MIT License, Soumitri Pattnaik, 2026). See [NOTICE](NOTICE) for modifications, [third-party-notices/blip-MIT.txt](third-party-notices/blip-MIT.txt) for upstream MIT terms, [third-party-notices/opentui-term-abi-LICENSE.txt](third-party-notices/opentui-term-abi-LICENSE.txt) for the optional prebuilt C-ABI static library notice, and [LICENSE](LICENSE) for Tempext Corporation's license terms governing WirePulse source code.
