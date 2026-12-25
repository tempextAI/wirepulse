# WirePulse Release Notes and Build History

This guide summarizes every published release and major `main` source milestone for `tempextAI/wirepulse`. For the complete Keep a Changelog log, see [CHANGELOG.md](../CHANGELOG.md).

## Build timeline

| Build / Milestone | Date | Git ref | Distribution | Highlights |
| --- | --- | --- | --- | --- |
| **Next release (`[Unreleased]`)** | 2026-12-25 | [PR #3](https://github.com/tempextAI/wirepulse/pull/3) | Source sync | Agent `models list`/`refresh`/`verify`, `wirepulse mcp` stdio server (7 tools), `CatalogRefreshGrant` + `ModelFilter` SDK, `agent_model_probe` example, `-14.7%` binary footprint (`5.92 MB` macOS arm64), `0 Hz` idle TUI, `opentui-term-abi` 0.39.1, all-mode media & animated demo, SDK/MCP/privacy guides |
| **v1.2 source milestone** | 2026-12-22 – 2026-12-24 | `5865f81`..`bd77e97` | `main` source | `0–100` `transport_qos`, `p95`/`p99`/loss/reconnects (30 samples), opt-in `--hops`, `--targets-json`, read-only `--harness`, `N` Providers/Models TUI overlay, `budget_preview` example (`#1`), Themes guide, `--color` over `NO_COLOR` fix |
| **v1.1 source milestone** | 2026-12-20 – 2026-12-21 | `a89e7d0`..`3b28910` | `main` source | Credential-free `wirepulse probe` with DNS/TCP/TLS/HDR phase split, single-resolve SSRF pinning, `doctor --agent-env`/`--dual-stack`/`--loopback-port`, UTC `http_step` streaming, explicit `--proxy`/`--ca-cert` seam, CI/SLA guide |
| **v1.0.0 (Latest published release)** | 2026-12-19 | `30d3c28` (`v1.0.0`) | GitHub Release, crates.io, Homebrew, Scoop | Interactive OpenTUI dashboard (`40×12` to widescreen braille), 8 WCAG AA themes, explicit `25/50/100` MB presets, Cloudflare + 6 regional routes, `--loaded-latency`, manual-save SQLite history, CI/SLA gates, 19 verified release assets |

## Upcoming release notes (`[Unreleased]` — Agent Verification, MCP, and Footprint)

- **Model verification and on-demand catalogue updates (`wirepulse models`):** Added offline `models list` filtering (provider, substring, context window, input price, reasoning, tool calling, structured output, open weights), explicit `models refresh` (`https://models.dev/api.json`, `16 MiB` cap, `0600` atomic cache at `~/.wirepulse/models-cache.json`), and combined `models verify` pairing edge transport QoS with current model metadata.
- **Stdio MCP server (`wirepulse mcp`):** Zero-dependency JSON-RPC 2.0 MCP server exposing read-only offline tools (`speed_routes`, `speed_history`, `speed_doctor`, `models_list`) by default and fail-closed opt-in network tools (`endpoint_probe`, `models_verify`, `models_refresh`) behind `--allow-probes` and `--allow-refresh`.
- **Rust SDK expansion (`wirepulse-core`):** Added single-use `CatalogRefreshGrant`, `ModelFilter`, `ModelCatalogEntry`, `EndpointModelReport`, `summarize_verification`, runnable doctests, and `crates/core/examples/agent_model_probe.rs`.
- **Footprint, memory, and render optimization:** Cut the stripped full-TUI macOS `arm64` binary by `14.7%` (`6.93 MB` to `5.92 MB`, `opt-level = "s"`, `lto = "fat"`, `panic = "unwind"`, `0` embedded host-path strings) even after adding model verification and the stdio MCP server, eliminated idle redraws (`0 Hz` dirty-frame loop), and isolated OS-native TLS root loading from ambient `SSL_CERT_FILE`/`SSL_CERT_DIR`.
- **Visual walkthrough and developer guides:** Added 14 offline window-chrome captures, an animated slideshow (`assets/demo.gif`), vector workflow diagram (`assets/agent-mcp-flow.svg`), [Rust SDK Guide](sdk.md), [Stdio MCP Guide](mcp.md), [Model Verification Guide](models-and-agents.md), [Privacy and Storage Guide](privacy-and-storage.md), and [examples/ndjson_stream_parse.py](../examples/ndjson_stream_parse.py) / [examples/sla_gate.sh](../examples/sla_gate.sh).

## v1.2 source milestone (`5865f81`..`bd77e97`, 2026-12-22 – 2026-12-24)

- Added `30`-sample tail latency (`p95_ms`, `p99_ms`), packet loss, reconnect tracking, and transparent `0–100` `transport_qos` scoring (`excellent`, `good`, `fair`, `poor`).
- Added bounded OS hop tracing (`--hops`, max `20` hops, `12 s` timeout, redacted under `--privacy`).
- Added `--targets-json <PATH|->` (512 KiB cap, strict schema rejecting secret keys) and read-only `--harness auto|opencode|codex|claude` discovery.
- Added the `N` Providers & Models interactive dashboard overlay (zero packets on open) and switched `--preset ai` to provider `/models` routes plus `api.x.ai`.
- Merged `#1` (`budget_preview` SDK example), added [guides/themes.md](themes.md), stabilized loopback tests (`14a12f9`), and fixed `--color` overriding `NO_COLOR` (`bd77e97`).

## v1.1 source milestone (`a89e7d0`..`3b28910`, 2026-12-20 – 2026-12-21)

- Added `wirepulse probe` for credential-free edge transport latency splitting DNS, TCP, TLS, HTTP `HEAD` header, warm keep-alive median, and jitter with single-resolve SSRF IP pinning.
- Added `wirepulse doctor --agent-env --dual-stack --loopback-port <PORT>` for offline proxy/CA conflict audits and IPv4/IPv6 listener parity checks.
- Added RFC 3339 millisecond UTC timestamps, ephemeral `run_id`, closed `ErrorClass`, `http_step` NDJSON streaming, and explicit `--proxy`, `--use-env-proxy`, `--ca-cert`, and `--use-env-ca` flags.
- Added [guides/probes.md](probes.md), [guides/ci-sla.md](ci-sla.md), and anti-slop contributor rules (`CONTRIBUTING.md`).

## v1.0.0 (`30d3c28`, 2026-12-19 — Latest Published Release)

- Initial public Apache-2.0 release across GitHub Releases (19 verified archives including Developer ID signed and Apple-notarized macOS Universal DMG), `crates.io` (`wirepulse`, `wirepulse-core`, `wirepulse-engine`, `wirepulse-dashboard`, `opentui-term-sys`), Homebrew (`tempextAI/tap/wirepulse`), and Scoop (`tempext/wirepulse`).
- Interactive OpenTUI dashboard (`40×12` minimum to wide braille charts), 8 WCAG AA themes, explicit `25/50/100` MB budgets, Cloudflare plus 6 regional Hetzner/LibreSpeed routes, opt-in `--loaded-latency`, manual-save SQLite history with `PRAGMA secure_delete = ON`, and CI/SLA exit codes.
