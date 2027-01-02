# WirePulse Release Notes and Build History

This guide summarizes every published release and major `main` source milestone for `tempextAI/wirepulse`. For the complete Keep a Changelog log, see [CHANGELOG.md](../CHANGELOG.md).

## Build timeline

| Build / Milestone | Date | Git ref | Distribution | Highlights |
| --- | --- | --- | --- | --- |
| **v1.9.0 (Latest published release)** | 2027-01-01 | `v1.9.0` | GitHub Release, Homebrew, Scoop | Interactive TUI Phase-Waterfall `[DNS][TCP][TLS][TTFB]` & SSE Burst Strip modal (`F` key, Unicode/ASCII/`--no-color`/`--privacy`/`40×12` parity, zero network on open), Help modal 17-shortcut fit, boundary and RAII C-ABI safety hardening in `opentui-term-abi-v1.9.0` with zero new dependencies; 19 verified release assets |
| **v1.8.0** | 2026-12-31 | `81ed34b` (`v1.8.0`) | GitHub Release, Homebrew, Scoop | RFC 6455 WebSocket probe (`ws` + `peer serve /__ws`), Happy-Eyeballs + opt-in DoH Anycast drift (`path`), Streamable HTTP & opt-in stdio MCP handshake/schema-tax probe (`mcp-probe`), offline multi-agent tiered cost estimator (`models estimate`), declarative `.wirepulse.toml`/JSON `playbook` with JUnit XML & SARIF 2.1.0, and `23`-tool stdio MCP server with zero new dependencies; 19 verified release assets |
| **v1.7.0** | 2026-12-29 | `c09e13d` (`v1.7.0`) | GitHub Release, Homebrew, Scoop | Deep TLS/resumption audit (`tls`), HTTP/2 `SETTINGS` & stateless QUIC UDP/443 probe (`proto`), zero-credential local/LAN Ollama/MLX/llama.cpp radar (`local-probe`), offline WCAG AA Pulse Cards (`card` + `examples/wirepulse-action.yml`), offline A/B `diff`, zero-packet `statusline`, and `18`-tool stdio MCP server with zero new dependencies; 19 verified release assets |
| **v1.6.0** | 2026-12-28 | `12fa0f4` (`v1.6.0`) | GitHub Release, Homebrew, Scoop | Multi-account AI provider discovery & atomic `0600` non-secret registry across 10 provider families (`accounts`, `quota`, `route recommend`), Prometheus quota gauges, `12`-tool stdio MCP (`accounts_list`, `quota_status`, `routing_recommend`), and `wirepulse_core::{ai_accounts, proc_contain}` SDK; 19 verified release assets |
| **v1.5.0** | 2026-12-27 | `71c4338` (`v1.5.0`) | GitHub Release, Homebrew, Scoop | Multi-stream parallel transfers (`--streams 1..=8`), opt-in W3C `traceparent` + `0600` `--trace-file`, zero-dependency `--prometheus` OpenMetrics export, streaming SSE cadence & proxy-buffering probe (`sse <URL>`, 9th MCP tool `sse_probe`), and foreground TTL-bounded LAN/Tailscale `peer serve` + `run --peer`; 19 verified release assets |
| **v1.4.0** | 2026-12-26 | `c9d5cd8` (`v1.4.0`) | GitHub Release, Homebrew, Scoop | Apple `networkQuality`-style RPM responsiveness & Waveform bufferbloat grading (`A+`–`F`), directional `--download-only`/`--upload-only` runs, offline `history stats` + 8th MCP tool `speed_stats` with operator `--privacy` floor, opt-in `routes --probe` (`RouteLatencyGrant`), and bounded `--watch`/`--iterations` soak runs; 19 verified release assets |
| **v1.3.0** | 2026-12-25 | `bb2f941` (`v1.3.0`) | GitHub Release, Homebrew, Scoop | Agent `models list`/`refresh`/`verify`, `wirepulse mcp` stdio server (7 tools), `CatalogRefreshGrant` + `ModelFilter` SDK, `agent_model_probe` example, `-14.7%` binary footprint (`5.92 MB` macOS arm64), `0 Hz` idle TUI, `opentui-term-abi` 0.39.1 (26 C-ABI symbols), all-mode media & animated demo, SDK/MCP/privacy guides, 19 verified release assets |
| **v1.2 source milestone** | 2026-12-22 – 2026-12-24 | `5865f81`..`bd77e97` | Included in `v1.3.0` | `0–100` `transport_qos`, `p95`/`p99`/loss/reconnects (30 samples), opt-in `--hops`, `--targets-json`, read-only `--harness`, `N` Providers/Models TUI overlay, `budget_preview` example (`#1`), Themes guide, `--color` over `NO_COLOR` fix |
| **v1.1 source milestone** | 2026-12-20 – 2026-12-21 | `a89e7d0`..`3b28910` | Included in `v1.3.0` | Credential-free `wirepulse probe` with DNS/TCP/TLS/HDR phase split, single-resolve SSRF pinning, `doctor --agent-env`/`--dual-stack`/`--loopback-port`, UTC `http_step` streaming, explicit `--proxy`/`--ca-cert` seam, CI/SLA guide |
| **v1.0.0** | 2026-12-19 | `30d3c28` (`v1.0.0`) | GitHub Release, crates.io, Homebrew, Scoop | Interactive OpenTUI dashboard (`40×12` to widescreen braille), 8 WCAG AA themes, explicit `25/50/100` MB presets, Cloudflare + 6 regional routes, `--loaded-latency`, manual-save SQLite history, CI/SLA gates, 19 verified release assets |

## v1.9.0 (`v1.9.0`, 2027-01-01 — Latest Published Release)

- **TUI Phase-Waterfall and SSE Burst Strip (`F` key, `wirepulse-dashboard`):** Renders stacked `[DNS][TCP][TLS][TTFB]` phase bars from cached provider probes plus an SSE burst cadence strip (`MAX_SSE_GAPS = 64`, leading `BUFFERED`/`SMOOTH` verdict) with zero network traffic on open, matching Unicode (`[▓][▒][░][█]`) and ASCII (`[D][C][T][B]`) legends, `--no-color` badge selection, live `P` privacy redaction, `N` switch to Providers, and full `40 × 12` layout fit.
- **Help modal 17-shortcut layout fit:** Updated outer height (`21`) and compact thresholds (`short < 18`, top pad `>= 19`) so every shortcut renders cleanly from `40 × 12` to widescreen.
- **Protocol boundary and C-ABI hardening:** Added exact `MAX - 1`/`MAX`/`MAX + 1` tests for HTTP/2 `SETTINGS`, WebSocket upgrade headers, and SSE `MAX_SSE_GAPS`, direct coverage for MCP JSON-RPC/schema-tax parsing, model catalog, and traceroute hop helpers, tightened internal CLI helper visibility, and shipped RAII-guarded panic boundaries in `opentui-term-abi-v1.9.0`.

## v1.8.0 (`81ed34b`, 2026-12-31)

- **RFC 6455 WebSocket probe (`wirepulse ws <URL>`, `WsProbeGrant`, MCP `ws_probe`, `peer serve /__ws`):** Pure-Rust RFC 6455 upgrade verification and masked `PING`/`PONG` jitter sampling (`1..=30` pings, `0..=125` B payload per RFC 6455 §5.5, `wss://` default, `--allow-insecure-http` for `ws://`) with a bounded loopback echo route on `peer serve /__ws`.
- **Happy-Eyeballs race and opt-in DoH Anycast drift (`wirepulse path <URL>`, `PathProbeGrant`, MCP `path_probe`):** Races IPv4 and IPv6 TCP connections to report winning family and delta, plus opt-in `--doh` / `--doh-url` RFC 8484 / RFC 1035 wire-format DNS-over-HTTPS drift comparison against OS-stub answers.
- **Zero-credential MCP handshake & schema-tax probe (`wirepulse mcp-probe`, `McpHttpProbeGrant`, MCP `mcp_probe`):** Measures Streamable HTTP (`--url`) or explicitly authorized local stdio (`--stdio ... --allow-exec`) MCP server `initialize`/`ping`/`tools/list` latency, `Mcp-Session-Id` presence, dirty stdout bytes, and estimated tool-schema prompt token tax.
- **Offline multi-agent tiered cost estimator (`wirepulse models estimate`, MCP `models_estimate`):** Computes per-turn and multi-agent multi-turn USD cost offline from local tiered pricing metadata and ranks cheaper capability-matching alternatives.
- **Declarative diagnostic playbooks (`wirepulse playbook`, MCP `playbook_validate`):** Evaluates `.wirepulse.toml` / JSON check suites (`statusline`, `history_sla`, `tls`, `proto`, `ws`, `path`, `local_probe`, `mcp_http`) and emits JUnit XML or SARIF 2.1.0 scorecards (honoring `--no-save` exit `3`).
- **23-tool stdio MCP server (`wirepulse mcp`):** Expands from 18 to 23 tools (`13` offline read-only + `10` fail-closed opt-in network tools) with zero new dependencies.

## v1.7.0 (`c09e13d`, 2026-12-29)

- **Deep TLS and session resumption audit (`wirepulse tls <URL>`, `TlsAuditGrant`, MCP `tls_audit`):** Audits TLS protocol version, cipher suite, ALPN, negotiated key-exchange group (`X25519`/`secp256r1`/`secp384r1` under the default cross-platform `ring` backend, plus ML-KEM detection and classical-only middlebox fallback when using an ML-KEM crypto provider), leaf SHA-256 fingerprint, chain length, and opt-in TLS 1.3 `NewSessionTicket` resumption (`--resumption`).
- **HTTP/2 multiplex and stateless QUIC UDP/443 probe (`wirepulse proto <URL>`, `ProtoProbeGrant`, MCP `proto_probe`):** Parses RFC 9113 HTTP/2 `SETTINGS` (`stream_id == 0`, `MAX_CONCURRENT_STREAMS`, `INITIAL_WINDOW_SIZE`, `MAX_FRAME_SIZE`) and sends opt-in `--quic-udp` stateless RFC 9000 greased-version datagrams to separate ICMP refusal from UDP/443 blackholes.
- **Zero-credential local inference fleet radar (`wirepulse local-probe`, `LocalProbeGrant`, MCP `local_probe`):** Discovers Ollama and OpenAI-compatible MLX/oMLX/llama.cpp models, VRAM residency, and warm TTFT on loopback or opt-in `--allow-lan` private/CGNAT/ULA hosts with single-resolve DNS pinning and `--prometheus` gauges.
- **Offline Pulse Cards, A/B diff, and statusline (`card`, `diff`, `statusline`, `examples/wirepulse-action.yml`):** Generates privacy-safe Markdown/SVG/ANSI/JSON proof cards, classifies regressions offline (`local_path_fault`, `proxy_or_tls_fault`, `upstream_edge_degraded`, `throughput_regression`, `improved`, `stable`), and prints a zero-packet prompt pill.
- **18-tool stdio MCP server (`wirepulse mcp`):** Expands from 12 to 18 tools (`11` offline read-only + `7` fail-closed opt-in network tools) with zero new dependencies.

## v1.6.0 (`12fa0f4`, 2026-12-28)

- **Multi-account AI provider discovery and `0600` non-secret registry (`wirepulse accounts`):** Tracks active and standby account slots across 10 provider families (`google`, `anthropic`, `openai`, `xai`, `github`, `muse`, `kimi`, `alibaba`, `ollama`, `mistral`) via Tier-1 read-only CLI checks (`claude`, `opencode`, `gh`, `ollama`), symlink-checked `~/.gemini/google_accounts.json`, and an atomic `0600` non-secret registry (`~/.wirepulse/accounts.json`, `--no-save` exit `3`). Zero OAuth tokens, API keys, or Keychain entries are read.
- **Active provider quotas and Prometheus gauges (`wirepulse quota status`):** Surfaces quota windows, OAuth TTLs, provenance, and pure `anthropic-ratelimit-*` / `x-ratelimit-*` header parsing, plus OpenMetrics gauges (`wirepulse_provider_account_active`, `wirepulse_provider_quota_remaining_pct`, `wirepulse_provider_quota_reset_seconds`, `wirepulse_provider_oauth_ttl_seconds`) with single-redaction `--privacy` parity.
- **Composite route recommendation (`wirepulse route recommend`, `score_routes`):** Ranks eligible provider/account slots by quota headroom, OAuth TTL, plan tier, and latency policy with canonical provider alias matching.
- **12-tool stdio MCP server (`wirepulse mcp`):** Adds read-only offline tools `accounts_list`, `quota_status`, and `routing_recommend` (8 offline read-only + 4 opt-in network tools) while enforcing the operator `--privacy` floor.
- **Rust SDK modules (`wirepulse_core::ai_accounts`, `wirepulse_core::proc_contain`):** Pure-Rust `#![forbid(unsafe_code)]` discovery, registry, routing, and bounded child process-group containment with zero extra external dependencies.

## v1.5.0 (`71c4338`, 2026-12-27)

- **Multi-stream parallel transfers (`--streams 1..=8`):** Divides fixed `25/50/100` MB payload budgets across concurrent HTTP streams without increasing total bytes transferred (`Grant::with_streams`).
- **Opt-in W3C Trace Context (`--traceparent`, `--trace-file`):** Propagates validated `traceparent` headers across `run`, `probe`, `models verify`, `routes --probe`, and `sse`, stamps `trace_id` on diagnostics and `http_step` events, and optionally writes an atomic `0600` JSON trace receipt (blocked under `--no-save`).
- **Prometheus / OpenMetrics export (`--prometheus`):** Zero-dependency OpenMetrics text output on `run`, `history stats`, `probe`, and `sse`, honoring `--privacy`.
- **Streaming SSE cadence & proxy-buffering probe (`sse <URL>`, MCP `sse_probe`):** Measures time-to-first-event (`ttfe_ms`), inter-event jitter, compression, and reverse-proxy buffering ratios with SSRF IP pinning, bounded budgets, constant-space parsing, and zero body retention.
- **Foreground TTL-bounded LAN/Tailscale peer (`peer serve`, `run --peer <URL>`):** Loopback-default peer server (`--allow-lan` opt-in, `10..=600 s` TTL, `1..=200` requests, `100 MB` cap) supporting `--loaded-latency` and multi-stream runs.

## v1.4.0 (`c9d5cd8`, 2026-12-26)

- **RPM responsiveness and Waveform bufferbloat grading:** Added `compute_responsiveness`, `BufferbloatGrade` (`A+`–`F`), and `ResponsivenessRating` (`High`/`Medium`/`Low`) to `wirepulse-core`, `Insights`, JSON/pretty CLI output, and history reports.
- **Directional runs (`--download-only`, `--upload-only`):** Added `TransferDirection`, `Grant::with_direction`, SLA conflict checks, and directional SQLite diagnostics validation.
- **Offline `history stats` and MCP `speed_stats`:** Added offline `min`, `p50`, `p95`, `max`, `mean`, `stddev`, and per-route statistics (`--json`, `--csv`, text, `--privacy` redaction), plus the 8th stdio MCP tool `speed_stats` (`1..=5000` row cap) and an unbreakable operator `--privacy` floor across all MCP tools.
- **Opt-in multi-route latency probe (`routes --probe`):** Added `RouteLatencyGrant` and `wirepulse_engine::probe_route_latency` sending 4 tiny probes per route (`0` bytes Cloudflare, `1` byte HTTP 206 regional) sorted fastest first, with `--route ID`, `--dry-run`, and exit `3` denial under `--offline`.
- **Bounded scheduled soak runs (`--watch`, `--iterations`):** Added `--watch <10..=3600>` and `--iterations <1..=100>` (default `3`, never infinite) with interruptible sleep, single CSV headers, and watch summaries.

## v1.3.0 (`bb2f941`, 2026-12-25)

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

## v1.0.0 (`30d3c28`, 2026-12-19)

- Initial public Apache-2.0 release across GitHub Releases (19 verified archives including Developer ID signed and Apple-notarized macOS Universal DMG), `crates.io` (`wirepulse`, `wirepulse-core`, `wirepulse-engine`, `wirepulse-dashboard`, `opentui-term-sys`), Homebrew (`tempextAI/tap/wirepulse`), and Scoop (`tempext/wirepulse`).
- Interactive OpenTUI dashboard (`40×12` minimum to wide braille charts), 8 WCAG AA themes, explicit `25/50/100` MB budgets, Cloudflare plus 6 regional Hetzner/LibreSpeed routes, opt-in `--loaded-latency`, manual-save SQLite history with `PRAGMA secure_delete = ON`, and CI/SLA exit codes.
