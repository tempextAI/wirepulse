# Changelog

All user-visible changes to WirePulse are documented in this file.
This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.9.0] - 2027-01-01

### Added

- **Interactive TUI Phase-Waterfall and SSE Burst Strip modal (`F` key, `wirepulse-dashboard`):** Press `F` from the dashboard to inspect stacked `[DNS][TCP][TLS][TTFB]` phase bars for cached provider probes alongside an SSE inter-event cadence burst strip (`MAX_SSE_GAPS = 64`, `allocate_phase_segments`, `render_sse_burst_bar`) with leading `BUFFERED`/`SMOOTH` proxy-buffering verdict. Opening never sends network traffic, supports Unicode (`[▓][▒][░][█]`) and ASCII (`[D][C][T][B]`) legends, `--no-color` badge selection, live `P` privacy redaction, `N` switch to Providers, and compact `40 × 12` terminal layout.
- **Boundary and FFI safety test hardening:** Added exact boundary tests (`MAX - 1`, `MAX`, `MAX + 1`) for HTTP/2 `SETTINGS` read caps, WebSocket upgrade header caps, and SSE `MAX_SSE_GAPS`, direct coverage for MCP JSON-RPC/schema-tax parsing, model catalog helpers, and traceroute hop helpers, tighter internal CLI helper visibility, and RAII-guarded C-ABI panic boundaries in `opentui-term-abi-v1.9.0` with zero new dependencies.

### Fixed

- **Help modal shortcut fit (`wirepulse-dashboard`):** Adjusted Help modal inner height thresholds (`outer = 21`, compact switch below `18`, top padding at `19`) so all 17 keyboard shortcuts including `F` (`Phase waterfall & SSE strip`) and `Ctrl-C` fit cleanly in both tall terminals and `40 × 12` compact mode.
- **Provider set cycling hint (`wirepulse`):** Aligned empty-harness provider hint to `Tab` (`Tab` / `]` cycles provider sets while `F` opens the Phase-Waterfall modal).

## [1.8.0] - 2026-12-31

### Added

- **RFC 6455 WebSocket upgrade and ping/pong jitter probe (`wirepulse ws <URL>`, `WsProbeGrant`, MCP `ws_probe`, `peer serve /__ws`):** Pure-Rust RFC 6455 handshake (`Sec-WebSocket-Accept` verification), masked `PING`/`PONG` RTT and jitter sampling (`1..=30` pings, `0..=125` B payload per RFC 6455 §5.5), `wss://` default (`ws://` opt-in via `--allow-insecure-http`), single-resolve SSRF pinning, and a bounded loopback echo endpoint at `peer serve /__ws` with zero new crate dependencies.
- **Happy-Eyeballs dual-stack race and opt-in DoH Anycast drift (`wirepulse path <URL>`, `PathProbeGrant`, MCP `path_probe`):** Races IPv4 and IPv6 TCP connections to report winning family, latency delta, and single-family fallback, plus opt-in `--doh` / `--doh-url` RFC 8484 / RFC 1035 wire-format DNS-over-HTTPS comparison against OS-stub answers to surface split-horizon DNS and Anycast edge drift.
- **Zero-credential MCP server latency and schema-tax probe (`wirepulse mcp-probe`, `McpHttpProbeGrant`, MCP `mcp_probe`):** Measures Streamable HTTP (`--url`) or explicitly authorized local stdio (`--stdio ... --allow-exec`) MCP server `initialize` / `ping` / `tools/list` latency, `Mcp-Session-Id` header presence, dirty non-JSON stdout bytes, and estimated tool-schema prompt token tax. Stdio execution is never exposed through the MCP server.
- **Offline multi-agent tiered cost estimator (`wirepulse models estimate`, MCP `models_estimate`):** Estimates per-turn and multi-agent multi-turn USD cost offline using local tiered pricing metadata (`inputTokensAbove` / context tiers, prompt cache reads/writes) and ranks cheaper capability-matching alternatives with zero network traffic.
- **Declarative diagnostic playbooks with JUnit XML and SARIF 2.1.0 (`wirepulse playbook`, MCP `playbook_validate`):** Runs `.wirepulse.toml` or JSON check suites (`statusline`, `history_sla`, `tls`, `proto`, `ws`, `path`, `local_probe`, `mcp_http`) with CI-friendly exit codes and XML-escaped JUnit XML or SARIF 2.1.0 scorecards (honoring `--no-save` exit `3` and atomic symlink-refusing output writes).
- **Expanded 23-tool stdio MCP server (`wirepulse mcp`):** Added two offline read-only tools (`models_estimate`, `playbook_validate`) and three fail-closed opt-in network tools (`ws_probe`, `path_probe`, `mcp_probe`), bringing the server to `23` tools (`13` offline read-only + `10` opt-in) with zero new dependencies.

## [1.7.0] - 2026-12-29

### Added

- **Deep TLS and session resumption audit (`wirepulse tls <URL>`, `TlsAuditGrant`, MCP `tls_audit`):** Pure `tokio-rustls` handshake audit reporting protocol version, cipher suite, ALPN, negotiated key-exchange group (`X25519`/`secp256r1`/`secp384r1` under the default cross-platform `ring` backend, plus ML-KEM detection and classical-only middlebox fallback when using an ML-KEM crypto provider), leaf certificate SHA-256 fingerprint, certificate chain length, and opt-in `--resumption` reading TLS 1.3 post-handshake `NewSessionTicket` frames. Fails closed on `--offline` (exit `3`), `--proxy`/`--use-env-proxy`, and `--allow-insecure-http`.
- **HTTP/2 multiplex and stateless QUIC UDP/443 probe (`wirepulse proto <URL>`, `ProtoProbeGrant`, MCP `proto_probe`):** Negotiates `h2` ALPN, sends the RFC 9113 client preface and `SETTINGS` frame, validates `stream_id == 0`, and records `h2_max_concurrent_streams`, `h2_initial_window_size`, `h2_max_frame_size`, and `alpn_downgrade`. Opt-in `--quic-udp` sends a stateless 1200-byte RFC 9000 greased-version Initial datagram with an ephemeral non-PII DCID, parses QUIC Version Negotiation responses, and separates ICMP `ConnectionRefused` from silent UDP/443 blackholes.
- **Zero-credential local inference fleet radar (`wirepulse local-probe`, `LocalProbeGrant`, MCP `local_probe`):** Discovers loaded and available models, VRAM residency, and warm HTTP TTFT across Ollama (`/api/ps`, `/api/tags`) and OpenAI-compatible MLX/oMLX/llama.cpp (`/v1/models`) runtimes on loopback (`127.0.0.1:{11434,8080,8000}`) or opt-in `--allow-lan` private/CGNAT/ULA hosts with single-resolve DNS pinning, isolated OS TLS roots, OpenMetrics `--prometheus` gauges, and privacy redaction.
- **Offline WCAG AA Pulse Cards and GitHub Action workflow (`wirepulse card`, `examples/wirepulse-action.yml`, MCP `speed_card`):** Renders privacy-safe Markdown (`$GITHUB_STEP_SUMMARY`), XML-escaped SVG, ANSI terminal cards, and redacted JSON directly from saved history or JSON snapshots with `--dry-run` no-write safety, `--no-save` exit `3`, atomic output writes, and symlink refusal.
- **Offline A/B environment and vantage diff (`wirepulse diff`, MCP `speed_diff`):** Compares two saved run IDs or JSON files offline and classifies `proxy_or_tls_fault`, `local_path_fault`, `upstream_edge_degraded`, `throughput_regression`, `improved`, or `stable`.
- **Zero-packet statusline micro-pill (`wirepulse statusline`, MCP `speed_statusline`):** Emits a compact offline prompt summary for Starship, tmux, Zellij, and shell prompts with zero network traffic or subprocess spawns.
- **Expanded 18-tool stdio MCP server (`wirepulse mcp`):** Added three offline read-only tools (`speed_statusline`, `speed_card`, `speed_diff`) and three fail-closed opt-in network tools (`tls_audit`, `proto_probe`, `local_probe`), bringing the server to `18` tools (`11` offline read-only + `7` opt-in).

## [1.6.0] - 2026-12-28

### Added

- **Multi-account AI provider discovery and non-secret `0600` account registry (`wirepulse accounts`, `wirepulse_core::ai_accounts`):** Track active and standby account slots across 10 provider families (`google`, `anthropic`, `openai`, `xai`, `github`, `muse`, `kimi`, `alibaba`, `ollama`, `mistral`) and plan tiers (`free`, `pro`, `team`, `100x`, `200x`, `500x`, `ultra`, `supergrok`, `grok1`, `coding_plan`, `local`). Combines Tier-1 delegated read-only CLI checks (`claude auth status --json`, `opencode auth list`, `gh auth status`, `ollama ps`) and symlink-checked `~/.gemini/google_accounts.json` with an atomic mode-`0600` non-secret registry (`~/.wirepulse/accounts.json`, `#[serde(deny_unknown_fields)]`, `--no-save` refusal exit `3`). Zero OAuth tokens, API keys, or OS Keychain items are ever read.
- **Active provider quota tracking and Prometheus gauges (`wirepulse quota status [--json|--prometheus]`):** Surface quota windows, OAuth TTLs, provenance, and pure `anthropic-ratelimit-*` / `x-ratelimit-*` header parsing (`parse_rate_limit_headers`), with OpenMetrics gauges (`wirepulse_provider_account_active`, `wirepulse_provider_quota_remaining_pct`, `wirepulse_provider_quota_reset_seconds`, `wirepulse_provider_oauth_ttl_seconds`) and single-redaction `--privacy` parity.
- **Composite route recommendation (`wirepulse route recommend`, `score_routes`):** Rank eligible `(provider, account, model)` slots by active quota headroom, OAuth TTL, plan tier, and latency policy with canonical provider alias matching and hard exclusions for exhausted or expired accounts.
- **Expanded 12-tool stdio MCP server (`wirepulse mcp`):** Added three read-only offline-safe MCP tools (`accounts_list`, `quota_status`, `routing_recommend`), bringing the server to `12` tools (`8` offline read-only + `4` opt-in network tools) with operator `--privacy` enforced as an unbreakable floor.
- **Bounded process-group containment (`wirepulse_core::proc_contain`):** Isolated child process-group lifecycle and bounded stdout capture with strict timeouts and byte caps.

## [1.5.0] - 2026-12-27

### Added

- **Multi-stream parallel transfers (`--streams 1..=8`, `Grant::with_streams`):** Split the fixed `25/50/100` MB download and upload payload budgets across 1–8 concurrent HTTP streams on one-shot runs without increasing transferred bytes, with stream-scaled reply budgets and accurate partial-byte accounting on fallback.
- **Opt-in W3C Trace Context propagation (`--traceparent`, `--trace-file`, `W3cTraceparent`):** Validate and attach W3C `traceparent` headers across `run`, `probe`, `models verify`, `routes --probe`, and `sse`, propagate `trace_id` to diagnostics and `http_step` NDJSON events, and optionally write an atomic mode-`0600` JSON trace receipt (blocked under `--no-save`).
- **Zero-dependency Prometheus / OpenMetrics exposition (`--prometheus` / `--format prometheus`):** Emit OpenMetrics text directly from `run`, `history stats`, `probe`, and `sse` with `--privacy` redaction and zero extra crate dependencies.
- **Credential-free streaming SSE cadence and proxy-buffering probe (`wirepulse sse <URL>`, `SseGrant`):** Measure time-to-first-event (`ttfe_ms`), inter-event jitter, compression, and reverse-proxy buffering ratios on streaming SSE endpoints with SSRF IP pinning, bounded byte/event/duration budgets, constant-space scanning, and zero event-body retention. Also exposed as the 9th stdio MCP tool `sse_probe` (gated by `--allow-probes`).
- **Foreground TTL-bounded LAN/Tailscale peer (`wirepulse peer serve`, `run --peer <URL>`, `PeerListener`, `PeerMeasureGrant`):** Bind a short-lived local speed-test server (`127.0.0.1` default, `--allow-lan` opt-in, `10..=600 s` TTL, `1..=200` requests, `100 MB` cap, origin-root verification) and measure throughput plus optional `--loaded-latency` directly against it.

### Fixed

- **Static SQL filter parameterization (`history`):** Replaced dynamic SQL `WHERE` formatting in `history` queries with static parameterized statements.
- **Zero-byte stream guard and upload drain (`wirepulse-engine`):** Guarded `bytes == 0` in multi-stream chunking and drained final `upload_multi` tasks cleanly before completion.

## [1.4.0] - 2026-12-26

### Added

- **RPM responsiveness and Waveform bufferbloat grading (`wirepulse-core`, `Insights`):** Added `BufferbloatGrade` (`A+` through `F`, failing closed on non-finite deltas), `ResponsivenessRating` (`High`, `Medium`, `Low`), `Responsiveness`, and `compute_responsiveness(idle_rtt_ms, loaded_down_ms, loaded_up_ms)` with zero lossy float-to-integer casts. Surfaced `responsiveness` in `Insights` JSON, `history --json`, `--watch --json`, and pretty CLI/dashboard `Insights`.
- **Directional transfer runs (`--download-only`, `--upload-only`):** Added `TransferDirection` (`Both`, `DownloadOnly`, `UploadOnly`) and `Grant::with_direction(...)` to skip the opposite transfer phase, SLA conflict validation (`--min-up` blocked on `--download-only`, `--min-down` blocked on `--upload-only`), and directional SQLite diagnostics validation (including upload-only fallback diagnostics).
- **Offline history statistics and MCP `speed_stats`:** Added `wirepulse history [N] stats [--limit N]` (`--json`, `--csv`, ASCII-aware text, `--privacy` route omission) computing `min`, `p50`, `p95`, `max`, `mean`, `stddev`, and per-route medians, plus the 8th stdio MCP tool `speed_stats` (`1..=5000` row cap, strict argument validation, and operator `--privacy` enforced as an unbreakable floor across all MCP tools).
- **Opt-in multi-route latency probe (`wirepulse routes --probe`):** Added single-use `RouteLatencyGrant` (`1..=7` routes, `1..=30_000` ms deadline) and `wirepulse_engine::probe_route_latency` sending 4 tiny probes per route (`1` warmup + `3` scored; `0` bytes Cloudflare, `1` byte HTTP 206 regional) sorted fastest first, with optional `--route <ID>`, offline `--dry-run` preview (`28` requests / `24` payload bytes across 7 routes), and exit `3` denial under `--offline`.
- **Bounded scheduled soak runs (`--watch`, `--iterations`):** Added `--watch <10..=3600>` and `--iterations <1..=100>` (default `3`, never infinite) with interruptible sleep, `cancelled` NDJSON events on interruption, single CSV header across iterations, and aggregate watch summaries in JSON, NDJSON, and text outputs.

## [1.3.0] - 2026-12-25

Includes the v1.1 (`a89e7d0..3b28910`) and v1.2 (`5865f81..bd77e97`) source milestones plus agent model verification, on-demand `models.dev` refresh, stdio MCP server, Rust SDK expansion, footprint optimization, and all-mode documentation media.

### Added

- **Agent model verification and on-demand catalogue refresh (`wirepulse models`):** Added `models list` (offline filtering by provider, substring, context window, input cost, reasoning, tool calling, structured output, and open weights), `models refresh` (anonymous on-demand `https://models.dev/api.json` download with `16 MiB` cap, `15 s` timeout, zero redirects/retries, `0600` atomic cache at `~/.wirepulse/models-cache.json`, `--dry-run` preview, and exit `3` denial under `--offline` or `--no-save`), and `models verify` combining SSRF-pinned edge transport QoS with current model metadata (`measures_inference: false`).
- **Stdio MCP server (`wirepulse mcp`):** Added a zero-dependency JSON-RPC 2.0 MCP server over stdio (`64 KiB` line cap, 7 tools) exposing offline read-only tools (`speed_routes`, `speed_history`, `speed_doctor`, `models_list`) by default and fail-closed opt-in network tools (`endpoint_probe`, `models_verify`, `models_refresh`) behind `--allow-probes` and `--allow-refresh`.
- **Rust SDK expansion (`wirepulse-core` & `wirepulse-engine`):** Added single-use `CatalogRefreshGrant`, `ModelFilter`, `ModelCatalogEntry`, `EndpointModelReport`, `summarize_verification`, `fetch_model_catalog`, runnable doctests, and `crates/core/examples/agent_model_probe.rs`.
- **Developer, MCP, and release documentation:** Added [guides/sdk.md](guides/sdk.md), [guides/mcp.md](guides/mcp.md), [guides/models-and-agents.md](guides/models-and-agents.md), [guides/releases.md](guides/releases.md), `assets/agent-mcp-flow.svg`, `assets/cli-models-agent.png`, updated hero `assets/banner.svg`, and expanded `assets/demo.gif`.
- **Credential-free edge transport probes (`wirepulse probe`):** Stateless HTTP `HEAD` probe splitting DNS lookup (`dns_ms`), TCP connect (`tcp_ms`), TLS handshake (`tls_ms`), HTTP header (`http_header_ms`), combined `cold_ms`, warm keep-alive median (`warm_median_ms`), warm jitter (`jitter_ms`), and HTTP status class (`401`/`403`/`404`/`405`/`3xx` decoupled from `transport_ok`), with transparent offline-previewable presets (`--preset ai|dev`), user-defined `config.json` `probe_sets` (`--set <NAME>`), custom targets, `--max-ping`/`--max-jitter` SLA assertions, `--csv`/`--simple`/`--json`/`--ndjson`/`--privacy`, and single-use `wirepulse_core::ProbeGrant`.
- **Single-resolve SSRF hardening:** WHATWG URL canonicalization via `reqwest::Url::parse`, full-answer DNS validation prior to IP-family filtering, fail-closed `PinnedResolver`, explicit `--allow-local` and `--allow-insecure-http` gates, unconditional blocking of link-local/cloud metadata ranges, and IPv4-policy unwrapping across embedded-IPv4 IPv6 prefixes (`::ffff:0:0/96`, SIIT, IPv4-compatible, NAT64, 6to4).
- **Environment and dual-stack diagnostics (`wirepulse doctor --agent-env --dual-stack`):** Read-only audit of proxy environment variables, uppercase/lowercase conflicts, missing loopback `NO_PROXY` entries, and PEM/X.509 CA bundles with zero outbound traffic; ambient `proxy_env_present` on `doctor`, `support-summary`, and `probe`; local interface IPv4/IPv6/VPN inspection (`--dual-stack`); and opt-in `--loopback-port <PORT>` parity checks (`127.0.0.1` vs `::1`).
- **UTC correlation, `http_step` NDJSON streaming, and explicit proxy/CA seam:** Added RFC 3339 millisecond UTC timestamps (`started_at_utc`, `finished_at_utc`, `ts_utc`), ephemeral `run_id`, closed `ErrorClass`, and redacted `http_step` streaming under `--ndjson --stream` for both `run` and `probe`. Added opt-in `--proxy`, `--use-env-proxy`, `--ca-cert`, and `--use-env-ca` while keeping `.no_proxy()` the default, refusing `--insecure`, resolving `NO_PROXY` per target URL to preserve SSRF pinning on bypassed hosts, validating PEM certificates with `rustls::RootCertStore::add`, and isolating `proxied: true` runs from direct history baselines.
- **Transport quality score and tail latency:** `wirepulse probe` now accepts up to `30` samples per target (previously `10`) and reports `p95_ms`, `p99_ms`, `loss_pct`, `reconnects`, and a `0–100` `transport_qos` score with its band (`excellent`, `good`, `fair`, `poor`) and every contributing factor. The score covers network transport only, never model inference speed.
- **Opt-in hop tracing (`--hops`):** Runs the operating system's `traceroute` or `tracert` against the resolved IP, with no shell, at most `20` hops, and a `12 s` limit per target. `--privacy` redacts hop IPs.
- **Credential-free target feeds (`--targets-json <PATH|->`):** Reads providers and model details from a JSON file or stdin, capped at `512 KiB`. Input containing unknown fields, such as `api_key`, `token`, or `headers`, is rejected.
- **Read-only harness discovery (`--harness auto|opencode|codex|claude`):** Lists providers and models by running each installed tool's own status and model-listing commands. It does not read credential files, and it runs nothing under `--offline` or `--dry-run`.
- **Providers and Models view (`N`):** A dashboard overlay for probing provider endpoints on demand, with model lists and per-model details. Opening it sends no network traffic.
- **SDK budget example (`budget_preview`):** `cargo run --example budget_preview -p wirepulse-core` prints the planned download, upload, and hosts for every route and size. It sends no network traffic.
- **Documentation:** Added and updated [guides/probes.md](guides/probes.md) and [guides/cli.md](guides/cli.md) covering phase-split probes, `doctor --agent-env`/`--dual-stack`, explicit proxy/CA flags, SSRF controls, and `ProbeGrant` SDK usage.
- **Themes guide:** [guides/themes.md](guides/themes.md) lists contrast ratios for all eight themes and explains the color and ASCII settings.
- **Privacy and storage guide:** [guides/privacy-and-storage.md](guides/privacy-and-storage.md) documents exact per-provider HTTP headers, zero-traffic startup, save modes, SQLite schema, and `PRAGMA secure_delete = ON` with `VACUUM`.
- **Automation examples:** Added [examples/ndjson_stream_parse.py](examples/ndjson_stream_parse.py) and [examples/sla_gate.sh](examples/sla_gate.sh) plus runnable rustdoc examples on `wirepulse_core::Grant`.

### Changed

- **`--preset ai` targets:** Probes each provider's `/models` route instead of the site root, and adds `api.x.ai`.
- **Dashboard contrast and idle loop:** Secondary text on selected rows and active metric cards uses primary text ink; `nord`, `gruvbox`, and `solarized-dark` alert tones meet `>= 4.5:1` WCAG AA contrast; the interactive dashboard redraws only on dirty state with reusable braille buffers and periodic idle cache trimming (`0 Hz` idle).
- **Release footprint:** Switched release optimization to `opt-level = "s"` with `lto = "fat"`, trimmed `jiff` and `rusqlite` feature flags, and removed redundant PEM certificate storage.

### Fixed

- **`--color` with `NO_COLOR`:** `--color` now turns color on in the dashboard even when `NO_COLOR` is set.
- **OS-native TLS root isolation:** Direct TLS probes and transfers load OS root certificates without reading ambient `SSL_CERT_FILE` or `SSL_CERT_DIR` unless `--use-env-ca` is explicitly passed.
- **Hop trace teardown and CA diagnostics:** `hops` closes stdout before waiting and bounds timeout termination; `doctor --agent-env` opens CA bundle paths non-blockingly after verifying regular file metadata.
- **TUI input and ABI:** Added `Tab` and `Backspace` key mappings and output-thread polling across `opentui-term-sys`.

## [1.0.0] - 2026-12-19

Initial public release of WirePulse.

### Added

- **Interactive terminal dashboard (`wirepulse`):** Responsive OpenTUI dashboard scaling from `40×12` compact sparklines to wide braille download/upload charts, with eight WCAG AA (`>= 4.5:1`) themes (`default`, `catppuccin`, `dracula`, `tokyo-night`, `nord`, `gruvbox`, `solarized-dark`, `solarized-light`), monochrome (`--no-color`), and ASCII (`--no-unicode`) modes.
- **Explicit data budget and consent controls:** Zero network traffic on startup; choose `25/10`, `50/20`, or `100/25` MB presets before starting a test, preview exact payload and probe budgets with `--dry-run`, and cancel active transfers cleanly with `Esc` or `Ctrl-C`.
- **Multi-route selection (`routes`, `--route`, **E**):** Direct Cloudflare testing plus six regional routes (`hil`, `ash`, `nbg1`, `fsn1`, `hel1`, `sin`) pairing Hetzner latency/download hosts with nearby public LibreSpeed `/backend/empty.php` upload endpoints (15 MB upload cap, 64 KiB reply cap), with an offline local time-zone suggestion and opt-in `--fallback`.
- **Latency under load (`--loaded-latency`, **L**):** Opt-in concurrent HTTP latency probing (up to 10 zero-byte probes per direction) during direct Cloudflare transfers to surface bufferbloat deltas (`+ms` and sample counts).
- **Run insights and personal baselines (**I**):** Compare any run against the median of 3–20 prior matching route+payload tests (`vs med`), inspect directional hosts, durations, retry/echo traffic, and view best/median/worst history summaries.
- **Manual-save local SQLite history:** Automatic saving is off by default; press **W** then **Enter** to save a single result, pass `--save` for automatic session saving, or `--no-save` to block all writes. Includes SQL filtering (`--since`, `--until`, `--route`, `--offset`), extended CSV export (`--csv --csv-full`), JSON/NDJSON exports, and `--save`-gated `history prune --before <TIMESTAMP>` with `PRAGMA secure_delete = ON` and `VACUUM`.
- **Automation and CI/SLA gates:** `--min-down`, `--min-up`, `--max-ping`, `--max-jitter`, and `--max-loaded-delta` threshold assertions (exit `1` on breach), live `--ndjson --stream` progress events, `--ipv4`/`--ipv6` socket selection, `config show [--json]` value provenance, and offline redacted `support-summary [--json]`.
- **Standalone Rust SDK and modular build:** Embed `wirepulse-core` and `wirepulse-engine` directly, compile pure-source headless binaries with `--no-default-features`, or link the versioned `opentui-term-abi` C static library via `opentui-term-sys`.
- **Shell completions and manual page:** Built-in `completions <shell>` (`bash`, `zsh`, `fish`, `powershell`, `elvish`) and `--man` troff manual generation.
