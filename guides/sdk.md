# WirePulse Rust SDK and Developer Guide

Embed `wirepulse-core` in Rust applications, CI runners, and AI agent harnesses to run explicit-budget speed measurements, credential-free AI endpoint quality probes, and on-demand `models.dev` catalogue updates without pulling in terminal UI dependencies.

## Crates and feature architecture

| Crate | Purpose | Unsafe code | Binary deps |
| --- | --- | --- | --- |
| `wirepulse-core` | Single-use grants (`Grant`, `PeerMeasureGrant`, `ProbeGrant`, `SseGrant`, `RouteLatencyGrant`, `CatalogRefreshGrant`, `TlsAuditGrant`, `ProtoProbeGrant`, `LocalProbeGrant`, `WsProbeGrant`, `PathProbeGrant`, `McpHttpProbeGrant`), `PeerListener`, `W3cTraceparent`, `TransferDirection`, `compute_responsiveness` (`BufferbloatGrade` / `ResponsivenessRating`), routes, `ModelFilter`, `summarize_verification`, and shared types | Forbidden | None |
| `wirepulse-engine` | Bounded HTTP transfers (`1–8` streams), foreground LAN peer server (including `/__ws`), SSE cadence probe, RFC 6455 WebSocket probe, Happy-Eyeballs + DoH path probe, Streamable HTTP MCP probe, TLS/HTTP2/QUIC/local-inference probes, W3C traceparent validation, single-resolve SSRF probing, OS-native TLS root loading, hop tracing, transport QoS, and `models.dev` download | Forbidden | None |
| `wirepulse-dashboard` | OpenTUI terminal layout, 8 WCAG AA themes, braille plots, and keyboard navigation | Forbidden | Via `opentui-term-sys` |
| `opentui-term-sys` | Safe wrapper around the optional versioned `opentui-term-abi` C static library | Isolated FFI only | Optional prebuilt staticlib |

All crates in the workspace are licensed under `Apache-2.0` (`MSRV 1.89`, Rust `2024` edition). Add `wirepulse-core` to your `Cargo.toml` for a pure-source dependency with zero terminal or C-ABI libraries:

```toml
[dependencies]
wirepulse-core = "1.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "sync"] }
```

To build the `wirepulse` CLI from source without any prebuilt binary library, disable default features:

```sh
cargo install wirepulse --locked --no-default-features
```

## Single-use grant model

Every network action requires a typed, single-use grant that validates bounds and deadlines before I/O begins. Consuming the grant in `.run()` prevents reuse or unbounded retries.

### 1. Speed measurement grant (`Grant`)

```rust
use std::time::Duration;
use wirepulse_core::{Grant, IpFamily, Route, payload};

fn build_speed_grant() -> Result<Grant, String> {
    let (down_mb, up_mb) = payload(50).map_err(|err| err.to_string())?;
    assert_eq!((down_mb, up_mb), (50, 20));
    Grant::for_route(50, true, false, Duration::from_secs(60), Route::Hillsboro)
        .map(|grant| grant.with_ip_family(IpFamily::V4))
}
```

- Presets: `25`, `50`, or `100` MB download (`25/10`, `50/20`, `100/25` MB on Cloudflare; regional uploads cap at `15` MB).
- Multi-stream parallelism: call `.with_streams(1..=8)?` to divide the fixed total payload budget across concurrent transfers without increasing transferred bytes.
- Opt-in W3C Trace Context: call `.with_traceparent(header)?` (validated via `W3cTraceparent::parse`) on `Grant`, `PeerMeasureGrant`, `ProbeGrant`, `RouteLatencyGrant`, or `SseGrant` to attach `traceparent` headers and populate `trace_id` on diagnostics and `HttpStepEvent`.
- Directional modes: call `.with_direction(TransferDirection::DownloadOnly)` or `.with_direction(TransferDirection::UploadOnly)` to skip the opposite transfer phase (`TransferDirection::Both` is default).
- Deadline window: `1..=120_000` ms.
- Loaded latency and responsiveness: call `.with_loaded_latency()?` on direct Cloudflare grants without `--fallback` (up to `10` zero-byte HTTP GET probes per direction), then pass idle and loaded medians to `compute_responsiveness(...)` for Apple `networkQuality`-style RPM and Waveform `BufferbloatGrade` (`A+`–`F`).
- Multi-route latency ranking: construct a single-use `RouteLatencyGrant::new(routes, Duration::from_secs(30))?` (`1..=7` approved routes, `1..=30_000` ms window) to send 1 warmup + 3 scored tiny probes per route sorted fastest first.
- Foreground LAN peer and SSE cadence: bind `PeerListener::bind(PeerServerConfig { .. })` (`10..=600` s TTL, `1..=200` max requests, loopback-only unless `allow_lan`), measure against it with `PeerMeasureGrant`, or inspect streaming proxies via `SseGrant` (`1..=200` events, `1..=30_000` ms window, zero event-body retention).

### 2. Endpoint transport quality grant (`ProbeGrant`)

```rust
use std::time::Duration;
use wirepulse_core::{
    IpFamily, ModelFilter, ProbeGrant, ProbePolicy, ProbePreset, ProbeTarget,
    summarize_verification,
};

async fn verify_ai_edges() -> Result<(), String> {
    let policy = ProbePolicy::default();
    let targets = ProbePreset::Ai
        .targets()
        .iter()
        .map(|(label, url)| ProbeTarget::parse(url, Some(label), policy))
        .collect::<Result<Vec<_>, _>>()?;

    let grant = ProbeGrant::new(targets, 5, IpFamily::Auto, policy, Duration::from_secs(30))?
        .with_privacy(true);
    let report = grant.run().await?;
    let summary = summarize_verification(&report, &ModelFilter::default());
    for row in summary {
        println!(
            "{}: ok={} qos={}/100 ({})",
            row.provider,
            row.transport_ok,
            row.qos_score,
            row.qos_band.as_str()
        );
    }
    Ok(())
}
```

- Bounds: `1..=16` targets, `1..=30` samples per target, `1..=60_000` ms deadline.
- Single-resolve SSRF pinning: `ProbeTarget::parse` applies WHATWG URL parsing, rejects credentials, queries, fragments, plaintext `http://` (unless `allow_insecure_http`), and non-global IPs (unless `allow_local`). RFC 3927 link-local, IPv6 link-local (`fe80::/10`), and cloud instance metadata endpoints remain blocked unconditionally even when `allow_local` is enabled; RFC 6598 shared/CGNAT addresses outside the cloud metadata endpoint are permitted only when `allow_local` is enabled.
- Transport QoS: `compute_transport_qos(&QosInput { .. })` outputs a `0..=100` score (`excellent`, `good`, `fair`, `poor`) from warm RTT, p95 tail latency, jitter, packet loss, and reconnects. It measures network transport only and never model inference speed.

### 3. On-demand model catalogue grant (`CatalogRefreshGrant`)

```rust
use std::time::Duration;
use wirepulse_core::{CatalogRefreshGrant, IpFamily, MODEL_CATALOG_URL};

fn build_refresh_grant() -> Result<CatalogRefreshGrant, String> {
    assert_eq!(MODEL_CATALOG_URL, "https://models.dev/api.json");
    CatalogRefreshGrant::new(Duration::from_secs(15))
        .map(|grant| grant.with_ip_family(IpFamily::Auto))
}
```

- Fixed address: `https://models.dev/api.json`.
- Bounds: `1..=30_000` ms deadline, `16 MiB` response cap (`MAX_MODEL_CATALOG_BYTES`), anonymous `wirepulse/<version>` `User-Agent`, zero redirects, zero retries, zero credentials.

### 4. Offline model selection (`ModelFilter`)

`ModelFilter` matches cached or feed-supplied `ModelSpec` records by `provider`, substring `query` (ID, display name, or family), `min_context`, `max_input_cost` (USD per 1M input tokens), `reasoning`, `tool_call`, `structured_output`, and `open_weights`, capped at `1..=500` results.

## Transport, proxy, and TLS root control

Direct TLS connections load only OS trust roots (macOS Security Framework, Linux OpenSSL/native roots, Windows Schannel) and ignore ambient `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `HTTP(S)_PROXY` variables unless explicitly enabled via `TransportConfig`:

- `ProxyMode::None` (default), `ProxyMode::Explicit(url)`, or `ProxyMode::Environment`.
- `ca_certs: Vec<PathBuf>` (up to `8` additive PEM bundles, `4 MiB` each) and `use_env_ca: bool`.
- Call `trim_idle_caches()` to release cached TLS root stores and HTTP clients during idle periods.

## Runnable offline examples and rustdoc

Both SDK examples run offline with zero network traffic:

```sh
cargo run --example budget_preview -p wirepulse-core --no-default-features
cargo run --example agent_model_probe -p wirepulse-core --no-default-features
cargo test --doc -p wirepulse-core --no-default-features --locked
cargo doc --no-deps -p wirepulse-core -p wirepulse-engine --no-default-features
```

See [Model Verification and Agents](models-and-agents.md), [Stdio MCP Server](mcp.md), [Edge Probes](probes.md), and [CLI Reference](cli.md).


## Multi-account discovery and containment (`wirepulse_core::ai_accounts`)

- `wirepulse_core::ai_accounts::discover_accounts_and_quotas(&DiscoveryOptions)` — combine `~/.wirepulse/accounts.json`, symlink-checked `~/.gemini/google_accounts.json`, and optional read-only Tier-1 CLI checks into a `DiscoveryReport`.
- `wirepulse_core::ai_accounts::score_routes(&candidates, &RoutingPolicy)` — rank eligible `(provider, account, model)` slots with canonical provider alias matching and hard exclusions for exhausted/expired accounts.
- `wirepulse_core::ai_accounts::parse_rate_limit_headers(...)` — pure parser for `anthropic-ratelimit-*` and `x-ratelimit-*` response headers.
- `wirepulse_core::proc_contain::{Contained, find_on_path, run_bounded_readonly}` — process-group containment with strict timeouts and stdout byte caps.
