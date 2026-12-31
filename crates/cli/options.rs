pub use crate::diag_options::{
    CardCommand, CardFormat, DiffCommand, LocalProbeCommand, McpProbeCommand, PathCommand,
    PlaybookCommand, PlaybookFormat, ProtoCommand, StatuslineCommand, StatuslineStyle, TlsCommand,
    WsCommand,
};
use crate::{Result, history::History, sla::Thresholds};
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fs, path::PathBuf, time::Duration};
use wirepulse_core::{
    DEFAULT_PEER_REQUESTS, DEFAULT_PEER_TTL_SECS, DEFAULT_PROBE_SAMPLES, DEFAULT_SSE_EVENTS,
    IpFamily, MAX_CA_CERT_FILES, MAX_PEER_REQUESTS, MAX_PEER_TTL_SECS, MAX_SSE_EVENTS, MAX_STREAMS,
    MIN_PEER_TTL_SECS, ProbePreset, ProxyMode, THEMES, TransferDirection, TransportConfig,
    validate_proxy_url,
};

#[derive(Clone, Copy, Debug, Default, ValueEnum, PartialEq, Eq)]
pub enum Format {
    #[default]
    #[value(alias = "human")]
    Pretty,
    #[value(alias = "plain")]
    Simple,
    Tui,
    Json,
    Csv,
    Ndjson,
    #[value(alias = "prom", alias = "openmetrics")]
    Prometheus,
}

fn size(input: &str) -> std::result::Result<u32, String> {
    input
        .parse()
        .ok()
        .filter(|v| matches!(v, 25 | 50 | 100))
        .ok_or_else(|| "Choose 25, 50 or 100 MB".into())
}

#[derive(Parser)]
#[command(
    name = "wirepulse",
    version,
    about = "WirePulse — terminal speed, AI endpoint quality, model verification, and MCP server",
    after_help = "Without a command, open the dashboard. R starts a test, N opens providers and models. Use `models` and `mcp` for agent workflows. Nothing saves automatically by default. W saves one completed result."
)]
pub struct Options {
    #[command(subcommand)]
    pub command: Option<Action>,
    /// Print the manual page.
    #[arg(long)]
    pub man: bool,
    /// Run a single measurement rather than the dashboard.
    #[arg(long,conflicts_with_all=["history","doctor"])]
    pub cli: bool,
    /// Show recent history (0 for all).
    #[arg(long,num_args=0..=1,default_missing_value="20",conflicts_with="doctor")]
    pub history: Option<usize>,
    /// Check configuration and SQLite. Use --offline to skip the endpoint check.
    #[arg(long)]
    pub doctor: bool,
    /// Download budget in decimal megabytes: 25, 50 or 100.
    #[arg(long,short='s',value_parser=size,global=true)]
    pub size: Option<u32>,
    /// Redact the profile and do not request connection metadata.
    #[arg(long, short = 'p', global = true)]
    pub privacy: bool,
    #[arg(long, conflicts_with = "privacy", global = true)]
    pub no_privacy: bool,
    /// Automatically save completed results and dashboard preferences for this session.
    #[arg(long, global = true, conflicts_with = "no_save")]
    pub save: bool,
    /// Block all history and preference writes, including manual saves and init.
    #[arg(long, global = true)]
    pub no_save: bool,
    /// Select a test endpoint or filter history by route. See `routes` for regional choices.
    #[arg(long, global = true, value_name = "ID")]
    pub route: Option<wirepulse_core::Route>,
    /// Probe HTTP latency during transfers (Cloudflare only, no fallback).
    #[arg(long, global = true)]
    pub loaded_latency: bool,
    /// Skip the upload transfer and measure latency plus download only.
    #[arg(long, global = true, conflicts_with = "upload_only")]
    pub download_only: bool,
    /// Skip the download transfer and measure latency plus upload only.
    #[arg(long, global = true, conflicts_with = "download_only")]
    pub upload_only: bool,
    /// Number of parallel HTTP transfer streams (1–8, default 1; total payload budget stays fixed).
    #[arg(long, global = true, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=i64::from(MAX_STREAMS)))]
    pub streams: Option<u8>,
    /// Measure against an explicit `peer serve` origin URL instead of Cloudflare or regional routes.
    #[arg(long, global = true, value_name = "URL")]
    pub peer: Option<String>,
    /// Opt-in W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) for distributed tracing / OTel correlation.
    #[arg(long, global = true, value_name = "VALUE")]
    pub traceparent: Option<String>,
    /// Write the active W3C `traceparent` and `trace_id` to a `0600` JSON file (generates one if unset).
    #[arg(long, global = true, value_name = "PATH")]
    pub trace_file: Option<PathBuf>,
    /// Permit loopback and RFC 1918 / CGNAT targets on probe, models verify, mcp, sse, and run --peer.
    #[arg(long, global = true)]
    pub allow_local: bool,
    /// Permit plaintext http:// targets on probe, models verify, mcp, sse, and run --peer.
    #[arg(long, global = true)]
    pub allow_insecure_http: bool,
    /// Repeat one-shot tests at a fixed interval in seconds (10–3600; bounded by --iterations).
    #[arg(long, global = true, value_name = "SECS", value_parser = clap::value_parser!(u64).range(10..=3600))]
    pub watch: Option<u64>,
    /// Number of iterations to run under --watch (1–100, default 3).
    #[arg(long, global = true, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=100))]
    pub iterations: Option<u16>,
    /// Permit alternate providers when the primary endpoint refuses the test.
    #[arg(long, global = true)]
    pub fallback: bool,
    /// Constrain measurement sockets to IPv4.
    #[arg(long, global = true, conflicts_with = "ipv6")]
    pub ipv4: bool,
    /// Constrain measurement sockets to IPv6.
    #[arg(long, global = true)]
    pub ipv6: bool,
    /// Route requests through an explicit HTTP/HTTPS proxy (default: direct, no proxy).
    #[arg(
        long,
        global = true,
        value_name = "URL",
        conflicts_with = "use_env_proxy"
    )]
    pub proxy: Option<String>,
    /// Opt in to standard HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY variables.
    #[arg(long, global = true)]
    pub use_env_proxy: bool,
    /// Add a PEM root CA bundle on top of OS trust roots (repeatable, max 8).
    #[arg(long, global = true, value_name = "PATH", action = ArgAction::Append)]
    pub ca_cert: Vec<PathBuf>,
    /// Opt in to PEM root CA bundles from CURL_CA_BUNDLE (additive) and SSL_CERT_FILE.
    #[arg(long, global = true)]
    pub use_env_ca: bool,
    /// Inspect ambient proxy vars, case conflicts, NO_PROXY loopback, and CA bundles (doctor only).
    #[arg(long, global = true)]
    pub agent_env: bool,
    /// Inspect local IPv4/IPv6/VPN interface balance (doctor only; zero outbound packets).
    #[arg(long, global = true)]
    pub dual_stack: bool,
    /// Check 127.0.0.1 vs ::1 listener parity on an explicit loopback port (doctor only, repeatable).
    #[arg(
        long,
        global = true,
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1..=65535),
        action = ArgAction::Append
    )]
    pub loopback_port: Vec<u16>,
    /// Read credential-free provider/target entries from a JSON file or stdin (`-`).
    #[arg(long, global = true, value_name = "PATH|-")]
    pub targets_json: Option<PathBuf>,
    /// Discover authenticated providers and models from an installed AI harness (`auto`, `opencode`, `codex`, `claude`).
    #[arg(long, global = true, value_enum)]
    pub harness: Option<crate::harness::HarnessKind>,
    /// Path to a JSON configuration file (overrides WIREPULSE_CONFIG).
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    #[arg(long, global = true)]
    pub theme: Option<String>,
    /// Keep optional diagnostics off stderr.
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,
    #[arg(long, global = true)]
    pub no_color: bool,
    #[arg(long, conflicts_with = "no_color", global = true)]
    pub color: bool,
    #[arg(long, global = true)]
    pub no_unicode: bool,
    #[arg(long, conflicts_with = "no_unicode", global = true)]
    pub unicode: bool,
    /// Disable all network access.
    #[arg(long, global = true)]
    pub offline: bool,
    /// Show the data budget without running a test or writing files.
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Stream progress NDJSON events to stdout during one-shot runs (requires --ndjson).
    #[arg(long, global = true)]
    pub stream: bool,
    /// Filter history rows on or after `YYYY-MM-DD[ HH:MM]`.
    #[arg(long, global = true, value_name = "TIMESTAMP")]
    pub since: Option<String>,
    /// Filter history rows on or before `YYYY-MM-DD[ HH:MM]`.
    #[arg(long, global = true, value_name = "TIMESTAMP")]
    pub until: Option<String>,
    /// Skip the first N matching history rows.
    #[arg(long, global = true, default_value_t = 0)]
    pub offset: usize,
    /// Include route, durations, loaded latency, and retry columns in CSV history exports.
    #[arg(long, global = true)]
    pub csv_full: bool,
    #[arg(long,global=true,value_parser=clap::value_parser!(u64).range(1..=120000))]
    pub timeout_ms: Option<u64>,
    #[command(flatten)]
    pub sla: Thresholds,
    #[command(flatten)]
    pub output: Output,
}

#[derive(Args)]
#[group(multiple = false)]
pub struct Output {
    #[arg(long, global = true)]
    pub simple: bool,
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(long, global = true)]
    pub ndjson: bool,
    #[arg(long, global = true)]
    pub csv: bool,
    #[arg(long, global = true)]
    pub prometheus: bool,
    #[arg(long, global = true, value_enum)]
    pub format: Option<Format>,
}
impl Output {
    pub fn chosen(&self) -> Option<Format> {
        if self.simple {
            Some(Format::Simple)
        } else if self.csv {
            Some(Format::Csv)
        } else if self.json {
            Some(Format::Json)
        } else if self.ndjson {
            Some(Format::Ndjson)
        } else if self.prometheus {
            Some(Format::Prometheus)
        } else {
            self.format
        }
    }
    pub fn structured(&self) -> bool {
        matches!(self.chosen(), Some(Format::Json | Format::Ndjson))
    }
    pub fn count(&self) -> usize {
        usize::from(self.simple)
            + usize::from(self.json)
            + usize::from(self.ndjson)
            + usize::from(self.csv)
            + usize::from(self.prometheus)
            + usize::from(self.format.is_some())
    }
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Print effective settings and the source of each value without writing disk.
    Show,
}

#[derive(Subcommand)]
pub enum HistoryAction {
    /// Delete saved rows older than a timestamp (requires --save unless --dry-run).
    Prune {
        /// Delete rows with tested_at strictly earlier than `YYYY-MM-DD[ HH:MM]`.
        #[arg(long, value_name = "TIMESTAMP")]
        before: String,
    },
    /// Compute offline min, p50, p95, max, mean, stddev, and per-route statistics.
    Stats {
        /// Maximum matching rows to analyze (0 for all, default all).
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum ProbePresetArg {
    Ai,
    Dev,
}

impl From<ProbePresetArg> for ProbePreset {
    fn from(value: ProbePresetArg) -> Self {
        match value {
            ProbePresetArg::Ai => Self::Ai,
            ProbePresetArg::Dev => Self::Dev,
        }
    }
}

#[derive(Args)]
pub struct ProbeCommand {
    /// Target hostnames or HTTPS URLs.
    pub targets: Vec<String>,
    /// Built-in transparent target group (`ai` or `dev`). Preview offline with --dry-run.
    #[arg(long, value_enum)]
    pub preset: Option<ProbePresetArg>,
    /// Named target list defined under `probe_sets` in config.json.
    #[arg(long, value_name = "NAME")]
    pub set: Option<String>,
    /// Number of HTTP HEAD samples per target (1–30).
    #[arg(long, default_value_t = DEFAULT_PROBE_SAMPLES, value_parser = clap::value_parser!(u8).range(1..=30))]
    pub count: u8,
    /// Run a bounded OS hop trace (traceroute/tracert) per target after connecting.
    #[arg(long)]
    pub hops: bool,
}

#[derive(Args, Default)]
pub struct ModelFilterArgs {
    /// Filter by provider ID or substring (for example `anthropic`, `openai`, `google`).
    #[arg(long, value_name = "ID")]
    pub provider: Option<String>,
    /// Match model ID, display name, or family substring.
    #[arg(long, value_name = "TEXT")]
    pub query: Option<String>,
    /// Require at least this context window in tokens.
    #[arg(long, value_name = "TOKENS")]
    pub min_context: Option<u64>,
    /// Require per-1M-token USD input cost at or below this value.
    #[arg(long, value_name = "USD")]
    pub max_input_cost: Option<f64>,
    /// Keep only models marked as supporting reasoning.
    #[arg(long)]
    pub reasoning: bool,
    /// Keep only models marked as supporting tool calling.
    #[arg(long)]
    pub tools: bool,
    /// Keep only models marked as supporting structured JSON output.
    #[arg(long)]
    pub structured: bool,
    /// Keep only open-weights models.
    #[arg(long)]
    pub open_weights: bool,
    /// Maximum model entries to return (1–500).
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u16).range(1..=500))]
    pub limit: u16,
}

#[derive(Args)]
pub struct ModelsListArgs {
    #[command(flatten)]
    pub filter: ModelFilterArgs,
}

#[derive(Args)]
pub struct ModelsVerifyArgs {
    /// Optional target hostnames or HTTPS URLs (defaults to `--preset ai` when omitted).
    pub targets: Vec<String>,
    /// Built-in transparent target group (`ai` or `dev`). Preview offline with --dry-run.
    #[arg(long, value_enum)]
    pub preset: Option<ProbePresetArg>,
    /// Named target list defined under `probe_sets` in config.json.
    #[arg(long, value_name = "NAME")]
    pub set: Option<String>,
    /// Number of HTTP HEAD samples per target (1–30).
    #[arg(long, default_value_t = DEFAULT_PROBE_SAMPLES, value_parser = clap::value_parser!(u8).range(1..=30))]
    pub count: u8,
    /// Run a bounded OS hop trace (traceroute/tracert) per target after connecting.
    #[arg(long)]
    pub hops: bool,
    /// Download fresh models.dev metadata on demand before verifying endpoints.
    #[arg(long)]
    pub refresh: bool,
    #[command(flatten)]
    pub filter: ModelFilterArgs,
}

#[derive(Args)]
pub struct ModelsEstimateArgs {
    /// Model ID or display-name substring from the local catalogue.
    #[arg(long, value_name = "MODEL")]
    pub model: String,
    /// Optional provider ID filter (`anthropic`, `openai`, `google`, etc.).
    #[arg(long, value_name = "PROVIDER")]
    pub provider: Option<String>,
    /// Input tokens per turn.
    #[arg(long, default_value_t = 50_000, value_name = "TOKENS")]
    pub input_tokens: u64,
    /// Output tokens per turn.
    #[arg(long, default_value_t = 4_000, value_name = "TOKENS")]
    pub output_tokens: u64,
    /// Cached-input read tokens per turn.
    #[arg(long, default_value_t = 0, value_name = "TOKENS")]
    pub cache_read_tokens: u64,
    /// Prompt-cache write tokens per turn.
    #[arg(long, default_value_t = 0, value_name = "TOKENS")]
    pub cache_write_tokens: u64,
    /// Parallel agent count (1–1000, default 1).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub agents: u32,
    /// Turns per agent (1–1000, default 1).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub turns: u32,
    /// Maximum cheaper capability-matching alternatives to display (0–20, default 3).
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(0..=20))]
    pub alternatives: u8,
}

#[derive(Subcommand)]
pub enum ModelsAction {
    /// List and filter current models from local non-secret catalogues (offline).
    List(Box<ModelsListArgs>),
    /// Explicitly download the current models.dev catalogue on demand into the local cache.
    Refresh,
    /// Verify endpoint transport QoS alongside current model metadata.
    Verify(Box<ModelsVerifyArgs>),
    /// Estimate multi-agent, multi-turn USD cost offline using local tiered pricing metadata.
    Estimate(Box<ModelsEstimateArgs>),
}

#[derive(Args)]
pub struct ModelsCommand {
    #[command(subcommand)]
    pub action: Option<ModelsAction>,
}

#[derive(Args)]
pub struct McpCommand {
    /// Permit `endpoint_probe` and `models_verify` MCP tools to send bounded credential-free HEAD probes.
    #[arg(long)]
    pub allow_probes: bool,
    /// Permit `models_refresh` MCP tool to update the local models.dev cache on demand.
    #[arg(long)]
    pub allow_refresh: bool,
}

#[derive(Args)]
pub struct SseCommand {
    /// Target SSE endpoint URL (HTTPS required unless --allow-insecure-http).
    pub url: String,
    /// Maximum SSE event boundaries to observe (1–200, default 20).
    #[arg(long, default_value_t = DEFAULT_SSE_EVENTS, value_parser = clap::value_parser!(u16).range(1..=i64::from(MAX_SSE_EVENTS)))]
    pub max_events: u16,
}

#[derive(Subcommand)]
pub enum PeerAction {
    /// Start a foreground, TTL-bounded HTTP/1.1 LAN/Tailscale speed and SSE peer server.
    Serve {
        /// Local socket address to bind (`IP:PORT`, loopback-only unless --allow-lan).
        #[arg(long, default_value = "127.0.0.1:0", value_name = "ADDR")]
        bind: String,
        /// Permit binding to non-loopback LAN or Tailscale addresses.
        #[arg(long)]
        allow_lan: bool,
        /// Automatic shutdown time-to-live in seconds (10–600, default 120).
        #[arg(long, default_value_t = DEFAULT_PEER_TTL_SECS, value_parser = clap::value_parser!(u64).range(MIN_PEER_TTL_SECS..=MAX_PEER_TTL_SECS))]
        ttl_secs: u64,
        /// Maximum handled HTTP requests before graceful drain and exit (1–200, default 50).
        #[arg(long, default_value_t = DEFAULT_PEER_REQUESTS, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_PEER_REQUESTS)))]
        max_requests: u32,
    },
}

#[derive(Args)]
pub struct PeerCommand {
    #[command(subcommand)]
    pub action: PeerAction,
}

#[derive(Args)]
pub struct AccountsCommand {
    #[command(subcommand)]
    pub action: Option<AccountsAction>,
}

#[derive(Args)]
pub struct AccountsAddArgs {
    #[arg(long, value_name = "PROVIDER")]
    pub provider: String,
    #[arg(long, value_name = "ACCOUNT_ID")]
    pub account: String,
    /// Plan tier (free, pro, team, 100x, 200x, 500x, ultra, supergrok, grok1, coding_plan, local).
    #[arg(long, default_value = "unknown", value_name = "TIER")]
    pub tier: String,
    #[arg(long, value_name = "LABEL")]
    pub label: Option<String>,
    /// Auth mode (oauth, acp_session, api_key_ref, local_daemon, none).
    #[arg(long, default_value = "oauth", value_name = "MODE")]
    pub auth_mode: String,
    /// Mark this account as the active slot for the provider.
    #[arg(long)]
    pub active: bool,
    /// Optional operator-configured remaining quota percentage (0–100).
    #[arg(long, value_name = "PCT")]
    pub remaining_pct: Option<f64>,
    #[arg(long, value_name = "NOTE")]
    pub note: Option<String>,
}

#[derive(Subcommand)]
pub enum AccountsAction {
    /// List discovered and registered multi-account provider slots (offline-safe).
    List {
        /// Optional provider family filter (google, anthropic, openai, xai, github, muse, kimi, alibaba, ollama, mistral).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
    },
    /// Register or update one non-secret account slot in the local 0600 registry.
    Add(Box<AccountsAddArgs>),
    /// Remove an account slot from the local 0600 registry.
    Remove {
        #[arg(long, value_name = "PROVIDER")]
        provider: String,
        #[arg(long, value_name = "ACCOUNT_ID")]
        account: String,
    },
}

#[derive(Args)]
pub struct QuotaCommand {
    #[command(subcommand)]
    pub action: Option<QuotaAction>,
}

#[derive(Subcommand)]
pub enum QuotaAction {
    /// Show active provider quota windows, OAuth TTLs, and provenance (supports --json and --prometheus).
    Status {
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
    },
}

#[derive(Args)]
pub struct RouteCommand {
    #[command(subcommand)]
    pub action: RouteAction,
}

#[derive(Subcommand)]
pub enum RouteAction {
    /// Score and rank eligible provider/account slots by active quota, OAuth TTL, and latency policy.
    Recommend {
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        #[arg(long, value_name = "PCT")]
        min_quota_pct: Option<f64>,
        #[arg(long, value_name = "SECS")]
        min_oauth_ttl_secs: Option<i64>,
        #[arg(long, value_name = "MS")]
        max_ttfb_ms: Option<f64>,
    },
}

#[derive(Subcommand)]
pub enum Action {
    /// Run a speed test. Also available as --cli.
    Run,
    /// Measure edge transport latency, routing hops, and QoS to AI/API providers or developer endpoints.
    Probe(ProbeCommand),
    /// Audit TLS version, cipher, ALPN, key exchange, middlebox intolerance, and resumption.
    Tls(Box<TlsCommand>),
    /// Probe HTTP/2 ALPN multiplex SETTINGS and stateless QUIC UDP/443 reachability.
    Proto(Box<ProtoCommand>),
    /// Discover zero-credential local/LAN Ollama, MLX, oMLX, and llama.cpp models and VRAM residency.
    LocalProbe(Box<LocalProbeCommand>),
    /// Probe RFC 6455 WebSocket upgrade transparency and masked PING/PONG jitter.
    Ws(Box<WsCommand>),
    /// Run a Happy-Eyeballs IPv4/IPv6 race and opt-in DoH Anycast drift comparison.
    Path(Box<PathCommand>),
    /// Measure Streamable HTTP or opt-in stdio MCP handshake latency, dirty stdout, and tool schema token tax.
    McpProbe(Box<McpProbeCommand>),
    /// Run a declarative `.wirepulse.toml` / JSON diagnostic playbook and emit JUnit XML or SARIF 2.1.0.
    Playbook(Box<PlaybookCommand>),
    /// Emit a fast zero-packet statusline micro-pill for Starship, tmux, Zellij, or terminal prompts.
    Statusline(Box<StatuslineCommand>),
    /// Generate an offline WCAG AA Markdown, SVG, or ANSI proof card from a run.
    Card(Box<CardCommand>),
    /// Compare two runs or JSON measurement files offline to isolate local, proxy, or edge regressions.
    Diff(Box<DiffCommand>),
    /// Query cached model specifications, refresh models.dev on demand, or verify endpoints and models together.
    Models(Box<ModelsCommand>),
    /// List or manage multi-account AI provider slots across all 10 provider families.
    Accounts(Box<AccountsCommand>),
    /// Inspect active provider quotas, OAuth TTLs, and local usage telemetry.
    Quota(Box<QuotaCommand>),
    /// Recommend the best eligible provider and account slot for a run.
    Route(Box<RouteCommand>),
    /// Run a stdio JSON-RPC 2.0 MCP server exposing offline speed/model/quota tools and opt-in endpoint verification.
    Mcp(Box<McpCommand>),
    /// Measure credential-free SSE streaming cadence and detect reverse-proxy buffering.
    Sse(Box<SseCommand>),
    /// Run a foreground, TTL-bounded LAN or Tailscale speed-test peer (`peer serve`).
    Peer(Box<PeerCommand>),
    /// List test routes using the local time zone, or rank routes with opt-in `--probe`.
    Routes {
        /// Opt in to tiny 0/1-byte latency probes across all 7 approved routes to rank fastest first.
        #[arg(long)]
        probe: bool,
    },
    /// List or maintain saved tests, most recent first.
    History {
        limit: Option<usize>,
        #[command(subcommand)]
        action: Option<HistoryAction>,
    },
    /// Inspect effective configuration and value provenance without contacting providers.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a redacted offline diagnostic summary with no IPs, ISP, location, or timestamps.
    SupportSummary,
    /// Create the local database and preference tables.
    Init,
    /// Check local SQLite storage, terminal support, and optional endpoint reachability.
    Doctor,
    /// Print the version in JSON.
    Version,
    /// Generate shell completion scripts for bash, zsh, fish, powershell, or elvish.
    Completions { shell: clap_complete::Shell },
}

impl Options {
    pub fn direction(&self) -> TransferDirection {
        if self.download_only {
            TransferDirection::DownloadOnly
        } else if self.upload_only {
            TransferDirection::UploadOnly
        } else {
            TransferDirection::Both
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Config {
    db: Option<PathBuf>,
    size: Option<u32>,
    privacy: Option<bool>,
    theme: Option<String>,
    unicode: Option<bool>,
    color: Option<bool>,
    #[serde(default)]
    probe_sets: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Source {
    #[serde(rename = "cli")]
    Cli,
    #[serde(rename = "env")]
    Env,
    #[serde(rename = "config.json")]
    Config,
    #[serde(rename = "sqlite")]
    Sqlite,
    #[serde(rename = "default")]
    Default,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Env => "env",
            Self::Config => "config.json",
            Self::Sqlite => "sqlite",
            Self::Default => "default",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Sources {
    pub config_path: PathBuf,
    pub config_loaded: bool,
    pub config: Source,
    pub db: Source,
    pub size: Source,
    pub theme: Source,
    pub privacy: Source,
    pub no_color: Source,
    pub ascii: Source,
    pub route: Source,
    pub timeout: Source,
    pub save: Source,
    pub fallback: Source,
    pub loaded_latency: Source,
    pub latency: Source,
    pub ip_family: Source,
    pub proxy: Source,
    pub ca_certs: Source,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveMode {
    Manual,
    Automatic,
    Disabled,
}

impl SaveMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Automatic => "automatic",
            Self::Disabled => "disabled",
        }
    }
}

pub struct Settings {
    pub path: PathBuf,
    pub size: u32,
    pub private: bool,
    pub theme: usize,
    pub ascii: bool,
    pub no_color: bool,
    pub timeout: Duration,
    pub save: SaveMode,
    pub quiet: bool,
    pub fallback: bool,
    pub route: wirepulse_core::Route,
    pub loaded_latency: bool,
    pub ip_family: IpFamily,
    pub transport: TransportConfig,
    #[cfg(feature = "tui")]
    pub offline: bool,
    pub latency: bool,
    pub probe_sets: BTreeMap<String, Vec<String>>,
    pub sources: Sources,
    configured_size: bool,
    configured_theme: bool,
    configured_privacy: bool,
}

#[derive(Clone, Copy)]
struct ColorInputs {
    cli_no_color: bool,
    cli_color: bool,
    dumb: bool,
    no_color_env: bool,
    clicolor_zero: bool,
    clicolor_force: bool,
    cfg_color: Option<bool>,
}

fn resolve_no_color(input: ColorInputs) -> (bool, Source) {
    if input.cli_no_color {
        (true, Source::Cli)
    } else if input.cli_color {
        (false, Source::Cli)
    } else if input.dumb || input.no_color_env {
        (true, Source::Env)
    } else if input.clicolor_force {
        (false, Source::Env)
    } else if input.clicolor_zero {
        (true, Source::Env)
    } else if let Some(color) = input.cfg_color {
        (!color, Source::Config)
    } else {
        (false, Source::Default)
    }
}

fn resolve_ascii(
    cli_no_unicode: bool,
    cli_unicode: bool,
    dumb: bool,
    cfg_unicode: Option<bool>,
) -> (bool, Source) {
    if cli_no_unicode {
        (true, Source::Cli)
    } else if cli_unicode {
        (false, Source::Cli)
    } else if dumb {
        (true, Source::Env)
    } else if let Some(unicode) = cfg_unicode {
        (!unicode, Source::Config)
    } else {
        (false, Source::Default)
    }
}

fn read_config_file(path: &std::path::Path, explicit: bool) -> Result<(Config, bool)> {
    match fs::File::open(path) {
        Ok(file) => {
            use std::io::Read;
            let mut bytes = Vec::new();
            file.take(65537).read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err("Configuration file exceeds 64 KiB".into());
            }
            let cfg = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid config {}: {e}", path.display()))?;
            Ok((cfg, true))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            Ok((Config::default(), false))
        }
        Err(e) => Err(format!("Cannot read config {}: {e}", path.display()).into()),
    }
}

fn resolve_transport(args: &Options) -> Result<(TransportConfig, Source, Source)> {
    let (proxy_mode, proxy_source) = if let Some(raw) = &args.proxy {
        let normalized = validate_proxy_url(raw)?;
        (ProxyMode::Explicit(normalized), Source::Cli)
    } else if args.use_env_proxy {
        (ProxyMode::Environment, Source::Env)
    } else {
        (ProxyMode::None, Source::Default)
    };
    if args.ca_cert.len() > MAX_CA_CERT_FILES {
        return Err(format!("At most {MAX_CA_CERT_FILES} --ca-cert files are permitted").into());
    }
    let ca_certs_source = if !args.ca_cert.is_empty() {
        Source::Cli
    } else if args.use_env_ca {
        Source::Env
    } else {
        Source::Default
    };
    Ok((
        TransportConfig {
            proxy: proxy_mode,
            ca_certs: args.ca_cert.clone(),
            use_env_ca: args.use_env_ca,
        },
        proxy_source,
        ca_certs_source,
    ))
}

fn resolve_theme(args: &Options, cfg: &Config) -> Result<(usize, Source)> {
    let (theme_name, theme_source) = if let Some(t) = &args.theme {
        (t.clone(), Source::Cli)
    } else if let Ok(t) = env::var("WIREPULSE_THEME") {
        (t, Source::Env)
    } else if let Some(t) = &cfg.theme {
        (t.clone(), Source::Config)
    } else {
        ("default".into(), Source::Default)
    };
    let theme = THEMES
        .iter()
        .position(|v| *v == theme_name)
        .ok_or_else(|| format!("Unknown theme. Choose {}", THEMES.join(", ")))?;
    Ok((theme, theme_source))
}

fn resolve_privacy(args: &Options, cfg: &Config) -> (bool, Source) {
    if args.privacy {
        (true, Source::Cli)
    } else if args.no_privacy {
        (false, Source::Cli)
    } else if let Some(p) = cfg.privacy {
        (p, Source::Config)
    } else {
        (false, Source::Default)
    }
}

fn resolve_ip_family(args: &Options) -> (IpFamily, Source) {
    if args.ipv4 {
        (IpFamily::V4, Source::Cli)
    } else if args.ipv6 {
        (IpFamily::V6, Source::Cli)
    } else {
        (IpFamily::Auto, Source::Default)
    }
}

impl Settings {
    pub fn load(args: &Options) -> Result<Self> {
        Self::load_with_prefs(args, true)
    }

    pub fn load_without_prefs(args: &Options) -> Result<Self> {
        Self::load_with_prefs(args, false)
    }

    fn load_with_prefs(args: &Options, restore_prefs: bool) -> Result<Self> {
        let home = env::home_dir().ok_or("No home directory")?;
        let dir = home.join(".wirepulse");
        let (config_path, config_source, explicit_cfg) = if let Some(path) = &args.config {
            (path.clone(), Source::Cli, true)
        } else if let Some(path) = env::var_os("WIREPULSE_CONFIG") {
            (PathBuf::from(path), Source::Env, false)
        } else {
            (dir.join("config.json"), Source::Default, false)
        };
        let (cfg, config_loaded) = read_config_file(&config_path, explicit_cfg)?;
        let (raw_path, db_source) = if let Some(db) = &args.db {
            (db.clone(), Source::Cli)
        } else if let Some(db) = cfg.db.clone() {
            (db, Source::Config)
        } else {
            (dir.join("history.db"), Source::Default)
        };
        let path = match raw_path.strip_prefix("~") {
            Ok(tail) => home.join(tail),
            Err(_) => raw_path,
        };
        let (size, size_source) = if let Some(s) = args.size {
            (s, Source::Cli)
        } else if let Some(s) = cfg.size {
            (s, Source::Config)
        } else {
            (25, Source::Default)
        };
        wirepulse_core::payload(size)?;
        let (theme, theme_source) = resolve_theme(args, &cfg)?;
        let dumb = env::var("TERM").is_ok_and(|t| t == "dumb");
        let (no_color, no_color_source) = resolve_no_color(ColorInputs {
            cli_no_color: args.no_color,
            cli_color: args.color,
            dumb,
            no_color_env: env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            clicolor_zero: env::var("CLICOLOR").is_ok_and(|v| v == "0"),
            clicolor_force: env::var_os("CLICOLOR_FORCE")
                .is_some_and(|v| !v.is_empty() && v != "0"),
            cfg_color: cfg.color,
        });
        let (ascii, ascii_source) = resolve_ascii(args.no_unicode, args.unicode, dumb, cfg.unicode);
        let (private, privacy_source) = resolve_privacy(args, &cfg);
        let (ip_family, ip_source) = resolve_ip_family(args);
        let (transport, proxy_source, ca_certs_source) = resolve_transport(args)?;
        let cli_or_default = |set: bool| if set { Source::Cli } else { Source::Default };
        let mut settings = Self {
            path,
            size,
            theme,
            private,
            ascii,
            no_color,
            timeout: Duration::from_millis(args.timeout_ms.unwrap_or(120_000)),
            save: if args.no_save {
                SaveMode::Disabled
            } else if args.save {
                SaveMode::Automatic
            } else {
                SaveMode::Manual
            },
            quiet: args.quiet,
            fallback: args.fallback,
            loaded_latency: args.loaded_latency,
            route: args.route.unwrap_or_default(),
            ip_family,
            transport,
            #[cfg(feature = "tui")]
            offline: args.offline,
            latency: false,
            probe_sets: cfg.probe_sets,
            sources: Sources {
                config_path,
                config_loaded,
                config: config_source,
                db: db_source,
                size: size_source,
                theme: theme_source,
                privacy: privacy_source,
                no_color: no_color_source,
                ascii: ascii_source,
                route: cli_or_default(args.route.is_some()),
                timeout: cli_or_default(args.timeout_ms.is_some()),
                save: cli_or_default(args.save || args.no_save),
                fallback: cli_or_default(args.fallback),
                loaded_latency: cli_or_default(args.loaded_latency),
                latency: Source::Default,
                ip_family: ip_source,
                proxy: proxy_source,
                ca_certs: ca_certs_source,
            },
            configured_size: cfg.size.is_some(),
            configured_theme: cfg.theme.is_some(),
            configured_privacy: cfg.privacy.is_some(),
        };
        if restore_prefs && let Some(db) = History::preferences(&settings.path)? {
            settings.restore(args, &db)?;
        }
        Ok(settings)
    }

    fn restore(&mut self, args: &Options, db: &History) -> Result<()> {
        let mut preset = self.size;
        let mut size_source = self.sources.size;
        let mut theme = self.theme;
        let mut theme_source = self.sources.theme;
        let mut private = self.private;
        let mut privacy_source = self.sources.privacy;
        if !self.configured_size
            && args.size.is_none()
            && let Some(saved) = db.pref("size")?
            && let Ok(mb) = size(&saved)
        {
            preset = mb;
            size_source = Source::Sqlite;
        }
        if !self.configured_theme
            && args.theme.is_none()
            && env::var_os("WIREPULSE_THEME").is_none()
            && let Some(saved) = db.pref("theme")?
            && let Some(index) = THEMES.iter().position(|t| *t == saved)
        {
            theme = index;
            theme_source = Source::Sqlite;
        }
        if !self.configured_privacy
            && !args.privacy
            && !args.no_privacy
            && let Some(saved) = db.pref("privacy")?
        {
            private = matches!(saved.as_str(), "true" | "1");
            privacy_source = Source::Sqlite;
        }
        let trends = db.pref("trends_mode")?;
        let latency_source = if trends.is_some() {
            Source::Sqlite
        } else {
            self.sources.latency
        };
        let latency = trends.as_deref() == Some("latency");
        self.size = preset;
        self.theme = theme;
        self.private = private;
        self.latency = latency;
        self.sources.size = size_source;
        self.sources.theme = theme_source;
        self.sources.privacy = privacy_source;
        self.sources.latency = latency_source;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_dumb_and_clicolor_force_follow_precedence_over_config() {
        let base = ColorInputs {
            cli_no_color: false,
            cli_color: false,
            dumb: false,
            no_color_env: false,
            clicolor_zero: false,
            clicolor_force: false,
            cfg_color: Some(true),
        };
        assert_eq!(
            resolve_no_color(ColorInputs {
                no_color_env: true,
                ..base
            }),
            (true, Source::Env)
        );
        assert_eq!(
            resolve_no_color(ColorInputs { dumb: true, ..base }),
            (true, Source::Env)
        );
        assert_eq!(
            resolve_no_color(ColorInputs {
                clicolor_zero: true,
                ..base
            }),
            (true, Source::Env)
        );
        assert_eq!(
            resolve_no_color(ColorInputs {
                cli_color: true,
                dumb: true,
                no_color_env: true,
                clicolor_zero: true,
                cfg_color: Some(false),
                ..base
            }),
            (false, Source::Cli)
        );
        assert_eq!(
            resolve_no_color(ColorInputs {
                clicolor_zero: true,
                clicolor_force: true,
                cfg_color: Some(false),
                ..base
            }),
            (false, Source::Env)
        );
        assert_eq!(
            resolve_no_color(ColorInputs {
                no_color_env: true,
                clicolor_force: true,
                ..base
            }),
            (true, Source::Env)
        );
        assert_eq!(
            resolve_ascii(false, false, true, Some(true)),
            (true, Source::Env)
        );
        assert_eq!(
            resolve_ascii(false, true, true, Some(false)),
            (false, Source::Cli)
        );
    }

    #[test]
    fn explicit_config_flag_tracks_sources_and_rejects_missing_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("nope.json");
        let missing_args = Options::try_parse_from([
            "speed",
            "--offline",
            "--config",
            missing.to_str().ok_or("path")?,
            "config",
            "show",
        ])?;
        assert!(Settings::load(&missing_args).is_err());

        let cfg = dir.path().join("custom.json");
        fs::write(&cfg, r#"{"size":50,"theme":"nord","privacy":true}"#)?;
        let db_path = dir.path().join("prefs.db");
        let db = History::open(&db_path)?;
        db.set_pref("trends_mode", "latency")?;
        let args = Options::try_parse_from([
            "speed",
            "--offline",
            "--ipv4",
            "--config",
            cfg.to_str().ok_or("path")?,
            "--db",
            db_path.to_str().ok_or("path")?,
            "config",
            "show",
        ])?;
        let settings = Settings::load(&args)?;
        assert_eq!(settings.size, 50);
        assert_eq!(settings.sources.config, Source::Cli);
        assert!(settings.sources.config_loaded);
        assert_eq!(settings.sources.size, Source::Config);
        assert_eq!(settings.sources.db, Source::Cli);
        assert_eq!(settings.sources.latency, Source::Sqlite);
        assert_eq!(settings.ip_family, IpFamily::V4);
        assert_eq!(settings.sources.ip_family, Source::Cli);
        assert_eq!(Source::Sqlite.as_str(), "sqlite");
        Ok(())
    }

    #[test]
    fn output_selection_and_load_without_prefs_skip_corrupt_db() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let corrupt = dir.path().join("corrupt.db");
        fs::write(&corrupt, b"corrupt")?;
        let args = Options::try_parse_from([
            "speed",
            "--offline",
            "--json",
            "--db",
            corrupt.to_str().ok_or("path")?,
        ])?;
        assert_eq!(args.output.chosen(), Some(Format::Json));
        assert!(args.output.structured());
        assert!(Settings::load(&args).is_err());
        let loaded = Settings::load_without_prefs(&args)?;
        assert_eq!(loaded.path, corrupt);
        Ok(())
    }
}
