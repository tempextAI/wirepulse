//! CLI argument structs for diagnostic, protocol, offline scorecard, and playbook commands.

use clap::{ArgAction, Args, ValueEnum};
use std::path::PathBuf;
use wirepulse_core::{DEFAULT_WS_PINGS, MAX_WS_PAYLOAD_BYTES, MAX_WS_PINGS};

#[derive(Clone, Copy, Debug, Default, ValueEnum, PartialEq, Eq)]
pub enum StatuslineStyle {
    #[default]
    Text,
    Ansi,
    Json,
}

#[derive(Args)]
pub struct StatuslineCommand {
    /// Output style (`text`, `ansi`, or `json`).
    #[arg(long, default_value = "text", value_enum)]
    pub style: StatuslineStyle,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum, PartialEq, Eq)]
pub enum CardFormat {
    #[default]
    Markdown,
    Svg,
    Ansi,
    Json,
}

#[derive(Args)]
pub struct CardCommand {
    /// Card format (`markdown`, `svg`, `ansi`, or `json`).
    #[arg(long = "card-format", default_value = "markdown", value_enum)]
    pub card_format: CardFormat,
    /// Optional saved JSON run input file or `-` for stdin (defaults to latest SQLite run).
    #[arg(long, value_name = "PATH|-")]
    pub input: Option<PathBuf>,
    /// Optional output file path (denied under --no-save; symlink-refused).
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Args)]
pub struct DiffCommand {
    /// Baseline run ID in SQLite or JSON file path (omit both --left and --right to diff latest two runs).
    #[arg(long, value_name = "ID_OR_PATH")]
    pub left: Option<String>,
    /// Candidate run ID in SQLite or JSON file path.
    #[arg(long, value_name = "ID_OR_PATH")]
    pub right: Option<String>,
}

#[derive(Args)]
pub struct TlsCommand {
    /// Target HTTPS host or URL.
    pub target: String,
    /// Run a second pinned TLS handshake to test session resumption and speedup.
    #[arg(long)]
    pub resumption: bool,
}

#[derive(Args)]
pub struct ProtoCommand {
    /// Target HTTPS host or URL.
    pub target: String,
    /// Send a stateless RFC 9000 greased-version 1200-byte QUIC UDP datagram to test UDP/443 reachability.
    #[arg(long)]
    pub quic_udp: bool,
}

#[derive(Args)]
pub struct LocalProbeCommand {
    /// Explicit local or LAN inference host URL (repeatable; defaults to 127.0.0.1:11434, :8080, :8000).
    #[arg(long = "host", value_name = "URL", action = ArgAction::Append)]
    pub hosts: Vec<String>,
    /// Permit non-loopback LAN or Tailscale hosts (metadata and link-local ranges stay blocked).
    #[arg(long)]
    pub allow_lan: bool,
}

#[derive(Args)]
pub struct WsCommand {
    /// Target WebSocket URL (`wss://...`, `ws://...` with --allow-insecure-http, or host).
    pub target: String,
    /// Number of RFC 6455 masked PING/PONG probe cycles (1–30, default 5).
    #[arg(long, default_value_t = DEFAULT_WS_PINGS, value_parser = clap::value_parser!(u8).range(1..=i64::from(MAX_WS_PINGS)))]
    pub pings: u8,
    /// Payload size per PING frame in bytes (0–125 per RFC 6455 §5.5, default 32).
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u16).range(0..=MAX_WS_PAYLOAD_BYTES as i64))]
    pub payload_bytes: u16,
}

#[derive(Args)]
pub struct PathCommand {
    /// Target host or URL for Happy-Eyeballs IPv4/IPv6 race and optional DoH drift check.
    pub target: String,
    /// Compare OS-stub DNS answers against Cloudflare DoH (`cloudflare-dns.com/dns-query`).
    #[arg(long)]
    pub doh: bool,
    /// Custom SSRF-checked DoH endpoint URL (implies `--doh`).
    #[arg(long, value_name = "URL")]
    pub doh_url: Option<String>,
}

#[derive(Args)]
pub struct McpProbeCommand {
    /// Target Streamable HTTP MCP endpoint URL (`https://...`, or `http://` with --allow-insecure-http).
    #[arg(long, value_name = "URL", conflicts_with = "stdio")]
    pub url: Option<String>,
    /// Local stdio MCP server executable to measure cold-start, dirty stdout, and schema tax (requires --allow-exec).
    #[arg(long, value_name = "CMD", conflicts_with = "url")]
    pub stdio: Option<String>,
    /// Argument passed to the `--stdio` MCP server executable (repeatable).
    #[arg(
        long = "arg",
        value_name = "ARG",
        action = ArgAction::Append,
        allow_hyphen_values = true
    )]
    pub stdio_args: Vec<String>,
    /// Explicit authorization required to spawn a local `--stdio` MCP process.
    #[arg(long)]
    pub allow_exec: bool,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum, PartialEq, Eq)]
pub enum PlaybookFormat {
    #[default]
    Text,
    Json,
    Junit,
    Sarif,
}

#[derive(Args)]
pub struct PlaybookCommand {
    /// Path to `.wirepulse.toml` or JSON playbook file (or `-` for stdin).
    #[arg(
        long,
        short = 'f',
        default_value = ".wirepulse.toml",
        value_name = "PATH|-"
    )]
    pub file: PathBuf,
    /// Output scorecard format (`text`, `json`, `junit`, or `sarif`).
    #[arg(long = "playbook-format", default_value = "text", value_enum)]
    pub playbook_format: PlaybookFormat,
    /// Optional output file path (denied under --no-save; symlink-refused).
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
}
