//! Credential-free HTTPS edge transport probes with single-resolve SSRF pinning.
//!
//! Measures DNS resolution, cold HTTP HEAD handshake latency, warm keep-alive
//! RTT, and inter-sample jitter. Never sends auth headers, follows redirects,
//! reads response bodies, or measures model inference speed.

use crate::{
    IpFamily, classify_reqwest_error as classify_engine_reqwest_error, client_for_transport_proxy,
    events::{ErrorClass, EventEmitter, EventSink, StepRecord, now_utc_rfc3339_ms},
    hops::{HopTrace, redact_hop_trace, trace_hops},
    qos::{QosInput, TransportQos, compute_transport_qos},
    transport::{ProxyMode, TransportConfig, ValidatedTransport},
};
use http::{Method, Request, Version as HttpVersion, header};
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const MAX_PROBE_TARGETS: usize = 16;
pub const MAX_PROBE_SAMPLES: u8 = 30;
pub const DEFAULT_PROBE_SAMPLES: u8 = 3;
/// Maximum sanitized model IDs retained per target from a credential-free harness feed.
pub const MAX_TARGET_MODELS: usize = 64;
const MAX_MODEL_NAME_CHARS: usize = 128;
const MAX_LABEL_CHARS: usize = 48;
const MAX_AUTH_NOTE_CHARS: usize = 80;
const MAX_DESCRIPTION_CHARS: usize = 240;
const MAX_EFFORT_LEVELS: usize = 12;
const MAX_MODALITIES: usize = 8;
const MAX_COMPAT_FLAGS: usize = 12;
pub(crate) const SAMPLE_TIMEOUT: Duration = crate::time_limit(Duration::from_secs(5));

/// Curated, transparent target groups inspectable offline with `--dry-run`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProbePreset {
    #[serde(rename = "ai")]
    Ai,
    #[serde(rename = "dev")]
    Dev,
}

impl ProbePreset {
    pub const ALL: [Self; 2] = [Self::Ai, Self::Dev];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Ai => "ai",
            Self::Dev => "dev",
        }
    }

    pub const fn targets(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Ai => &[
                ("Anthropic", "https://api.anthropic.com/v1/models"),
                ("OpenAI", "https://api.openai.com/v1/models"),
                (
                    "Google Gemini",
                    "https://generativelanguage.googleapis.com/v1beta/models",
                ),
                ("Groq", "https://api.groq.com/openai/v1/models"),
                ("Mistral", "https://api.mistral.ai/v1/models"),
                ("OpenRouter", "https://openrouter.ai/api/v1/models"),
                ("xAI", "https://api.x.ai/v1/models"),
            ],
            Self::Dev => &[
                ("GitHub API", "https://api.github.com/"),
                ("crates.io", "https://crates.io/"),
                ("npm", "https://registry.npmjs.org/"),
                ("PyPI", "https://pypi.org/"),
            ],
        }
    }
}

/// Explicit security policy governing non-global IPs and plaintext HTTP.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbePolicy {
    pub allow_local: bool,
    pub allow_insecure_http: bool,
}

/// Optional per-1M-token USD pricing metadata for a model.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelCost {
    /// USD per 1M input tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<f64>,
    /// USD per 1M output tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<f64>,
    /// USD per 1M cached-input read tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<f64>,
    /// USD per 1M prompt-cache write tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<f64>,
    /// Optional high-context tier threshold in tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_threshold_tokens: Option<u64>,
    /// Optional high-context tier USD/1M input rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_input: Option<f64>,
    /// Optional high-context tier USD/1M output rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_output: Option<f64>,
}

impl ModelCost {
    fn clean_rate(v: Option<f64>) -> Option<f64> {
        v.filter(|n| n.is_finite() && *n >= 0.0 && *n <= 100_000.0)
            .map(|n| if n == 0.0 { 0.0 } else { n })
    }

    pub fn sanitized(self) -> Option<Self> {
        let cleaned = Self {
            input: Self::clean_rate(self.input),
            output: Self::clean_rate(self.output),
            cache_read: Self::clean_rate(self.cache_read),
            cache_write: Self::clean_rate(self.cache_write),
            tier_threshold_tokens: self.tier_threshold_tokens.filter(|t| *t > 0),
            tier_input: Self::clean_rate(self.tier_input),
            tier_output: Self::clean_rate(self.tier_output),
        };
        if cleaned.input.is_some()
            || cleaned.output.is_some()
            || cleaned.cache_read.is_some()
            || cleaned.cache_write.is_some()
            || cleaned.tier_input.is_some()
            || cleaned.tier_output.is_some()
        {
            Some(cleaned)
        } else {
            None
        }
    }
}

/// Sanitized, credential-free metadata for one model exposed by a provider.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<ModelCost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effort_levels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_toggle: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_output: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_weights: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_modalities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_modalities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_cutoff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compat_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

fn clean_opt(raw: Option<String>, max_chars: usize) -> Option<String> {
    raw.map(|s| sanitize_display_text(&s, max_chars))
        .filter(|s| !s.is_empty())
}

fn clean_list(items: Vec<String>, max_items: usize, max_chars: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len().min(max_items));
    for item in items {
        let s = sanitize_display_text(&item, max_chars);
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

impl ModelSpec {
    pub fn sanitized(self) -> Option<Self> {
        let id = sanitize_display_text(&self.id, MAX_MODEL_NAME_CHARS);
        if id.is_empty() {
            return None;
        }
        Some(Self {
            id,
            name: clean_opt(self.name, MAX_MODEL_NAME_CHARS),
            family: clean_opt(self.family, MAX_LABEL_CHARS),
            api: clean_opt(self.api, MAX_LABEL_CHARS),
            description: clean_opt(self.description, MAX_DESCRIPTION_CHARS),
            context_window: self.context_window.filter(|v| *v > 0),
            max_output: self.max_output.filter(|v| *v > 0),
            cost: self.cost.and_then(ModelCost::sanitized),
            reasoning: self.reasoning,
            effort_levels: clean_list(self.effort_levels, MAX_EFFORT_LEVELS, 24),
            reasoning_toggle: self.reasoning_toggle,
            temperature: self.temperature,
            tool_call: self.tool_call,
            structured_output: self.structured_output,
            attachment: self.attachment,
            open_weights: self.open_weights,
            input_modalities: clean_list(self.input_modalities, MAX_MODALITIES, 20),
            output_modalities: clean_list(self.output_modalities, MAX_MODALITIES, 20),
            knowledge_cutoff: clean_opt(self.knowledge_cutoff, 24),
            release_date: clean_opt(self.release_date, 24),
            compat_flags: clean_list(self.compat_flags, MAX_COMPAT_FLAGS, 40),
            source: clean_opt(self.source, MAX_AUTH_NOTE_CHARS),
        })
    }
}

/// Validated probe destination. Never embeds credentials, queries, or fragments.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeTarget {
    pub label: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
    /// Optional auth/active status supplied by an external calling harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    /// Optional sanitized auth/harness provenance note (never holds secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_note: Option<String>,
    /// Optional sanitized model identifiers supplied by an external calling harness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// Optional sanitized rich model specs (context, costs, settable parameters).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_specs: Vec<ModelSpec>,
}

pub fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let filtered: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    filtered.trim().chars().take(max_chars).collect()
}

impl ProbeTarget {
    pub fn parse(raw: &str, label: Option<&str>, policy: ProbePolicy) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Probe target cannot be empty".into());
        }
        if trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '?' | '#' | '\\'))
        {
            return Err(format!(
                "Invalid probe target `{trimmed}`: credentials, queries, fragments, backslashes, and whitespace are not permitted"
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        let candidate = if lower.starts_with("https://") || lower.starts_with("http://") {
            trimmed.to_owned()
        } else if trimmed.contains("://") {
            return Err(format!(
                "Unsupported scheme in `{trimmed}`: only https:// (or http:// with --allow-insecure-http) is supported"
            ));
        } else {
            format!("https://{trimmed}")
        };

        // Parse using reqwest's own WHATWG URL parser so hex/octal/decimal/shorthand
        // IPv4 forms and IPv6 literals canonicalize identically to outbound dialing.
        let parsed = reqwest::Url::parse(&candidate)
            .map_err(|e| format!("Invalid probe target `{trimmed}`: {e}"))?;

        let https = match parsed.scheme() {
            "https" => true,
            "http" => {
                if !policy.allow_insecure_http {
                    return Err(format!(
                        "Plaintext http:// target `{trimmed}` requires --allow-insecure-http"
                    ));
                }
                false
            }
            _ => {
                return Err(format!(
                    "Unsupported scheme in `{trimmed}`: only https:// (or http:// with --allow-insecure-http) is supported"
                ));
            }
        };

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "Invalid probe target `{trimmed}`: credentials are not permitted"
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(format!(
                "Invalid probe target `{trimmed}`: queries and fragments are not permitted"
            ));
        }
        if parsed.port() == Some(0) {
            return Err("Port must be between 1 and 65535".into());
        }
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| format!("Missing port in probe target `{trimmed}`"))?;
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| format!("Missing host in probe target `{trimmed}`"))?;
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(format!("Missing host in probe target `{trimmed}`"));
        }

        // Validate every canonicalized IP literal upfront (including WHATWG hex/octal/shorthand IPv4).
        if let Ok(ip) = host.parse::<IpAddr>() {
            validate_ip(ip, policy.allow_local).map_err(|reason| {
                format!("Target `{trimmed}` blocked by SSRF policy ({reason})")
            })?;
        } else if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
        {
            return Err(format!("Invalid hostname `{host}`"));
        }

        let url = parsed.as_str().to_owned();
        let display_label = label
            .map(|s| sanitize_display_text(s, MAX_LABEL_CHARS))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.clone());

        Ok(Self {
            label: display_label,
            url,
            host,
            port,
            https,
            active: None,
            auth_note: None,
            models: Vec::new(),
            model_specs: Vec::new(),
        })
    }

    /// Return true when the canonical URL carries only the root `/` path.
    pub fn is_origin_root(&self) -> bool {
        reqwest::Url::parse(&self.url).is_ok_and(|u| u.path() == "/")
    }

    /// Attach sanitized, credential-free harness metadata (`active` status and
    /// applicable model IDs) from a calling harness feed.
    pub fn with_harness_metadata(mut self, active: Option<bool>, models: Vec<String>) -> Self {
        self.active = active;
        let mut clean = Vec::with_capacity(models.len().min(MAX_TARGET_MODELS));
        for item in models {
            let s = sanitize_display_text(&item, MAX_MODEL_NAME_CHARS);
            if !s.is_empty() && !clean.contains(&s) {
                clean.push(s);
                if clean.len() >= MAX_TARGET_MODELS {
                    break;
                }
            }
        }
        self.models = clean;
        self
    }

    /// Attach a sanitized, credential-free harness provenance note.
    pub fn with_auth_note(mut self, note: Option<&str>) -> Self {
        self.auth_note = note
            .map(|raw| sanitize_display_text(raw, MAX_AUTH_NOTE_CHARS))
            .filter(|s| !s.is_empty());
        self
    }

    /// Attach sanitized rich model metadata (costs, context limits, settable
    /// parameters) capped at [`MAX_TARGET_MODELS`].
    pub fn with_model_specs(mut self, specs: Vec<ModelSpec>) -> Self {
        let mut clean = Vec::with_capacity(specs.len().min(MAX_TARGET_MODELS));
        for spec in specs {
            if let Some(s) = spec.sanitized()
                && !clean.iter().any(|existing: &ModelSpec| existing.id == s.id)
            {
                if self.models.len() < MAX_TARGET_MODELS && !self.models.contains(&s.id) {
                    self.models.push(s.id.clone());
                }
                clean.push(s);
                if clean.len() >= MAX_TARGET_MODELS {
                    break;
                }
            }
        }
        self.model_specs = clean;
        self
    }
}

/// Validates a resolved IP against SSRF and link-local metadata rules.
///
/// Link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified,
/// multicast, and reserved ranges are ALWAYS rejected—even with `allow_local`.
pub fn validate_ip(ip: IpAddr, allow_local: bool) -> Result<(), &'static str> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => validate_ipv4(v4, allow_local),
        IpAddr::V6(v6) => validate_ipv6(v6, allow_local),
    }
}

fn validate_ipv4(ip: Ipv4Addr, allow_local: bool) -> Result<(), &'static str> {
    let [first, second, third, fourth] = ip.octets();
    if ip.is_unspecified() || first == 0 {
        return Err("unspecified address");
    }
    if ip.is_link_local() {
        return Err("link-local / cloud metadata range 169.254.0.0/16");
    }
    if [first, second, third, fourth] == [100, 100, 100, 200] {
        return Err("cloud metadata address in RFC 6598 range");
    }
    if ip.is_multicast() || ip.is_broadcast() || first >= 240 {
        return Err("multicast or reserved IPv4 range");
    }
    if !allow_local {
        if ip.is_loopback() {
            return Err("loopback requires --allow-local");
        }
        if ip.is_private() {
            return Err("private RFC 1918 range requires --allow-local");
        }
        if first == 100 && (second & 0xc0) == 64 {
            return Err("CGNAT/shared RFC 6598 range requires --allow-local");
        }
    }
    Ok(())
}

fn embedded_ipv4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo))
}

fn validate_ipv6(ip: Ipv6Addr, allow_local: bool) -> Result<(), &'static str> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, hi, lo] = ip.segments();
    if ip.is_unspecified() {
        return Err("unspecified IPv6 address");
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err("link-local IPv6 range fe80::/10");
    }
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err("deprecated site-local IPv6 range fec0::/10");
    }
    if ip.is_multicast() {
        return Err("multicast IPv6 address");
    }
    // RFC 2765 IPv4-translated / SIIT ::ffff:0:0:0/96 embeds an IPv4 address.
    if seg0 == 0 && seg1 == 0 && seg2 == 0 && seg3 == 0 && seg4 == 0xffff && seg5 == 0 {
        return validate_ipv4(embedded_ipv4(hi, lo), allow_local);
    }
    // RFC 4291 deprecated IPv4-compatible ::/96 (excluding ::1 loopback).
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && seg4 == 0
        && seg5 == 0
        && !ip.is_loopback()
    {
        return validate_ipv4(embedded_ipv4(hi, lo), allow_local);
    }
    // RFC 6052 well-known NAT64 prefix 64:ff9b::/96 embeds an IPv4 address.
    if seg0 == 0x0064 && seg1 == 0xff9b && seg2 == 0 && seg3 == 0 && seg4 == 0 && seg5 == 0 {
        return validate_ipv4(embedded_ipv4(hi, lo), allow_local);
    }
    // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48 embeds an IPv4 address.
    if seg0 == 0x0064 && seg1 == 0xff9b && seg2 == 0x0001 {
        validate_ipv4(embedded_ipv4(hi, lo), allow_local)?;
        if !allow_local {
            return Err("local-use NAT64 range 64:ff9b:1::/48 requires --allow-local");
        }
        return Ok(());
    }
    // RFC 3056 6to4 2002::/16 embeds an IPv4 address in segments 1 and 2.
    if seg0 == 0x2002 {
        return validate_ipv4(embedded_ipv4(seg1, seg2), allow_local);
    }
    // AWS EC2 IPv6 IMDS endpoint fd00:ec2::254 is always blocked even under allow_local.
    if seg0 == 0xfd00
        && seg1 == 0x0ec2
        && seg2 == 0
        && seg3 == 0
        && seg4 == 0
        && seg5 == 0
        && hi == 0
        && lo == 0x0254
    {
        return Err("cloud metadata IPv6 address fd00:ec2::254");
    }
    if !allow_local {
        if ip.is_loopback() {
            return Err("IPv6 loopback requires --allow-local");
        }
        if (seg0 & 0xfe00) == 0xfc00 {
            return Err("unique-local IPv6 range fc00::/7 requires --allow-local");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusClass {
    Informational,
    Ok,
    Redirect,
    AuthRequired,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    ClientError,
    ServerError,
}

impl StatusClass {
    pub const fn from_status(code: u16) -> Self {
        match code {
            100..=199 => Self::Informational,
            200..=299 => Self::Ok,
            300..=399 => Self::Redirect,
            401 => Self::AuthRequired,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            405 => Self::MethodNotAllowed,
            400..=499 => Self::ClientError,
            _ => Self::ServerError,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Ok => "ok",
            Self::Redirect => "redirect",
            Self::AuthRequired => "auth_required",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::ClientError => "client_error",
            Self::ServerError => "server_error",
        }
    }

    /// Human-readable edge transport status label distinguishing reachable API
    /// edges (`OK 200`, `Auth 401`, `Edge 404`) from server errors (`Srv 502`).
    pub fn edge_label(self, code: u16) -> String {
        match self {
            Self::Informational => format!("Info {code}"),
            Self::Ok => format!("OK {code}"),
            Self::Redirect => format!("Redir {code}"),
            Self::AuthRequired | Self::Forbidden => format!("Auth {code}"),
            Self::NotFound | Self::MethodNotAllowed | Self::ClientError => {
                format!("Edge {code}")
            }
            Self::ServerError => format!("Srv {code}"),
        }
    }

    /// Concise detail-line explanation of an unauthenticated HEAD edge status.
    pub fn edge_detail_note(self, code: u16) -> String {
        match self {
            Self::Informational => format!("HTTP {code}"),
            Self::Ok => format!("HTTP {code} OK"),
            Self::Redirect => format!("HTTP {code} redirect"),
            Self::AuthRequired | Self::Forbidden => {
                format!("HTTP {code} route verified (unauth HEAD)")
            }
            Self::NotFound | Self::MethodNotAllowed | Self::ClientError => {
                format!("HTTP {code} edge reachable (unauth HEAD)")
            }
            Self::ServerError => format!("HTTP {code} server error"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeErrorClass {
    Dns,
    SsrfBlocked,
    Connect,
    Tls,
    Proxy,
    Timeout,
    Transport,
}

impl ProbeErrorClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Proxy => "proxy",
            Self::Timeout => "timeout",
            Self::Transport => "transport",
        }
    }

    pub const fn to_error_class(self) -> ErrorClass {
        match self {
            Self::Dns => ErrorClass::Dns,
            Self::SsrfBlocked => ErrorClass::SsrfBlocked,
            Self::Connect => ErrorClass::Connect,
            Self::Tls => ErrorClass::Tls,
            Self::Proxy => ErrorClass::Proxy,
            Self::Timeout => ErrorClass::Timeout,
            Self::Transport => ErrorClass::Transport,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub label: String,
    pub target: String,
    pub host: String,
    pub transport_ok: bool,
    pub http_status: Option<u16>,
    pub status_class: Option<StatusClass>,
    pub resolved_ip: Option<String>,
    pub ip_family: Option<String>,
    pub http_version: Option<String>,
    pub dns_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_header_ms: Option<f64>,
    pub cold_ms: Option<f64>,
    pub warm_median_ms: Option<f64>,
    pub median_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub samples: u8,
    #[serde(default)]
    pub samples_total: u8,
    #[serde(default)]
    pub loss_pct: f64,
    #[serde(default)]
    pub reconnects: u8,
    pub qos: TransportQos,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hops: Option<HopTrace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_specs: Vec<ModelSpec>,
    pub error_class: Option<ProbeErrorClass>,
    pub error: Option<String>,
}

impl ProbeOutcome {
    pub fn redact(&mut self) {
        self.resolved_ip = None;
        if let Some(trace) = &mut self.hops {
            redact_hop_trace(trace);
        }
    }

    /// Preferred latency metric for SLA checks: warm keep-alive median when
    /// available, falling back to cold handshake latency for single-sample runs.
    pub fn effective_ping_ms(&self) -> Option<f64> {
        self.warm_median_ms
            .or(self.median_ms)
            .or(self.cold_ms)
            .filter(|v| v.is_finite() && *v >= 0.0)
    }

    fn failed(
        target: &ProbeTarget,
        dns_ms: Option<f64>,
        tcp_ms: Option<f64>,
        tls_ms: Option<f64>,
        resolved: Option<IpAddr>,
        class: ProbeErrorClass,
        msg: impl Into<String>,
    ) -> Self {
        Self {
            label: target.label.clone(),
            target: target.url.clone(),
            host: target.host.clone(),
            transport_ok: false,
            http_status: None,
            status_class: None,
            resolved_ip: resolved.map(|ip| ip.to_string()),
            ip_family: resolved.map(|ip| match ip {
                IpAddr::V4(_) => "ipv4".into(),
                IpAddr::V6(_) => "ipv6".into(),
            }),
            http_version: None,
            dns_ms,
            tcp_ms,
            tls_ms,
            http_header_ms: None,
            cold_ms: None,
            warm_median_ms: None,
            median_ms: None,
            p95_ms: None,
            p99_ms: None,
            jitter_ms: None,
            samples: 0,
            samples_total: 1,
            loss_pct: 100.0,
            reconnects: 0,
            qos: compute_transport_qos(&QosInput::default()),
            hops: None,
            active: target.active,
            auth_note: target.auth_note.clone(),
            models: target.models.clone(),
            model_specs: target.model_specs.clone(),
            error_class: Some(class),
            error: Some(msg.into()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeReport {
    pub scope: String,
    pub measures_inference: bool,
    pub ip_family: IpFamily,
    pub samples_per_target: u8,
    pub started_at_utc: String,
    pub finished_at_utc: String,
    pub proxied: bool,
    pub proxy_env_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub results: Vec<ProbeOutcome>,
}

impl ProbeReport {
    pub fn redact(&mut self) {
        for item in &mut self.results {
            item.redact();
        }
    }
}

pub(crate) fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn probe_median(samples: &[f64]) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let len = sorted.len();
    let upper = sorted.get(len / 2)?;
    let lower = sorted.get((len.saturating_sub(1)) / 2)?;
    Some(round1((lower + upper) / 2.0))
}

/// Nearest-rank percentile (`pct` in `1..=100`) rounded to 0.1 ms.
fn probe_percentile(samples: &[f64], pct: usize) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let len = sorted.len();
    let rank = (len.saturating_mul(pct)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
    sorted.get(idx).copied().map(round1)
}

fn compute_loss_pct(completed: u8, attempted: u8) -> f64 {
    if attempted == 0 {
        return 100.0;
    }
    let lost = attempted.saturating_sub(completed);
    round1((f64::from(lost) / f64::from(attempted)) * 100.0)
}

fn mean_jitter(samples: &[f64]) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let mut sum = 0.0;
    let mut pairs: u32 = 0;
    for win in samples.windows(2) {
        if let [a, b] = win {
            sum += (b - a).abs();
            pairs = pairs.saturating_add(1);
        }
    }
    if pairs == 0 {
        None
    } else {
        Some(round1(sum / f64::from(pairs)))
    }
}

fn version_label(version: HttpVersion) -> &'static str {
    match version {
        HttpVersion::HTTP_10 => "HTTP/1.0",
        HttpVersion::HTTP_11 => "HTTP/1.1",
        HttpVersion::HTTP_2 => "HTTP/2",
        HttpVersion::HTTP_3 => "HTTP/3",
        _ => "HTTP",
    }
}

fn probe_error_from_engine(err: &crate::Error) -> (ProbeErrorClass, &'static str) {
    match err {
        crate::Error::Timeout => (ProbeErrorClass::Timeout, "Probe timed out"),
        crate::Error::Tls | crate::Error::InvalidCaCert(_) => {
            (ProbeErrorClass::Tls, "TLS handshake failed")
        }
        crate::Error::Proxy | crate::Error::InvalidProxy(_) => {
            (ProbeErrorClass::Proxy, "Proxy connection failed")
        }
        crate::Error::Connect => (ProbeErrorClass::Connect, "Cannot connect to target"),
        _ => (ProbeErrorClass::Transport, "Transport error during probe"),
    }
}

fn classify_probe_reqwest_error(
    err: &reqwest::Error,
    proxied: bool,
) -> (ProbeErrorClass, &'static str) {
    let engine_err = classify_engine_reqwest_error(err, proxied);
    probe_error_from_engine(&engine_err)
}

pub(crate) async fn resolve_pinned_target(
    target: &ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
) -> Result<(SocketAddr, Option<f64>), (Option<f64>, ProbeErrorClass, String)> {
    resolve_pinned(target, ip_family, policy).await
}

pub(crate) async fn resolve_pinned(
    target: &ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
) -> Result<(SocketAddr, Option<f64>), (Option<f64>, ProbeErrorClass, String)> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        let family_ok = match ip_family {
            IpFamily::Auto => true,
            IpFamily::V4 => ip.is_ipv4(),
            IpFamily::V6 => ip.is_ipv6(),
        };
        if !family_ok {
            return Err((
                None,
                ProbeErrorClass::Dns,
                format!("Literal IP does not match {}", ip_family.as_str()),
            ));
        }
        validate_ip(ip, policy.allow_local)
            .map_err(|reason| (None, ProbeErrorClass::SsrfBlocked, reason.to_owned()))?;
        return Ok((SocketAddr::new(ip, target.port), Some(0.0)));
    }

    let dns_start = Instant::now();
    let resolved = match tokio::time::timeout(
        SAMPLE_TIMEOUT,
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
        Ok(Err(_)) => {
            return Err((
                Some(round1(dns_start.elapsed().as_secs_f64() * 1000.0)),
                ProbeErrorClass::Dns,
                "DNS lookup failed".into(),
            ));
        }
        Err(_) => {
            return Err((
                Some(round1(dns_start.elapsed().as_secs_f64() * 1000.0)),
                ProbeErrorClass::Timeout,
                "DNS lookup timed out".into(),
            ));
        }
    };
    let dns_ms = round1(dns_start.elapsed().as_secs_f64() * 1000.0);

    // Validate EVERY DNS answer before filtering by IP family so mixed A/AAAA
    // responses containing disallowed metadata or private records fail closed.
    for addr in &resolved {
        validate_ip(addr.ip(), policy.allow_local).map_err(|reason| {
            (
                Some(dns_ms),
                ProbeErrorClass::SsrfBlocked,
                reason.to_owned(),
            )
        })?;
    }

    let matching: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|addr| match ip_family {
            IpFamily::Auto => true,
            IpFamily::V4 => addr.is_ipv4(),
            IpFamily::V6 => addr.is_ipv6(),
        })
        .collect();

    if matching.is_empty() {
        return Err((
            Some(dns_ms),
            ProbeErrorClass::Dns,
            format!("No {} DNS records returned", ip_family.as_str()),
        ));
    }

    match matching.first().copied() {
        Some(pinned) => Ok((pinned, Some(dns_ms))),
        None => Err((
            Some(dns_ms),
            ProbeErrorClass::Dns,
            "No usable DNS address".into(),
        )),
    }
}

fn request_path(target: &ProbeTarget) -> String {
    reqwest::Url::parse(&target.url)
        .ok()
        .map(|u| {
            let p = u.path();
            if p.is_empty() {
                "/".to_owned()
            } else {
                p.to_owned()
            }
        })
        .unwrap_or_else(|| "/".to_owned())
}

fn host_header_value(target: &ProbeTarget) -> String {
    let default_port = if target.https { 443 } else { 80 };
    let bracketed = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    if target.port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{}", target.port)
    }
}

struct DirectConn {
    sender: http1::SendRequest<Empty<&'static [u8]>>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for DirectConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct DialTimings {
    conn: DirectConn,
    tcp_ms_raw: f64,
    tls_ms_raw: Option<f64>,
}

struct DialFailure {
    tcp_ms: Option<f64>,
    tls_ms: Option<f64>,
    class: ProbeErrorClass,
    msg: &'static str,
}

async fn dial_direct_http1(
    target: &ProbeTarget,
    pinned: SocketAddr,
    tls_config: Option<Arc<rustls::ClientConfig>>,
) -> Result<DialTimings, DialFailure> {
    let tcp_start = Instant::now();
    let tcp = match tokio::time::timeout(SAMPLE_TIMEOUT, TcpStream::connect(pinned)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => {
            return Err(DialFailure {
                tcp_ms: None,
                tls_ms: None,
                class: ProbeErrorClass::Connect,
                msg: "Cannot connect to target",
            });
        }
        Err(_) => {
            return Err(DialFailure {
                tcp_ms: None,
                tls_ms: None,
                class: ProbeErrorClass::Timeout,
                msg: "TCP connect timed out",
            });
        }
    };
    drop(tcp.set_nodelay(true));
    let tcp_ms_raw = tcp_start.elapsed().as_secs_f64() * 1000.0;

    if target.https {
        let Some(cfg) = tls_config else {
            return Err(DialFailure {
                tcp_ms: Some(round1(tcp_ms_raw)),
                tls_ms: None,
                class: ProbeErrorClass::Tls,
                msg: "TLS configuration unavailable",
            });
        };
        let server_name = ServerName::try_from(target.host.clone()).map_err(|_| DialFailure {
            tcp_ms: Some(round1(tcp_ms_raw)),
            tls_ms: None,
            class: ProbeErrorClass::Tls,
            msg: "Invalid TLS server name",
        })?;
        let tls_start = Instant::now();
        let tls_stream = match tokio::time::timeout(
            SAMPLE_TIMEOUT,
            TlsConnector::from(cfg).connect(server_name, tcp),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                return Err(DialFailure {
                    tcp_ms: Some(round1(tcp_ms_raw)),
                    tls_ms: None,
                    class: ProbeErrorClass::Tls,
                    msg: "TLS handshake failed",
                });
            }
            Err(_) => {
                return Err(DialFailure {
                    tcp_ms: Some(round1(tcp_ms_raw)),
                    tls_ms: None,
                    class: ProbeErrorClass::Timeout,
                    msg: "TLS handshake timed out",
                });
            }
        };
        let tls_ms_raw = tls_start.elapsed().as_secs_f64() * 1000.0;

        let (sender, conn) =
            match tokio::time::timeout(SAMPLE_TIMEOUT, http1::handshake(TokioIo::new(tls_stream)))
                .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) => {
                    return Err(DialFailure {
                        tcp_ms: Some(round1(tcp_ms_raw)),
                        tls_ms: Some(round1(tls_ms_raw)),
                        class: ProbeErrorClass::Transport,
                        msg: "HTTP connection setup failed",
                    });
                }
                Err(_) => {
                    return Err(DialFailure {
                        tcp_ms: Some(round1(tcp_ms_raw)),
                        tls_ms: Some(round1(tls_ms_raw)),
                        class: ProbeErrorClass::Timeout,
                        msg: "HTTP connection setup timed out",
                    });
                }
            };
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        Ok(DialTimings {
            conn: DirectConn { sender, driver },
            tcp_ms_raw,
            tls_ms_raw: Some(tls_ms_raw),
        })
    } else {
        let (sender, conn) =
            match tokio::time::timeout(SAMPLE_TIMEOUT, http1::handshake(TokioIo::new(tcp))).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) => {
                    return Err(DialFailure {
                        tcp_ms: Some(round1(tcp_ms_raw)),
                        tls_ms: None,
                        class: ProbeErrorClass::Transport,
                        msg: "HTTP connection setup failed",
                    });
                }
                Err(_) => {
                    return Err(DialFailure {
                        tcp_ms: Some(round1(tcp_ms_raw)),
                        tls_ms: None,
                        class: ProbeErrorClass::Timeout,
                        msg: "HTTP connection setup timed out",
                    });
                }
            };
        let driver = tokio::spawn(async move {
            drop(conn.await);
        });
        Ok(DialTimings {
            conn: DirectConn { sender, driver },
            tcp_ms_raw,
            tls_ms_raw: None,
        })
    }
}

async fn send_head_once(
    sender: &mut http1::SendRequest<Empty<&'static [u8]>>,
    target: &ProbeTarget,
    traceparent: Option<&str>,
) -> Result<(u16, &'static str, f64), (ProbeErrorClass, &'static str)> {
    let mut builder = Request::builder()
        .method(Method::HEAD)
        .uri(request_path(target))
        .header(header::HOST, host_header_value(target))
        .header(
            header::USER_AGENT,
            concat!("wirepulse/", env!("CARGO_PKG_VERSION")),
        )
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(tp) = traceparent {
        builder = builder.header("traceparent", tp);
    }
    let req = builder
        .body(Empty::new())
        .map_err(|_| (ProbeErrorClass::Transport, "Failed to build HEAD request"))?;

    let start = Instant::now();
    let resp = match tokio::time::timeout(SAMPLE_TIMEOUT, sender.send_request(req)).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) => return Err((ProbeErrorClass::Transport, "Transport error during probe")),
        Err(_) => return Err((ProbeErrorClass::Timeout, "Probe timed out")),
    };
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let status = resp.status().as_u16();
    let version = version_label(resp.version());
    drop(resp);
    Ok((status, version, elapsed_ms))
}

async fn probe_direct(
    target: &ProbeTarget,
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    traceparent: Option<&str>,
    events: &EventEmitter,
) -> ProbeOutcome {
    let (pinned, dns_ms) = match resolve_pinned(target, ip_family, policy).await {
        Ok(pair) => pair,
        Err((dns, class, msg)) => {
            events.emit(StepRecord {
                phase: "probe",
                method: "HEAD",
                host: &target.host,
                http_status: None,
                bytes: 0,
                duration: Duration::from_secs_f64(dns.unwrap_or(0.0) / 1000.0),
                error_class: Some(class.to_error_class()),
            });
            return ProbeOutcome::failed(target, dns, None, None, None, class, msg);
        }
    };

    let first_start = Instant::now();
    let mut active = match dial_direct_http1(target, pinned, tls_config.clone()).await {
        Ok(dialed) => dialed,
        Err(fail) => {
            events.emit(StepRecord {
                phase: "probe",
                method: "HEAD",
                host: &target.host,
                http_status: None,
                bytes: 0,
                duration: first_start.elapsed(),
                error_class: Some(fail.class.to_error_class()),
            });
            return ProbeOutcome::failed(
                target,
                dns_ms,
                fail.tcp_ms,
                fail.tls_ms,
                Some(pinned.ip()),
                fail.class,
                fail.msg,
            );
        }
    };

    let tcp_ms = Some(round1(active.tcp_ms_raw));
    let tls_ms = active.tls_ms_raw.map(round1);

    let (first_status, first_version, header_ms_raw) =
        match send_head_once(&mut active.conn.sender, target, traceparent).await {
            Ok(triple) => triple,
            Err((class, msg)) => {
                events.emit(StepRecord {
                    phase: "probe",
                    method: "HEAD",
                    host: &target.host,
                    http_status: None,
                    bytes: 0,
                    duration: first_start.elapsed(),
                    error_class: Some(class.to_error_class()),
                });
                return ProbeOutcome::failed(
                    target,
                    dns_ms,
                    tcp_ms,
                    tls_ms,
                    Some(pinned.ip()),
                    class,
                    msg,
                );
            }
        };

    let cold_raw = active.tcp_ms_raw + active.tls_ms_raw.unwrap_or(0.0) + header_ms_raw;
    events.emit(StepRecord {
        phase: "probe",
        method: "HEAD",
        host: &target.host,
        http_status: Some(first_status),
        bytes: 0,
        duration: Duration::from_secs_f64(cold_raw / 1000.0),
        error_class: None,
    });

    let mut all_ms: Vec<f64> = Vec::with_capacity(usize::from(samples));
    all_ms.push(cold_raw);
    let mut http_status = Some(first_status);
    let mut http_version = Some(first_version);
    let mut conn = active.conn;
    let mut reconnects: u8 = 0;
    let mut attempted: u8 = 1;
    let mut consecutive_failures: u8 = 0;

    for _ in 1..samples {
        attempted = attempted.saturating_add(1);
        let ready = tokio::time::timeout(SAMPLE_TIMEOUT, conn.sender.ready())
            .await
            .is_ok_and(|res| res.is_ok());
        let step_result = if !ready {
            // Peer closed keep-alive socket; reconnect cleanly to the pinned IP.
            redial_and_send(
                target,
                pinned,
                tls_config.clone(),
                traceparent,
                &mut conn,
                events,
            )
            .await
            .inspect(|_| {
                reconnects = reconnects.saturating_add(1);
            })
        } else {
            let warm_start = Instant::now();
            match send_head_once(&mut conn.sender, target, traceparent).await {
                Ok((status, version, warm_ms)) => {
                    events.emit(StepRecord {
                        phase: "probe",
                        method: "HEAD",
                        host: &target.host,
                        http_status: Some(status),
                        bytes: 0,
                        duration: Duration::from_secs_f64(warm_ms / 1000.0),
                        error_class: None,
                    });
                    Ok((status, version, warm_ms))
                }
                Err((ProbeErrorClass::Transport, _)) => {
                    // Handle keep-alive close race after ready() by reconnecting once to pinned IP.
                    redial_and_send(
                        target,
                        pinned,
                        tls_config.clone(),
                        traceparent,
                        &mut conn,
                        events,
                    )
                    .await
                    .inspect(|_| {
                        reconnects = reconnects.saturating_add(1);
                    })
                }
                Err((class, _)) => {
                    events.emit(StepRecord {
                        phase: "probe",
                        method: "HEAD",
                        host: &target.host,
                        http_status: None,
                        bytes: 0,
                        duration: warm_start.elapsed(),
                        error_class: Some(class.to_error_class()),
                    });
                    Err(())
                }
            }
        };

        match step_result {
            Ok((status, version, sample_ms)) => {
                http_status = Some(status);
                http_version = Some(version);
                all_ms.push(sample_ms);
                consecutive_failures = 0;
            }
            Err(()) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    break;
                }
            }
        }
    }

    let cold_ms = Some(round1(cold_raw));
    let http_header_ms = Some(round1(header_ms_raw));
    let warm_slice = all_ms.get(1..).unwrap_or(&[]);
    let warm_median_ms = probe_median(warm_slice);
    let median_ms = probe_median(&all_ms);
    let tail_slice = if warm_slice.is_empty() {
        all_ms.as_slice()
    } else {
        warm_slice
    };
    let p95_ms = probe_percentile(tail_slice, 95);
    let p99_ms = probe_percentile(tail_slice, 99);
    let jitter_ms = mean_jitter(warm_slice);
    let completed = u8::try_from(all_ms.len()).unwrap_or(samples);
    let loss_pct = compute_loss_pct(completed, attempted);
    let handshake_ms = match (tcp_ms, tls_ms) {
        (Some(tcp), Some(tls)) => Some(round1(tcp + tls)),
        (Some(tcp), None) => Some(tcp),
        _ => cold_ms,
    };
    let qos = compute_transport_qos(&QosInput {
        transport_ok: true,
        rtt_ms: warm_median_ms.or(median_ms).or(cold_ms),
        p95_ms,
        jitter_ms,
        handshake_ms,
        loss_pct,
        reconnects,
    });

    ProbeOutcome {
        label: target.label.clone(),
        target: target.url.clone(),
        host: target.host.clone(),
        transport_ok: true,
        http_status,
        status_class: http_status.map(StatusClass::from_status),
        resolved_ip: Some(pinned.ip().to_string()),
        ip_family: Some(match pinned.ip() {
            IpAddr::V4(_) => "ipv4".into(),
            IpAddr::V6(_) => "ipv6".into(),
        }),
        http_version: http_version.map(ToOwned::to_owned),
        dns_ms,
        tcp_ms,
        tls_ms,
        http_header_ms,
        cold_ms,
        warm_median_ms,
        median_ms,
        p95_ms,
        p99_ms,
        jitter_ms,
        samples: completed,
        samples_total: attempted,
        loss_pct,
        reconnects,
        qos,
        hops: None,
        active: target.active,
        auth_note: target.auth_note.clone(),
        models: target.models.clone(),
        model_specs: target.model_specs.clone(),
        error_class: None,
        error: None,
    }
}

async fn redial_and_send(
    target: &ProbeTarget,
    pinned: SocketAddr,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    traceparent: Option<&str>,
    conn: &mut DirectConn,
    events: &EventEmitter,
) -> Result<(u16, &'static str, f64), ()> {
    let redial_start = Instant::now();
    match dial_direct_http1(target, pinned, tls_config).await {
        Ok(dialed) => {
            *conn = dialed.conn;
            match send_head_once(&mut conn.sender, target, traceparent).await {
                Ok((status, version, hdr_ms)) => {
                    let sample_ms = dialed.tcp_ms_raw + dialed.tls_ms_raw.unwrap_or(0.0) + hdr_ms;
                    events.emit(StepRecord {
                        phase: "probe",
                        method: "HEAD",
                        host: &target.host,
                        http_status: Some(status),
                        bytes: 0,
                        duration: Duration::from_secs_f64(sample_ms / 1000.0),
                        error_class: None,
                    });
                    Ok((status, version, sample_ms))
                }
                Err((class, _)) => {
                    events.emit(StepRecord {
                        phase: "probe",
                        method: "HEAD",
                        host: &target.host,
                        http_status: None,
                        bytes: 0,
                        duration: redial_start.elapsed(),
                        error_class: Some(class.to_error_class()),
                    });
                    Err(())
                }
            }
        }
        Err(fail) => {
            events.emit(StepRecord {
                phase: "probe",
                method: "HEAD",
                host: &target.host,
                http_status: None,
                bytes: 0,
                duration: redial_start.elapsed(),
                error_class: Some(fail.class.to_error_class()),
            });
            Err(())
        }
    }
}

async fn probe_proxied(
    target: &ProbeTarget,
    samples: u8,
    ip_family: IpFamily,
    transport: &ValidatedTransport,
    proxy_url: &str,
    traceparent: Option<&str>,
    events: &EventEmitter,
) -> ProbeOutcome {
    let client =
        match client_for_transport_proxy(ip_family, transport, Some(proxy_url)).and_then(|b| {
            b.build()
                .map_err(|e| classify_engine_reqwest_error(&e, true))
        }) {
            Ok(c) => c,
            Err(err) => {
                let (class, _) = probe_error_from_engine(&err);
                events.emit(StepRecord {
                    phase: "probe",
                    method: "HEAD",
                    host: &target.host,
                    http_status: None,
                    bytes: 0,
                    duration: Duration::ZERO,
                    error_class: Some(err.class()),
                });
                return ProbeOutcome::failed(
                    target,
                    None,
                    None,
                    None,
                    None,
                    class,
                    err.to_string(),
                );
            }
        };

    let mut all_ms: Vec<f64> = Vec::with_capacity(usize::from(samples));
    let mut http_status: Option<u16> = None;
    let mut http_version: Option<&'static str> = None;
    let mut attempted: u8 = 0;
    let mut consecutive_failures: u8 = 0;

    for _ in 0..samples {
        attempted = attempted.saturating_add(1);
        let start = Instant::now();
        let mut req = client.head(&target.url).timeout(SAMPLE_TIMEOUT);
        if let Some(tp) = traceparent {
            req = req.header(reqwest::header::HeaderName::from_static("traceparent"), tp);
        }
        match req.send().await {
            Ok(resp) => {
                let elapsed = start.elapsed();
                let status = resp.status().as_u16();
                if status == 407 {
                    drop(resp);
                    events.emit(StepRecord {
                        phase: "probe",
                        method: "HEAD",
                        host: &target.host,
                        http_status: Some(status),
                        bytes: 0,
                        duration: elapsed,
                        error_class: Some(ErrorClass::Proxy),
                    });
                    if all_ms.is_empty() {
                        return ProbeOutcome::failed(
                            target,
                            None,
                            None,
                            None,
                            None,
                            ProbeErrorClass::Proxy,
                            "Proxy authentication required (HTTP 407)",
                        );
                    }
                    break;
                }
                http_status = Some(status);
                http_version = Some(version_label(resp.version()));
                drop(resp);
                events.emit(StepRecord {
                    phase: "probe",
                    method: "HEAD",
                    host: &target.host,
                    http_status: Some(status),
                    bytes: 0,
                    duration: elapsed,
                    error_class: None,
                });
                all_ms.push(elapsed.as_secs_f64() * 1000.0);
                consecutive_failures = 0;
            }
            Err(err) => {
                let (class, msg) = classify_probe_reqwest_error(&err, true);
                events.emit(StepRecord {
                    phase: "probe",
                    method: "HEAD",
                    host: &target.host,
                    http_status: None,
                    bytes: 0,
                    duration: start.elapsed(),
                    error_class: Some(class.to_error_class()),
                });
                if all_ms.is_empty() {
                    return ProbeOutcome::failed(target, None, None, None, None, class, msg);
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= 3 {
                    break;
                }
            }
        }
    }

    let cold_ms = all_ms.first().copied().map(round1);
    let warm_slice = all_ms.get(1..).unwrap_or(&[]);
    let warm_median_ms = probe_median(warm_slice);
    let median_ms = probe_median(&all_ms);
    let tail_slice = if warm_slice.is_empty() {
        all_ms.as_slice()
    } else {
        warm_slice
    };
    let p95_ms = probe_percentile(tail_slice, 95);
    let p99_ms = probe_percentile(tail_slice, 99);
    let jitter_ms = mean_jitter(warm_slice);
    let completed = u8::try_from(all_ms.len()).unwrap_or(samples);
    let loss_pct = compute_loss_pct(completed, attempted);
    let qos = compute_transport_qos(&QosInput {
        transport_ok: true,
        rtt_ms: warm_median_ms.or(median_ms).or(cold_ms),
        p95_ms,
        jitter_ms,
        handshake_ms: cold_ms,
        loss_pct,
        reconnects: 0,
    });

    ProbeOutcome {
        label: target.label.clone(),
        target: target.url.clone(),
        host: target.host.clone(),
        transport_ok: true,
        http_status,
        status_class: http_status.map(StatusClass::from_status),
        resolved_ip: None,
        ip_family: None,
        http_version: http_version.map(ToOwned::to_owned),
        dns_ms: None,
        tcp_ms: None,
        tls_ms: None,
        http_header_ms: None,
        cold_ms,
        warm_median_ms,
        median_ms,
        p95_ms,
        p99_ms,
        jitter_ms,
        samples: completed,
        samples_total: attempted,
        loss_pct,
        reconnects: 0,
        qos,
        hops: None,
        active: target.active,
        auth_note: target.auth_note.clone(),
        models: target.models.clone(),
        model_specs: target.model_specs.clone(),
        error_class: None,
        error: None,
    }
}

/// Bundled options for [`run_probes_with_options`].
#[derive(Clone, Debug, Default)]
pub struct ProbeOptions {
    pub ip_family: IpFamily,
    pub policy: ProbePolicy,
    pub transport: TransportConfig,
    pub events: Option<EventSink>,
    pub run_id: Option<String>,
    pub traceparent: Option<String>,
    pub privacy: bool,
    pub with_hops: bool,
}

/// Run bounded sequential edge transport probes for the requested targets.
pub async fn run_probes(
    targets: &[ProbeTarget],
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
) -> ProbeReport {
    run_probes_with_options(
        targets,
        samples,
        ProbeOptions {
            ip_family,
            policy,
            ..ProbeOptions::default()
        },
    )
    .await
}

/// Run bounded sequential edge transport probes with explicit transport
/// (proxy / additive CA) and optional redacted `http_step` event streaming.
pub async fn run_probes_with_options(
    targets: &[ProbeTarget],
    samples: u8,
    options: ProbeOptions,
) -> ProbeReport {
    let env_snapshot: Vec<(String, String)> = std::env::vars().collect();
    run_probes_with_options_and_env(targets, samples, options, &env_snapshot).await
}

pub(crate) async fn run_probes_with_options_and_env(
    targets: &[ProbeTarget],
    samples: u8,
    options: ProbeOptions,
    env_vars: &[(String, String)],
) -> ProbeReport {
    let ProbeOptions {
        ip_family,
        policy,
        transport,
        events,
        run_id,
        traceparent,
        privacy,
        with_hops,
    } = options;
    let clamped_samples = samples.clamp(1, MAX_PROBE_SAMPLES);
    let started_at_utc = now_utc_rfc3339_ms();
    let (traceparent, trace_id) = match traceparent.as_deref() {
        Some(raw) => match crate::trace::W3cTraceparent::parse(raw) {
            Ok(tp) => (Some(tp.as_str().to_owned()), Some(tp.trace_id().to_owned())),
            Err(err) => {
                let results = targets
                    .iter()
                    .take(MAX_PROBE_TARGETS)
                    .map(|t| {
                        ProbeOutcome::failed(
                            t,
                            None,
                            None,
                            None,
                            None,
                            ProbeErrorClass::Transport,
                            err.to_string(),
                        )
                    })
                    .collect();
                return ProbeReport {
                    scope: "edge_transport_only".into(),
                    measures_inference: false,
                    ip_family,
                    samples_per_target: clamped_samples,
                    started_at_utc,
                    finished_at_utc: now_utc_rfc3339_ms(),
                    proxied: false,
                    proxy_env_present: crate::env_diag::proxy_env_present_in(env_vars),
                    trace_id: None,
                    results,
                };
            }
        },
        None => (None, None),
    };
    let ambient_proxy = crate::env_diag::proxy_env_present_in(env_vars);
    let fallback_proxied = match &transport.proxy {
        ProxyMode::None => false,
        ProxyMode::Explicit(_) => true,
        ProxyMode::Environment => ambient_proxy,
    };

    let validated = match transport.validate_with_env(env_vars) {
        Ok(v) => v,
        Err(err) => {
            let (class, _) = probe_error_from_engine(&err);
            let results = targets
                .iter()
                .take(MAX_PROBE_TARGETS)
                .map(|t| ProbeOutcome::failed(t, None, None, None, None, class, err.to_string()))
                .collect();
            return ProbeReport {
                scope: "edge_transport_only".into(),
                measures_inference: false,
                ip_family,
                samples_per_target: clamped_samples,
                started_at_utc,
                finished_at_utc: now_utc_rfc3339_ms(),
                proxied: fallback_proxied,
                proxy_env_present: ambient_proxy,
                trace_id,
                results,
            };
        }
    };

    let shared_run_id = run_id.unwrap_or_else(crate::events::new_run_id);
    let direct_emitter =
        EventEmitter::new(events.clone(), Some(shared_run_id.clone()), privacy, false)
            .with_trace_id(trace_id.clone());
    let proxied_emitter = EventEmitter::new(events, Some(shared_run_id), privacy, true)
        .with_trace_id(trace_id.clone());

    let mut tls_cfg: Option<Arc<rustls::ClientConfig>> = None;
    let mut any_proxied = false;
    let mut results = Vec::with_capacity(targets.len().min(MAX_PROBE_TARGETS));

    for target in targets.iter().take(MAX_PROBE_TARGETS) {
        let effective_proxy = match validated.proxy_for_url(&target.url) {
            Ok(opt) => opt,
            Err(err) => {
                let (class, _) = probe_error_from_engine(&err);
                results.push(ProbeOutcome::failed(
                    target,
                    None,
                    None,
                    None,
                    None,
                    class,
                    err.to_string(),
                ));
                continue;
            }
        };

        let outcome = if let Some(proxy_url) = effective_proxy {
            any_proxied = true;
            probe_proxied(
                target,
                clamped_samples,
                ip_family,
                &validated,
                &proxy_url,
                traceparent.as_deref(),
                &proxied_emitter,
            )
            .await
        } else {
            if target.https && tls_cfg.is_none() {
                match validated.build_rustls_config() {
                    Ok(cfg) => tls_cfg = Some(cfg),
                    Err(err) => {
                        results.push(ProbeOutcome::failed(
                            target,
                            None,
                            None,
                            None,
                            None,
                            ProbeErrorClass::Tls,
                            err.to_string(),
                        ));
                        continue;
                    }
                }
            }
            let mut outcome = probe_direct(
                target,
                clamped_samples,
                ip_family,
                policy,
                tls_cfg.clone(),
                traceparent.as_deref(),
                &direct_emitter,
            )
            .await;
            if with_hops
                && outcome.transport_ok
                && let Some(pinned_ip) = outcome
                    .resolved_ip
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
            {
                outcome.hops = trace_hops(pinned_ip, privacy).await;
            }
            if privacy {
                outcome.redact();
            }
            outcome
        };
        results.push(outcome);
    }

    ProbeReport {
        scope: "edge_transport_only".into(),
        measures_inference: false,
        ip_family,
        samples_per_target: clamped_samples,
        started_at_utc,
        finished_at_utc: now_utc_rfc3339_ms(),
        proxied: any_proxied,
        proxy_env_present: ambient_proxy,
        trace_id,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn target_parser_enforces_https_and_rejects_credentials_and_queries() -> Result<(), String> {
        let strict = ProbePolicy::default();
        let parsed = ProbeTarget::parse("api.anthropic.com", Some("Anthropic"), strict)?;
        assert_eq!(parsed.url, "https://api.anthropic.com/");
        assert_eq!(parsed.host, "api.anthropic.com");
        assert_eq!(parsed.port, 443);
        assert!(parsed.https);

        assert!(ProbeTarget::parse("http://api.example.com", None, strict).is_err());
        assert!(ProbeTarget::parse("https://user:pass@127.0.0.1", None, strict).is_err());
        assert!(ProbeTarget::parse("https://api.example.com/?key=secret", None, strict).is_err());
        assert!(ProbeTarget::parse("https://169.254.169.254/latest", None, strict).is_err());
        assert!(ProbeTarget::parse("https://127.0.0.1:8080", None, strict).is_err());
        // WHATWG non-canonical IPv4 forms (hex, integer, octal, shorthand) must be rejected upfront.
        for non_canonical in [
            "https://0xa9fea9fe/",
            "https://2852039166/",
            "https://0251.0376.0251.0376/",
            "https://169.254.43518/",
            "https://0177.0.0.1/",
            "https://012.0.0.1/",
            "https://127.1/",
        ] {
            assert!(
                ProbeTarget::parse(non_canonical, None, strict).is_err(),
                "expected SSRF block for {non_canonical}"
            );
        }
        // IPv6 literals canonicalize identically for target deduplication.
        let canon = ProbeTarget::parse("https://[2001:0db8::1]/", None, strict)?;
        assert_eq!(canon.host, "2001:db8::1");
        assert_eq!(canon.url, "https://[2001:db8::1]/");

        let local_http = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        assert!(ProbeTarget::parse("http://127.0.0.1:11434", None, local_http).is_ok());
        // Link-local metadata and non-canonical metadata forms stay blocked even with allow_local.
        let rfc6598_imds = format!("http://{}.{}.{}.{}/latest", 100, 100, 100, 200);
        for always_blocked_url in [
            "http://169.254.169.254/latest",
            "http://0xa9fea9fe/latest",
            "http://2852039166/latest",
            rfc6598_imds.as_str(),
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:0:169.254.169.254]/",
            "http://[::169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[64:ff9b:1::169.254.169.254]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[fe80::1]:8080/",
            "http://[fec0::1]:8080/",
            "http://[fd00:ec2::254]/",
        ] {
            assert!(
                ProbeTarget::parse(always_blocked_url, None, local_http).is_err(),
                "expected unconditional SSRF block for {always_blocked_url}"
            );
        }
        Ok(())
    }

    #[test]
    fn ssrf_ip_validation_blocks_private_cgnat_and_metadata_ranges() {
        let public_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        assert!(validate_ip(public_v4, false).is_ok());

        for blocked_default in [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x7f00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(
                0x0064, 0xff9b, 0x0001, 0, 0, 0, 0x0808, 0x0808,
            )),
            IpAddr::V6(Ipv6Addr::new(0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1)),
        ] {
            assert!(validate_ip(blocked_default, false).is_err());
            assert!(validate_ip(blocked_default, true).is_ok());
        }

        for always_blocked in [
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe)),
            IpAddr::V6(Ipv6Addr::new(
                0x0064, 0xff9b, 0x0001, 0, 0, 0, 0xa9fe, 0xa9fe,
            )),
            IpAddr::V6(Ipv6Addr::new(0x2002, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
        ] {
            assert!(validate_ip(always_blocked, false).is_err());
            assert!(validate_ip(always_blocked, true).is_err());
        }
    }

    async fn spawn_status_server(
        status_line: &'static str,
        extra_headers: &'static str,
    ) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let handle = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0_u8; 1024];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => break,
                    };
                    let slice = buf.get(..n).unwrap_or(&[]);
                    let req = String::from_utf8_lossy(slice);
                    if !req.starts_with("HEAD ")
                        || req.to_ascii_lowercase().contains("authorization:")
                    {
                        break;
                    }
                    let reply = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n{extra_headers}\r\n"
                    );
                    if sock.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
        });
        Ok((port, handle))
    }

    #[tokio::test]
    async fn loopback_probes_classify_auth_redirect_and_preserve_cold_vs_warm() -> Result<(), String>
    {
        let (p401, h401) = spawn_status_server("401 Unauthorized", "").await?;
        let (p302, h302) =
            spawn_status_server("302 Found", "Location: https://example.com/\r\n").await?;
        let (p405, h405) = spawn_status_server("405 Method Not Allowed", "").await?;

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let targets = vec![
            ProbeTarget::parse(
                &format!("http://127.0.0.1:{p401}"),
                Some("Auth API"),
                policy,
            )?,
            ProbeTarget::parse(
                &format!("http://127.0.0.1:{p302}"),
                Some("Redirect"),
                policy,
            )?,
            ProbeTarget::parse(&format!("http://127.0.0.1:{p405}"), Some("No HEAD"), policy)?,
        ];

        let mut report = run_probes(&targets, 4, IpFamily::V4, policy).await;
        assert_eq!(report.scope, "edge_transport_only");
        assert!(!report.measures_inference);
        assert_eq!(report.results.len(), 3);

        let r0 = report.results.first();
        assert!(r0.is_some_and(|r| r.transport_ok
            && r.http_status == Some(401)
            && r.status_class == Some(StatusClass::AuthRequired)
            && r.samples == 4
            && r.cold_ms.is_some()
            && r.warm_median_ms.is_some()
            && r.jitter_ms.is_some()));

        let r1 = report.results.get(1);
        assert!(r1.is_some_and(|r| r.transport_ok
            && r.http_status == Some(302)
            && r.status_class == Some(StatusClass::Redirect)));

        let r2 = report.results.get(2);
        assert!(r2.is_some_and(|r| r.transport_ok
            && r.http_status == Some(405)
            && r.status_class == Some(StatusClass::MethodNotAllowed)));

        report.redact();
        assert!(report.results.iter().all(|r| r.resolved_ip.is_none()));

        h401.abort();
        h302.abort();
        h405.abort();
        Ok(())
    }

    #[tokio::test]
    async fn loopback_probe_enforces_ip_family_and_connect_error_class() -> Result<(), String> {
        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        // IPv4 literal under IpFamily::V6 fails cleanly with Dns class.
        let t_v4 = ProbeTarget::parse("http://127.0.0.1:9", None, policy)?;
        let mismatch = run_probes(&[t_v4], 2, IpFamily::V6, policy).await;
        assert!(
            mismatch
                .results
                .first()
                .is_some_and(|r| !r.transport_ok && r.error_class == Some(ProbeErrorClass::Dns))
        );

        // Bind and immediately drop a loopback port to get a closed port reliably.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let closed_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        drop(listener);
        let t_closed =
            ProbeTarget::parse(&format!("http://127.0.0.1:{closed_port}"), None, policy)?;
        let refused = run_probes(&[t_closed], 2, IpFamily::V4, policy).await;
        assert!(refused.results.first().is_some_and(
            |r| !r.transport_ok && r.error_class == Some(ProbeErrorClass::Connect)
        ));
        Ok(())
    }

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![u8::try_from(len).unwrap_or(0)]
        } else if len < 0x100 {
            vec![0x81, u8::try_from(len).unwrap_or(0)]
        } else {
            vec![
                0x82,
                u8::try_from((len >> 8) & 0xff).unwrap_or(0),
                u8::try_from(len & 0xff).unwrap_or(0),
            ]
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(body.len()));
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0);
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn encode_b64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            let idx = |shift: u32| usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
            out.push(char::from(TABLE[idx(18)]));
            out.push(char::from(TABLE[idx(12)]));
            out.push(if chunk.len() > 1 {
                char::from(TABLE[idx(6)])
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                char::from(TABLE[idx(0)])
            } else {
                '='
            });
        }
        out
    }

    /// Mint an ephemeral Ed25519 Root CA and a CA-signed leaf certificate valid
    /// for `127.0.0.1` and `localhost` strictly in memory for loopback TLS tests.
    fn mint_loopback_ed25519_chain() -> Result<(Vec<u8>, Vec<u8>, String), String> {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ca keygen failed")?;
        let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).map_err(|_| "ca parse key")?;
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "leaf keygen failed")?;
        let leaf_key =
            Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).map_err(|_| "leaf parse key")?;

        // OID 1.3.101.112 (Ed25519): 06 03 2b 65 70
        let ed25519_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
        let validity = der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]);
        let dn = |cn: &[u8]| {
            let atv = der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0c, cn)]);
            der_seq(&[der_tlv(0x31, &atv)])
        };
        let ca_name = dn(b"WirePulse Loopback Test CA");
        let leaf_name = dn(b"localhost");

        // 1. Root CA cert: BasicConstraints(cA=TRUE, critical) + KeyUsage(keyCertSign, critical).
        let ca_spki = der_seq(&[
            ed25519_alg.clone(),
            der_bit_string(ca_key.public_key().as_ref()),
        ]);
        let ca_bc_val = der_seq(&[der_tlv(0x01, &[0xff])]);
        let ca_bc = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x13]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &ca_bc_val),
        ]);
        let ca_ku_val = der_tlv(0x03, &[0x02, 0x04]); // bit 5 = keyCertSign
        let ca_ku = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x0f]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &ca_ku_val),
        ]);
        let ca_exts = der_tlv(0xa3, &der_seq(&[ca_bc, ca_ku]));
        let ca_tbs = der_seq(&[
            version.clone(),
            der_tlv(0x02, &[1]),
            ed25519_alg.clone(),
            ca_name.clone(),
            validity.clone(),
            ca_name.clone(),
            ca_spki,
            ca_exts,
        ]);
        let ca_sig = ca_key.sign(&ca_tbs);
        let ca_der = der_seq(&[ca_tbs, ed25519_alg.clone(), der_bit_string(ca_sig.as_ref())]);

        // 2. Leaf server cert: cA=FALSE, digitalSignature, serverAuth EKU, SAN(localhost, 127.0.0.1).
        let leaf_spki = der_seq(&[
            ed25519_alg.clone(),
            der_bit_string(leaf_key.public_key().as_ref()),
        ]);
        let leaf_bc = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x13]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &der_seq(&[])),
        ]);
        let leaf_ku_val = der_tlv(0x03, &[0x07, 0x80]); // bit 0 = digitalSignature
        let leaf_ku = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x0f]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &leaf_ku_val),
        ]);
        let leaf_eku_val = der_seq(&[der_tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
        )]);
        let leaf_eku = der_seq(&[
            der_tlv(0x06, &[0x55, 0x1d, 0x25]),
            der_tlv(0x04, &leaf_eku_val),
        ]);
        let san_val = der_seq(&[der_tlv(0x82, b"localhost"), der_tlv(0x87, &[127, 0, 0, 1])]);
        let leaf_san = der_seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x11]), der_tlv(0x04, &san_val)]);
        let leaf_exts = der_tlv(0xa3, &der_seq(&[leaf_bc, leaf_ku, leaf_eku, leaf_san]));
        let leaf_tbs = der_seq(&[
            version,
            der_tlv(0x02, &[2]),
            ed25519_alg.clone(),
            ca_name,
            validity,
            leaf_name,
            leaf_spki,
            leaf_exts,
        ]);
        let leaf_sig = ca_key.sign(&leaf_tbs);
        let leaf_der = der_seq(&[leaf_tbs, ed25519_alg, der_bit_string(leaf_sig.as_ref())]);

        let b64 = encode_b64(&ca_der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                pem.push_str(line);
                pem.push('\n');
            }
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        Ok((leaf_der, leaf_pkcs8.as_ref().to_vec(), pem))
    }

    #[tokio::test]
    async fn loopback_https_probe_splits_tcp_tls_header_phases_and_honors_additive_ca()
    -> Result<(), String> {
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let (cert_der, key_der, ca_pem) = mint_loopback_ed25519_chain()?;
        #[allow(deprecated)]
        let server_provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(server_provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let server = tokio::spawn(async move {
            const MAX_SERVER_ACCEPTS: usize = 4;
            const MAX_SERVER_READS: usize = 16;
            for _ in 0..MAX_SERVER_ACCEPTS {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    continue;
                };
                let mut buf = [0_u8; 1024];
                for _ in 0..MAX_SERVER_READS {
                    let n = match tls.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => break,
                    };
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    if !req.starts_with("HEAD ") {
                        break;
                    }
                    let reply = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                    if tls.write_all(reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: false,
        };
        let target =
            ProbeTarget::parse(&format!("https://127.0.0.1:{port}/"), Some("TLS"), policy)?;

        // Without --ca-cert, untrusted self-signed cert fails TLS after TCP succeeds.
        let untrusted = run_probes(std::slice::from_ref(&target), 3, IpFamily::V4, policy).await;
        let fail = untrusted
            .results
            .first()
            .ok_or("missing untrusted result")?;
        assert!(!fail.transport_ok);
        assert_eq!(fail.error_class, Some(ProbeErrorClass::Tls));
        assert!(fail.tcp_ms.is_some());
        assert!(fail.tls_ms.is_none());

        // With additive --ca-cert, probe succeeds and reports tcp_ms, tls_ms, http_header_ms, and events.
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let ca_path = dir.path().join("loopback-ca.pem");
        std::fs::write(&ca_path, ca_pem).map_err(|e| e.to_string())?;
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(32);
        let trusted = run_probes_with_options(
            &[target],
            3,
            ProbeOptions {
                ip_family: IpFamily::V4,
                policy,
                transport: TransportConfig {
                    proxy: crate::ProxyMode::None,
                    ca_certs: vec![ca_path],
                    use_env_ca: false,
                },
                events: Some(ev_tx),
                run_id: Some("1122334455667788".into()),
                traceparent: None,
                privacy: false,
                with_hops: false,
            },
        )
        .await;
        assert!(!trusted.proxied);
        assert!(trusted.started_at_utc.ends_with('Z'));
        assert!(trusted.finished_at_utc.ends_with('Z'));
        let ok = trusted.results.first().ok_or("missing trusted result")?;
        assert!(ok.transport_ok, "expected TLS pass, got {:?}", ok.error);
        assert_eq!(ok.http_status, Some(401));
        assert_eq!(ok.status_class, Some(StatusClass::AuthRequired));
        assert!(ok.tcp_ms.is_some());
        assert!(ok.tls_ms.is_some());
        assert!(ok.http_header_ms.is_some());
        assert!(ok.cold_ms.is_some());
        assert!(ok.warm_median_ms.is_some());
        assert!(ok.p95_ms.is_some());
        assert!(ok.p99_ms.is_some());
        assert_eq!(ok.samples, 3);
        assert_eq!(ok.samples_total, 3);
        assert_eq!(ok.loss_pct, 0.0);
        assert!(ok.qos.score > 0);
        assert_eq!(ok.qos.factors.scope, "transport_only");
        assert!(ok.effective_ping_ms().is_some());

        const MAX_TEST_EVENTS: usize = 32;
        let mut events = Vec::new();
        for _ in 0..MAX_TEST_EVENTS {
            let Ok(ev) = ev_rx.try_recv() else { break };
            events.push(ev);
        }
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.run_id == "1122334455667788"
            && e.phase == "probe"
            && e.http_status == Some(401)
            && !e.proxied));

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn loopback_proxied_probe_routes_via_explicit_proxy_and_enforces_no_proxy_ssrf()
    -> Result<(), String> {
        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let proxy_port = proxy_listener
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();
        let seen_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen_requests);
        let proxy_task = tokio::spawn(async move {
            const MAX_PROXY_ACCEPTS: usize = 6;
            const MAX_PROXY_READS: usize = 16;
            for _ in 0..MAX_PROXY_ACCEPTS {
                let Ok((mut sock, _)) = proxy_listener.accept().await else {
                    break;
                };
                let mut buf = [0_u8; 1024];
                for _ in 0..MAX_PROXY_READS {
                    let n = match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => break,
                    };
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    if !req.starts_with("HEAD http://") {
                        break;
                    }
                    seen_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reply = if req.contains("/require-auth") {
                        b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            .as_slice()
                    };
                    if sock.write_all(reply).await.is_err() {
                        break;
                    }
                }
            }
        });

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let target = ProbeTarget::parse("http://127.0.0.1:9/", Some("ViaProxy"), policy)?;
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(16);
        let report = run_probes_with_options(
            &[target],
            2,
            ProbeOptions {
                ip_family: IpFamily::V4,
                policy,
                transport: TransportConfig {
                    proxy: crate::ProxyMode::Explicit(format!("http://127.0.0.1:{proxy_port}")),
                    ca_certs: Vec::new(),
                    use_env_ca: false,
                },
                events: Some(ev_tx),
                run_id: Some("deadbeef00112233".into()),
                traceparent: None,
                privacy: true,
                with_hops: false,
            },
        )
        .await;
        assert!(report.proxied);
        let outcome = report.results.first().ok_or("missing proxied outcome")?;
        assert!(outcome.transport_ok);
        assert_eq!(outcome.http_status, Some(200));
        assert!(outcome.dns_ms.is_none());
        assert!(outcome.tcp_ms.is_none());
        assert!(outcome.tls_ms.is_none());
        assert!(outcome.http_header_ms.is_none());
        assert!(outcome.cold_ms.is_some());
        assert_eq!(seen_requests.load(std::sync::atomic::Ordering::SeqCst), 2);

        const MAX_TEST_EVENTS: usize = 16;
        let mut events = Vec::new();
        for _ in 0..MAX_TEST_EVENTS {
            let Ok(ev) = ev_rx.try_recv() else { break };
            events.push(ev);
        }
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.proxied && e.host == "redacted"));

        // HTTP 407 from proxy must classify as ProbeErrorClass::Proxy (transport_ok: false).
        let auth_target =
            ProbeTarget::parse("http://127.0.0.1:9/require-auth", Some("Auth407"), policy)?;
        let rep_407 = run_probes_with_options(
            &[auth_target],
            1,
            ProbeOptions {
                ip_family: IpFamily::V4,
                policy,
                transport: TransportConfig {
                    proxy: crate::ProxyMode::Explicit(format!("http://127.0.0.1:{proxy_port}")),
                    ca_certs: Vec::new(),
                    use_env_ca: false,
                },
                events: None,
                run_id: None,
                traceparent: None,
                privacy: false,
                with_hops: false,
            },
        )
        .await;
        assert!(
            rep_407
                .results
                .first()
                .is_some_and(|r| !r.transport_ok && r.error_class == Some(ProbeErrorClass::Proxy))
        );

        // B1 SSRF regression: under --use-env-proxy with NO_PROXY=localhost, probing
        // localhost WITHOUT --allow-local routes to probe_direct and is blocked by SSRF policy.
        let strict_policy = ProbePolicy {
            allow_local: false,
            allow_insecure_http: true,
        };
        let localhost_target =
            ProbeTarget::parse("http://localhost:9/", Some("Bypass"), strict_policy)?;
        let env_bypass = vec![
            (
                "HTTP_PROXY".into(),
                format!("http://127.0.0.1:{proxy_port}"),
            ),
            ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        ];
        let blocked_rep = run_probes_with_options_and_env(
            &[localhost_target],
            1,
            ProbeOptions {
                ip_family: IpFamily::V4,
                policy: strict_policy,
                transport: TransportConfig {
                    proxy: crate::ProxyMode::Environment,
                    ca_certs: Vec::new(),
                    use_env_ca: false,
                },
                events: None,
                run_id: None,
                traceparent: None,
                privacy: false,
                with_hops: false,
            },
            &env_bypass,
        )
        .await;
        assert!(!blocked_rep.proxied);
        assert!(blocked_rep.results.first().is_some_and(
            |r| !r.transport_ok && r.error_class == Some(ProbeErrorClass::SsrfBlocked)
        ));

        // Edge-bound witness for MAX_PROBE_TARGETS vs MAX_PROBE_TARGETS + 1 plus enum mappings.
        assert_eq!(StatusClass::from_status(200), StatusClass::Ok);
        assert_eq!(StatusClass::from_status(401), StatusClass::AuthRequired);
        assert_eq!(ProbeErrorClass::Proxy.to_error_class(), ErrorClass::Proxy);
        let closed_t = ProbeTarget::parse("http://127.0.0.1:9/", None, policy)?;
        let at_cap = vec![closed_t.clone(); MAX_PROBE_TARGETS];
        let over_cap = vec![closed_t; MAX_PROBE_TARGETS + 1];
        assert_eq!(
            run_probes(&at_cap, 1, IpFamily::V6, policy)
                .await
                .results
                .len(),
            MAX_PROBE_TARGETS
        );
        assert_eq!(
            run_probes(&over_cap, 1, IpFamily::V6, policy)
                .await
                .results
                .len(),
            MAX_PROBE_TARGETS
        );

        proxy_task.abort();
        Ok(())
    }

    #[test]
    fn percentiles_harness_metadata_sanitization_and_hop_redaction_stay_bounded()
    -> Result<(), String> {
        assert!(
            ProbePreset::Ai
                .targets()
                .iter()
                .any(|&(label, url)| label == "xAI" && url == "https://api.x.ai/v1/models")
        );
        assert_eq!(probe_percentile(&[], 95), None);
        assert_eq!(
            probe_percentile(&[10.0, 20.0, 30.0, 40.0, 50.0], 95),
            Some(50.0)
        );
        assert_eq!(probe_percentile(&[5.0, 10.0, 15.0, 20.0], 50), Some(10.0));
        assert_eq!(compute_loss_pct(0, 0), 100.0);
        assert_eq!(compute_loss_pct(3, 4), 25.0);

        let policy = ProbePolicy::default();
        let mut raw_models = vec![
            "gpt-5\u{202e}\n".to_owned(),
            "gpt-5".to_owned(),
            "\u{202e}   \u{202e}".to_owned(),
            "\u{061c}\u{2028}  \u{2029}".to_owned(),
            "   ".to_owned(),
        ];
        for i in 0..(MAX_TARGET_MODELS + 8) {
            raw_models.push(format!("model-{i:03}"));
        }
        let blank_label = ProbeTarget::parse(
            "https://api.openai.com/",
            Some("\u{202e}   \u{061c}"),
            policy,
        )?;
        assert_eq!(blank_label.label, "api.openai.com");
        let target = ProbeTarget::parse("https://api.openai.com/", Some("OpenAI\u{202e}"), policy)?
            .with_harness_metadata(Some(true), raw_models)
            .with_auth_note(Some("  opencode\u{202e} · valid (35m)\n"));
        assert_eq!(target.label, "OpenAI");
        assert_eq!(target.active, Some(true));
        assert_eq!(target.auth_note.as_deref(), Some("opencode · valid (35m)"));
        assert_eq!(target.models.len(), MAX_TARGET_MODELS);
        assert_eq!(target.models.first().map(String::as_str), Some("gpt-5"));
        assert!(target.models.iter().all(|m| !m.trim().is_empty()));

        assert_eq!(StatusClass::Ok.edge_label(200), "OK 200");
        assert_eq!(StatusClass::AuthRequired.edge_label(401), "Auth 401");
        assert_eq!(StatusClass::NotFound.edge_label(404), "Edge 404");
        assert_eq!(StatusClass::MethodNotAllowed.edge_label(405), "Edge 405");
        assert_eq!(StatusClass::ServerError.edge_label(502), "Srv 502");
        assert!(
            StatusClass::NotFound
                .edge_detail_note(404)
                .contains("edge reachable")
        );
        assert!(
            StatusClass::AuthRequired
                .edge_detail_note(401)
                .contains("route verified")
        );

        let mut outcome = ProbeOutcome::failed(
            &target,
            None,
            None,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            ProbeErrorClass::Connect,
            "failed",
        );
        outcome.hops = Some(HopTrace {
            hop_count: 2,
            reached_target: true,
            hops: vec![crate::HopEntry {
                hop: 1,
                ip: Some("192.0.2.1".into()),
                rtt_ms: Some(1.2),
            }],
        });
        assert_eq!(outcome.qos.score, 0);
        assert_eq!(outcome.active, Some(true));
        assert_eq!(outcome.models.len(), MAX_TARGET_MODELS);
        outcome.redact();
        assert!(outcome.resolved_ip.is_none());
        assert!(
            outcome
                .hops
                .as_ref()
                .is_some_and(|h| h.hops.iter().all(|e| e.ip.is_none()))
        );
        Ok(())
    }
}
