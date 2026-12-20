//! Credential-free HTTPS edge transport probes with single-resolve SSRF pinning.
//!
//! Measures DNS resolution, cold HTTP HEAD handshake latency, warm keep-alive
//! RTT, and inter-sample jitter. Never sends auth headers, follows redirects,
//! reads response bodies, or measures model inference speed.

use crate::{IpFamily, client_for};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MAX_PROBE_TARGETS: usize = 16;
pub const MAX_PROBE_SAMPLES: u8 = 10;
pub const DEFAULT_PROBE_SAMPLES: u8 = 3;
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(5);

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
                ("Anthropic", "https://api.anthropic.com/"),
                ("OpenAI", "https://api.openai.com/"),
                (
                    "Google Gemini",
                    "https://generativelanguage.googleapis.com/",
                ),
                ("Groq", "https://api.groq.com/"),
                ("Mistral", "https://api.mistral.ai/"),
                ("OpenRouter", "https://openrouter.ai/"),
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

/// Validated probe destination. Never embeds credentials, queries, or fragments.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeTarget {
    pub label: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub https: bool,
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
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| host.clone(), ToOwned::to_owned);

        Ok(Self {
            label: display_label,
            url,
            host,
            port,
            https,
        })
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeErrorClass {
    Dns,
    SsrfBlocked,
    Connect,
    Tls,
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
            Self::Timeout => "timeout",
            Self::Transport => "transport",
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
    pub cold_ms: Option<f64>,
    pub warm_median_ms: Option<f64>,
    pub median_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub samples: u8,
    pub error_class: Option<ProbeErrorClass>,
    pub error: Option<String>,
}

impl ProbeOutcome {
    pub fn redact(&mut self) {
        self.resolved_ip = None;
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
            cold_ms: None,
            warm_median_ms: None,
            median_ms: None,
            jitter_ms: None,
            samples: 0,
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
    pub results: Vec<ProbeOutcome>,
}

impl ProbeReport {
    pub fn redact(&mut self) {
        for item in &mut self.results {
            item.redact();
        }
    }
}

fn round1(value: f64) -> f64 {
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

fn version_label(version: reqwest::Version) -> &'static str {
    match version {
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        reqwest::Version::HTTP_11 => "HTTP/1.1",
        reqwest::Version::HTTP_2 => "HTTP/2",
        reqwest::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP",
    }
}

fn classify_reqwest_error(err: &reqwest::Error) -> (ProbeErrorClass, &'static str) {
    if err.is_timeout() {
        return (ProbeErrorClass::Timeout, "Probe timed out");
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("handshake")
        || msg.contains("ssl")
    {
        return (ProbeErrorClass::Tls, "TLS handshake failed");
    }
    if err.is_connect() {
        return (ProbeErrorClass::Connect, "Cannot connect to target");
    }
    (ProbeErrorClass::Transport, "Transport error during probe")
}

async fn resolve_pinned(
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

/// Fail-closed DNS resolver that serves only the validated pinned socket
/// address for the expected hostname and rejects all other lookups.
struct PinnedResolver {
    host: String,
    addr: SocketAddr,
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let expected = self.host.clone();
        let addr = self.addr;
        Box::pin(async move {
            if name.as_str().eq_ignore_ascii_case(&expected) {
                let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
                Ok(addrs)
            } else {
                Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DNS lookup outside pinned target host",
                ))
                    as Box<dyn std::error::Error + Send + Sync>)
            }
        })
    }
}

async fn probe_one(
    target: &ProbeTarget,
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
) -> ProbeOutcome {
    let (pinned, dns_ms) = match resolve_pinned(target, ip_family, policy).await {
        Ok(pair) => pair,
        Err((dns, class, msg)) => return ProbeOutcome::failed(target, dns, None, class, msg),
    };

    let builder = client_for(ip_family).dns_resolver(Arc::new(PinnedResolver {
        host: target.host.clone(),
        addr: pinned,
    }));
    let client = match builder.build() {
        Ok(c) => c,
        Err(_) => {
            return ProbeOutcome::failed(
                target,
                dns_ms,
                Some(pinned.ip()),
                ProbeErrorClass::Transport,
                "Failed to construct HTTP client",
            );
        }
    };

    let mut all_ms: Vec<f64> = Vec::with_capacity(usize::from(samples));
    let mut http_status: Option<u16> = None;
    let mut http_version: Option<&'static str> = None;

    for _ in 0..samples {
        let start = Instant::now();
        match client
            .head(&target.url)
            .timeout(SAMPLE_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) => {
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                http_status = Some(resp.status().as_u16());
                http_version = Some(version_label(resp.version()));
                // Drop immediately without reading any response body.
                drop(resp);
                all_ms.push(elapsed);
            }
            Err(err) => {
                if all_ms.is_empty() {
                    let (class, msg) = classify_reqwest_error(&err);
                    return ProbeOutcome::failed(target, dns_ms, Some(pinned.ip()), class, msg);
                }
                break;
            }
        }
    }

    let cold_ms = all_ms.first().copied().map(round1);
    let warm_slice = all_ms.get(1..).unwrap_or(&[]);
    let warm_median_ms = probe_median(warm_slice);
    let median_ms = probe_median(&all_ms);
    let jitter_ms = mean_jitter(warm_slice);
    let completed = u8::try_from(all_ms.len()).unwrap_or(samples);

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
        cold_ms,
        warm_median_ms,
        median_ms,
        jitter_ms,
        samples: completed,
        error_class: None,
        error: None,
    }
}

/// Run bounded sequential edge transport probes for the requested targets.
pub async fn run_probes(
    targets: &[ProbeTarget],
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
) -> ProbeReport {
    let clamped_samples = samples.clamp(1, MAX_PROBE_SAMPLES);
    let mut results = Vec::with_capacity(targets.len().min(MAX_PROBE_TARGETS));
    for target in targets.iter().take(MAX_PROBE_TARGETS) {
        results.push(probe_one(target, clamped_samples, ip_family, policy).await);
    }
    ProbeReport {
        scope: "edge_transport_only".into(),
        measures_inference: false,
        ip_family,
        samples_per_target: clamped_samples,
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
}
