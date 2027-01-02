//! Zero-credential Local Inference Fleet Radar (`Ollama`, `MLX`, `oMLX`,
//! `llama.cpp`, `vLLM`) discovering loaded models, VRAM residency, and warm
//! HTTP TTFT on loopback and opt-in LAN/Tailscale hosts.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero credentials sent, `256 KiB` body
//! cap, `2 s` per-endpoint timeout, single-resolve DNS pinning (immune to DNS
//! rebinding), isolated OS root CA loading for HTTPS, and strict SSRF scoping
//! (loopback by default; private LAN/CGNAT/ULA only under `allow_lan = true`;
//! cloud metadata, link-local, multicast, and public Internet IPs are blocked).

use crate::{
    events::now_utc_rfc3339_ms,
    probe::{round1, validate_ip},
    transport::TransportConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// Maximum local/LAN inference hosts probed in one invocation.
pub const MAX_LOCAL_HOSTS: usize = 16;
/// Hard ceiling on JSON response bytes read from any local inference endpoint (`256 KiB`).
pub const MAX_LOCAL_BODY_BYTES: usize = 256 * 1024;
/// Per-request timeout for local inference fleet discovery (`2 s`).
pub const LOCAL_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Default loopback inference endpoints checked when no `--host` is given.
#[must_use]
pub fn default_local_hosts() -> Vec<String> {
    vec![
        "http://127.0.0.1:11434".into(),
        "http://127.0.0.1:8080".into(),
        "http://127.0.0.1:8000".into(),
    ]
}

/// Options for one single-use local inference fleet radar scan.
#[derive(Clone, Debug, Default)]
pub struct LocalProbeOptions {
    pub hosts: Vec<String>,
    pub allow_lan: bool,
    pub privacy: bool,
}

/// One discovered model hosted on a local or LAN inference runtime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalModelInfo {
    pub name: String,
    pub runtime: String,
    pub loaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vram_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
}

/// Health, TTFT, and resident model summary for one local inference endpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalInferenceEndpoint {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub runtime: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<f64>,
    pub loaded_count: usize,
    pub available_count: usize,
    pub total_vram_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<LocalModelInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated report across all queried local/LAN inference runtimes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LocalProbeReport {
    pub observed_at_utc: String,
    pub privacy: bool,
    pub allow_lan: bool,
    pub endpoints_checked: usize,
    pub endpoints_reachable: usize,
    pub total_loaded_models: usize,
    pub total_vram_bytes: u64,
    pub endpoints: Vec<LocalInferenceEndpoint>,
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    strip_ipv6_brackets(host)
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback() || v4.is_private() || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let [seg0, ..] = v6.segments();
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

fn validate_local_ip(ip: IpAddr, allow_lan: bool) -> Result<(), &'static str> {
    // Always enforce metadata, link-local, unspecified, and multicast blocks first.
    validate_ip(ip, true)?;
    if ip.to_canonical().is_loopback() {
        return Ok(());
    }
    if !allow_lan {
        return Err("non-loopback inference host requires --allow-lan");
    }
    if !is_private_lan_ip(ip) {
        return Err("local-probe refuses public Internet IP addresses");
    }
    Ok(())
}

/// Redact a non-loopback local-probe host URL when privacy mode is enabled.
#[must_use]
pub fn redact_local_host_url(raw: &str, privacy: bool) -> Cow<'_, str> {
    if !privacy {
        return Cow::Borrowed(raw);
    }
    let Ok(url) = reqwest::Url::parse(raw) else {
        return Cow::Borrowed("lan-host-redacted");
    };
    let Some(host) = url.host_str() else {
        return Cow::Borrowed("lan-host-redacted");
    };
    if is_loopback_host(host) {
        return Cow::Borrowed(raw);
    }
    let port = url.port_or_known_default().unwrap_or(80);
    Cow::Owned(format!("{}://lan-host-redacted:{port}", url.scheme()))
}

/// Validate a local/LAN inference host URL before any network I/O.
pub fn validate_local_host_url(raw: &str, allow_lan: bool) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("local inference host URL must not be empty".into());
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let url = reqwest::Url::parse(&normalized)
        .map_err(|e| format!("invalid local inference host URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("local inference host URL must use http:// or https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("local inference host URL must not contain credentials".into());
    }
    if url.port() == Some(0) {
        return Err("local inference host port must not be 0".into());
    }
    if (url.path() != "/" && !url.path().is_empty())
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("local inference host URL must be an origin without path or query".into());
    }
    let Some(host) = url.host_str() else {
        return Err("local inference host URL is missing a host".into());
    };
    let clean = strip_ipv6_brackets(host);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        validate_local_ip(ip, allow_lan).map_err(|r| format!("blocked host address: {r}"))?;
    } else if !host.eq_ignore_ascii_case("localhost") && !allow_lan {
        return Err("non-loopback inference hostname requires --allow-lan".into());
    }
    Ok(url)
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "request timed out".into()
    } else if err.is_connect() {
        "cannot connect to endpoint".into()
    } else if err.is_redirect() {
        "unexpected redirect blocked".into()
    } else {
        "request failed".into()
    }
}

async fn fetch_bounded_json(client: &reqwest::Client, url: &str) -> Result<(Value, f64), String> {
    let start = Instant::now();
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| sanitize_reqwest_error(&e))?;
    let ttft_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let mut buf = Vec::with_capacity(4096);
    while let Some(chunk) = resp.chunk().await.map_err(|e| sanitize_reqwest_error(&e))? {
        if buf.len().saturating_add(chunk.len()) > MAX_LOCAL_BODY_BYTES {
            return Err(format!(
                "response exceeded {MAX_LOCAL_BODY_BYTES}-byte safety cap"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let val: Value = serde_json::from_slice(&buf).map_err(|e| format!("invalid JSON: {e}"))?;
    Ok((val, ttft_ms))
}

fn parse_ollama_ps_and_tags(ps: Option<&Value>, tags: Option<&Value>) -> Vec<LocalModelInfo> {
    let mut out = Vec::new();
    let mut seen_loaded = std::collections::BTreeSet::new();

    if let Some(arr) = ps.and_then(|v| v.get("models")).and_then(Value::as_array) {
        for m in arr.iter().take(128) {
            let Some(name) = m.get("name").and_then(Value::as_str) else {
                continue;
            };
            seen_loaded.insert(name.to_owned());
            let details = m.get("details");
            out.push(LocalModelInfo {
                name: name.to_owned(),
                runtime: "ollama".into(),
                loaded: true,
                size_bytes: m.get("size").and_then(Value::as_u64),
                vram_bytes: m.get("size_vram").and_then(Value::as_u64),
                family: details
                    .and_then(|d| d.get("family"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                quantization: details
                    .and_then(|d| d.get("quantization_level"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
    }

    if let Some(arr) = tags.and_then(|v| v.get("models")).and_then(Value::as_array) {
        for m in arr.iter().take(128) {
            let Some(name) = m.get("name").and_then(Value::as_str) else {
                continue;
            };
            if seen_loaded.contains(name) {
                continue;
            }
            let details = m.get("details");
            out.push(LocalModelInfo {
                name: name.to_owned(),
                runtime: "ollama".into(),
                loaded: false,
                size_bytes: m.get("size").and_then(Value::as_u64),
                vram_bytes: None,
                family: details
                    .and_then(|d| d.get("family"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                quantization: details
                    .and_then(|d| d.get("quantization_level"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
    }
    out
}

fn parse_openai_v1_models(val: &Value) -> Vec<LocalModelInfo> {
    let mut out = Vec::new();
    let Some(arr) = val.get("data").and_then(Value::as_array) else {
        return out;
    };
    for m in arr.iter().take(128) {
        let Some(id) = m.get("id").and_then(Value::as_str) else {
            continue;
        };
        let owned_by = m
            .get("owned_by")
            .and_then(Value::as_str)
            .unwrap_or("openai-compat");
        let runtime = if owned_by.to_ascii_lowercase().contains("mlx") {
            "mlx"
        } else if owned_by.to_ascii_lowercase().contains("llamacpp")
            || owned_by.to_ascii_lowercase().contains("llama")
        {
            "llama.cpp"
        } else {
            "openai-compat"
        };
        out.push(LocalModelInfo {
            name: id.to_owned(),
            runtime: runtime.into(),
            loaded: true,
            size_bytes: m
                .get("meta")
                .and_then(|x| x.get("size"))
                .and_then(Value::as_u64),
            vram_bytes: None,
            family: None,
            quantization: None,
        });
    }
    out
}

enum EndpointHost {
    Ip(IpAddr),
    Domain(String),
}

struct EndpointTarget {
    host: EndpointHost,
    clean_host: String,
    port: u16,
    base_url: String,
    display_host: String,
    display_url: String,
}

impl EndpointTarget {
    fn from_url(url: &reqwest::Url, privacy: bool) -> Self {
        let raw_host = url.host_str().unwrap_or("127.0.0.1");
        let clean = strip_ipv6_brackets(raw_host);
        let port = url.port_or_known_default().unwrap_or(80);
        let (host, is_loopback) = match clean.parse::<IpAddr>() {
            Ok(ip) => (EndpointHost::Ip(ip), ip.to_canonical().is_loopback()),
            Err(_) => (
                EndpointHost::Domain(clean.to_owned()),
                raw_host.eq_ignore_ascii_case("localhost"),
            ),
        };
        let display_host = if privacy && !is_loopback {
            "lan-host-redacted".to_owned()
        } else {
            clean.to_owned()
        };
        let display_url = if privacy && !is_loopback {
            format!("{}://lan-host-redacted:{port}", url.scheme())
        } else {
            format!("{}://{raw_host}:{port}", url.scheme())
        };
        Self {
            host,
            clean_host: clean.to_owned(),
            port,
            base_url: format!("{}://{raw_host}:{port}", url.scheme()),
            display_host,
            display_url,
        }
    }
}

fn unreachable_endpoint(target: &EndpointTarget, error: String) -> LocalInferenceEndpoint {
    LocalInferenceEndpoint {
        url: target.display_url.clone(),
        host: target.display_host.clone(),
        port: target.port,
        runtime: "unreachable".into(),
        reachable: false,
        ttft_ms: None,
        loaded_count: 0,
        available_count: 0,
        total_vram_bytes: 0,
        models: Vec::new(),
        error: Some(error),
    }
}

async fn resolve_and_validate_pinned(
    target: &EndpointTarget,
    allow_lan: bool,
) -> Result<SocketAddr, String> {
    let domain = match &target.host {
        EndpointHost::Ip(ip) => {
            validate_local_ip(*ip, allow_lan).map_err(|r| format!("blocked host IP: {r}"))?;
            return Ok(SocketAddr::new(*ip, target.port));
        }
        EndpointHost::Domain(name) => name.as_str(),
    };
    let resolved = tokio::time::timeout(
        LOCAL_PROBE_TIMEOUT,
        tokio::net::lookup_host((domain, target.port)),
    )
    .await
    .map_err(|elapsed| format!("DNS lookup timed out ({elapsed})"))?
    .map_err(|err| format!("DNS lookup failed: {}", err.kind()))?;
    let mut first: Option<SocketAddr> = None;
    for sa in resolved {
        validate_local_ip(sa.ip(), allow_lan).map_err(|r| format!("blocked resolved IP: {r}"))?;
        if first.is_none() {
            first = Some(sa);
        }
    }
    first.ok_or_else(|| "DNS lookup returned no addresses".to_owned())
}

fn build_pinned_client(
    validated_transport: &crate::transport::ValidatedTransport,
    target: &EndpointTarget,
    pinned: SocketAddr,
) -> Result<reqwest::Client, String> {
    let base_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(LOCAL_PROBE_TIMEOUT)
        .timeout(LOCAL_PROBE_TIMEOUT)
        .user_agent(concat!("wirepulse/", env!("CARGO_PKG_VERSION")))
        .resolve(&target.clean_host, pinned);
    let configured = validated_transport
        .apply_to_reqwest_with_proxy(base_builder, None)
        .map_err(|e| e.to_string())?;
    configured.build().map_err(|e| {
        format!(
            "failed to initialize HTTP client: {}",
            sanitize_reqwest_error(&e)
        )
    })
}

async fn query_endpoint_runtimes(
    client: &reqwest::Client,
    target: &EndpointTarget,
) -> LocalInferenceEndpoint {
    // 1. Try Ollama `/api/ps` (+ `/api/tags`).
    let ps_url = format!("{}/api/ps", target.base_url);
    if let Ok((ps_val, ttft)) = fetch_bounded_json(client, &ps_url).await {
        let tags_url = format!("{}/api/tags", target.base_url);
        let tags_val = fetch_bounded_json(client, &tags_url)
            .await
            .ok()
            .map(|(v, _)| v);
        let models = parse_ollama_ps_and_tags(Some(&ps_val), tags_val.as_ref());
        let loaded_count = models.iter().filter(|m| m.loaded).count();
        let total_vram_bytes = models.iter().filter_map(|m| m.vram_bytes).sum();
        return LocalInferenceEndpoint {
            url: target.display_url.clone(),
            host: target.display_host.clone(),
            port: target.port,
            runtime: "ollama".into(),
            reachable: true,
            ttft_ms: Some(round1(ttft)),
            loaded_count,
            available_count: models.len(),
            total_vram_bytes,
            models,
            error: None,
        };
    }

    // 2. Fallback to OpenAI-compatible `/v1/models` (MLX, oMLX, llama.cpp, vLLM).
    let oai_url = format!("{}/v1/models", target.base_url);
    match fetch_bounded_json(client, &oai_url).await {
        Ok((val, ttft)) => {
            let models = parse_openai_v1_models(&val);
            let runtime = models
                .first()
                .map_or_else(|| "openai-compat".to_owned(), |m| m.runtime.clone());
            let loaded_count = models.iter().filter(|m| m.loaded).count();
            LocalInferenceEndpoint {
                url: target.display_url.clone(),
                host: target.display_host.clone(),
                port: target.port,
                runtime,
                reachable: true,
                ttft_ms: Some(round1(ttft)),
                loaded_count,
                available_count: models.len(),
                total_vram_bytes: 0,
                models,
                error: None,
            }
        }
        Err(err) => unreachable_endpoint(target, err),
    }
}

async fn probe_one_endpoint(
    validated_transport: &crate::transport::ValidatedTransport,
    url: &reqwest::Url,
    allow_lan: bool,
    privacy: bool,
) -> LocalInferenceEndpoint {
    let target = EndpointTarget::from_url(url, privacy);
    let pinned = match resolve_and_validate_pinned(&target, allow_lan).await {
        Ok(sa) => sa,
        Err(err) => return unreachable_endpoint(&target, err),
    };
    let client = match build_pinned_client(validated_transport, &target, pinned) {
        Ok(c) => c,
        Err(err) => return unreachable_endpoint(&target, err),
    };
    query_endpoint_runtimes(&client, &target).await
}

/// Probe zero-credential local (and opt-in LAN) inference runtimes.
pub async fn probe_local_fleet(opts: &LocalProbeOptions) -> Result<LocalProbeReport, String> {
    let raw_hosts = if opts.hosts.is_empty() {
        default_local_hosts()
    } else {
        opts.hosts.clone()
    };
    if raw_hosts.len() > MAX_LOCAL_HOSTS {
        return Err(format!(
            "too many local inference hosts (max {MAX_LOCAL_HOSTS})"
        ));
    }

    let mut parsed_urls = Vec::with_capacity(raw_hosts.len());
    for h in &raw_hosts {
        parsed_urls.push(validate_local_host_url(h, opts.allow_lan)?);
    }

    let validated_transport = TransportConfig::default()
        .validate()
        .map_err(|e| format!("failed to initialize isolated TLS roots: {e}"))?;

    let mut endpoints = Vec::with_capacity(parsed_urls.len());
    for url in &parsed_urls {
        endpoints.push(
            probe_one_endpoint(&validated_transport, url, opts.allow_lan, opts.privacy).await,
        );
    }

    let endpoints_reachable = endpoints.iter().filter(|e| e.reachable).count();
    let total_loaded_models = endpoints.iter().map(|e| e.loaded_count).sum();
    let total_vram_bytes = endpoints.iter().map(|e| e.total_vram_bytes).sum();

    Ok(LocalProbeReport {
        observed_at_utc: now_utc_rfc3339_ms(),
        privacy: opts.privacy,
        allow_lan: opts.allow_lan,
        endpoints_checked: endpoints.len(),
        endpoints_reachable,
        total_loaded_models,
        total_vram_bytes,
        endpoints,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn local_host_validation_blocks_lan_public_metadata_paths_and_credentials() -> Result<(), String>
    {
        assert!(validate_local_host_url("http://127.0.0.1:11434", false).is_ok());
        assert!(validate_local_host_url("http://localhost:8080", false).is_ok());
        // Public Internet IP is blocked even under allow_lan = true.
        assert!(validate_local_host_url("http://192.0.2.10:11434", true).is_err());
        // RFC 6598 CGNAT (Tailscale) is permitted under allow_lan = true, blocked without it.
        let cgnat = format!("http://{}:11434", Ipv4Addr::new(100, 64, 0, 10));
        assert!(validate_local_host_url(&cgnat, false).is_err());
        assert!(validate_local_host_url(&cgnat, true).is_ok());
        // Bracketed IPv6 ULA is permitted under allow_lan = true.
        assert!(validate_local_host_url("http://[fc00::1]:11434", true).is_ok());
        // Cloud metadata, credentials, port 0, paths/queries, and non-HTTP schemes are rejected.
        assert!(validate_local_host_url("http://169.254.169.254:80", true).is_err());
        assert!(validate_local_host_url("http://user:pass@127.0.0.1:11434", false).is_err());
        assert!(validate_local_host_url("http://127.0.0.1:0", false).is_err());
        assert!(validate_local_host_url("http://127.0.0.1:11434/extra?x=1", false).is_err());
        assert!(validate_local_host_url("file:///etc/passwd", false).is_err());
        // Privacy redaction hides non-loopback hosts while keeping loopback intact.
        assert_eq!(
            redact_local_host_url(&cgnat, true),
            "http://lan-host-redacted:11434"
        );
        assert_eq!(
            redact_local_host_url("http://127.0.0.1:11434", true),
            "http://127.0.0.1:11434"
        );
        Ok(())
    }

    #[tokio::test]
    async fn local_probe_discovers_mock_ollama_and_openai_compat_on_loopback() -> Result<(), String>
    {
        let ollama_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let ollama_addr = ollama_listener.local_addr().map_err(|e| e.to_string())?;
        let ollama_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = ollama_listener.accept().await {
                    let mut buf = vec![0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/api/ps") {
                        r#"{"models":[{"name":"qwen2.5-coder:32b","size":19000000000,"size_vram":18500000000,"details":{"family":"qwen2","quantization_level":"Q4_K_M"}}]}"#
                    } else {
                        r#"{"models":[{"name":"qwen2.5-coder:32b","size":19000000000},{"name":"llama3.3:70b","size":42000000000}]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    drop(sock.write_all(resp.as_bytes()).await);
                }
            }
        });

        let mlx_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let mlx_addr = mlx_listener.local_addr().map_err(|e| e.to_string())?;
        let mlx_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = mlx_listener.accept().await {
                    let mut buf = vec![0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.contains("/v1/models") {
                        let body = r#"{"object":"list","data":[{"id":"mlx-community/Qwen3-32B-4bit","owned_by":"mlx-lm"}]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned()
                    };
                    drop(sock.write_all(resp.as_bytes()).await);
                }
            }
        });

        let report = probe_local_fleet(&LocalProbeOptions {
            hosts: vec![
                format!("http://{ollama_addr}"),
                format!("http://{mlx_addr}"),
            ],
            allow_lan: false,
            privacy: true,
        })
        .await?;
        let _ = ollama_task.await;
        let _ = mlx_task.await;

        assert_eq!(report.endpoints_checked, 2);
        assert_eq!(report.endpoints_reachable, 2);
        assert_eq!(report.total_loaded_models, 2);
        assert_eq!(report.total_vram_bytes, 18_500_000_000);
        assert_eq!(report.endpoints[0].runtime, "ollama");
        assert_eq!(report.endpoints[0].available_count, 2);
        assert_eq!(report.endpoints[1].runtime, "mlx");
        assert_eq!(
            report.endpoints[1].models[0].name,
            "mlx-community/Qwen3-32B-4bit"
        );
        Ok(())
    }

    #[test]
    fn default_local_hosts_returns_only_loopback_endpoints() {
        let hosts = default_local_hosts();
        assert_eq!(hosts.len(), 3);
        assert!(hosts.iter().all(|h| h.starts_with("http://127.0.0.1:")));
        assert!(hosts.iter().any(|h| h.ends_with(":11434")));
        // Negative controls: default scan list must never contain cloud metadata or public hosts.
        assert!(hosts.iter().all(|h| !h.contains("169.254.169.254")));
        assert!(hosts.iter().all(|h| !h.starts_with("https://")));
    }
}
