//! Bounded Internet speed, edge probe, SSE cadence, and local peer measurements. Only opt-in loaded latency
//! uses a concurrent connection. Dropping the future cancels the run;
//! the caller owns the overall deadline.

mod env_diag;
mod events;
mod hops;
mod loaded;
mod local_probe;
mod mcp_probe;
mod model_catalog;
mod path_probe;
mod peer;
mod probe;
mod profile;
mod proto_probe;
mod qos;
mod route;
mod sse;
mod tls_audit;
mod trace;
mod transfer;
mod transport;
mod ws_probe;

pub use env_diag::{
    AgentEnvReport, CaBundleCheck, CaBundleStatus, DualStackReport, EnvIssue, IssueSeverity,
    LoopbackPortCheck, MAX_LOOPBACK_PORTS, ProxyCaseConflict, analyze_interfaces,
    check_loopback_ports, inspect_agent_env, inspect_agent_env_from, inspect_dual_stack,
    proxy_env_present, proxy_env_present_in,
};
pub use events::{ErrorClass, EventSink, HttpStepEvent, new_run_id, now_utc_rfc3339_ms};
pub use hops::{
    HOP_TRACE_TIMEOUT, HopEntry, HopTrace, MAX_HOPS, parse_traceroute_output, redact_hop_trace,
    trace_hops,
};
pub use loaded::MAX_LOADED_PROBES_PER_DIRECTION;
pub use local_probe::{
    LOCAL_PROBE_TIMEOUT, LocalInferenceEndpoint, LocalModelInfo, LocalProbeOptions,
    LocalProbeReport, MAX_LOCAL_BODY_BYTES, MAX_LOCAL_HOSTS, default_local_hosts,
    probe_local_fleet, redact_local_host_url, validate_local_host_url,
};
pub use mcp_probe::{
    MAX_MCP_PROBE_BYTES, MCP_HTTP_STEP_TIMEOUT, McpHttpProbeOptions, McpProbeReport,
    extract_jsonrpc_value, measure_tools_schema_tax, probe_mcp_http,
};
pub use model_catalog::{MAX_MODEL_CATALOG_BYTES, MODEL_CATALOG_URL, fetch_model_catalog};
pub use path_probe::{
    DEFAULT_DOH_URL, PathProbeOptions, PathProbeReport, build_dns_query, parse_dns_response,
    probe_path,
};
pub use peer::{
    DEFAULT_PEER_REQUESTS, DEFAULT_PEER_TTL_SECS, MAX_PEER_BODY_BYTES, MAX_PEER_REQUESTS,
    MAX_PEER_TTL_SECS, MIN_PEER_TTL_SECS, PeerListener, PeerServerConfig, PeerServerSummary,
};
pub use probe::{
    DEFAULT_PROBE_SAMPLES, MAX_PROBE_SAMPLES, MAX_PROBE_TARGETS, MAX_TARGET_MODELS, ModelCost,
    ModelSpec, ProbeErrorClass, ProbeOptions, ProbeOutcome, ProbePolicy, ProbePreset, ProbeReport,
    ProbeTarget, StatusClass, run_probes, run_probes_with_options, sanitize_display_text,
    validate_ip,
};
pub use proto_probe::{
    H2Settings, ProtoProbeOptions, ProtoProbeReport, build_quic_grease_initial,
    format_quic_version, parse_h2_settings_frame, parse_quic_version_negotiation, probe_proto,
};
pub use qos::{QosBand, QosInput, TransportQos, TransportQosFactors, compute_transport_qos};
pub use route::Route;
pub use sse::{
    DEFAULT_SSE_EVENTS, MAX_SSE_BYTES, MAX_SSE_DURATION, MAX_SSE_EVENTS, SseOptions, SseReport,
    probe_sse,
};
pub use tls_audit::{TlsAuditOptions, TlsAuditReport, audit_tls};
pub use trace::{W3cTraceparent, trace_id_from_raw};
pub use transfer::MAX_STREAMS;
pub use transport::{
    MAX_CA_CERT_BYTES, MAX_CA_CERT_FILES, ProxyMode, TransportConfig, ValidatedTransport,
    redacted_proxy_url, trim_idle_caches, validate_proxy_url,
};
pub use ws_probe::{
    DEFAULT_WS_PINGS, MAX_WS_PAYLOAD_BYTES, MAX_WS_PINGS, WsProbeOptions, WsProbeReport,
    encode_masked_ws_frame, parse_ws_target, probe_ws, ws_accept_key,
};

use reqwest::{Client, RequestBuilder, StatusCode, header};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Optional IP address family constraint for measurement sockets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum IpFamily {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "ipv4")]
    V4,
    #[serde(rename = "ipv6")]
    V6,
}

impl IpFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

const MB: usize = 1_000_000;
const FALLBACK: Route = Route::Nuremberg;
// Cloudflare speed metadata requires the same-origin Referer header even with an
// honest application User-Agent. Never forward this header to other providers.
const CLOUDFLARE_REFERER: &str = "https://speed.cloudflare.com/";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Measurement {
    pub ping_ms: f64,
    pub jitter_ms: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub down_mb: f64,
    pub up_mb: f64,
    pub profile: Profile,
    #[serde(default)]
    pub diagnostics: Option<Diagnostics>,
}

/// Successful transfer durations use the same intervals as the reported rates.
/// Byte counts exclude headers, framing, metadata and latency requests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Diagnostics {
    pub download_ms: f64,
    pub upload_ms: f64,
    /// Response body read after the successful upload acknowledgement.
    pub echo_bytes: u64,
    pub retry: bool,
    /// Payload read or generated before the original attempt was refused.
    pub prior_download_bytes: u64,
    pub prior_upload_bytes: u64,
    pub loaded: Option<LoadedLatency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_utc: Option<String>,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// Completed HTTP samples, excluding warmup. Fewer than three samples in
/// either direction leave that median absent, not zero.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LoadedLatency {
    pub download_ms: Option<f64>,
    pub upload_ms: Option<f64>,
    pub download_samples: u32,
    pub upload_samples: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub isp: String,
    pub location: String,
    pub ip: String,
    pub lan_ip: String,
    pub iface: String,
    pub vpn: String,
    pub edge: String,
    pub server: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Progress {
    pub phase: String,
    pub status: String,
    pub progress: f64,
    pub ping_ms: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub down_samples: Vec<f64>,
    pub up_samples: Vec<f64>,
    pub profile: Profile,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            phase: "idle".into(),
            status: "Ready".into(),
            progress: 0.0,
            ping_ms: None,
            download_mbps: None,
            upload_mbps: None,
            down_samples: Vec::new(),
            up_samples: Vec::new(),
            profile: Profile::default(),
        }
    }
}

/// Errors never include response text, URLs, or local network details.
#[derive(Clone, Debug)]
pub enum Error {
    InvalidSize,
    InvalidStreams,
    InvalidTraceparent(String),
    SsrfBlocked(String),
    Http(u16),
    Timeout,
    Connect,
    Tls,
    Proxy,
    InvalidProxy(String),
    InvalidCaCert(String),
    Transport,
    ReplyInterrupted,
    OversizedResponse,
    InvalidDownload,
    IncompleteUpload,
}

impl Error {
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidSize | Self::InvalidStreams => ErrorClass::InvalidSize,
            Self::InvalidTraceparent(_) => ErrorClass::Protocol,
            Self::SsrfBlocked(_) => ErrorClass::SsrfBlocked,
            Self::Http(_) => ErrorClass::HttpStatus,
            Self::Timeout => ErrorClass::Timeout,
            Self::Connect => ErrorClass::Connect,
            Self::Tls | Self::InvalidCaCert(_) => ErrorClass::Tls,
            Self::Proxy | Self::InvalidProxy(_) => ErrorClass::Proxy,
            Self::Transport | Self::ReplyInterrupted => ErrorClass::Transport,
            Self::OversizedResponse => ErrorClass::OversizedResponse,
            Self::InvalidDownload | Self::IncompleteUpload => ErrorClass::IncompleteTransfer,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => f.write_str("Choose a download size of 25, 50 or 100 MB"),
            Self::InvalidStreams => {
                write!(f, "Choose between 1 and {MAX_STREAMS} parallel streams")
            }
            Self::InvalidTraceparent(msg) | Self::SsrfBlocked(msg) => f.write_str(msg),
            Self::Http(code) => write!(f, "Speed test server returned HTTP {code}"),
            Self::Timeout => f.write_str("Speed test request timed out"),
            Self::Connect => f.write_str("Cannot connect to the speed test server"),
            Self::Tls => f.write_str("TLS handshake failed with the speed test server"),
            Self::Proxy => f.write_str("Cannot connect through the configured HTTP proxy"),
            Self::InvalidProxy(msg) | Self::InvalidCaCert(msg) => f.write_str(msg),
            Self::Transport => f.write_str("Speed test request interrupted"),
            Self::ReplyInterrupted => f.write_str("Speed test reply interrupted"),
            Self::OversizedResponse => f.write_str("Speed test response exceeded its size limit"),
            Self::InvalidDownload => f.write_str("Download did not match the requested payload"),
            Self::IncompleteUpload => f.write_str("Server replied before the upload finished"),
        }
    }
}

impl std::error::Error for Error {}

/// Classify a `reqwest::Error` by inspecting its `.source()` chain rather than
/// top-level `Display` text (which embeds the target URL and omits `.source()`).
pub(crate) fn classify_reqwest_error(error: &reqwest::Error, proxied: bool) -> Error {
    if error.is_timeout() {
        return Error::Timeout;
    }
    const MAX_ERROR_SOURCE_DEPTH: usize = 16;
    let mut source = std::error::Error::source(error);
    for _ in 0..MAX_ERROR_SOURCE_DEPTH {
        let Some(err) = source else {
            break;
        };
        if err.downcast_ref::<rustls::Error>().is_some() {
            return Error::Tls;
        }
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("tls")
            || msg.contains("certificate")
            || msg.contains("handshake")
            || msg.contains("ssl")
            || msg.contains("unknown issuer")
            || msg.contains("invalid peer")
            || msg.contains("webpki")
            || msg.contains("badcertificate")
        {
            return Error::Tls;
        }
        if msg.contains("proxy") || msg.contains("tunnel") || msg.contains("407") {
            return Error::Proxy;
        }
        source = err.source();
    }
    if error.is_connect() {
        if proxied {
            Error::Proxy
        } else {
            Error::Connect
        }
    } else {
        Error::Transport
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        classify_reqwest_error(&error, false)
    }
}

/// Optional transfer direction for single-stream measurements.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransferDirection {
    #[default]
    #[serde(rename = "both")]
    Both,
    #[serde(rename = "download")]
    DownloadOnly,
    #[serde(rename = "upload")]
    UploadOnly,
}

impl TransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::DownloadOnly => "download",
            Self::UploadOnly => "upload",
        }
    }

    pub const fn includes_download(self) -> bool {
        matches!(self, Self::Both | Self::DownloadOnly)
    }

    pub const fn includes_upload(self) -> bool {
        matches!(self, Self::Both | Self::UploadOnly)
    }
}

/// Optional per-run transport, parallelism, and correlation settings.
#[derive(Clone, Debug)]
pub struct RunOptions {
    pub ip_family: IpFamily,
    pub direction: TransferDirection,
    pub streams: u8,
    pub transport: TransportConfig,
    pub events: Option<EventSink>,
    pub run_id: Option<String>,
    pub traceparent: Option<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            ip_family: IpFamily::Auto,
            direction: TransferDirection::Both,
            streams: 1,
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            traceparent: None,
        }
    }
}

/// Planned download and upload sizes in decimal MB. The optional alternate
/// upload provider caps its payload at 15 MB; see `Measurement::up_mb`.
pub fn payload(size_mb: u32) -> Result<(u32, u32), Error> {
    match size_mb {
        25 => Ok((25, 10)),
        50 => Ok((50, 20)),
        100 => Ok((100, 25)),
        _ => Err(Error::InvalidSize),
    }
}

/// Check Cloudflare connectivity with one zero-byte GET, without profiling.
pub async fn probe() -> Result<(), Error> {
    probe_with_transport(&TransportConfig::default()).await
}

/// Check Cloudflare connectivity using an explicit transport configuration.
pub async fn probe_with_transport(transport: &TransportConfig) -> Result<(), Error> {
    let validated = transport.validate()?;
    probe_at_with_transport(Route::Cloudflare.download_origin(), &validated).await
}

struct RouteProbeSetup {
    url: String,
    proxied: bool,
    http: Client,
    traceparent: Option<String>,
}

fn prepare_route_probe(route: Route, options: &RunOptions) -> Result<RouteProbeSetup, Error> {
    let traceparent = match options.traceparent.as_deref() {
        Some(raw) => Some(
            W3cTraceparent::parse(raw)
                .map_err(Error::InvalidTraceparent)?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };
    let validated = options.transport.validate()?;
    let origin = route.download_origin();
    let url = if route == Route::Cloudflare {
        format!("{origin}/__down?bytes=0")
    } else {
        format!("{origin}/100MB.bin")
    };
    let effective_proxy = validated.proxy_for_url(&url)?;
    let proxied = effective_proxy.is_some();
    let http =
        client_for_transport_proxy(options.ip_family, &validated, effective_proxy.as_deref())?
            .build()?;
    Ok(RouteProbeSetup {
        url,
        proxied,
        http,
        traceparent,
    })
}

/// Measure median latency (ms) to one approved route using one warmup plus
/// three tiny probe requests (`0` bytes on Cloudflare, `1` byte on regional).
pub async fn probe_route_latency(route: Route, options: &RunOptions) -> Result<f64, Error> {
    let setup = prepare_route_probe(route, options)?;
    let send_once = || {
        let base_req = if route == Route::Cloudflare {
            cloudflare_request(setup.http.get(&setup.url))
        } else {
            setup
                .http
                .get(&setup.url)
                .header(header::RANGE, "bytes=0-0")
        };
        let req = attach_traceparent(base_req, setup.traceparent.as_deref());
        let proxied = setup.proxied;
        async move {
            if route == Route::Cloudflare {
                ping(req).await
            } else {
                regional_ping(req).await
            }
            .map_err(|err| map_proxied_error(err, proxied))
        }
    };
    send_once().await?;
    let mut times = [0.0; 3];
    for sample in &mut times {
        let start = Instant::now();
        send_once().await?;
        *sample = start.elapsed().as_secs_f64() * 1000.0;
    }
    times.sort_by(f64::total_cmp);
    Ok(times[1])
}

/// Measure median HTTP latency, mean absolute successive RTT variation and
/// decimal Mbit/s. Privacy mode omits metadata and local interface discovery.
/// Only `fallback = true` and a measurement HTTP 403 permit a new run against
/// Hetzner (latency/download) and the paired LibreSpeed endpoint (upload).
pub async fn measure(
    size_mb: u32,
    privacy: bool,
    fallback: bool,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    Route::Cloudflare
        .measure(size_mb, privacy, fallback, progress)
        .await
}

/// Opt in to concurrent HTTP timings on direct Cloudflare transfers only.
/// Like `measure`, the caller must enforce the overall deadline.
pub async fn measure_with_loaded_latency(
    size_mb: u32,
    privacy: bool,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    measure_with_loaded_latency_and_ip_family(size_mb, privacy, IpFamily::Auto, progress).await
}

/// Opt in to concurrent HTTP timings on direct Cloudflare transfers with an
/// explicit IP address family constraint.
pub async fn measure_with_loaded_latency_and_ip_family(
    size_mb: u32,
    privacy: bool,
    ip_family: IpFamily,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    measure_with_loaded_latency_and_options(
        size_mb,
        privacy,
        RunOptions {
            ip_family,
            ..RunOptions::default()
        },
        progress,
    )
    .await
}

/// Opt in to concurrent HTTP timings on direct Cloudflare transfers with
/// explicit transport and correlation options.
pub async fn measure_with_loaded_latency_and_options(
    size_mb: u32,
    privacy: bool,
    options: RunOptions,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    run_at_with_options(
        size_mb,
        privacy,
        Mode::Loaded,
        options,
        progress,
        Endpoints::for_route(Route::Cloudflare),
    )
    .await
}

impl Route {
    /// Measure on the selected route. Only Cloudflare can use `fallback`.
    /// Regional runs never request Cloudflare metadata or retry a refusal.
    pub async fn measure(
        self,
        size_mb: u32,
        privacy: bool,
        fallback: bool,
        progress: watch::Sender<Progress>,
    ) -> Result<Measurement, Error> {
        self.measure_with_ip_family(size_mb, privacy, fallback, IpFamily::Auto, progress)
            .await
    }

    /// Measure on the selected route with an explicit IP address family constraint.
    pub async fn measure_with_ip_family(
        self,
        size_mb: u32,
        privacy: bool,
        fallback: bool,
        ip_family: IpFamily,
        progress: watch::Sender<Progress>,
    ) -> Result<Measurement, Error> {
        self.measure_with_options(
            size_mb,
            privacy,
            fallback,
            RunOptions {
                ip_family,
                ..RunOptions::default()
            },
            progress,
        )
        .await
    }

    /// Measure on the selected route with explicit transport and correlation options.
    pub async fn measure_with_options(
        self,
        size_mb: u32,
        privacy: bool,
        fallback: bool,
        options: RunOptions,
        progress: watch::Sender<Progress>,
    ) -> Result<Measurement, Error> {
        let mode = if fallback {
            Mode::Fallback
        } else {
            Mode::Direct
        };
        run_at_with_options(
            size_mb,
            privacy,
            mode,
            options,
            progress,
            Endpoints::for_route(self),
        )
        .await
    }
}

// Keep fixture origins injectable within the crate, never via environment or public API.
#[derive(Clone, Copy)]
struct Endpoints<'a> {
    primary: Route,
    cloudflare: &'a str,
    hetzner: &'a str,
    upload: &'a str,
}

impl Endpoints<'static> {
    fn for_route(primary: Route) -> Self {
        let regional = match primary {
            Route::Cloudflare => FALLBACK,
            route => route,
        };
        Self {
            primary,
            cloudflare: Route::Cloudflare.download_origin(),
            hetzner: regional.download_origin(),
            upload: regional.upload_origin(),
        }
    }
}

/// Tests get 10 times as long. A paused or overloaded machine otherwise looks
/// like a provider that does not reply. Wrap every limit that a test can reach:
/// one that stays short ends before the test's own wait and hides a missing
/// early exit.
const fn time_limit(limit: Duration) -> Duration {
    limit.saturating_mul(if cfg!(test) { 10 } else { 1 })
}

fn cloudflare_request(request: RequestBuilder) -> RequestBuilder {
    request.header(header::REFERER, CLOUDFLARE_REFERER)
}

fn attach_traceparent(request: RequestBuilder, traceparent: Option<&str>) -> RequestBuilder {
    match traceparent {
        Some(tp) => request.header(header::HeaderName::from_static("traceparent"), tp),
        None => request,
    }
}

#[cfg(test)]
fn client() -> reqwest::ClientBuilder {
    client_for(IpFamily::Auto)
}

#[cfg(test)]
fn client_for(family: IpFamily) -> reqwest::ClientBuilder {
    let mut headers = header::HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static(concat!("wirepulse/", env!("CARGO_PKG_VERSION"))),
    );
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .default_headers(headers)
        .connect_timeout(time_limit(Duration::from_secs(5)));
    match family {
        IpFamily::Auto => builder,
        IpFamily::V4 => builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        IpFamily::V6 => builder.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    }
}

pub(crate) fn client_for_transport_proxy(
    family: IpFamily,
    transport: &ValidatedTransport,
    effective_proxy: Option<&str>,
) -> Result<reqwest::ClientBuilder, Error> {
    let mut headers = header::HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static(concat!("wirepulse/", env!("CARGO_PKG_VERSION"))),
    );
    let builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .default_headers(headers)
        .connect_timeout(time_limit(Duration::from_secs(5)));
    let builder = match family {
        IpFamily::Auto => builder,
        IpFamily::V4 => builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        IpFamily::V6 => builder.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    };
    transport.apply_to_reqwest_with_proxy(builder, effective_proxy)
}

async fn ping(request: RequestBuilder) -> Result<reqwest::Response, Error> {
    let mut response = request
        .timeout(time_limit(Duration::from_secs(5)))
        .send()
        .await?;
    if response.status() != StatusCode::OK {
        return Err(Error::Http(response.status().as_u16()));
    }
    transfer::read_body(&mut response, 0, |_, _| {}).await?;
    Ok(response)
}

// The regional file servers can close HEAD without sending a status. Never
// read a full-file response when the server ignores our one-byte range.
async fn regional_ping(request: RequestBuilder) -> Result<reqwest::Response, Error> {
    let mut response = request
        .timeout(time_limit(Duration::from_secs(5)))
        .send()
        .await?;
    match response.status() {
        StatusCode::PARTIAL_CONTENT => {}
        status if status.is_success() => return Err(Error::InvalidDownload),
        status => return Err(Error::Http(status.as_u16())),
    }
    let headers = response.headers();
    if !transfer::valid_byte_range(headers, 1)
        || !transfer::has_only_identity_encoding(headers)
        || transfer::read_body(&mut response, 1, |_, _| {}).await? != 1
    {
        return Err(Error::InvalidDownload);
    }
    Ok(response)
}

#[cfg(test)]
async fn probe_at(origin: &str) -> Result<(), Error> {
    probe_at_with_transport(origin, &ValidatedTransport::default()).await
}

pub(crate) fn map_proxied_error(err: Error, proxied: bool) -> Error {
    if proxied && matches!(err, Error::Connect) {
        Error::Proxy
    } else {
        err
    }
}

async fn probe_at_with_transport(
    origin: &str,
    transport: &ValidatedTransport,
) -> Result<(), Error> {
    let url = format!("{origin}/__down?bytes=0");
    let effective_proxy = transport.proxy_for_url(&url)?;
    let proxied = effective_proxy.is_some();
    let http = client_for_transport_proxy(IpFamily::Auto, transport, effective_proxy.as_deref())?
        .build()?;
    ping(cloudflare_request(http.get(url)))
        .await
        .map_err(|err| map_proxied_error(err, proxied))?;
    Ok(())
}

fn latency(mut times: [f64; 4]) -> (f64, f64) {
    let jitter = times
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).abs())
        .sum::<f64>()
        / 3.0;
    times.sort_by(f64::total_cmp);
    ((times[1] + times[2]) / 2.0, jitter)
}

struct Session<'a> {
    client: Client,
    origins: Endpoints<'a>,
    private: bool,
    proxied: bool,
    is_peer: bool,
    streams: u8,
    traceparent: Option<String>,
    trace_id: Option<String>,
    progress: watch::Sender<Progress>,
    events: events::EventEmitter,
}

#[cfg(test)]
async fn measure_at(
    size_mb: u32,
    privacy: bool,
    fallback: bool,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    let mode = if fallback {
        Mode::Fallback
    } else {
        Mode::Direct
    };
    run_at(size_mb, privacy, mode, progress, origins).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Direct,
    Fallback,
    Loaded,
}

#[cfg(test)]
async fn run_at(
    size_mb: u32,
    privacy: bool,
    mode: Mode,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    run_at_with_options(
        size_mb,
        privacy,
        mode,
        RunOptions::default(),
        progress,
        origins,
    )
    .await
}

async fn run_at_with_options(
    size_mb: u32,
    privacy: bool,
    mode: Mode,
    options: RunOptions,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    let mut route = origins.primary;
    let direction = options.direction;
    let streams = if options.streams == 0 {
        1
    } else {
        options.streams
    };
    if streams > MAX_STREAMS {
        return Err(Error::InvalidStreams);
    }
    let validated_trace = match options.traceparent.as_deref() {
        Some(raw) => Some(W3cTraceparent::parse(raw).map_err(Error::InvalidTraceparent)?),
        None => None,
    };
    let traceparent = validated_trace.as_ref().map(|tp| tp.as_str().to_owned());
    let trace_id = validated_trace.as_ref().map(|tp| tp.trace_id().to_owned());
    let (raw_down, raw_up) = route.payload(size_mb)?;
    let down = if direction.includes_download() {
        raw_down
    } else {
        0
    };
    let up = if direction.includes_upload() {
        raw_up
    } else {
        0
    };
    let validated = options.transport.validate()?;
    let primary_origin = if route == Route::Cloudflare {
        origins.cloudflare
    } else {
        origins.hetzner
    };
    let effective_proxy = validated.proxy_for_url(primary_origin)?;
    let proxied = effective_proxy.is_some();
    let started_at_utc = now_utc_rfc3339_ms();
    let emitter = events::EventEmitter::new(options.events, options.run_id, privacy, proxied)
        .with_trace_id(trace_id.clone());
    let client =
        client_for_transport_proxy(options.ip_family, &validated, effective_proxy.as_deref())?
            .build()?;
    let mut transfers = if mode == Mode::Loaded && route == Route::Cloudflare {
        transfer::Transfers::with_probes_for_transport(
            origins.cloudflare,
            options.ip_family,
            &validated,
            effective_proxy.as_deref(),
            traceparent.clone(),
            emitter.clone(),
        )
    } else {
        transfer::Transfers::default()
    };
    let run = Session {
        client,
        origins,
        private: privacy,
        proxied,
        is_peer: false,
        streams,
        traceparent,
        trace_id,
        progress,
        events: emitter.clone(),
    };
    let mut profile = Profile::default();
    if !privacy && route == Route::Cloudflare {
        profile.server = route.download_host().into();
        run.progress.send_replace(Progress {
            phase: "ping".into(),
            status: "Checking network profile".into(),
            profile: profile.clone(),
            ..Progress::default()
        });
        profile::metadata(
            &run.client,
            origins.cloudflare,
            route.download_host(),
            proxied,
            &mut profile,
            &run.events,
        )
        .await;
    }
    let mut result = run
        .attempt(
            down,
            up,
            route,
            &mut profile,
            &mut transfers,
            &started_at_utc,
        )
        .await;
    if route == Route::Cloudflare
        && mode == Mode::Fallback
        && matches!(result, Err(Error::Http(403)))
    {
        route = FALLBACK;
        let (raw_down, raw_up) = route.payload(size_mb)?;
        let down = if direction.includes_download() {
            raw_down
        } else {
            0
        };
        let up = if direction.includes_upload() {
            raw_up
        } else {
            0
        };
        transfers = transfers.retry();
        result = run
            .attempt(
                down,
                up,
                route,
                &mut profile,
                &mut transfers,
                &started_at_utc,
            )
            .await;
    }
    if let Err(error) = &result {
        run.progress.send_modify(|last| {
            *last = Progress {
                phase: "error".into(),
                status: failure_status(error, route, &last.phase, mode == Mode::Loaded),
                ..Progress::default()
            };
        });
    }
    result
}

impl Progress {
    /// Clear partial readings when the caller's overall deadline cancels the run.
    pub fn deadline_expired(&mut self) {
        // After a fallback the original grant no longer identifies the provider.
        // Match the active download host against the allowlist; never echo it.
        let host = self.profile.server.split(" / ").next();
        let route = Route::ALL
            .into_iter()
            .find(|r| Some(r.download_host()) == host);
        let status = if host == Some("peer") {
            let step = match self.phase.as_str() {
                "download" => "download",
                "upload" => "upload",
                _ => "latency",
            };
            format!("Peer {step} failed. Test deadline expired")
        } else if let Some(route) = route {
            let (provider, step) = attempt_label(route, &self.phase);
            format!("{provider} {step} failed. Test deadline expired")
        } else {
            "Measurement deadline expired. Check network access".into()
        };
        *self = Self {
            phase: "error".into(),
            status,
            ..Self::default()
        };
    }
}

fn attempt_label(route: Route, phase: &str) -> (&'static str, &'static str) {
    let step = match phase {
        "download" => "download",
        "upload" => "upload",
        _ => "latency",
    };
    let provider = match (route, step) {
        (Route::Cloudflare, _) => "Cloudflare",
        (_, "upload") => "LibreSpeed",
        _ => "Hetzner",
    };
    (provider, step)
}

// Never interpolate network errors, URLs or profile fields. The dashboard
// splits the two lines at ". ".
fn failure_status(error: &Error, route: Route, phase: &str, loaded_latency: bool) -> String {
    let (provider, step) = attempt_label(route, phase);
    if let Error::Http(code) = error {
        let hint = if *code == 403 && route == Route::Cloudflare {
            if loaded_latency {
                "Wait or try a regional route"
            } else {
                "Wait or restart with --fallback"
            }
        } else {
            "Try later"
        };
        return format!("HTTP {code}: {provider} {step}. {hint}");
    }
    let detail = match error {
        Error::Connect => "Cannot connect. Check network access",
        Error::Tls => "TLS handshake failed. Check CA certificates",
        Error::Proxy => "Proxy connection failed. Check proxy settings",
        Error::Timeout => "Request timed out. Try again later",
        Error::Transport => "Request interrupted. Try again later",
        Error::ReplyInterrupted => "Reply interrupted. Try again later",
        Error::OversizedResponse => "Reply exceeded the size limit",
        Error::InvalidDownload if step == "latency" => "Unexpected probe reply",
        Error::InvalidDownload => "Unexpected download data",
        Error::IncompleteUpload => "Server replied before upload ended",
        _ => return error.to_string(),
    };
    format!("{provider} {step} failed. {detail}")
}

impl Session<'_> {
    fn regional_file_range(&self, start: usize, last: usize) -> RequestBuilder {
        attach_traceparent(
            self.client
                .get(format!("{}/100MB.bin", self.origins.hetzner))
                .header(header::RANGE, format!("bytes={start}-{last}")),
            self.traceparent.as_deref(),
        )
    }

    fn peer_or_cloudflare(&self, req: RequestBuilder) -> RequestBuilder {
        let req = if self.is_peer {
            req
        } else {
            cloudflare_request(req)
        };
        attach_traceparent(req, self.traceparent.as_deref())
    }

    async fn send_ping(&self, route: Route) -> Result<reqwest::Response, Error> {
        let alternate = route != Route::Cloudflare;
        let start = Instant::now();
        let res = if alternate {
            regional_ping(self.regional_file_range(0, 0)).await
        } else {
            let url = format!("{}/__down?bytes=0", self.origins.cloudflare);
            ping(self.peer_or_cloudflare(self.client.get(url))).await
        }
        .map_err(|err| map_proxied_error(err, self.proxied));
        let bytes = u64::from(alternate);
        let host_label = if self.is_peer {
            "peer"
        } else {
            route.download_host()
        };
        match &res {
            Ok(resp) => self.events.emit(events::StepRecord {
                phase: "ping",
                method: "GET",
                host: host_label,
                http_status: Some(resp.status().as_u16()),
                bytes,
                duration: start.elapsed(),
                error_class: None,
            }),
            Err(err) => self.events.emit(events::StepRecord {
                phase: "ping",
                method: "GET",
                host: host_label,
                http_status: match err {
                    Error::Http(code) => Some(*code),
                    _ => None,
                },
                bytes: 0,
                duration: start.elapsed(),
                error_class: Some(err.class()),
            }),
        }
        res
    }

    async fn measure_latency(
        &self,
        route: Route,
        profile: &mut Profile,
    ) -> Result<(f64, f64), Error> {
        let alternate = route != Route::Cloudflare;
        let status = if self.is_peer {
            if !self.private {
                profile.server = "peer".into();
            }
            "Connecting to peer"
        } else if alternate {
            profile.server = format!("{} / {}", route.download_host(), route.upload_host());
            profile.edge.clear();
            profile.protocol.clear();
            if route == self.origins.primary {
                "Connecting to Hetzner"
            } else {
                "Connecting to Hetzner after HTTP 403"
            }
        } else {
            profile.server = route.download_host().into();
            "Connecting to Cloudflare"
        };
        self.progress.send_replace(Progress {
            phase: "ping".into(),
            status: status.into(),
            profile: profile.clone(),
            ..Progress::default()
        });
        let warm = self.send_ping(route).await?;
        if !self.is_peer {
            profile::connection(profile, &warm, self.private);
        }
        self.progress.send_modify(|p| {
            p.profile = profile.clone();
            p.status = "Measuring latency".into();
        });
        let mut times = [0.0; 4];
        for (index, elapsed) in times.iter_mut().enumerate() {
            let start = Instant::now();
            self.send_ping(route).await?;
            *elapsed = start.elapsed().as_secs_f64() * 1000.0;
            self.progress.send_modify(|p| {
                p.progress = (index + 1) as f64 * 0.05;
                p.ping_ms = Some(*elapsed);
                p.status = format!("Measuring latency ({}/4)", index + 1);
            });
        }
        Ok(latency(times))
    }

    async fn measure_download(
        &self,
        down: u32,
        down_bytes: usize,
        route: Route,
        transfers: &mut transfer::Transfers,
    ) -> Result<f64, Error> {
        let alternate = route != Route::Cloudflare;
        let host_label = if self.is_peer {
            "peer"
        } else {
            route.download_host()
        };
        self.progress.send_modify(|p| {
            p.phase = "download".into();
            p.status = if self.streams > 1 {
                format!("Downloading {down} MB ({} streams)", self.streams)
            } else {
                format!("Downloading {down} MB")
            };
        });
        let start = Instant::now();
        let res = if self.streams <= 1 {
            let get = if alternate {
                self.regional_file_range(0, down_bytes - 1)
            } else {
                self.peer_or_cloudflare(self.client.get(format!(
                    "{}/__down?bytes={down_bytes}",
                    self.origins.cloudflare
                )))
            };
            transfers
                .download(get, down_bytes, alternate, &self.progress)
                .await
        } else {
            let chunks = transfer::split_budget(down_bytes, self.streams);
            let mut offset = 0usize;
            let mut reqs = Vec::with_capacity(chunks.len());
            for len in chunks {
                let req = if alternate {
                    self.regional_file_range(offset, offset + len - 1)
                } else {
                    self.peer_or_cloudflare(
                        self.client
                            .get(format!("{}/__down?bytes={len}", self.origins.cloudflare)),
                    )
                };
                reqs.push((req, offset, len));
                offset = offset.saturating_add(len);
            }
            transfers
                .download_multi(reqs, down_bytes, alternate, &self.progress)
                .await
        }
        .map_err(|err| map_proxied_error(err, self.proxied));
        match &res {
            Ok(_) => self.events.emit(events::StepRecord {
                phase: "download",
                method: "GET",
                host: host_label,
                http_status: Some(if alternate { 206 } else { 200 }),
                bytes: u64::try_from(down_bytes).unwrap_or(u64::MAX),
                duration: start.elapsed(),
                error_class: None,
            }),
            Err(err) => self.events.emit(events::StepRecord {
                phase: "download",
                method: "GET",
                host: host_label,
                http_status: match err {
                    Error::Http(code) => Some(*code),
                    _ => None,
                },
                bytes: 0,
                duration: start.elapsed(),
                error_class: Some(err.class()),
            }),
        }
        res
    }

    async fn measure_upload(
        &self,
        up: u32,
        up_bytes: usize,
        route: Route,
        transfers: &mut transfer::Transfers,
    ) -> Result<f64, Error> {
        let host_label = if self.is_peer {
            "peer"
        } else {
            route.upload_host()
        };
        let build_post = || {
            if route != Route::Cloudflare {
                attach_traceparent(
                    self.client
                        .post(format!("{}{}", self.origins.upload, route.upload_path())),
                    self.traceparent.as_deref(),
                )
            } else {
                self.peer_or_cloudflare(self.client.post(format!(
                    "{}{}",
                    self.origins.cloudflare,
                    route.upload_path()
                )))
            }
        };
        self.progress.send_modify(|p| {
            p.phase = "upload".into();
            p.status = if self.streams > 1 {
                format!("Uploading {up} MB ({} streams)", self.streams)
            } else {
                format!("Uploading {up} MB")
            };
        });
        let start = Instant::now();
        let res = if self.streams <= 1 {
            transfers
                .upload(build_post(), up_bytes, &self.progress)
                .await
        } else {
            let chunks = transfer::split_budget(up_bytes, self.streams);
            let reqs: Vec<_> = chunks.into_iter().map(|len| (build_post(), len)).collect();
            transfers.upload_multi(reqs, up_bytes, &self.progress).await
        }
        .map_err(|err| map_proxied_error(err, self.proxied));
        match &res {
            Ok(_) => self.events.emit(events::StepRecord {
                phase: "upload",
                method: "POST",
                host: host_label,
                http_status: Some(200),
                bytes: u64::try_from(up_bytes).unwrap_or(u64::MAX),
                duration: start.elapsed(),
                error_class: None,
            }),
            Err(err) => self.events.emit(events::StepRecord {
                phase: "upload",
                method: "POST",
                host: host_label,
                http_status: match err {
                    Error::Http(code) => Some(*code),
                    _ => None,
                },
                bytes: 0,
                duration: start.elapsed(),
                error_class: Some(err.class()),
            }),
        }
        res
    }

    async fn attempt(
        &self,
        down: u32,
        up: u32,
        route: Route,
        profile: &mut Profile,
        transfers: &mut transfer::Transfers,
        started_at_utc: &str,
    ) -> Result<Measurement, Error> {
        let down_bytes = usize::try_from(down).map_err(|_| Error::InvalidSize)? * MB;
        let up_bytes = usize::try_from(up).map_err(|_| Error::InvalidSize)? * MB;
        let (ping_ms, jitter_ms) = self.measure_latency(route, profile).await?;
        self.progress.send_modify(|p| p.ping_ms = Some(ping_ms));
        let download_mbps = if down_bytes > 0 {
            self.measure_download(down, down_bytes, route, transfers)
                .await?
        } else {
            0.0
        };
        let upload_mbps = if up_bytes > 0 {
            self.measure_upload(up, up_bytes, route, transfers).await?
        } else {
            0.0
        };
        self.progress.send_modify(|p| {
            p.phase = "done".into();
            p.status = "Measurement complete".into();
            p.progress = 1.0;
        });
        let mut diagnostics = std::mem::take(&mut transfers.diagnostics);
        diagnostics.started_at_utc = Some(started_at_utc.to_owned());
        diagnostics.finished_at_utc = Some(now_utc_rfc3339_ms());
        diagnostics.proxied = self.proxied;
        diagnostics.streams = (self.streams > 1).then_some(self.streams);
        diagnostics.trace_id = self.trace_id.clone();
        Ok(Measurement {
            ping_ms,
            jitter_ms,
            download_mbps,
            upload_mbps,
            down_mb: f64::from(down),
            up_mb: f64::from(up),
            profile: profile.clone(),
            diagnostics: Some(diagnostics),
        })
    }
}

struct PeerBudget {
    streams: u8,
    down: u32,
    up: u32,
    privacy: bool,
    loaded_latency: bool,
    traceparent: Option<String>,
    trace_id: Option<String>,
    validated: ValidatedTransport,
    effective_proxy: Option<String>,
}

fn prepare_peer_budget(
    origin: &str,
    size_mb: u32,
    privacy: bool,
    loaded_latency: bool,
    options: &RunOptions,
) -> Result<PeerBudget, Error> {
    let streams = if options.streams == 0 {
        1
    } else {
        options.streams
    };
    if streams > MAX_STREAMS {
        return Err(Error::InvalidStreams);
    }
    let validated_trace = match options.traceparent.as_deref() {
        Some(raw) => Some(W3cTraceparent::parse(raw).map_err(Error::InvalidTraceparent)?),
        None => None,
    };
    let (raw_down, raw_up) = payload(size_mb)?;
    let validated = options.transport.validate()?;
    let effective_proxy = validated.proxy_for_url(origin)?;
    Ok(PeerBudget {
        streams,
        down: if options.direction.includes_download() {
            raw_down
        } else {
            0
        },
        up: if options.direction.includes_upload() {
            raw_up
        } else {
            0
        },
        privacy,
        loaded_latency,
        traceparent: validated_trace.as_ref().map(|tp| tp.as_str().to_owned()),
        trace_id: validated_trace.as_ref().map(|tp| tp.trace_id().to_owned()),
        validated,
        effective_proxy,
    })
}

struct PreparedPeer<'a> {
    down: u32,
    up: u32,
    started_at_utc: String,
    session: Session<'a>,
    transfers: transfer::Transfers,
}

fn build_peer_session<'a>(
    origin: &'a str,
    host: &str,
    pinned_addr: Option<std::net::SocketAddr>,
    cfg: PeerBudget,
    options: RunOptions,
    progress: watch::Sender<Progress>,
) -> Result<PreparedPeer<'a>, Error> {
    let proxied = cfg.effective_proxy.is_some();
    let mut builder = client_for_transport_proxy(
        options.ip_family,
        &cfg.validated,
        cfg.effective_proxy.as_deref(),
    )?;
    if let Some(pinned) = pinned_addr {
        builder = builder.resolve(host, pinned);
    }
    let started_at_utc = now_utc_rfc3339_ms();
    let emitter = events::EventEmitter::new(options.events, options.run_id, cfg.privacy, proxied)
        .with_trace_id(cfg.trace_id.clone());
    let transfers = if cfg.loaded_latency {
        transfer::Transfers::with_probes_for_endpoint(
            origin,
            true,
            pinned_addr.map(|addr| (host, addr)),
            options.ip_family,
            &cfg.validated,
            cfg.effective_proxy.as_deref(),
            cfg.traceparent.clone(),
            emitter.clone(),
        )
    } else {
        transfer::Transfers::default()
    };
    let session = Session {
        client: builder.build()?,
        origins: Endpoints {
            primary: Route::Cloudflare,
            cloudflare: origin,
            hetzner: origin,
            upload: origin,
        },
        private: cfg.privacy,
        proxied,
        is_peer: true,
        streams: cfg.streams,
        traceparent: cfg.traceparent,
        trace_id: cfg.trace_id,
        progress,
        events: emitter,
    };
    Ok(PreparedPeer {
        down: cfg.down,
        up: cfg.up,
        started_at_utc,
        session,
        transfers,
    })
}

/// Measure latency, download, upload, and optional loaded latency against an
/// explicit `peer serve` endpoint using single-resolve SSRF pinning.
pub async fn measure_peer(
    target: &ProbeTarget,
    size_mb: u32,
    privacy: bool,
    loaded_latency: bool,
    policy: ProbePolicy,
    options: RunOptions,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    if !target.is_origin_root() {
        return Err(Error::SsrfBlocked(
            "--peer URL must point to the origin root (no path suffix)".into(),
        ));
    }
    let origin = target.url.trim_end_matches('/');
    let cfg = prepare_peer_budget(origin, size_mb, privacy, loaded_latency, &options)?;
    let pinned_addr = if cfg.effective_proxy.is_some() {
        None
    } else {
        let (pinned, _) = probe::resolve_pinned_target(target, options.ip_family, policy)
            .await
            .map_err(|(_, class, msg)| match class {
                ProbeErrorClass::SsrfBlocked => Error::SsrfBlocked(msg),
                ProbeErrorClass::Timeout => Error::Timeout,
                _ => Error::Connect,
            })?;
        Some(pinned)
    };
    let mut state = build_peer_session(origin, &target.host, pinned_addr, cfg, options, progress)?;
    let mut profile = Profile::default();
    let result = state
        .session
        .attempt(
            state.down,
            state.up,
            Route::Cloudflare,
            &mut profile,
            &mut state.transfers,
            &state.started_at_utc,
        )
        .await;
    if let Err(error) = &result {
        state.session.progress.send_modify(|last| {
            let step = match last.phase.as_str() {
                "download" => "download",
                "upload" => "upload",
                _ => "latency",
            };
            let status = if let Error::Http(code) = error {
                format!("HTTP {code}: Peer {step}. Check peer server")
            } else {
                format!("Peer {step} failed. {error}")
            };
            *last = Progress {
                phase: "error".into(),
                status,
                ..Progress::default()
            };
        });
    }
    result
}

#[cfg(test)]
#[path = "../tests/loopback/mod.rs"]
mod loopback;

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn loaded_latency_403_does_not_advise_incompatible_fallback() {
        let plain = failure_status(&Error::Http(403), Route::Cloudflare, "download", false);
        assert!(plain.contains("--fallback"));
        let loaded = failure_status(&Error::Http(403), Route::Cloudflare, "download", true);
        assert!(loaded.contains("HTTP 403: Cloudflare download"));
        assert!(!loaded.contains("--fallback"));
    }

    #[tokio::test]
    async fn send_ping_and_measure_latency_reject_invalid_origin() -> Result<(), Error> {
        let http = client().build()?;
        let (progress, _) = watch::channel(Progress::default());
        let session = Session {
            client: http,
            origins: Endpoints {
                primary: Route::Cloudflare,
                cloudflare: "/missing-origin",
                hetzner: "/missing-origin",
                upload: "/missing-origin",
            },
            private: true,
            proxied: false,
            is_peer: false,
            streams: 1,
            traceparent: None,
            trace_id: None,
            progress,
            events: events::EventEmitter::new(None, None, true, false),
        };
        let direct_err = session.send_ping(Route::Cloudflare).await;
        assert!(matches!(direct_err, Err(Error::Transport)));
        let regional_err = session.send_ping(Route::Nuremberg).await;
        assert!(matches!(regional_err, Err(Error::Transport)));
        let mut profile = Profile::default();
        let latency_err = session
            .measure_latency(Route::Cloudflare, &mut profile)
            .await;
        assert!(matches!(latency_err, Err(Error::Transport)));
        Ok(())
    }

    #[tokio::test]
    async fn ip_family_pins_ipv4_and_rejects_mismatched_ipv4_socket_under_v6() -> Result<(), Error>
    {
        assert_eq!(IpFamily::Auto.as_str(), "auto");
        assert_eq!(IpFamily::V4.as_str(), "ipv4");
        assert_eq!(IpFamily::V6.as_str(), "ipv6");
        for (fam, expected) in [
            (IpFamily::Auto, "\"auto\""),
            (IpFamily::V4, "\"ipv4\""),
            (IpFamily::V6, "\"ipv6\""),
        ] {
            let encoded = serde_json::to_string(&fam).map_err(|_| Error::Transport)?;
            assert_eq!(encoded, expected);
            let decoded: IpFamily = serde_json::from_str(&encoded).map_err(|_| Error::Transport)?;
            assert_eq!(decoded, fam);
        }
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::Connect)?;
        let addr = listener.local_addr().map_err(|_| Error::Connect)?;
        let url = format!("http://{addr}/__down?bytes=0");
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 512];
                let _: std::io::Result<usize> = stream.read(&mut buf).await;
                let _: std::io::Result<()> = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        // IPv6-pinned client cannot connect to an IPv4-only loopback address.
        let v6_client = client_for(IpFamily::V6).build()?;
        let v6_res = ping(v6_client.get(&url)).await;
        assert!(matches!(v6_res, Err(Error::Connect | Error::Transport)));
        // IPv4-pinned client connects cleanly to the IPv4 loopback address.
        let v4_client = client_for(IpFamily::V4).build()?;
        ping(v4_client.get(&url)).await?;
        let _: Result<(), tokio::task::JoinError> = server.await;
        let (tx, _) = watch::channel(Progress::default());
        let bad_size = run_at_with_options(
            0,
            true,
            Mode::Direct,
            RunOptions {
                ip_family: IpFamily::V4,
                ..RunOptions::default()
            },
            tx,
            Endpoints::for_route(Route::Cloudflare),
        )
        .await;
        assert!(matches!(bad_size, Err(Error::InvalidSize)));

        // Direct negative witnesses for probe_with_transport, probe_at_with_transport,
        // measure_with_options, measure_with_loaded_latency_and_options, measure_download,
        // and measure_upload.
        let bad_proxy_cfg = TransportConfig {
            proxy: ProxyMode::Explicit("socks5://127.0.0.1:1080".into()),
            ca_certs: Vec::new(),
            use_env_ca: false,
        };
        assert!(matches!(
            probe_with_transport(&bad_proxy_cfg).await,
            Err(Error::InvalidProxy(_))
        ));
        assert!(matches!(
            probe_at_with_transport("/missing-origin", &ValidatedTransport::default()).await,
            Err(Error::Transport)
        ));
        let (opt_tx, _) = watch::channel(Progress::default());
        assert!(matches!(
            Route::Cloudflare
                .measure_with_options(0, true, false, RunOptions::default(), opt_tx.clone())
                .await,
            Err(Error::InvalidSize)
        ));
        assert!(matches!(
            measure_with_loaded_latency_and_options(0, true, RunOptions::default(), opt_tx.clone())
                .await,
            Err(Error::InvalidSize)
        ));

        let bad_session = Session {
            client: client().build()?,
            origins: Endpoints {
                primary: Route::Cloudflare,
                cloudflare: "/missing-origin",
                hetzner: "/missing-origin",
                upload: "/missing-origin",
            },
            private: true,
            proxied: false,
            is_peer: false,
            streams: 1,
            traceparent: None,
            trace_id: None,
            progress: opt_tx,
            events: events::EventEmitter::new(None, None, true, false),
        };
        let mut transfers = transfer::Transfers::default();
        assert!(matches!(
            bad_session
                .measure_download(25, 25, Route::Cloudflare, &mut transfers)
                .await,
            Err(Error::Transport)
        ));
        assert!(matches!(
            bad_session
                .measure_upload(10, 10, Route::Cloudflare, &mut transfers)
                .await,
            Err(Error::Transport)
        ));

        // URL substring containing "proxy" or "tls" must not misclassify a connect error.
        let closed = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::Connect)?;
        let closed_port = closed.local_addr().map_err(|_| Error::Connect)?.port();
        drop(closed);
        let url_with_keywords = format!("http://127.0.0.1:{closed_port}/proxy-tls-ssl-407");
        let direct_err = client()
            .build()?
            .get(&url_with_keywords)
            .send()
            .await
            .err()
            .map(|e| classify_reqwest_error(&e, false));
        assert!(matches!(direct_err, Some(Error::Connect)));
        Ok(())
    }

    #[tokio::test]
    async fn probe_route_latency_rejects_invalid_proxy_before_io() {
        let bad_opts = RunOptions {
            transport: TransportConfig {
                proxy: ProxyMode::Explicit("socks5://127.0.0.1:1080".into()),
                ..TransportConfig::default()
            },
            ..RunOptions::default()
        };
        assert!(matches!(
            probe_route_latency(Route::Cloudflare, &bad_opts).await,
            Err(Error::InvalidProxy(_))
        ));
    }
}
