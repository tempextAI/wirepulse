//! Single-use measurement grants, supported routes, multi-account quota discovery, and shared types for WirePulse.
#![forbid(unsafe_code)]

pub mod ai_accounts;
mod diag_grants;
pub mod proc_contain;

pub use diag_grants::{
    LocalProbeGrant, MAX_DIAG_GRANT_DURATION, McpHttpProbeGrant, PathProbeGrant, ProtoProbeGrant,
    TlsAuditGrant, WsProbeGrant,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub use wirepulse_engine::{
    AgentEnvReport, CaBundleCheck, CaBundleStatus, DEFAULT_DOH_URL, DEFAULT_PEER_REQUESTS,
    DEFAULT_PEER_TTL_SECS, DEFAULT_PROBE_SAMPLES, DEFAULT_SSE_EVENTS, DEFAULT_WS_PINGS,
    Diagnostics, DualStackReport, EnvIssue, ErrorClass, EventSink, H2Settings, HOP_TRACE_TIMEOUT,
    HopEntry, HopTrace, HttpStepEvent, IpFamily, IssueSeverity, LOCAL_PROBE_TIMEOUT, LoadedLatency,
    LocalInferenceEndpoint, LocalModelInfo, LocalProbeOptions, LocalProbeReport, LoopbackPortCheck,
    MAX_CA_CERT_BYTES, MAX_CA_CERT_FILES, MAX_HOPS, MAX_LOADED_PROBES_PER_DIRECTION,
    MAX_LOCAL_BODY_BYTES, MAX_LOCAL_HOSTS, MAX_LOOPBACK_PORTS, MAX_MCP_PROBE_BYTES,
    MAX_MODEL_CATALOG_BYTES, MAX_PEER_BODY_BYTES, MAX_PEER_REQUESTS, MAX_PEER_TTL_SECS,
    MAX_PROBE_SAMPLES, MAX_PROBE_TARGETS, MAX_SSE_BYTES, MAX_SSE_DURATION, MAX_SSE_EVENTS,
    MAX_STREAMS, MAX_TARGET_MODELS, MAX_WS_PAYLOAD_BYTES, MAX_WS_PINGS, MCP_HTTP_STEP_TIMEOUT,
    MIN_PEER_TTL_SECS, MODEL_CATALOG_URL, McpHttpProbeOptions, McpProbeReport, Measurement,
    ModelCost, ModelSpec, PathProbeOptions, PathProbeReport, PeerListener, PeerServerConfig,
    PeerServerSummary, ProbeErrorClass, ProbeOptions, ProbeOutcome, ProbePolicy, ProbePreset,
    ProbeReport, ProbeTarget, Profile, Progress, ProtoProbeOptions, ProtoProbeReport,
    ProxyCaseConflict, ProxyMode, QosBand, QosInput, Route, RunOptions, SseOptions, SseReport,
    StatusClass, TlsAuditOptions, TlsAuditReport, TransferDirection, TransportConfig, TransportQos,
    TransportQosFactors, W3cTraceparent, WsProbeOptions, WsProbeReport, audit_tls, build_dns_query,
    build_quic_grease_initial, compute_transport_qos, default_local_hosts, encode_masked_ws_frame,
    extract_jsonrpc_value, fetch_model_catalog, format_quic_version, inspect_agent_env,
    inspect_dual_stack, measure_peer, measure_tools_schema_tax, new_run_id, now_utc_rfc3339_ms,
    parse_dns_response, parse_h2_settings_frame, parse_quic_version_negotiation,
    parse_traceroute_output, parse_ws_target, payload, probe, probe_local_fleet, probe_mcp_http,
    probe_path, probe_proto, probe_sse, probe_with_transport, probe_ws, proxy_env_present,
    redact_hop_trace, redact_local_host_url, redacted_proxy_url, sanitize_display_text, trace_hops,
    trace_id_from_raw, trim_idle_caches, validate_ip, validate_local_host_url, validate_proxy_url,
    ws_accept_key,
};

pub const NAME: &str = "WirePulse";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Built-in dashboard theme names shared by both TUI and headless CLI builds.
pub const THEMES: [&str; 8] = [
    "default",
    "catppuccin",
    "dracula",
    "tokyo-night",
    "nord",
    "gruvbox",
    "solarized-dark",
    "solarized-light",
];

/// Authorizes a fixed payload, destination route, socket family, and deadline.
/// Consuming the grant prevents reuse by an in-process measurement.
///
/// # Examples
///
/// Preview a transfer budget and construct a single-use grant without sending traffic:
///
/// ```
/// use std::time::Duration;
/// use wirepulse_core::{Grant, IpFamily, Route, payload};
///
/// fn main() -> Result<(), String> {
///     let (down_mb, up_mb) = payload(50).map_err(|err| err.to_string())?;
///     assert_eq!((down_mb, up_mb), (50, 20));
///     assert_eq!(payload(25).ok(), Some((25, 10)));
///
///     let grant = Grant::for_route(50, true, false, Duration::from_secs(60), Route::Hillsboro)?
///         .with_ip_family(IpFamily::V4);
///     drop(grant);
///     Ok(())
/// }
/// ```
pub struct Grant {
    size: u32,
    private: bool,
    fallback: bool,
    loaded_latency: bool,
    route: Route,
    ip_family: IpFamily,
    direction: TransferDirection,
    streams: u8,
    transport: TransportConfig,
    events: Option<EventSink>,
    run_id: Option<String>,
    traceparent: Option<String>,
    deadline: Instant,
}

impl Grant {
    pub fn new(
        size: u32,
        private: bool,
        fallback: bool,
        duration: Duration,
    ) -> Result<Self, String> {
        Self::for_route(size, private, fallback, duration, Route::Cloudflare)
    }

    /// Only a Cloudflare grant can authorize a second attempt after an HTTP 403.
    pub fn for_route(
        size: u32,
        private: bool,
        fallback: bool,
        duration: Duration,
        route: Route,
    ) -> Result<Self, String> {
        if fallback && route != Route::Cloudflare {
            return Err("--fallback is only available with Cloudflare".into());
        }
        route.payload(size).map_err(|e| e.to_string())?;
        if duration.is_zero() || duration > Duration::from_secs(120) {
            return Err("Grant outside the 1–120000 ms window".into());
        }
        Ok(Self {
            size,
            private,
            fallback,
            loaded_latency: false,
            route,
            ip_family: IpFamily::Auto,
            direction: TransferDirection::Both,
            streams: 1,
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            traceparent: None,
            deadline: Instant::now() + duration,
        })
    }

    /// Constrain measurement sockets to IPv4 or IPv6 when requested.
    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    /// Limit transfer phases to download-only, upload-only, or both (default).
    pub fn with_direction(mut self, direction: TransferDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Split the fixed byte budget across `1..=MAX_STREAMS` concurrent HTTP transfers.
    pub fn with_streams(mut self, streams: u8) -> Result<Self, String> {
        if !(1..=MAX_STREAMS).contains(&streams) {
            return Err(format!("Stream count must be between 1 and {MAX_STREAMS}"));
        }
        self.streams = streams;
        Ok(self)
    }

    /// Attach an opt-in W3C `traceparent` header for distributed tracing / OpenTelemetry correlation.
    pub fn with_traceparent(mut self, traceparent: String) -> Result<Self, String> {
        let parsed = W3cTraceparent::parse(&traceparent)?;
        self.traceparent = Some(parsed.as_str().to_owned());
        Ok(self)
    }

    /// Configure explicit proxy and/or additive PEM root CA bundles.
    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    /// Attach a bounded `http_step` event sink and correlation run ID.
    pub fn with_events(mut self, events: EventSink, run_id: String) -> Self {
        self.events = Some(events);
        self.run_id = Some(run_id);
        self
    }

    /// Authorize up to `MAX_LOADED_PROBES_PER_DIRECTION` additional zero-byte
    /// GETs per transfer. This does not extend the original grant deadline.
    pub fn with_loaded_latency(mut self) -> Result<Self, String> {
        if self.route != Route::Cloudflare || self.fallback {
            return Err("Loaded latency requires Cloudflare without --fallback".into());
        }
        self.loaded_latency = true;
        Ok(self)
    }

    pub async fn run(self, progress: watch::Sender<Progress>) -> Result<Measurement, String> {
        if self.deadline <= Instant::now() {
            return Err("Grant expired".into());
        }
        progress.send_replace(Progress::default());
        let options = RunOptions {
            ip_family: self.ip_family,
            direction: self.direction,
            streams: self.streams,
            transport: self.transport.clone(),
            events: self.events.clone(),
            run_id: self.run_id.clone(),
            traceparent: self.traceparent.clone(),
        };
        let measurement = async {
            if self.loaded_latency {
                wirepulse_engine::measure_with_loaded_latency_and_options(
                    self.size,
                    self.private,
                    options,
                    progress.clone(),
                )
                .await
            } else {
                self.route
                    .measure_with_options(
                        self.size,
                        self.private,
                        self.fallback,
                        options,
                        progress.clone(),
                    )
                    .await
            }
        };
        self.await_measurement(&progress, measurement).await
    }

    async fn await_measurement(
        &self,
        progress: &watch::Sender<Progress>,
        measurement: impl Future<Output = Result<Measurement, wirepulse_engine::Error>>,
    ) -> Result<Measurement, String> {
        tokio::time::timeout_at(self.deadline.into(), measurement)
            .await
            .map_err(|_| {
                progress.send_modify(Progress::deadline_expired);
                progress.borrow().status.clone()
            })?
            .map_err(|err| {
                let last = progress.borrow();
                if last.phase == "error" {
                    last.status.clone()
                } else {
                    err.to_string()
                }
            })
    }
}

/// Single-use authorization for bounded, credential-free edge transport probes.
pub struct ProbeGrant {
    targets: Vec<ProbeTarget>,
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    events: Option<EventSink>,
    run_id: Option<String>,
    traceparent: Option<String>,
    privacy: bool,
    hops: bool,
    deadline: Instant,
}

impl ProbeGrant {
    pub fn new(
        targets: Vec<ProbeTarget>,
        samples: u8,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if targets.is_empty() {
            return Err("Provide at least one probe target".into());
        }
        if targets.len() > MAX_PROBE_TARGETS {
            return Err(format!(
                "At most {MAX_PROBE_TARGETS} probe targets are permitted per invocation"
            ));
        }
        if samples == 0 || samples > MAX_PROBE_SAMPLES {
            return Err(format!(
                "Probe sample count must be between 1 and {MAX_PROBE_SAMPLES}"
            ));
        }
        if duration.is_zero() || duration > Duration::from_secs(60) {
            return Err("Probe grant outside the 1–60000 ms window".into());
        }
        Ok(Self {
            targets,
            samples,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            traceparent: None,
            privacy: false,
            hops: false,
            deadline: Instant::now() + duration,
        })
    }

    /// Configure explicit proxy and/or additive PEM root CA bundles.
    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    /// Attach a bounded `http_step` event sink and correlation run ID.
    pub fn with_events(mut self, events: EventSink, run_id: String) -> Self {
        self.events = Some(events);
        self.run_id = Some(run_id);
        self
    }

    /// Attach an opt-in W3C `traceparent` header for probe requests.
    pub fn with_traceparent(mut self, traceparent: String) -> Result<Self, String> {
        let parsed = W3cTraceparent::parse(&traceparent)?;
        self.traceparent = Some(parsed.as_str().to_owned());
        Ok(self)
    }

    /// Redact target hostnames in streamed `http_step` telemetry.
    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    /// Enable opt-in bounded OS hop tracing (traceroute/tracert) per target.
    pub fn with_hops(mut self, hops: bool) -> Self {
        self.hops = hops;
        self
    }

    pub fn targets(&self) -> &[ProbeTarget] {
        &self.targets
    }

    pub async fn run(self) -> Result<ProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("Probe grant expired".into());
        }
        let options = ProbeOptions {
            ip_family: self.ip_family,
            policy: self.policy,
            transport: self.transport,
            events: self.events,
            run_id: self.run_id,
            traceparent: self.traceparent,
            privacy: self.privacy,
            with_hops: self.hops,
        };
        tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::run_probes_with_options(&self.targets, self.samples, options),
        )
        .await
        .map_err(|_| "Probe deadline expired".to_owned())
    }
}

/// Single-use authorization for one bounded, credential-free download of the
/// public `models.dev` model catalogue (`MODEL_CATALOG_URL`, capped at
/// `MAX_MODEL_CATALOG_BYTES`).
///
/// # Examples
///
/// Construct and configure an on-demand catalogue refresh grant without sending traffic:
///
/// ```
/// use std::time::Duration;
/// use wirepulse_core::{CatalogRefreshGrant, IpFamily, MODEL_CATALOG_URL};
///
/// fn main() -> Result<(), String> {
///     assert_eq!(MODEL_CATALOG_URL, "https://models.dev/api.json");
///     let grant = CatalogRefreshGrant::new(Duration::from_secs(15))?
///         .with_ip_family(IpFamily::V4);
///     drop(grant);
///     Ok(())
/// }
/// ```
pub struct CatalogRefreshGrant {
    ip_family: IpFamily,
    transport: TransportConfig,
    deadline: Instant,
}

impl CatalogRefreshGrant {
    pub fn new(duration: Duration) -> Result<Self, String> {
        if duration.is_zero() || duration > Duration::from_secs(30) {
            return Err("Catalog refresh grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            ip_family: IpFamily::Auto,
            transport: TransportConfig::default(),
            deadline: Instant::now() + duration,
        })
    }

    /// Constrain the catalogue socket to IPv4 or IPv6 when requested.
    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    /// Configure explicit proxy and/or additive PEM root CA bundles.
    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    /// Execute the single-use anonymous download within the grant deadline.
    pub async fn run(self) -> Result<Vec<u8>, String> {
        if self.deadline <= Instant::now() {
            return Err("Catalog refresh grant expired".into());
        }
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::fetch_model_catalog(&self.transport, self.ip_family),
        )
        .await
        {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_elapsed) => Err("Catalog refresh deadline expired".into()),
        }
    }
}

/// Filter criteria used by CLI commands, MCP tools, and agent SDK callers when
/// selecting current models from local catalogues or verified provider targets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_context: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_cost: Option<f64>,
    #[serde(default)]
    pub reasoning: bool,
    #[serde(default)]
    pub tool_call: bool,
    #[serde(default)]
    pub structured_output: bool,
    #[serde(default)]
    pub open_weights: bool,
    #[serde(default = "default_model_limit")]
    pub limit: usize,
}

const fn default_model_limit() -> usize {
    50
}

impl Default for ModelFilter {
    fn default() -> Self {
        Self {
            provider: None,
            query: None,
            min_context: None,
            max_input_cost: None,
            reasoning: false,
            tool_call: false,
            structured_output: false,
            open_weights: false,
            limit: default_model_limit(),
        }
    }
}

impl ModelFilter {
    /// Return true when a provider identifier matches the optional provider filter.
    pub fn matches_provider(&self, provider_id: &str) -> bool {
        let Some(needle) = self.provider.as_deref() else {
            return true;
        };
        let needle = needle.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        let low = provider_id.trim().to_ascii_lowercase();
        low == needle || low.contains(&needle)
    }

    /// Return true when a sanitized model specification satisfies every active criterion.
    pub fn matches(&self, spec: &ModelSpec) -> bool {
        if let Some(q) = self.query.as_deref() {
            let needle = q.trim().to_ascii_lowercase();
            if !needle.is_empty() {
                let in_id = spec.id.to_ascii_lowercase().contains(&needle);
                let in_name = spec
                    .name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&needle));
                let in_family = spec
                    .family
                    .as_deref()
                    .is_some_and(|f| f.to_ascii_lowercase().contains(&needle));
                if !in_id && !in_name && !in_family {
                    return false;
                }
            }
        }
        if let Some(min_ctx) = self.min_context
            && spec.context_window.is_none_or(|ctx| ctx < min_ctx)
        {
            return false;
        }
        if let Some(max_in) = self.max_input_cost {
            if !max_in.is_finite() || max_in < 0.0 {
                return false;
            }
            let input = spec.cost.as_ref().and_then(|c| c.input);
            if input.is_none_or(|rate| !rate.is_finite() || rate > max_in) {
                return false;
            }
        }
        if self.reasoning && spec.reasoning != Some(true) {
            return false;
        }
        if self.tool_call && spec.tool_call != Some(true) {
            return false;
        }
        if self.structured_output && spec.structured_output != Some(true) {
            return false;
        }
        if self.open_weights && spec.open_weights != Some(true) {
            return false;
        }
        true
    }

    /// Clamp result counts to a safe bounded ceiling for CLI and MCP responses.
    pub fn capped_limit(&self) -> usize {
        self.limit.clamp(1, 500)
    }
}

/// One model specification paired with its canonical provider identifier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelCatalogEntry {
    pub provider: String,
    #[serde(flatten)]
    pub spec: ModelSpec,
}

/// Combined endpoint transport quality and verified model metadata for one provider.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointModelReport {
    pub provider: String,
    pub host: String,
    pub url: String,
    pub transport_ok: bool,
    pub qos_score: u8,
    pub qos_band: QosBand,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warm_median_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f64>,
    pub loss_pct: f64,
    pub verified_models: Vec<ModelSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
}

/// Build an agent-ready verification summary pairing each endpoint's transport
/// QoS score with its filtered model specifications.
pub fn summarize_verification(
    report: &ProbeReport,
    filter: &ModelFilter,
) -> Vec<EndpointModelReport> {
    let cap = filter.capped_limit();
    let mut out = Vec::with_capacity(report.results.len());
    for item in &report.results {
        if !filter.matches_provider(&item.label) && !filter.matches_provider(&item.host) {
            continue;
        }
        let verified_models: Vec<ModelSpec> = if item.model_specs.is_empty() {
            item.models
                .iter()
                .map(|id| ModelSpec {
                    id: id.clone(),
                    ..ModelSpec::default()
                })
                .filter(|spec| filter.matches(spec))
                .take(cap)
                .collect()
        } else {
            item.model_specs
                .iter()
                .filter(|spec| filter.matches(spec))
                .take(cap)
                .cloned()
                .collect()
        };
        out.push(EndpointModelReport {
            provider: item.label.clone(),
            host: item.host.clone(),
            url: item.target.clone(),
            transport_ok: item.transport_ok,
            qos_score: item.qos.score,
            qos_band: item.qos.band,
            warm_median_ms: item.warm_median_ms,
            p95_ms: item.p95_ms,
            loss_pct: item.loss_pct,
            verified_models,
            error_class: item.error_class,
        });
    }
    out
}

/// Waveform-style bufferbloat grade computed from worst added latency under load.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BufferbloatGrade {
    #[serde(rename = "A+")]
    APlus,
    A,
    B,
    C,
    D,
    F,
}

impl BufferbloatGrade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
        }
    }

    pub fn from_added_ms(added_ms: f64) -> Self {
        if !added_ms.is_finite() {
            return Self::F;
        }
        let clamped = added_ms.max(0.0);
        if clamped <= 5.0 {
            Self::APlus
        } else if clamped <= 30.0 {
            Self::A
        } else if clamped <= 60.0 {
            Self::B
        } else if clamped <= 200.0 {
            Self::C
        } else if clamped <= 400.0 {
            Self::D
        } else {
            Self::F
        }
    }
}

/// Apple `networkQuality`-style responsiveness tier derived from RPM.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponsivenessRating {
    High,
    Medium,
    Low,
}

impl ResponsivenessRating {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }

    pub const fn from_rpm(rpm: u32) -> Self {
        if rpm >= 1_000 {
            Self::High
        } else if rpm >= 400 {
            Self::Medium
        } else {
            Self::Low
        }
    }
}

/// Deterministic RPM responsiveness and loaded-latency bufferbloat summary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Responsiveness {
    pub idle_rtt_ms: f64,
    pub rpm_idle: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm_download: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm_upload: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm_working: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_download_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_upload_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_added_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bufferbloat_grade: Option<BufferbloatGrade>,
    pub rating: ResponsivenessRating,
}

fn rtt_to_rpm(rtt_ms: f64) -> Option<u32> {
    if !rtt_ms.is_finite() || rtt_ms <= 0.0 {
        return None;
    }
    let effective = rtt_ms.max(0.1);
    let raw = (60_000.0 / effective).round();
    if !raw.is_finite() || raw < 0.0 {
        return None;
    }
    let capped = raw.min(600_000.0);
    // Exact integer search avoids lossy float-to-int casts.
    let (mut lo, mut hi) = (0u32, 600_000u32);
    for _ in 0..20 {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= capped {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

fn round_tenth(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Compute RPM responsiveness and optional Waveform bufferbloat grade from idle
/// and loaded round-trip times. Returns `None` when idle RTT is invalid.
pub fn compute_responsiveness(
    idle_rtt_ms: f64,
    loaded_down_ms: Option<f64>,
    loaded_up_ms: Option<f64>,
) -> Option<Responsiveness> {
    let rpm_idle = rtt_to_rpm(idle_rtt_ms)?;
    let down = loaded_down_ms.filter(|v| v.is_finite() && *v > 0.0);
    let up = loaded_up_ms.filter(|v| v.is_finite() && *v > 0.0);
    let rpm_download = down.and_then(rtt_to_rpm);
    let rpm_upload = up.and_then(rtt_to_rpm);
    let rpm_working = match (rpm_download, rpm_upload) {
        (Some(d), Some(u)) => Some(d.min(u)),
        (Some(d), None) => Some(d),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let added_download_ms = down.map(|v| round_tenth((v - idle_rtt_ms).max(0.0)));
    let added_upload_ms = up.map(|v| round_tenth((v - idle_rtt_ms).max(0.0)));
    let max_added_ms = match (added_download_ms, added_upload_ms) {
        (Some(d), Some(u)) => Some(d.max(u)),
        (Some(d), None) => Some(d),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let bufferbloat_grade = max_added_ms.map(BufferbloatGrade::from_added_ms);
    let rating = ResponsivenessRating::from_rpm(rpm_working.unwrap_or(rpm_idle));
    Some(Responsiveness {
        idle_rtt_ms: round_tenth(idle_rtt_ms),
        rpm_idle,
        rpm_download,
        rpm_upload,
        rpm_working,
        added_download_ms,
        added_upload_ms,
        max_added_ms,
        bufferbloat_grade,
        rating,
    })
}

/// Single-use grant authorizing one tiny latency probe per approved route.
pub struct RouteLatencyGrant {
    routes: Vec<Route>,
    ip_family: IpFamily,
    transport: TransportConfig,
    traceparent: Option<String>,
    deadline: Instant,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteLatencySample {
    pub id: String,
    pub label: String,
    pub download_host: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RouteLatencyGrant {
    pub fn new(routes: Vec<Route>, duration: Duration) -> Result<Self, String> {
        if routes.is_empty() || routes.len() > Route::ALL.len() {
            return Err("Route latency grant requires 1 to 7 approved routes".into());
        }
        if duration.is_zero() || duration > Duration::from_secs(30) {
            return Err("Route latency grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            routes,
            ip_family: IpFamily::Auto,
            transport: TransportConfig::default(),
            traceparent: None,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_traceparent(mut self, traceparent: String) -> Result<Self, String> {
        let parsed = W3cTraceparent::parse(&traceparent)?;
        self.traceparent = Some(parsed.as_str().to_owned());
        Ok(self)
    }

    pub async fn run(self) -> Result<Vec<RouteLatencySample>, String> {
        if self.deadline <= Instant::now() {
            return Err("Route latency grant expired".into());
        }
        let options = RunOptions {
            ip_family: self.ip_family,
            direction: TransferDirection::Both,
            streams: 1,
            transport: self.transport,
            events: None,
            run_id: None,
            traceparent: self.traceparent,
        };
        let mut results = Vec::with_capacity(self.routes.len());
        for route in self.routes {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                results.push(RouteLatencySample {
                    id: route.id().into(),
                    label: route.label().into(),
                    download_host: route.download_host().into(),
                    ok: false,
                    median_ms: None,
                    error: Some("Route probe deadline expired".into()),
                });
                continue;
            }
            let per_route = remaining.min(Duration::from_secs(6));
            let outcome = tokio::time::timeout(
                per_route,
                wirepulse_engine::probe_route_latency(route, &options),
            )
            .await;
            match outcome {
                Ok(Ok(ms)) => results.push(RouteLatencySample {
                    id: route.id().into(),
                    label: route.label().into(),
                    download_host: route.download_host().into(),
                    ok: true,
                    median_ms: Some(round_tenth(ms)),
                    error: None,
                }),
                Ok(Err(err)) => results.push(RouteLatencySample {
                    id: route.id().into(),
                    label: route.label().into(),
                    download_host: route.download_host().into(),
                    ok: false,
                    median_ms: None,
                    error: Some(err.to_string()),
                }),
                Err(_elapsed) => results.push(RouteLatencySample {
                    id: route.id().into(),
                    label: route.label().into(),
                    download_host: route.download_host().into(),
                    ok: false,
                    median_ms: None,
                    error: Some("Timed out".into()),
                }),
            }
        }
        results.sort_by(|a, b| match (a.median_ms, b.median_ms) {
            (Some(x), Some(y)) => x.total_cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.id.cmp(&b.id),
        });
        Ok(results)
    }
}

/// Single-use authorization for measuring against an explicit `peer serve` endpoint.
pub struct PeerMeasureGrant {
    target: ProbeTarget,
    size: u32,
    private: bool,
    loaded_latency: bool,
    ip_family: IpFamily,
    direction: TransferDirection,
    streams: u8,
    policy: ProbePolicy,
    transport: TransportConfig,
    events: Option<EventSink>,
    run_id: Option<String>,
    traceparent: Option<String>,
    deadline: Instant,
}

impl PeerMeasureGrant {
    pub fn new(
        target: ProbeTarget,
        size: u32,
        private: bool,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if !target.is_origin_root() {
            return Err("--peer URL must point to the origin root (no path suffix)".into());
        }
        payload(size).map_err(|e| e.to_string())?;
        if duration.is_zero() || duration > Duration::from_secs(120) {
            return Err("Peer grant outside the 1–120000 ms window".into());
        }
        Ok(Self {
            target,
            size,
            private,
            loaded_latency: false,
            ip_family: IpFamily::Auto,
            direction: TransferDirection::Both,
            streams: 1,
            policy,
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            traceparent: None,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    pub fn with_direction(mut self, direction: TransferDirection) -> Self {
        self.direction = direction;
        self
    }

    pub fn with_streams(mut self, streams: u8) -> Result<Self, String> {
        if !(1..=MAX_STREAMS).contains(&streams) {
            return Err(format!("Stream count must be between 1 and {MAX_STREAMS}"));
        }
        self.streams = streams;
        Ok(self)
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_events(mut self, events: EventSink, run_id: String) -> Self {
        self.events = Some(events);
        self.run_id = Some(run_id);
        self
    }

    pub fn with_traceparent(mut self, traceparent: String) -> Result<Self, String> {
        let parsed = W3cTraceparent::parse(&traceparent)?;
        self.traceparent = Some(parsed.as_str().to_owned());
        Ok(self)
    }

    pub fn with_loaded_latency(mut self, enabled: bool) -> Self {
        self.loaded_latency = enabled;
        self
    }

    pub async fn run(self, progress: watch::Sender<Progress>) -> Result<Measurement, String> {
        if self.deadline <= Instant::now() {
            return Err("Peer grant expired".into());
        }
        progress.send_replace(Progress::default());
        let options = RunOptions {
            ip_family: self.ip_family,
            direction: self.direction,
            streams: self.streams,
            transport: self.transport,
            events: self.events,
            run_id: self.run_id,
            traceparent: self.traceparent,
        };
        let fut = wirepulse_engine::measure_peer(
            &self.target,
            self.size,
            self.private,
            self.loaded_latency,
            self.policy,
            options,
            progress.clone(),
        );
        let outcome = match tokio::time::timeout_at(self.deadline.into(), fut).await {
            Ok(res) => res,
            Err(_elapsed) => {
                progress.send_modify(Progress::deadline_expired);
                return Err(progress.borrow().status.clone());
            }
        };
        outcome.map_err(|err| {
            let last = progress.borrow();
            if last.phase == "error" {
                last.status.clone()
            } else {
                err.to_string()
            }
        })
    }
}

/// Single-use authorization for one bounded, credential-free SSE cadence probe.
pub struct SseGrant {
    target: ProbeTarget,
    max_events: u16,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    traceparent: Option<String>,
    privacy: bool,
    deadline: Instant,
}

impl SseGrant {
    pub fn new(
        target: ProbeTarget,
        max_events: u16,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if !(1..=MAX_SSE_EVENTS).contains(&max_events) {
            return Err(format!(
                "SSE max_events must be between 1 and {MAX_SSE_EVENTS}"
            ));
        }
        if duration.is_zero() || duration > MAX_SSE_DURATION {
            return Err("SSE grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            max_events,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            traceparent: None,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_traceparent(mut self, traceparent: String) -> Result<Self, String> {
        let parsed = W3cTraceparent::parse(&traceparent)?;
        self.traceparent = Some(parsed.as_str().to_owned());
        Ok(self)
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<SseReport, String> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("SSE grant expired".into());
        }
        let opts = SseOptions {
            max_events: self.max_events,
            ip_family: self.ip_family,
            policy: self.policy,
            transport: self.transport,
            traceparent: self.traceparent,
            privacy: self.privacy,
            timeout: remaining,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_sse(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("SSE deadline expired".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn grants_bind_the_route_and_restrict_fallback_to_cloudflare() -> Result<(), String> {
        let ttl = Duration::from_secs(2);
        let default = Grant::new(25, true, false, ttl)?;
        assert_eq!(default.route, Route::Cloudflare);
        assert_eq!(default.ip_family, IpFamily::Auto);
        assert!(!default.fallback);
        assert_eq!(default.with_ip_family(IpFamily::V4).ip_family, IpFamily::V4);
        assert!(Grant::new(25, true, true, ttl)?.fallback);
        for route in Route::ALL {
            let grant = Grant::for_route(50, true, false, ttl, route)?;
            assert_eq!(grant.route, route);
            assert!(grant.private && !grant.fallback);
            assert_eq!(
                Grant::for_route(50, false, true, ttl, route).is_ok(),
                route == Route::Cloudflare
            );
            assert!(Grant::for_route(26, true, false, ttl, route).is_err());
            assert!(Grant::for_route(25, true, false, Duration::ZERO, route).is_err());
        }
        Ok(())
    }

    #[test]
    fn sdk_preserves_unavailable_medians_and_sample_counts() -> Result<(), serde_json::Error> {
        let result = Measurement {
            diagnostics: Some(Diagnostics {
                loaded: Some(LoadedLatency {
                    download_ms: None,
                    upload_ms: Some(17.5),
                    download_samples: 2,
                    upload_samples: 4,
                }),
                ..Diagnostics::default()
            }),
            ..Measurement::default()
        };
        let encoded = serde_json::to_value(result)?;
        assert_eq!(
            encoded["diagnostics"]["loaded"],
            json!({
                "download_ms": null, "upload_ms": 17.5,
                "download_samples": 2, "upload_samples": 4
            })
        );
        assert_ne!(encoded["diagnostics"]["loaded"]["download_ms"], 0.0);
        Ok(())
    }

    #[tokio::test]
    async fn loaded_latency_requires_a_direct_grant_and_cannot_extend_it() -> Result<(), String> {
        let ttl = Duration::from_secs(1);
        assert_eq!(MAX_LOADED_PROBES_PER_DIRECTION, 10);
        assert!(
            Grant::new(25, true, true, ttl)?
                .with_loaded_latency()
                .is_err()
        );
        for route in Route::ALL {
            let grant = Grant::for_route(25, false, false, ttl, route)?;
            assert!(!grant.loaded_latency);
            assert_eq!(
                grant.with_loaded_latency().is_ok(),
                route == Route::Cloudflare
            );
        }
        let mut expired = Grant::new(25, true, false, ttl)?;
        expired.deadline = Instant::now();
        let grant = expired.with_loaded_latency()?;
        assert!(grant.loaded_latency && grant.private);
        let (tx, rx) = watch::channel(Progress::default());
        assert!(matches!(grant.run(tx).await, Err(message) if message == "Grant expired"));
        assert_eq!(rx.borrow().phase, "idle");
        Ok(())
    }

    #[tokio::test]
    async fn interruption_propagates_context_and_resets_stalled_progress() -> Result<(), String> {
        let grant = Grant::new(25, true, true, Duration::from_millis(50))?;
        let status = "Hetzner latency failed. Cannot connect. Check network access";
        let (tx, rx) = watch::channel(Progress {
            phase: "error".into(),
            status: status.into(),
            ..Progress::default()
        });
        let failed = async { Err(wirepulse_engine::Error::Connect) };
        assert!(matches!(grant.await_measurement(&tx, failed).await, Err(s) if s == status));
        tx.send_replace(Progress {
            phase: "upload".into(),
            download_mbps: Some(123.0),
            up_samples: vec![2.0],
            profile: Profile {
                server: "nbg1-speed.hetzner.com / speedtest.cesnet.cz".into(),
                location: "Redacted".into(),
                ..Profile::default()
            },
            ..Progress::default()
        });
        let stalled = grant.await_measurement(&tx, std::future::pending()).await;
        let last = rx.borrow();
        assert_eq!(last.phase, "error");
        assert_eq!(
            last.status,
            "LibreSpeed upload failed. Test deadline expired"
        );
        assert!(matches!(stalled, Err(s) if s == last.status));
        assert!(last.download_mbps.is_none() && last.up_samples.is_empty());
        assert!(last.profile.location.is_empty() && last.profile.server.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn deny_out_of_scope_payloads_and_expired_grants_before_io() -> Result<(), String> {
        assert!(Grant::new(26, true, false, Duration::from_secs(2)).is_err());
        assert!(Grant::new(25, true, false, Duration::from_secs(121)).is_err());
        let mut grant = Grant::new(50, true, false, Duration::from_secs(1))?;
        grant.deadline = Instant::now();
        let (tx, rx) = watch::channel(Progress::default());
        assert!(matches!(grant.run(tx).await, Err(message) if message == "Grant expired"));
        assert_eq!(rx.borrow().progress, 0.0);
        Ok(())
    }

    #[tokio::test]
    async fn probe_grant_enforces_bounds_and_expiry_before_io() -> Result<(), String> {
        let policy = ProbePolicy::default();
        let target = ProbeTarget::parse("https://api.anthropic.com/", Some("Anthropic"), policy)?;
        let ttl = Duration::from_secs(5);

        assert!(ProbeGrant::new(vec![], 3, IpFamily::Auto, policy, ttl).is_err());
        let too_many = vec![target.clone(); MAX_PROBE_TARGETS + 1];
        assert!(ProbeGrant::new(too_many, 3, IpFamily::Auto, policy, ttl).is_err());
        assert!(ProbeGrant::new(vec![target.clone()], 0, IpFamily::Auto, policy, ttl).is_err());
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                MAX_PROBE_SAMPLES + 1,
                IpFamily::Auto,
                policy,
                ttl,
            )
            .is_err()
        );
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                3,
                IpFamily::Auto,
                policy,
                Duration::ZERO,
            )
            .is_err()
        );
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                3,
                IpFamily::Auto,
                policy,
                Duration::from_secs(61),
            )
            .is_err()
        );

        let mut grant = ProbeGrant::new(vec![target], 3, IpFamily::Auto, policy, ttl)?;
        assert_eq!(grant.targets().len(), 1);
        grant.deadline = Instant::now();
        assert!(matches!(
            grant.run().await,
            Err(message) if message == "Probe grant expired"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn catalog_refresh_grant_enforces_bounds_and_expiry_before_io() -> Result<(), String> {
        assert!(CatalogRefreshGrant::new(Duration::ZERO).is_err());
        assert!(CatalogRefreshGrant::new(Duration::from_secs(31)).is_err());
        let mut grant = CatalogRefreshGrant::new(Duration::from_secs(15))?
            .with_ip_family(IpFamily::V4)
            .with_transport(TransportConfig::default());
        grant.deadline = Instant::now();
        assert!(matches!(
            grant.run().await,
            Err(message) if message == "Catalog refresh grant expired"
        ));
        Ok(())
    }

    #[test]
    fn model_filter_matches_capabilities_context_and_cost() {
        let spec = ModelSpec {
            id: "claude-sonnet-4-5".into(),
            name: Some("Claude Sonnet 4.5".into()),
            family: Some("claude".into()),
            context_window: Some(200_000),
            max_output: Some(64_000),
            cost: Some(ModelCost {
                input: Some(3.0),
                output: Some(15.0),
                ..ModelCost::default()
            }),
            reasoning: Some(true),
            tool_call: Some(true),
            structured_output: Some(true),
            open_weights: Some(false),
            ..ModelSpec::default()
        };
        let strict = ModelFilter {
            provider: Some("anthropic".into()),
            query: Some("sonnet".into()),
            min_context: Some(128_000),
            max_input_cost: Some(5.0),
            reasoning: true,
            tool_call: true,
            structured_output: true,
            open_weights: false,
            limit: 10,
        };
        assert!(strict.matches_provider("Anthropic"));
        assert!(!strict.matches_provider("OpenAI"));
        assert!(strict.matches(&spec));
        let too_cheap = ModelFilter {
            max_input_cost: Some(1.0),
            ..strict
        };
        assert!(!too_cheap.matches(&spec));
    }

    #[test]
    fn responsiveness_computes_rpm_and_waveform_bufferbloat_grades() -> Result<(), String> {
        assert!(compute_responsiveness(0.0, None, None).is_none());
        assert!(compute_responsiveness(f64::NAN, None, None).is_none());
        assert!(compute_responsiveness(-5.0, None, None).is_none());

        let idle_only = compute_responsiveness(20.0, None, None).ok_or("idle")?;
        assert_eq!(idle_only.rpm_idle, 3_000);
        assert_eq!(idle_only.rpm_working, None);
        assert_eq!(idle_only.bufferbloat_grade, None);
        assert_eq!(idle_only.rating, ResponsivenessRating::High);

        let a_plus = compute_responsiveness(15.0, Some(18.0), Some(19.5)).ok_or("a+")?;
        assert_eq!(a_plus.bufferbloat_grade, Some(BufferbloatGrade::APlus));
        assert_eq!(a_plus.max_added_ms, Some(4.5));
        assert_eq!(a_plus.rpm_working, Some(3_077));
        assert_eq!(a_plus.rating, ResponsivenessRating::High);

        let grade_b = compute_responsiveness(20.0, Some(50.0), Some(75.0)).ok_or("b")?;
        assert_eq!(grade_b.bufferbloat_grade, Some(BufferbloatGrade::B));
        assert_eq!(grade_b.max_added_ms, Some(55.0));
        assert_eq!(grade_b.rpm_working, Some(800));
        assert_eq!(grade_b.rating, ResponsivenessRating::Medium);

        let grade_f = compute_responsiveness(20.0, Some(120.0), Some(500.0)).ok_or("f")?;
        assert_eq!(grade_f.bufferbloat_grade, Some(BufferbloatGrade::F));
        assert_eq!(grade_f.rpm_working, Some(120));
        assert_eq!(grade_f.rating, ResponsivenessRating::Low);

        // NaN added_ms fails closed to F; extreme loaded RTT (> 120s) yields 0 RPM / Low.
        assert_eq!(
            BufferbloatGrade::from_added_ms(f64::NAN),
            BufferbloatGrade::F
        );
        assert_eq!(
            BufferbloatGrade::from_added_ms(f64::INFINITY),
            BufferbloatGrade::F
        );
        let extreme = compute_responsiveness(20.0, Some(200_000.0), None).ok_or("extreme")?;
        assert_eq!(extreme.rpm_working, Some(0));
        assert_eq!(extreme.bufferbloat_grade, Some(BufferbloatGrade::F));
        assert_eq!(extreme.rating, ResponsivenessRating::Low);
        Ok(())
    }

    #[tokio::test]
    async fn route_latency_grant_and_grant_direction_enforce_bounds() -> Result<(), String> {
        let g = Grant::new(25, true, false, Duration::from_secs(5))?
            .with_direction(TransferDirection::DownloadOnly);
        assert_eq!(g.direction, TransferDirection::DownloadOnly);
        assert!(TransferDirection::DownloadOnly.includes_download());
        assert!(!TransferDirection::DownloadOnly.includes_upload());
        assert!(!TransferDirection::UploadOnly.includes_download());
        assert!(TransferDirection::UploadOnly.includes_upload());

        assert!(RouteLatencyGrant::new(vec![], Duration::from_secs(5)).is_err());
        assert!(RouteLatencyGrant::new(vec![Route::Cloudflare], Duration::ZERO).is_err());
        assert!(RouteLatencyGrant::new(vec![Route::Cloudflare], Duration::from_secs(31)).is_err());
        let mut expired = RouteLatencyGrant::new(vec![Route::Cloudflare], Duration::from_secs(5))?
            .with_ip_family(IpFamily::V4)
            .with_transport(TransportConfig::default());
        expired.deadline = Instant::now();
        assert!(matches!(
            expired.run().await,
            Err(msg) if msg == "Route latency grant expired"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn streams_traceparent_peer_and_sse_grants_enforce_bounds_before_io() -> Result<(), String>
    {
        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let g = Grant::new(25, true, false, Duration::from_secs(5))?
            .with_streams(4)?
            .with_traceparent(valid_tp.into())?;
        assert_eq!(g.streams, 4);
        assert_eq!(g.traceparent.as_deref(), Some(valid_tp));
        assert!(
            Grant::new(25, true, false, Duration::from_secs(5))?
                .with_streams(0)
                .is_err()
        );
        assert!(
            Grant::new(25, true, false, Duration::from_secs(5))?
                .with_streams(MAX_STREAMS + 1)
                .is_err()
        );
        assert!(
            Grant::new(25, true, false, Duration::from_secs(5))?
                .with_traceparent("bad".into())
                .is_err()
        );

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let bad_peer_path = ProbeTarget::parse("http://127.0.0.1:9000/sub", None, policy)?;
        assert!(
            PeerMeasureGrant::new(bad_peer_path, 25, true, policy, Duration::from_secs(5)).is_err()
        );
        let ok_peer = ProbeTarget::parse("http://127.0.0.1:9000/", None, policy)?;
        assert!(
            PeerMeasureGrant::new(ok_peer.clone(), 26, true, policy, Duration::from_secs(5))
                .is_err()
        );
        assert!(PeerMeasureGrant::new(ok_peer.clone(), 25, true, policy, Duration::ZERO).is_err());
        let mut peer_grant =
            PeerMeasureGrant::new(ok_peer, 25, true, policy, Duration::from_secs(5))?
                .with_streams(2)?
                .with_traceparent(valid_tp.into())?
                .with_loaded_latency(true);
        peer_grant.deadline = Instant::now();
        let (tx, _) = watch::channel(Progress::default());
        assert!(matches!(
            peer_grant.run(tx).await,
            Err(msg) if msg == "Peer grant expired"
        ));

        let sse_target = ProbeTarget::parse("http://127.0.0.1:9000/__sse", None, policy)?;
        assert!(
            SseGrant::new(
                sse_target.clone(),
                0,
                IpFamily::V4,
                policy,
                Duration::from_secs(5)
            )
            .is_err()
        );
        assert!(
            SseGrant::new(
                sse_target.clone(),
                MAX_SSE_EVENTS + 1,
                IpFamily::V4,
                policy,
                Duration::from_secs(5)
            )
            .is_err()
        );
        assert!(
            SseGrant::new(
                sse_target.clone(),
                5,
                IpFamily::V4,
                policy,
                Duration::from_secs(31)
            )
            .is_err()
        );
        let mut sse_grant =
            SseGrant::new(sse_target, 5, IpFamily::V4, policy, Duration::from_secs(5))?
                .with_traceparent(valid_tp.into())?
                .with_privacy(true);
        sse_grant.deadline = Instant::now();
        assert!(matches!(
            sse_grant.run().await,
            Err(msg) if msg == "SSE grant expired"
        ));
        Ok(())
    }
}
