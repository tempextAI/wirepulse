//! Credential-free Server-Sent Events (SSE) cadence and proxy-buffering probe.
//!
//! Measures time-to-first-event (`ttfe_ms`), inter-event arrival gaps,
//! unexpected compression on `text/event-stream`, and clustered burst delivery
//! consistent with reverse-proxy buffering. Event body bytes are parsed via a
//! constant-space byte state machine and discarded immediately (zero content
//! retention, zero credentials, SSRF-pinned).

use crate::{
    IpFamily, classify_reqwest_error, client_for_transport_proxy,
    events::{ErrorClass, now_utc_rfc3339_ms},
    probe::{ProbePolicy, ProbeTarget, resolve_pinned_target, sanitize_display_text},
    trace::W3cTraceparent,
    transport::TransportConfig,
};
use reqwest::header;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const MAX_SSE_EVENTS: u16 = 200;
pub const DEFAULT_SSE_EVENTS: u16 = 20;
pub const MAX_SSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SSE_DURATION: Duration = Duration::from_secs(30);

/// Options governing a single bounded SSE cadence probe.
#[derive(Clone, Debug)]
pub struct SseOptions {
    pub max_events: u16,
    pub ip_family: IpFamily,
    pub policy: ProbePolicy,
    pub transport: TransportConfig,
    pub traceparent: Option<String>,
    pub privacy: bool,
    pub timeout: Duration,
}

impl Default for SseOptions {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_SSE_EVENTS,
            ip_family: IpFamily::Auto,
            policy: ProbePolicy::default(),
            transport: TransportConfig::default(),
            traceparent: None,
            privacy: false,
            timeout: Duration::from_secs(15),
        }
    }
}

/// Measured SSE transport cadence and proxy-buffering diagnosis.
/// Never stores or returns event text or headers beyond content-type/encoding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SseReport {
    pub scope: String,
    pub measures_inference: bool,
    pub target: String,
    pub host: String,
    pub ok: bool,
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub is_event_stream: bool,
    pub unexpected_compression: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub proxied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub started_at_utc: String,
    pub finished_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttfe_ms: Option<f64>,
    pub elapsed_ms: f64,
    pub events_received: u16,
    pub bytes_read: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_gap_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_ratio: Option<f64>,
    pub buffering_suspected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffering_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ErrorClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct SseFailContext {
    started_at_utc: String,
    elapsed_ms: f64,
    proxied: bool,
    trace_id: Option<String>,
    resolved_ip: Option<String>,
}

impl SseReport {
    pub fn redact(&mut self) {
        self.target = "redacted".into();
        self.host = "redacted".into();
        self.resolved_ip = None;
    }

    fn failed(
        target: &ProbeTarget,
        ctx: SseFailContext,
        class: ErrorClass,
        msg: impl Into<String>,
    ) -> Self {
        Self {
            scope: "sse_transport_cadence_only".into(),
            measures_inference: false,
            target: target.url.clone(),
            host: target.host.clone(),
            ok: false,
            http_status: None,
            content_type: None,
            content_encoding: None,
            is_event_stream: false,
            unexpected_compression: false,
            resolved_ip: ctx.resolved_ip,
            proxied: ctx.proxied,
            trace_id: ctx.trace_id,
            started_at_utc: ctx.started_at_utc,
            finished_at_utc: now_utc_rfc3339_ms(),
            ttfe_ms: None,
            elapsed_ms: round1(ctx.elapsed_ms),
            events_received: 0,
            bytes_read: 0,
            min_gap_ms: None,
            p50_gap_ms: None,
            p95_gap_ms: None,
            max_gap_ms: None,
            burst_ratio: None,
            buffering_suspected: false,
            buffering_reason: None,
            error_class: Some(class),
            error: Some(msg.into()),
        }
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn nearest_percentile(sorted: &[f64], pct: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let len = sorted.len();
    let rank = len.saturating_mul(pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(len.saturating_sub(1));
    sorted.get(idx).copied().map(round1)
}

/// Constant-space byte scanner detecting SSE blank-line event boundaries
/// (`\n\n` or `\r\n\r\n` after at least one non-empty line) while discarding
/// every payload byte immediately.
#[derive(Default)]
struct SseBoundaryScanner {
    line_has_bytes: bool,
    event_has_line: bool,
}

impl SseBoundaryScanner {
    fn feed(&mut self, chunk: &[u8], limit: u16, received: &mut u16, mut on_event: impl FnMut()) {
        for &byte in chunk {
            if *received >= limit {
                break;
            }
            if byte == b'\r' {
                continue;
            }
            if byte == b'\n' {
                if self.line_has_bytes {
                    self.event_has_line = true;
                    self.line_has_bytes = false;
                } else if self.event_has_line {
                    self.event_has_line = false;
                    *received = received.saturating_add(1);
                    on_event();
                }
            } else {
                self.line_has_bytes = true;
            }
        }
    }
}

fn header_sanitized(
    headers: &header::HeaderMap,
    name: header::HeaderName,
    cap: usize,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| sanitize_display_text(s, cap))
        .filter(|s| !s.is_empty())
}

fn analyze_buffering(
    unexpected_compression: bool,
    ttfe_ms: Option<f64>,
    gaps: &[f64],
) -> (Option<f64>, bool, Option<String>) {
    if gaps.is_empty() {
        if unexpected_compression {
            return (
                None,
                true,
                Some("Response uses compressed Content-Encoding on text/event-stream".into()),
            );
        }
        return (None, false, None);
    }
    let burst_count = gaps.iter().filter(|&&g| g <= 2.0).count();
    let burst_ratio = round2(burst_count as f64 / gaps.len() as f64);
    let mut sorted = gaps.to_vec();
    sorted.sort_by(f64::total_cmp);
    let p50 = nearest_percentile(&sorted, 50).unwrap_or(0.0);
    let max_gap = sorted.last().copied().unwrap_or(0.0);
    if unexpected_compression {
        return (
            Some(burst_ratio),
            true,
            Some("Response uses compressed Content-Encoding on text/event-stream".into()),
        );
    }
    if gaps.len() >= 3
        && burst_ratio >= 0.75
        && p50 <= 2.0
        && (ttfe_ms.unwrap_or(0.0) >= 50.0 || max_gap >= 50.0)
    {
        return (
            Some(burst_ratio),
            true,
            Some(
                "Events arrived in <= 2 ms bursts after a delay, consistent with proxy buffering"
                    .into(),
            ),
        );
    }
    (Some(burst_ratio), false, None)
}

struct SseClientReady {
    client: reqwest::Client,
    proxied: bool,
    resolved_ip: Option<String>,
    trace: Option<W3cTraceparent>,
}

async fn prepare_sse_client(
    target: &ProbeTarget,
    options: &SseOptions,
    started_at_utc: &str,
    started: Instant,
) -> Result<SseClientReady, Box<SseReport>> {
    let fail = |proxied, trace_id, resolved_ip, class, msg: String| {
        let mut rep = SseReport::failed(
            target,
            SseFailContext {
                started_at_utc: started_at_utc.to_owned(),
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                proxied,
                trace_id,
                resolved_ip,
            },
            class,
            msg,
        );
        if options.privacy {
            rep.redact();
        }
        Box::new(rep)
    };
    let trace = match options.traceparent.as_deref() {
        Some(raw) => match W3cTraceparent::parse(raw) {
            Ok(tp) => Some(tp),
            Err(msg) => return Err(fail(false, None, None, ErrorClass::Protocol, msg)),
        },
        None => None,
    };
    let trace_id = trace.as_ref().map(|tp| tp.trace_id().to_owned());
    let validated = options
        .transport
        .validate()
        .map_err(|err| fail(false, trace_id.clone(), None, err.class(), err.to_string()))?;
    let effective_proxy = validated
        .proxy_for_url(&target.url)
        .map_err(|err| fail(false, trace_id.clone(), None, err.class(), err.to_string()))?;
    let proxied = effective_proxy.is_some();
    let mut builder =
        client_for_transport_proxy(options.ip_family, &validated, effective_proxy.as_deref())
            .map_err(|err| {
                fail(
                    proxied,
                    trace_id.clone(),
                    None,
                    err.class(),
                    err.to_string(),
                )
            })?;
    let mut resolved_ip = None;
    if !proxied {
        let (pinned, _dns_ms) = resolve_pinned_target(target, options.ip_family, options.policy)
            .await
            .map_err(|(_, class, msg)| {
                fail(false, trace_id.clone(), None, class.to_error_class(), msg)
            })?;
        resolved_ip = Some(pinned.ip().to_string());
        builder = builder.resolve(&target.host, pinned);
    }
    let client = builder.build().map_err(|err| {
        let eng = classify_reqwest_error(&err, proxied);
        fail(
            proxied,
            trace_id,
            resolved_ip.clone(),
            eng.class(),
            eng.to_string(),
        )
    })?;
    Ok(SseClientReady {
        client,
        proxied,
        resolved_ip,
        trace,
    })
}

struct SseStreamStats {
    events_received: u16,
    bytes_read: usize,
    ttfe_ms: Option<f64>,
    gaps: Vec<f64>,
    stream_err: Option<(ErrorClass, String)>,
}

async fn read_sse_events(
    resp: &mut reqwest::Response,
    max_events: u16,
    started: Instant,
    deadline: Instant,
    proxied: bool,
) -> SseStreamStats {
    let mut scanner = SseBoundaryScanner::default();
    let mut events_received: u16 = 0;
    let mut bytes_read: usize = 0;
    let mut ttfe_ms: Option<f64> = None;
    let mut last_event_at: Option<Instant> = None;
    let mut gaps: Vec<f64> = Vec::with_capacity(usize::from(max_events));
    let mut stream_err: Option<(ErrorClass, String)> = None;

    while events_received < max_events && bytes_read < MAX_SSE_BYTES {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let allowed = (MAX_SSE_BYTES - bytes_read).min(chunk.len());
                let slice = chunk.get(..allowed).unwrap_or(&[]);
                bytes_read = bytes_read.saturating_add(slice.len());
                let arrived = Instant::now();
                scanner.feed(slice, max_events, &mut events_received, || {
                    if ttfe_ms.is_none() {
                        ttfe_ms = Some(round1(
                            arrived.duration_since(started).as_secs_f64() * 1000.0,
                        ));
                    } else if let Some(prev) = last_event_at {
                        gaps.push(arrived.duration_since(prev).as_secs_f64() * 1000.0);
                    }
                    last_event_at = Some(arrived);
                });
                if allowed < chunk.len() {
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => {
                let eng = classify_reqwest_error(&err, proxied);
                stream_err = Some((eng.class(), eng.to_string()));
                break;
            }
            Err(_) => break,
        }
    }

    SseStreamStats {
        events_received,
        bytes_read,
        ttfe_ms,
        gaps,
        stream_err,
    }
}

struct SseHeaderMeta {
    status: u16,
    content_type: Option<String>,
    content_encoding: Option<String>,
    is_event_stream: bool,
    unexpected_compression: bool,
}

fn extract_sse_headers(resp: &reqwest::Response) -> SseHeaderMeta {
    let status = resp.status().as_u16();
    let content_type = header_sanitized(resp.headers(), header::CONTENT_TYPE, 80);
    let content_encoding = header_sanitized(resp.headers(), header::CONTENT_ENCODING, 40);
    let is_event_stream = content_type
        .as_deref()
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    let unexpected_compression = content_encoding
        .as_deref()
        .is_some_and(|ce| !ce.eq_ignore_ascii_case("identity"));
    SseHeaderMeta {
        status,
        content_type,
        content_encoding,
        is_event_stream,
        unexpected_compression,
    }
}

fn build_sse_report(
    target: &ProbeTarget,
    started_at_utc: String,
    started: Instant,
    ready: SseClientReady,
    meta: SseHeaderMeta,
    stats: SseStreamStats,
    privacy: bool,
) -> SseReport {
    let trace_id = ready.trace.as_ref().map(|tp| tp.trace_id().to_owned());
    let (min_gap_ms, p50_gap_ms, p95_gap_ms, max_gap_ms) = if stats.gaps.is_empty() {
        (None, None, None, None)
    } else {
        let mut sorted = stats.gaps.clone();
        sorted.sort_by(f64::total_cmp);
        (
            sorted.first().copied().map(round1),
            nearest_percentile(&sorted, 50),
            nearest_percentile(&sorted, 95),
            sorted.last().copied().map(round1),
        )
    };
    let (burst_ratio, buffering_suspected, buffering_reason) =
        analyze_buffering(meta.unexpected_compression, stats.ttfe_ms, &stats.gaps);
    let (ok, error_class, error) = if let Some((class, msg)) = stats.stream_err {
        (false, Some(class), Some(msg))
    } else if stats.events_received == 0 {
        (
            false,
            Some(ErrorClass::Timeout),
            Some("No SSE events received before stream ended or timed out".into()),
        )
    } else {
        (true, None, None)
    };

    let mut report = SseReport {
        scope: "sse_transport_cadence_only".into(),
        measures_inference: false,
        target: target.url.clone(),
        host: target.host.clone(),
        ok,
        http_status: Some(meta.status),
        content_type: meta.content_type,
        content_encoding: meta.content_encoding,
        is_event_stream: meta.is_event_stream,
        unexpected_compression: meta.unexpected_compression,
        resolved_ip: ready.resolved_ip,
        proxied: ready.proxied,
        trace_id,
        started_at_utc,
        finished_at_utc: now_utc_rfc3339_ms(),
        ttfe_ms: stats.ttfe_ms,
        elapsed_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
        events_received: stats.events_received,
        bytes_read: u64::try_from(stats.bytes_read).unwrap_or(u64::MAX),
        min_gap_ms,
        p50_gap_ms,
        p95_gap_ms,
        max_gap_ms,
        burst_ratio,
        buffering_suspected,
        buffering_reason,
        error_class,
        error,
    };
    if privacy {
        report.redact();
    }
    report
}

/// Probe an SSE endpoint for streaming cadence, compression, and proxy buffering.
pub async fn probe_sse(target: &ProbeTarget, options: &SseOptions) -> SseReport {
    let started_at_utc = now_utc_rfc3339_ms();
    let started = Instant::now();
    let ready = match prepare_sse_client(target, options, &started_at_utc, started).await {
        Ok(r) => r,
        Err(rep) => return *rep,
    };
    let deadline = started
        + options
            .timeout
            .clamp(Duration::from_millis(1), MAX_SSE_DURATION);
    let mut req = ready
        .client
        .get(&target.url)
        .header(header::ACCEPT, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(tp) = &ready.trace {
        req = req.header(header::HeaderName::from_static("traceparent"), tp.as_str());
    }
    let mut resp = match tokio::time::timeout(
        deadline.saturating_duration_since(Instant::now()),
        req.send(),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            let eng = classify_reqwest_error(&err, ready.proxied);
            let mut rep = SseReport::failed(
                target,
                SseFailContext {
                    started_at_utc,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    proxied: ready.proxied,
                    trace_id: ready.trace.as_ref().map(|tp| tp.trace_id().to_owned()),
                    resolved_ip: ready.resolved_ip,
                },
                eng.class(),
                eng.to_string(),
            );
            if options.privacy {
                rep.redact();
            }
            return rep;
        }
        Err(_) => {
            let mut rep = SseReport::failed(
                target,
                SseFailContext {
                    started_at_utc,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                    proxied: ready.proxied,
                    trace_id: ready.trace.as_ref().map(|tp| tp.trace_id().to_owned()),
                    resolved_ip: ready.resolved_ip,
                },
                ErrorClass::Timeout,
                "SSE connection timed out",
            );
            if options.privacy {
                rep.redact();
            }
            return rep;
        }
    };

    let meta = extract_sse_headers(&resp);
    if !resp.status().is_success() {
        let mut rep = SseReport::failed(
            target,
            SseFailContext {
                started_at_utc,
                elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
                proxied: ready.proxied,
                trace_id: ready.trace.as_ref().map(|tp| tp.trace_id().to_owned()),
                resolved_ip: ready.resolved_ip,
            },
            ErrorClass::HttpStatus,
            format!("Endpoint returned HTTP {}", meta.status),
        );
        rep.http_status = Some(meta.status);
        rep.content_type = meta.content_type;
        rep.content_encoding = meta.content_encoding;
        rep.is_event_stream = meta.is_event_stream;
        rep.unexpected_compression = meta.unexpected_compression;
        if options.privacy {
            rep.redact();
        }
        return rep;
    }

    let max_events = options.max_events.clamp(1, MAX_SSE_EVENTS);
    let stats = read_sse_events(&mut resp, max_events, started, deadline, ready.proxied).await;
    build_sse_report(
        target,
        started_at_utc,
        started,
        ready,
        meta,
        stats,
        options.privacy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_sse_server(
        buffered: bool,
        compressed: bool,
        events: usize,
    ) -> Result<(String, tokio::task::JoinHandle<String>), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let handle = tokio::spawn(async move {
            let mut captured = String::new();
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                if let Ok(n) = stream.read(&mut buf).await {
                    captured = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                }
                let enc = if compressed {
                    "Content-Encoding: gzip\r\n"
                } else {
                    "Content-Encoding: identity\r\n"
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{enc}Connection: close\r\n\r\n"
                );
                let _: std::io::Result<()> = stream.write_all(head.as_bytes()).await;
                if buffered {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let mut batch = String::new();
                    for i in 0..events {
                        batch.push_str(&format!("event: tick\ndata: secret-payload-{i}\n\n"));
                    }
                    let _: std::io::Result<()> = stream.write_all(batch.as_bytes()).await;
                } else {
                    for i in 0..events {
                        let frame = format!("event: tick\ndata: payload-{i}\n\n");
                        let _: std::io::Result<()> = stream.write_all(frame.as_bytes()).await;
                        let _: std::io::Result<()> = stream.flush().await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                let _: std::io::Result<()> = stream.shutdown().await;
            }
            captured
        });
        Ok((format!("http://{addr}/stream"), handle))
    }

    #[tokio::test]
    async fn sse_probe_distinguishes_steady_vs_buffered_streams_and_sends_traceparent()
    -> Result<(), String> {
        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        // 1. Steady unbuffered stream.
        let (steady_url, steady_srv) = spawn_sse_server(false, false, 6).await?;
        let target = ProbeTarget::parse(&steady_url, Some("Steady"), policy)?;
        let rep = probe_sse(
            &target,
            &SseOptions {
                max_events: 6,
                policy,
                traceparent: Some(tp.into()),
                timeout: Duration::from_secs(5),
                ..SseOptions::default()
            },
        )
        .await;
        let req_raw = steady_srv.await.map_err(|e| e.to_string())?;
        assert!(
            req_raw
                .to_ascii_lowercase()
                .contains(&format!("traceparent: {tp}"))
        );
        assert!(rep.ok, "steady sse failed: {:?}", rep.error);
        assert_eq!(rep.events_received, 6);
        assert!(rep.is_event_stream);
        assert!(!rep.unexpected_compression);
        assert!(!rep.buffering_suspected);
        assert_eq!(
            rep.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        // Zero event body text is ever retained in JSON report.
        let serialized = serde_json::to_string(&rep).map_err(|e| e.to_string())?;
        assert!(!serialized.contains("payload-0"));

        // 2. Buffered burst stream triggers buffering_suspected.
        let (buf_url, buf_srv) = spawn_sse_server(true, false, 6).await?;
        let buf_target = ProbeTarget::parse(&buf_url, Some("Buffered"), policy)?;
        let buf_rep = probe_sse(
            &buf_target,
            &SseOptions {
                max_events: 6,
                policy,
                timeout: Duration::from_secs(5),
                ..SseOptions::default()
            },
        )
        .await;
        let _ = buf_srv.await;
        assert!(buf_rep.ok);
        assert_eq!(buf_rep.events_received, 6);
        assert!(buf_rep.buffering_suspected);
        let buf_json = serde_json::to_string(&buf_rep).map_err(|e| e.to_string())?;
        assert!(!buf_json.contains("secret-payload"));

        // 3. Compressed Content-Encoding on text/event-stream flags unexpected_compression.
        let (gz_url, gz_srv) = spawn_sse_server(false, true, 4).await?;
        let gz_target = ProbeTarget::parse(&gz_url, Some("Compressed"), policy)?;
        let gz_rep = probe_sse(
            &gz_target,
            &SseOptions {
                max_events: 4,
                policy,
                timeout: Duration::from_secs(5),
                ..SseOptions::default()
            },
        )
        .await;
        let _ = gz_srv.await;
        assert!(gz_rep.unexpected_compression);
        assert!(gz_rep.buffering_suspected);
        Ok(())
    }
}
