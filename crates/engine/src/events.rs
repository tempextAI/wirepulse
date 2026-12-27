//! Correlation timestamps, closed error taxonomy, and redacted `http_step` events.

use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Current UTC timestamp formatted as RFC 3339 with millisecond precision
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn now_utc_rfc3339_ms() -> String {
    let ts = Timestamp::now();
    let base = ts.to_zoned(TimeZone::UTC).strftime("%Y-%m-%dT%H:%M:%S");
    let ms = ts.subsec_nanosecond().max(0) / 1_000_000;
    format!("{base}.{ms:03}Z")
}

/// Ephemeral per-invocation correlation ID (16 lowercase hex chars).
/// Derived solely from current time and an in-process counter; carries no
/// persistent host or account fingerprint.
pub fn new_run_id() -> String {
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = Timestamp::now();
    let secs = u64::try_from(ts.as_second().max(0)).unwrap_or(0);
    let nanos = u64::try_from(ts.subsec_nanosecond().max(0)).unwrap_or(0);
    let mixed = secs
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(nanos.rotate_left(21))
        .wrapping_add(seq.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    let final_mix = (mixed ^ (mixed >> 30)).wrapping_mul(0x94d0_49bb_1331_11eb);
    format!("{:016x}", final_mix ^ (final_mix >> 31))
}

/// Closed machine-readable failure classification shared by runs and probes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Dns,
    Connect,
    Tls,
    Proxy,
    Timeout,
    HttpStatus,
    SsrfBlocked,
    Protocol,
    InvalidSize,
    OversizedResponse,
    IncompleteTransfer,
    Transport,
    Cancelled,
}

impl ErrorClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Proxy => "proxy",
            Self::Timeout => "timeout",
            Self::HttpStatus => "http_status",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::Protocol => "protocol",
            Self::InvalidSize => "invalid_size",
            Self::OversizedResponse => "oversized_response",
            Self::IncompleteTransfer => "incomplete_transfer",
            Self::Transport => "transport",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Redacted per-HTTP-step correlation record emitted on `--ndjson --stream`.
/// Never carries query strings, headers, credentials, or response bodies.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpStepEvent {
    pub event: String,
    pub run_id: String,
    pub ts_utc: String,
    pub elapsed_ms: f64,
    pub phase: String,
    pub method: String,
    pub host: String,
    pub http_status: Option<u16>,
    pub bytes: u64,
    pub duration_ms: f64,
    pub proxied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub error_class: Option<ErrorClass>,
}

/// Bounded channel sender for streaming redacted `http_step` events.
/// Emission uses `try_send` so telemetry never blocks or skews network transfers.
pub type EventSink = mpsc::Sender<HttpStepEvent>;

#[derive(Clone)]
pub(crate) struct EventEmitter {
    sink: Option<EventSink>,
    run_id: String,
    started: Instant,
    private: bool,
    proxied: bool,
    trace_id: Option<String>,
}

/// Input parameters for emitting a single redacted `http_step` record.
pub(crate) struct StepRecord<'a> {
    pub phase: &'a str,
    pub method: &'a str,
    pub host: &'a str,
    pub http_status: Option<u16>,
    pub bytes: u64,
    pub duration: Duration,
    pub error_class: Option<ErrorClass>,
}

impl EventEmitter {
    pub(crate) fn new(
        sink: Option<EventSink>,
        run_id: Option<String>,
        private: bool,
        proxied: bool,
    ) -> Self {
        Self {
            sink,
            run_id: run_id.unwrap_or_else(new_run_id),
            started: Instant::now(),
            private,
            proxied,
            trace_id: None,
        }
    }

    pub(crate) fn with_trace_id(mut self, trace_id: Option<String>) -> Self {
        self.trace_id = trace_id;
        self
    }

    pub(crate) fn emit(&self, record: StepRecord<'_>) {
        let Some(sink) = &self.sink else {
            return;
        };
        let elapsed_ms = round1(self.started.elapsed().as_secs_f64() * 1000.0);
        let duration_ms = round1(record.duration.as_secs_f64() * 1000.0);
        let safe_host = if self.private {
            "redacted".to_owned()
        } else {
            record.host.to_owned()
        };
        let ev = HttpStepEvent {
            event: "http_step".into(),
            run_id: self.run_id.clone(),
            ts_utc: now_utc_rfc3339_ms(),
            elapsed_ms,
            phase: record.phase.to_owned(),
            method: record.method.to_owned(),
            host: safe_host,
            http_status: record.http_status,
            bytes: record.bytes,
            duration_ms,
            proxied: self.proxied,
            trace_id: self.trace_id.clone(),
            error_class: record.error_class,
        };
        // Non-blocking: drop excess events rather than delaying measurement I/O.
        drop(sink.try_send(ev));
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_and_run_id_format_cleanly() {
        let ts = now_utc_rfc3339_ms();
        assert_eq!(ts.len(), 24, "unexpected timestamp {ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(ts.as_bytes().get(10), Some(&b'T'));
        assert_eq!(ts.as_bytes().get(19), Some(&b'.'));

        let a = new_run_id();
        let b = new_run_id();
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn emitter_redacts_host_in_privacy_mode_and_never_blocks_full_channel() {
        let (tx, mut rx) = mpsc::channel(1);
        let emitter = EventEmitter::new(Some(tx), Some("abcd0123456789ef".into()), true, true);
        emitter.emit(StepRecord {
            phase: "ping",
            method: "GET",
            host: "speed.cloudflare.com",
            http_status: Some(200),
            bytes: 0,
            duration: Duration::from_millis(12),
            error_class: None,
        });
        // Second emit exceeds channel capacity 1; must drop silently without blocking.
        emitter.emit(StepRecord {
            phase: "download",
            method: "GET",
            host: "speed.cloudflare.com",
            http_status: Some(200),
            bytes: 1024,
            duration: Duration::from_millis(50),
            error_class: None,
        });
        let first = rx.try_recv();
        assert!(first.is_ok());
        if let Ok(ev) = first {
            assert_eq!(ev.event, "http_step");
            assert_eq!(ev.run_id, "abcd0123456789ef");
            assert_eq!(ev.host, "redacted");
            assert!(ev.proxied);
            assert_eq!(ev.http_status, Some(200));
        }
    }
}
