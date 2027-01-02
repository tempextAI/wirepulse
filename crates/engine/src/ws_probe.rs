//! Zero-dependency pure-Rust RFC 6455 bidirectional WebSocket & realtime probe
//! (`wirepulse ws`).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero credentials, SSRF-pinned via
//! `probe::resolve_pinned`, fails closed when proxied, isolated OS TLS
//! root loading, bounded `1..=30` masked RFC 6455 `PING`/`PONG` cycles with
//! configurable `0..=125` byte non-PII payload (RFC 6455 §5.5), and clean `CLOSE` teardown.

use crate::{
    IpFamily,
    probe::{ProbeErrorClass, ProbePolicy, ProbeTarget, SAMPLE_TIMEOUT, resolve_pinned, round1},
    transport::TransportConfig,
};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Default RFC 6455 PING/PONG probe cycles per invocation.
pub const DEFAULT_WS_PINGS: u8 = 5;
/// Hard ceiling on RFC 6455 PING/PONG cycles per invocation.
pub const MAX_WS_PINGS: u8 = 30;
/// Hard ceiling on RFC 6455 control-frame (`PING`/`PONG`) payload size (`125` bytes per RFC 6455 §5.5).
pub const MAX_WS_PAYLOAD_BYTES: usize = 125;
/// RFC 6455 GUID appended to `Sec-WebSocket-Key` before SHA-1.
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Maximum HTTP upgrade response header bytes read from server (`8 KiB`).
const MAX_UPGRADE_HEADER_BYTES: usize = 8192;

static WS_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options for one single-use RFC 6455 WebSocket realtime probe.
#[derive(Clone, Debug)]
pub struct WsProbeOptions {
    pub ip_family: IpFamily,
    pub policy: ProbePolicy,
    pub transport: TransportConfig,
    pub pings: u8,
    pub payload_bytes: usize,
    pub privacy: bool,
}

impl Default for WsProbeOptions {
    fn default() -> Self {
        Self {
            ip_family: IpFamily::Auto,
            policy: ProbePolicy::default(),
            transport: TransportConfig::default(),
            pings: DEFAULT_WS_PINGS,
            payload_bytes: 32,
            privacy: false,
        }
    }
}

/// Measured WebSocket upgrade, proxy transparency, and `PING`/`PONG` jitter report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WsProbeReport {
    pub scope: String,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub secure: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_status: Option<u16>,
    pub upgrade_accepted: bool,
    pub proxy_stripped_upgrade: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_ms: Option<f64>,
    pub pings_sent: u8,
    pub pongs_received: u8,
    pub payload_bytes: usize,
    pub loss_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p99_rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Normalize a `ws://` or `wss://` (or `http://`/`https://`) URL into a
/// validated `ProbeTarget`.
pub fn parse_ws_target(raw: &str, policy: ProbePolicy) -> Result<ProbeTarget, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let normalized = if lower.starts_with("wss://") {
        format!("https://{}", &trimmed[6..])
    } else if lower.starts_with("ws://") {
        format!("http://{}", &trimmed[5..])
    } else if lower.starts_with("https://") || lower.starts_with("http://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    ProbeTarget::parse(&normalized, None, policy)
}

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`
/// handshake validation (non-security framing checksum mandated by RFC 6455 §1.3).
#[must_use]
pub fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Standard RFC 4648 base64 encoder with `=` padding.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (u32::from(*a)) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Compute the expected RFC 6455 `Sec-WebSocket-Accept` header value for a key.
#[must_use]
pub fn ws_accept_key(client_key: &str) -> String {
    let mut buf = Vec::with_capacity(client_key.len() + WS_GUID.len());
    buf.extend_from_slice(client_key.trim().as_bytes());
    buf.extend_from_slice(WS_GUID);
    base64_encode(&sha1_digest(&buf))
}

fn next_ephemeral_bytes() -> [u8; 16] {
    let seq = WS_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos()) as u64;
    let a = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seq.rotate_left(17);
    let b = seq.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ nanos.rotate_right(23);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&a.to_be_bytes());
    out[8..].copy_from_slice(&b.to_be_bytes());
    out
}

/// Encode one client-to-server masked RFC 6455 frame (`opcode`: `0x9` PING, `0x8` CLOSE).
#[must_use]
pub fn encode_masked_ws_frame(opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

trait WsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> WsIo for T {}

/// Read one RFC 6455 frame from a server (unmasked, capped at `MAX_WS_PAYLOAD_BYTES + 128`).
async fn read_ws_frame(stream: &mut dyn WsIo) -> Result<(u8, Vec<u8>), (ProbeErrorClass, String)> {
    let mut hdr = [0u8; 2];
    tokio::time::timeout(SAMPLE_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|e| {
            (
                ProbeErrorClass::Timeout,
                format!("WS frame timed out ({e})"),
            )
        })?
        .map_err(|e| {
            (
                ProbeErrorClass::Transport,
                format!("WS frame read failed: {}", e.kind()),
            )
        })?;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7f;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            tokio::time::timeout(SAMPLE_TIMEOUT, stream.read_exact(&mut ext))
                .await
                .map_err(|e| {
                    (
                        ProbeErrorClass::Timeout,
                        format!("WS length timed out ({e})"),
                    )
                })?
                .map_err(|e| {
                    (
                        ProbeErrorClass::Transport,
                        format!("WS length read failed: {}", e.kind()),
                    )
                })?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            return Err((
                ProbeErrorClass::Transport,
                "WS server frame exceeds bounded probe size".into(),
            ));
        }
    };
    if payload_len > MAX_WS_PAYLOAD_BYTES + 128 {
        return Err((
            ProbeErrorClass::Transport,
            "WS server frame exceeds probe payload cap".into(),
        ));
    }
    let mut mask = [0u8; 4];
    if masked {
        tokio::time::timeout(SAMPLE_TIMEOUT, stream.read_exact(&mut mask))
            .await
            .map_err(|e| (ProbeErrorClass::Timeout, format!("WS mask timed out ({e})")))?
            .map_err(|e| {
                (
                    ProbeErrorClass::Transport,
                    format!("WS mask read failed: {}", e.kind()),
                )
            })?;
    }
    let mut data = vec![0u8; payload_len];
    if payload_len > 0 {
        tokio::time::timeout(SAMPLE_TIMEOUT, stream.read_exact(&mut data))
            .await
            .map_err(|e| (ProbeErrorClass::Timeout, format!("WS body timed out ({e})")))?
            .map_err(|e| {
                (
                    ProbeErrorClass::Transport,
                    format!("WS body read failed: {}", e.kind()),
                )
            })?;
    }
    if masked {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok((opcode, data))
}

struct UpgradeOutcome {
    status: u16,
    accepted: bool,
    proxy_stripped: bool,
    upgrade_ms: f64,
    error: Option<String>,
}

async fn perform_ws_upgrade(
    stream: &mut dyn WsIo,
    target: &ProbeTarget,
) -> Result<UpgradeOutcome, (ProbeErrorClass, String)> {
    let key = base64_encode(&next_ephemeral_bytes());
    let expected_accept = ws_accept_key(&key);
    let formatted_host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let host_hdr = if (target.https && target.port == 443) || (!target.https && target.port == 80) {
        formatted_host
    } else {
        format!("{formatted_host}:{}", target.port)
    };
    let path = reqwest::Url::parse(&target.url)
        .ok()
        .map(|u| u.path().to_owned())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "/".to_owned());
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: wirepulse/{}\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    let start = Instant::now();
    tokio::time::timeout(SAMPLE_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|e| {
            (
                ProbeErrorClass::Timeout,
                format!("WS upgrade write timed out ({e})"),
            )
        })?
        .map_err(|e| {
            (
                ProbeErrorClass::Transport,
                format!("WS upgrade write failed: {}", e.kind()),
            )
        })?;

    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while head.len() < MAX_UPGRADE_HEADER_BYTES {
        let n = tokio::time::timeout(SAMPLE_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|e| {
                (
                    ProbeErrorClass::Timeout,
                    format!("WS upgrade read timed out ({e})"),
                )
            })?
            .map_err(|e| {
                (
                    ProbeErrorClass::Transport,
                    format!("WS upgrade read failed: {}", e.kind()),
                )
            })?;
        if n == 0 {
            break;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err((
            ProbeErrorClass::Transport,
            "WebSocket upgrade response headers incomplete or exceeded 8 KiB cap".into(),
        ));
    }
    let upgrade_ms = start.elapsed().as_secs_f64() * 1000.0;

    let text = std::str::from_utf8(&head).map_err(|e| {
        (
            ProbeErrorClass::Transport,
            format!("Invalid WS response UTF-8: {e}"),
        )
    })?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            (
                ProbeErrorClass::Transport,
                "Malformed HTTP status line during WebSocket upgrade".into(),
            )
        })?;

    let mut accept_val: Option<&str> = None;
    let mut has_upgrade = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("sec-websocket-accept") {
                accept_val = Some(v.trim());
            } else if k.eq_ignore_ascii_case("upgrade")
                && v.trim().eq_ignore_ascii_case("websocket")
            {
                has_upgrade = true;
            }
        }
    }

    if status != 101 {
        let stripped = matches!(status, 200 | 400 | 403 | 426 | 502);
        return Ok(UpgradeOutcome {
            status,
            accepted: false,
            proxy_stripped: stripped,
            upgrade_ms,
            error: Some(format!("WebSocket upgrade rejected with HTTP {status}")),
        });
    }
    if accept_val != Some(expected_accept.as_str()) || !has_upgrade {
        return Ok(UpgradeOutcome {
            status,
            accepted: false,
            proxy_stripped: true,
            upgrade_ms,
            error: Some("Invalid or missing Sec-WebSocket-Accept header on HTTP 101".into()),
        });
    }
    Ok(UpgradeOutcome {
        status,
        accepted: true,
        proxy_stripped: false,
        upgrade_ms,
        error: None,
    })
}

async fn run_ping_cycles(stream: &mut dyn WsIo, pings: u8, payload_bytes: usize) -> (u8, Vec<f64>) {
    let mut rtts = Vec::with_capacity(usize::from(pings));
    let mut payload = vec![b'w'; payload_bytes];
    let mut sent = 0u8;

    for idx in 0..pings {
        if payload_bytes >= 2 {
            payload[0] = idx;
            payload[1] = idx.wrapping_mul(31);
        }
        let nonce = next_ephemeral_bytes();
        let mask = [nonce[0], nonce[1], nonce[2], nonce[3]];
        let frame = encode_masked_ws_frame(0x9, mask, &payload);
        let start = Instant::now();
        if !matches!(
            tokio::time::timeout(SAMPLE_TIMEOUT, stream.write_all(&frame)).await,
            Ok(Ok(()))
        ) {
            break;
        }
        sent = sent.saturating_add(1);
        // Read frames until matching PONG (0xA) or CLOSE (0x8).
        let mut matched = false;
        for _ in 0..8 {
            let Ok((opcode, body)) = read_ws_frame(stream).await else {
                break;
            };
            if opcode == 0xA && body == payload {
                rtts.push(start.elapsed().as_secs_f64() * 1000.0);
                matched = true;
                break;
            }
            if opcode == 0x8 {
                return (sent, rtts);
            }
        }
        if !matched {
            break;
        }
    }

    // Send polite RFC 6455 CLOSE (normal closure 1000).
    let nonce = next_ephemeral_bytes();
    let close_frame = encode_masked_ws_frame(
        0x8,
        [nonce[0], nonce[1], nonce[2], nonce[3]],
        &1000u16.to_be_bytes(),
    );
    drop(tokio::time::timeout(Duration::from_millis(500), stream.write_all(&close_frame)).await);
    (sent, rtts)
}

fn percentile_sorted(sorted: &[f64], pct: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() - 1) as f64 * pct).round() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied().map(round1)
}

fn mean_jitter(samples: &[f64]) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let sum: f64 = samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
    Some(round1(sum / (samples.len() - 1) as f64))
}

struct WsFailInput<'a> {
    target: &'a ProbeTarget,
    resolved_ip: Option<String>,
    dns_ms: Option<f64>,
    tcp_ms: Option<f64>,
    tls_ms: Option<f64>,
    payload_bytes: usize,
    privacy: bool,
    class: ProbeErrorClass,
    msg: String,
}

fn fail_ws_report(i: WsFailInput<'_>) -> WsProbeReport {
    WsProbeReport {
        scope: "ws_transport_only".into(),
        target: if i.privacy {
            "redacted".into()
        } else {
            i.target.url.clone()
        },
        host: if i.privacy {
            "redacted".into()
        } else {
            i.target.host.clone()
        },
        port: i.target.port,
        secure: i.target.https,
        resolved_ip: if i.privacy { None } else { i.resolved_ip },
        ok: false,
        upgrade_status: None,
        upgrade_accepted: false,
        proxy_stripped_upgrade: false,
        dns_ms: i.dns_ms,
        tcp_ms: i.tcp_ms,
        tls_ms: i.tls_ms,
        upgrade_ms: None,
        pings_sent: 0,
        pongs_received: 0,
        payload_bytes: i.payload_bytes,
        loss_pct: 100.0,
        min_rtt_ms: None,
        p50_rtt_ms: None,
        p95_rtt_ms: None,
        p99_rtt_ms: None,
        jitter_ms: None,
        error_class: Some(i.class),
        error: Some(i.msg),
    }
}

struct WsSessionResult {
    tls_ms: Option<f64>,
    upgrade: UpgradeOutcome,
    pings_sent: u8,
    rtts: Vec<f64>,
}

async fn run_ws_session(
    tcp: TcpStream,
    target: &ProbeTarget,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    pings: u8,
    payload_bytes: usize,
) -> Result<WsSessionResult, (Option<f64>, ProbeErrorClass, String)> {
    if let Some(cfg) = tls_cfg {
        let sni = ServerName::try_from(target.host.clone()).map_err(|err| {
            (
                None,
                ProbeErrorClass::Tls,
                format!("Invalid TLS server name: {err}"),
            )
        })?;
        let tls_start = Instant::now();
        let mut tls =
            tokio::time::timeout(SAMPLE_TIMEOUT, TlsConnector::from(cfg).connect(sni, tcp))
                .await
                .map_err(|e| {
                    (
                        None,
                        ProbeErrorClass::Timeout,
                        format!("TLS handshake timed out ({e})"),
                    )
                })?
                .map_err(|e| {
                    (
                        None,
                        ProbeErrorClass::Tls,
                        format!("TLS handshake failed: {}", e.kind()),
                    )
                })?;
        let tls_ms = round1(tls_start.elapsed().as_secs_f64() * 1000.0);
        let upgrade = perform_ws_upgrade(&mut tls, target)
            .await
            .map_err(|(c, m)| (Some(tls_ms), c, m))?;
        let (pings_sent, rtts) = if upgrade.accepted {
            run_ping_cycles(&mut tls, pings, payload_bytes).await
        } else {
            (0, Vec::new())
        };
        Ok(WsSessionResult {
            tls_ms: Some(tls_ms),
            upgrade,
            pings_sent,
            rtts,
        })
    } else {
        let mut plain = tcp;
        let upgrade = perform_ws_upgrade(&mut plain, target)
            .await
            .map_err(|(c, m)| (None, c, m))?;
        let (pings_sent, rtts) = if upgrade.accepted {
            run_ping_cycles(&mut plain, pings, payload_bytes).await
        } else {
            (0, Vec::new())
        };
        Ok(WsSessionResult {
            tls_ms: None,
            upgrade,
            pings_sent,
            rtts,
        })
    }
}

async fn connect_tcp_pinned(
    pinned: SocketAddr,
) -> Result<(TcpStream, f64), (ProbeErrorClass, String)> {
    let start = Instant::now();
    let stream = tokio::time::timeout(SAMPLE_TIMEOUT, TcpStream::connect(pinned))
        .await
        .map_err(|e| {
            (
                ProbeErrorClass::Timeout,
                format!("TCP connect timed out ({e})"),
            )
        })?
        .map_err(|e| {
            (
                ProbeErrorClass::Connect,
                format!("TCP connect failed: {}", e.kind()),
            )
        })?;
    drop(stream.set_nodelay(true));
    Ok((stream, round1(start.elapsed().as_secs_f64() * 1000.0)))
}

/// Run one single-use RFC 6455 WebSocket upgrade and `PING`/`PONG` jitter probe.
pub async fn probe_ws(target: &ProbeTarget, opts: &WsProbeOptions) -> WsProbeReport {
    let pings = opts.pings.clamp(1, MAX_WS_PINGS);
    let payload_bytes = opts.payload_bytes.min(MAX_WS_PAYLOAD_BYTES);

    let validated = match opts.transport.validate() {
        Ok(v) => v,
        Err(e) => {
            return fail_ws_report(WsFailInput {
                target,
                resolved_ip: None,
                dns_ms: None,
                tcp_ms: None,
                tls_ms: None,
                payload_bytes,
                privacy: opts.privacy,
                class: ProbeErrorClass::Tls,
                msg: e.to_string(),
            });
        }
    };
    if matches!(validated.proxy_for_url(&target.url), Ok(Some(_)) | Err(_)) {
        return fail_ws_report(WsFailInput {
            target,
            resolved_ip: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            payload_bytes,
            privacy: opts.privacy,
            class: ProbeErrorClass::Proxy,
            msg: "Direct WebSocket probes do not support HTTP proxies".into(),
        });
    }

    let (pinned, dns_ms) = match resolve_pinned(target, opts.ip_family, opts.policy).await {
        Ok(pair) => pair,
        Err((_, class, msg)) => {
            return fail_ws_report(WsFailInput {
                target,
                resolved_ip: None,
                dns_ms: None,
                tcp_ms: None,
                tls_ms: None,
                payload_bytes,
                privacy: opts.privacy,
                class,
                msg,
            });
        }
    };
    let resolved_ip = Some(pinned.ip().to_string());

    let tls_cfg = if target.https {
        match validated.build_rustls_config_with_options(vec![b"http/1.1".to_vec()], false, false) {
            Ok(c) => Some(c),
            Err(e) => {
                return fail_ws_report(WsFailInput {
                    target,
                    resolved_ip,
                    dns_ms,
                    tcp_ms: None,
                    tls_ms: None,
                    payload_bytes,
                    privacy: opts.privacy,
                    class: ProbeErrorClass::Tls,
                    msg: e.to_string(),
                });
            }
        }
    } else {
        None
    };

    let (tcp, tcp_ms) = match connect_tcp_pinned(pinned).await {
        Ok(pair) => pair,
        Err((class, msg)) => {
            return fail_ws_report(WsFailInput {
                target,
                resolved_ip,
                dns_ms,
                tcp_ms: None,
                tls_ms: None,
                payload_bytes,
                privacy: opts.privacy,
                class,
                msg,
            });
        }
    };

    let session = match run_ws_session(tcp, target, tls_cfg, pings, payload_bytes).await {
        Ok(s) => s,
        Err((tls_ms, class, msg)) => {
            return fail_ws_report(WsFailInput {
                target,
                resolved_ip,
                dns_ms,
                tcp_ms: Some(tcp_ms),
                tls_ms,
                payload_bytes,
                privacy: opts.privacy,
                class,
                msg,
            });
        }
    };

    let pings_sent = session.pings_sent;
    let pongs_received = u8::try_from(session.rtts.len()).unwrap_or(pings_sent);
    let loss_pct = if pings_sent == 0 {
        if session.upgrade.accepted { 0.0 } else { 100.0 }
    } else {
        round1(
            ((f64::from(pings_sent) - f64::from(pongs_received)) / f64::from(pings_sent)) * 100.0,
        )
    };
    let mut sorted = session.rtts.clone();
    sorted.sort_by(f64::total_cmp);
    let jitter_ms = mean_jitter(&session.rtts);
    let ok = session.upgrade.accepted && pongs_received > 0;

    WsProbeReport {
        scope: "ws_transport_only".into(),
        target: if opts.privacy {
            "redacted".into()
        } else {
            target.url.clone()
        },
        host: if opts.privacy {
            "redacted".into()
        } else {
            target.host.clone()
        },
        port: target.port,
        secure: target.https,
        resolved_ip: if opts.privacy { None } else { resolved_ip },
        ok,
        upgrade_status: Some(session.upgrade.status),
        upgrade_accepted: session.upgrade.accepted,
        proxy_stripped_upgrade: session.upgrade.proxy_stripped,
        dns_ms,
        tcp_ms: Some(tcp_ms),
        tls_ms: session.tls_ms,
        upgrade_ms: Some(round1(session.upgrade.upgrade_ms)),
        pings_sent,
        pongs_received,
        payload_bytes,
        loss_pct,
        min_rtt_ms: sorted.first().copied().map(round1),
        p50_rtt_ms: percentile_sorted(&sorted, 0.50),
        p95_rtt_ms: percentile_sorted(&sorted, 0.95),
        p99_rtt_ms: percentile_sorted(&sorted, 0.99),
        jitter_ms,
        error_class: (!ok).then_some(ProbeErrorClass::Transport),
        error: if ok {
            None
        } else {
            session
                .upgrade
                .error
                .or_else(|| Some("WebSocket server closed before answering PING".into()))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ProxyMode;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[test]
    fn rfc6455_accept_key_matches_standard_vector() {
        // RFC 6455 §1.3 official test vector.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn ws_probe_fails_closed_when_proxied() -> Result<(), String> {
        let target = parse_ws_target("wss://api.example.com/v1/realtime", ProbePolicy::default())?;
        let rep = probe_ws(
            &target,
            &WsProbeOptions {
                transport: TransportConfig {
                    proxy: ProxyMode::Explicit("http://127.0.0.1:8888".into()),
                    ..TransportConfig::default()
                },
                ..WsProbeOptions::default()
            },
        )
        .await;
        assert!(!rep.ok);
        assert_eq!(rep.error_class, Some(ProbeErrorClass::Proxy));
        Ok(())
    }

    #[tokio::test]
    async fn ws_probe_completes_rfc6455_upgrade_and_ping_pong_on_loopback() -> Result<(), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;

        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = vec![0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            let accept = ws_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if sock.write_all(resp.as_bytes()).await.is_err() {
                return;
            }
            for _ in 0..8 {
                let Ok((opcode, body)) = read_ws_frame(&mut sock).await else {
                    break;
                };
                if opcode == 0x9 {
                    let mut pong = Vec::with_capacity(4 + body.len());
                    pong.push(0x8A);
                    if body.len() <= 125 {
                        pong.push(body.len() as u8);
                    } else {
                        pong.push(126);
                        pong.extend_from_slice(&(body.len() as u16).to_be_bytes());
                    }
                    pong.extend_from_slice(&body);
                    if sock.write_all(&pong).await.is_err() {
                        break;
                    }
                } else if opcode == 0x8 {
                    break;
                }
            }
        });

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let target = parse_ws_target(&format!("ws://{addr}/__ws"), policy)?;
        let rep = probe_ws(
            &target,
            &WsProbeOptions {
                policy,
                pings: 4,
                payload_bytes: 120,
                privacy: true,
                ..WsProbeOptions::default()
            },
        )
        .await;
        let _ = server.await;

        assert!(rep.ok, "unexpected failure: {:?}", rep.error);
        assert_eq!(rep.upgrade_status, Some(101));
        assert!(rep.upgrade_accepted);
        assert_eq!(rep.pings_sent, 4);
        assert_eq!(rep.pongs_received, 4);
        assert_eq!(rep.loss_pct, 0.0);
        assert_eq!(rep.host, "redacted");
        assert!(rep.resolved_ip.is_none());
        assert!(rep.p50_rtt_ms.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn ws_primitives_and_upgrade_header_cap_boundaries() -> Result<(), String> {
        // FIPS 180-4 SHA-1 known-answer vector for "abc".
        assert_eq!(
            sha1_digest(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");

        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let payload = b"ping";
        let frame = encode_masked_ws_frame(0x9, mask, payload);
        assert_eq!(frame[0], 0x89);
        assert_eq!(frame[1], 0x80 | 4);
        assert_eq!(&frame[2..6], &mask);
        let unmasked: Vec<u8> = frame[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i & 3])
            .collect();
        assert_eq!(unmasked, payload);

        // Exercise MAX_UPGRADE_HEADER_BYTES at MAX - 1, exact MAX, and MAX + 1 (rejected).
        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        for (total_len, should_accept) in [
            (MAX_UPGRADE_HEADER_BYTES - 1, true),
            (MAX_UPGRADE_HEADER_BYTES, true),
            (MAX_UPGRADE_HEADER_BYTES + 1, false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(MAX_UPGRADE_HEADER_BYTES + 256);
            let srv = tokio::spawn(async move {
                let mut req_buf = vec![0u8; 2048];
                let n = server.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let key = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let accept = ws_accept_key(&key);
                let prefix = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Pad: "
                );
                let pad_len = total_len.saturating_sub(prefix.len() + 4);
                let mut resp = Vec::with_capacity(total_len);
                resp.extend_from_slice(prefix.as_bytes());
                resp.resize(prefix.len() + pad_len, b'a');
                resp.extend_from_slice(b"\r\n\r\n");
                drop(server.write_all(&resp).await);
            });
            let target = parse_ws_target("ws://127.0.0.1:8080/__ws", policy)?;
            let outcome = perform_ws_upgrade(&mut client, &target).await;
            let _ = srv.await;
            if should_accept {
                let ok = outcome.map_err(|(_, m)| m)?;
                assert!(
                    ok.accepted,
                    "expected acceptance at header length {total_len}"
                );
            } else {
                assert!(
                    outcome.is_err(),
                    "negative control: header length {total_len} exceeding MAX_UPGRADE_HEADER_BYTES must fail closed"
                );
            }
        }
        Ok(())
    }
}
