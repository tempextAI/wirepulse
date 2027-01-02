//! HTTP/2 ALPN + RFC 9113 `SETTINGS` multiplex probe and stateless RFC 9000
//! greased-version QUIC UDP/443 reachability / blackhole probe.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero new external dependencies, zero
//! credentials, bounded `16 KiB` frame read, fails closed when proxied, and
//! SSRF-pinned via `resolve_pinned`.

use crate::{
    IpFamily,
    probe::{ProbeErrorClass, ProbePolicy, ProbeTarget, SAMPLE_TIMEOUT, resolve_pinned, round1},
    transport::TransportConfig,
};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Empty RFC 9113 client `SETTINGS` frame (length=0, type=0x04, flags=0, stream=0).
const H2_EMPTY_SETTINGS: &[u8] = &[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0];
/// Empty RFC 9113 `SETTINGS` ACK frame (length=0, type=0x04, flags=0x01, stream=0).
const H2_SETTINGS_ACK: &[u8] = &[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0];
/// RFC 9113 `GOAWAY` NO_ERROR frame (length=8, type=0x07, flags=0, stream=0, last_stream=0, err=0).
const H2_GOAWAY_NO_ERROR: &[u8] = &[0, 0, 8, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const H2_FRAME_TYPE_SETTINGS: u8 = 0x04;
const H2_FLAG_ACK: u8 = 0x01;
const H2_SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x0003;
const H2_SETTING_INITIAL_WINDOW_SIZE: u16 = 0x0004;
const H2_SETTING_MAX_FRAME_SIZE: u16 = 0x0005;
const MAX_H2_READ_BYTES: usize = 16 * 1024;
const QUIC_INITIAL_MIN_BYTES: usize = 1200;
const QUIC_UDP_TIMEOUT: Duration = Duration::from_millis(1500);

static QUIC_DCID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options controlling one single-use HTTP/2 + QUIC protocol probe.
#[derive(Clone, Debug, Default)]
pub struct ProtoProbeOptions {
    pub ip_family: IpFamily,
    pub transport: TransportConfig,
    pub policy: ProbePolicy,
    pub probe_quic_udp: bool,
    pub privacy: bool,
}

/// Structured HTTP/2 multiplex and stateless QUIC UDP reachability report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProtoProbeReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    pub h2_negotiated: bool,
    pub alpn_downgrade: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_max_concurrent_streams: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_initial_window_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_max_frame_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_settings_ms: Option<f64>,
    pub quic_probed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_udp_reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_udp_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quic_versions: Vec<String>,
    pub udp_443_blackhole: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parsed subset of RFC 9113 server `SETTINGS` parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct H2Settings {
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
}

/// Parse the first non-ACK RFC 9113 `SETTINGS` frame (`stream_id == 0`) from a server buffer.
#[must_use]
pub fn parse_h2_settings_frame(buf: &[u8]) -> Option<H2Settings> {
    let mut off = 0usize;
    while buf.len().saturating_sub(off) >= 9 {
        let len =
            ((buf[off] as usize) << 16) | ((buf[off + 1] as usize) << 8) | (buf[off + 2] as usize);
        let frame_type = buf[off + 3];
        let flags = buf[off + 4];
        let stream_id = u32::from_be_bytes([
            buf[off + 5] & 0x7f,
            buf[off + 6],
            buf[off + 7],
            buf[off + 8],
        ]);
        let payload_start = off + 9;
        let payload_end = payload_start.checked_add(len)?;
        if payload_end > buf.len() {
            return None;
        }
        if frame_type == H2_FRAME_TYPE_SETTINGS && (flags & H2_FLAG_ACK) == 0 {
            if stream_id != 0 || !len.is_multiple_of(6) {
                return None;
            }
            let mut settings = H2Settings::default();
            let mut p = payload_start;
            while p + 6 <= payload_end {
                let id = u16::from_be_bytes([buf[p], buf[p + 1]]);
                let val = u32::from_be_bytes([buf[p + 2], buf[p + 3], buf[p + 4], buf[p + 5]]);
                match id {
                    H2_SETTING_MAX_CONCURRENT_STREAMS => {
                        settings.max_concurrent_streams = Some(val);
                    }
                    H2_SETTING_INITIAL_WINDOW_SIZE => {
                        settings.initial_window_size = Some(val);
                    }
                    H2_SETTING_MAX_FRAME_SIZE => {
                        settings.max_frame_size = Some(val);
                    }
                    _ => {}
                }
                p += 6;
            }
            return Some(settings);
        }
        off = payload_end;
    }
    None
}

fn next_ephemeral_dcid() -> [u8; 8] {
    let seq = QUIC_DCID_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| d.as_nanos() as u64);
    let mixed = nanos
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(seq.wrapping_mul(0xbf58_476d_1ce4_e5b9))
        ^ 0x5750_3742_0000_0000;
    mixed.to_be_bytes()
}

/// Construct a stateless RFC 9000 `1200`-byte greased-version QUIC Initial
/// datagram (`version = 0x0a0a0a0a`, RFC 9000 §15) designed to elicit a
/// stateless Version Negotiation packet without creating server state.
#[must_use]
pub fn build_quic_grease_initial(dcid: [u8; 8]) -> [u8; QUIC_INITIAL_MIN_BYTES] {
    let mut pkt = [0u8; QUIC_INITIAL_MIN_BYTES];
    pkt[0] = 0xc0;
    pkt[1] = 0x0a;
    pkt[2] = 0x0a;
    pkt[3] = 0x0a;
    pkt[4] = 0x0a;
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 0;
    pkt
}

/// Format a 32-bit QUIC version number into a readable label.
#[must_use]
pub fn format_quic_version(v: u32) -> String {
    match v {
        0x0000_0001 => "quic-v1".into(),
        0x6b33_43cf => "quic-v2".into(),
        other => format!("0x{other:08x}"),
    }
}

/// Parse an RFC 9000 Version Negotiation UDP response matching our `dcid`.
#[must_use]
pub fn parse_quic_version_negotiation(buf: &[u8], expected_dcid: &[u8]) -> Option<Vec<String>> {
    if buf.len() < 7 {
        return None;
    }
    if (buf[0] & 0x80) == 0 || buf[1..5] != [0, 0, 0, 0] {
        return None;
    }
    let dcid_len = buf[5] as usize;
    let scid_len_pos = 6usize.checked_add(dcid_len)?;
    if scid_len_pos >= buf.len() {
        return None;
    }
    let scid_len = buf[scid_len_pos] as usize;
    let scid_start = scid_len_pos + 1;
    let versions_start = scid_start.checked_add(scid_len)?;
    if versions_start > buf.len() {
        return None;
    }
    if &buf[scid_start..versions_start] != expected_dcid {
        return None;
    }
    let rem = &buf[versions_start..];
    if rem.is_empty() || !rem.len().is_multiple_of(4) {
        return None;
    }
    let mut versions = Vec::with_capacity((rem.len() / 4).min(16));
    for chunk in rem.as_chunks::<4>().0.iter().take(16) {
        let v = u32::from_be_bytes(*chunk);
        if (v & 0x0f0f_0f0f) != 0x0a0a_0a0a && v != 0 {
            versions.push(format_quic_version(v));
        }
    }
    Some(versions)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuicUdpOutcome {
    Reachable,
    Refused,
    TimedOut,
}

/// Probe UDP reachability to `pinned` with a single stateless QUIC greased
/// Initial packet, distinguishing ICMP Port Unreachable (`Refused`) from a
/// silent firewall drop (`TimedOut`).
pub(crate) async fn probe_quic_udp(
    pinned: SocketAddr,
) -> (QuicUdpOutcome, Option<f64>, Vec<String>) {
    let bind_addr = match pinned.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return (QuicUdpOutcome::TimedOut, None, Vec::new());
    };
    if sock.connect(pinned).await.is_err() {
        return (QuicUdpOutcome::TimedOut, None, Vec::new());
    }
    let dcid = next_ephemeral_dcid();
    let pkt = build_quic_grease_initial(dcid);
    let start = Instant::now();
    if sock.send(&pkt).await.is_err() {
        return (QuicUdpOutcome::TimedOut, None, Vec::new());
    }
    let mut resp = vec![0u8; 2048];
    match tokio::time::timeout(QUIC_UDP_TIMEOUT, sock.recv(&mut resp)).await {
        Ok(Ok(n)) => {
            let rtt = round1(start.elapsed().as_secs_f64() * 1000.0);
            if let Some(versions) = parse_quic_version_negotiation(&resp[..n], &dcid) {
                (QuicUdpOutcome::Reachable, Some(rtt), versions)
            } else {
                (QuicUdpOutcome::Reachable, Some(rtt), Vec::new())
            }
        }
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            (QuicUdpOutcome::Refused, None, Vec::new())
        }
        Ok(Err(_)) | Err(_) => (QuicUdpOutcome::TimedOut, None, Vec::new()),
    }
}

fn fail_proto(
    target: &ProbeTarget,
    resolved_ip: Option<String>,
    tcp_ms: Option<f64>,
    tls_ms: Option<f64>,
    quic_probed: bool,
    class: ProbeErrorClass,
    msg: String,
) -> ProtoProbeReport {
    ProtoProbeReport {
        target: target.label.clone(),
        host: target.host.clone(),
        port: target.port,
        resolved_ip,
        ok: false,
        alpn: None,
        h2_negotiated: false,
        alpn_downgrade: false,
        h2_max_concurrent_streams: None,
        h2_initial_window_size: None,
        h2_max_frame_size: None,
        tcp_ms: tcp_ms.map(round1),
        tls_ms: tls_ms.map(round1),
        h2_settings_ms: None,
        quic_probed,
        quic_udp_reachable: None,
        quic_udp_rtt_ms: None,
        quic_versions: Vec::new(),
        udp_443_blackhole: false,
        error_class: Some(class),
        error: Some(msg),
    }
}

async fn read_h2_settings<S>(stream: &mut S) -> (Option<H2Settings>, Option<f64>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let h2_start = Instant::now();
    let mut init = Vec::with_capacity(H2_CLIENT_PREFACE.len() + H2_EMPTY_SETTINGS.len());
    init.extend_from_slice(H2_CLIENT_PREFACE);
    init.extend_from_slice(H2_EMPTY_SETTINGS);
    let mut parsed = None;
    if tokio::time::timeout(SAMPLE_TIMEOUT, stream.write_all(&init))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let mut buf = Vec::with_capacity(512);
        let mut chunk = vec![0u8; 1024];
        let deadline = Instant::now() + Duration::from_secs(2);
        while buf.len() < MAX_H2_READ_BYTES {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    let take = n.min(MAX_H2_READ_BYTES - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if let Some(s) = parse_h2_settings_frame(&buf) {
                        parsed = Some(s);
                        break;
                    }
                }
            }
        }
        let mut bye = Vec::with_capacity(H2_SETTINGS_ACK.len() + H2_GOAWAY_NO_ERROR.len());
        bye.extend_from_slice(H2_SETTINGS_ACK);
        bye.extend_from_slice(H2_GOAWAY_NO_ERROR);
        drop(tokio::time::timeout(Duration::from_millis(250), stream.write_all(&bye)).await);
    }
    let elapsed = parsed
        .is_some()
        .then(|| round1(h2_start.elapsed().as_secs_f64() * 1000.0));
    (parsed, elapsed)
}

struct ProtoDialResult {
    alpn: Option<String>,
    h2_settings: Option<H2Settings>,
    h2_settings_ms: Option<f64>,
    tcp_ms: f64,
    tls_ms: f64,
}

async fn dial_h2_tls(
    pinned: SocketAddr,
    host: &str,
    tls_cfg: std::sync::Arc<rustls::ClientConfig>,
) -> Result<ProtoDialResult, (ProbeErrorClass, String, Option<f64>)> {
    let tcp_start = Instant::now();
    let tcp = match tokio::time::timeout(SAMPLE_TIMEOUT, TcpStream::connect(pinned)).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => {
            return Err((
                ProbeErrorClass::Connect,
                "Cannot establish TCP connection".into(),
                None,
            ));
        }
        Err(_) => {
            return Err((
                ProbeErrorClass::Timeout,
                "TCP connect timed out".into(),
                None,
            ));
        }
    };
    drop(tcp.set_nodelay(true));
    let tcp_ms = tcp_start.elapsed().as_secs_f64() * 1000.0;

    let Ok(server_name) = ServerName::try_from(host.to_owned()) else {
        return Err((
            ProbeErrorClass::Tls,
            "Invalid TLS server name".into(),
            Some(tcp_ms),
        ));
    };

    let tls_start = Instant::now();
    let mut tls_stream = match tokio::time::timeout(
        SAMPLE_TIMEOUT,
        TlsConnector::from(tls_cfg).connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err((
                ProbeErrorClass::Tls,
                format!("TLS handshake failed: {e}"),
                Some(tcp_ms),
            ));
        }
        Err(_) => {
            return Err((
                ProbeErrorClass::Timeout,
                "TLS handshake timed out".into(),
                Some(tcp_ms),
            ));
        }
    };
    let tls_ms = tls_start.elapsed().as_secs_f64() * 1000.0;

    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|a| String::from_utf8_lossy(a).into_owned());
    let (h2_settings, h2_settings_ms) = if alpn.as_deref() == Some("h2") {
        read_h2_settings(&mut tls_stream).await
    } else {
        (None, None)
    };
    Ok(ProtoDialResult {
        alpn,
        h2_settings,
        h2_settings_ms,
        tcp_ms,
        tls_ms,
    })
}

/// Execute a single bounded HTTP/2 ALPN + `SETTINGS` multiplex probe and
/// optional stateless QUIC UDP/443 probe against an SSRF-validated direct HTTPS target.
pub async fn probe_proto(target: &ProbeTarget, opts: &ProtoProbeOptions) -> ProtoProbeReport {
    if !target.https {
        return fail_proto(
            target,
            None,
            None,
            None,
            opts.probe_quic_udp,
            ProbeErrorClass::Tls,
            "Protocol probe requires an https:// target".into(),
        );
    }
    let validated = match opts.transport.validate() {
        Ok(v) => v,
        Err(e) => {
            return fail_proto(
                target,
                None,
                None,
                None,
                opts.probe_quic_udp,
                ProbeErrorClass::Tls,
                e.to_string(),
            );
        }
    };
    // Fail closed if proxy routing is configured rather than silently bypassing operator policy.
    match validated.proxy_for_url(&target.url) {
        Ok(Some(_)) => {
            return fail_proto(
                target,
                None,
                None,
                None,
                opts.probe_quic_udp,
                ProbeErrorClass::Proxy,
                "Protocol probe requires a direct connection; omit --proxy and --use-env-proxy"
                    .into(),
            );
        }
        Err(e) => {
            return fail_proto(
                target,
                None,
                None,
                None,
                opts.probe_quic_udp,
                ProbeErrorClass::Proxy,
                e.to_string(),
            );
        }
        Ok(None) => {}
    }

    let (pinned, _dns_ms) = match resolve_pinned(target, opts.ip_family, opts.policy).await {
        Ok(pair) => pair,
        Err((_, class, msg)) => {
            return fail_proto(target, None, None, None, opts.probe_quic_udp, class, msg);
        }
    };
    let resolved_ip = (!opts.privacy).then(|| pinned.ip().to_string());
    let tls_cfg = match validated.build_rustls_config_with_options(
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        false,
        false,
    ) {
        Ok(c) => c,
        Err(e) => {
            return fail_proto(
                target,
                resolved_ip,
                None,
                None,
                opts.probe_quic_udp,
                ProbeErrorClass::Tls,
                e.to_string(),
            );
        }
    };

    let dialed = match dial_h2_tls(pinned, &target.host, tls_cfg).await {
        Ok(d) => d,
        Err((class, msg, tcp_ms)) => {
            return fail_proto(
                target,
                resolved_ip,
                tcp_ms,
                None,
                opts.probe_quic_udp,
                class,
                msg,
            );
        }
    };
    let h2_negotiated = dialed.alpn.as_deref() == Some("h2");
    let (quic_udp_reachable, quic_udp_rtt_ms, quic_versions, udp_443_blackhole) =
        if opts.probe_quic_udp {
            let (outcome, rtt, versions) = probe_quic_udp(pinned).await;
            let reachable = outcome == QuicUdpOutcome::Reachable;
            // Only silent drops on UDP/443 indicate a firewall blackhole; ICMP Port Unreachable is a clean refusal.
            let blackhole = outcome == QuicUdpOutcome::TimedOut && target.port == 443;
            (Some(reachable), rtt, versions, blackhole)
        } else {
            (None, None, Vec::new(), false)
        };

    ProtoProbeReport {
        target: target.label.clone(),
        host: target.host.clone(),
        port: target.port,
        resolved_ip,
        ok: true,
        alpn: dialed.alpn,
        h2_negotiated,
        alpn_downgrade: !h2_negotiated,
        h2_max_concurrent_streams: dialed.h2_settings.and_then(|s| s.max_concurrent_streams),
        h2_initial_window_size: dialed.h2_settings.and_then(|s| s.initial_window_size),
        h2_max_frame_size: dialed.h2_settings.and_then(|s| s.max_frame_size),
        tcp_ms: Some(round1(dialed.tcp_ms)),
        tls_ms: Some(round1(dialed.tls_ms)),
        h2_settings_ms: dialed.h2_settings_ms,
        quic_probed: opts.probe_quic_udp,
        quic_udp_reachable,
        quic_udp_rtt_ms,
        quic_versions,
        udp_443_blackhole,
        error_class: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ProxyMode;

    #[test]
    fn h2_settings_frame_parser_extracts_multiplex_limits_and_checks_stream_zero()
    -> Result<(), String> {
        let mut frame = vec![0x00, 0x00, 18, 0x04, 0x00, 0, 0, 0, 0];
        frame.extend_from_slice(&[0x00, 0x03, 0x00, 0x00, 0x00, 250]);
        frame.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0xff, 0xff]);
        frame.extend_from_slice(&[0x00, 0x05, 0x00, 0x00, 0x40, 0x00]);
        let parsed = parse_h2_settings_frame(&frame)
            .ok_or_else(|| "expected valid h2 settings".to_owned())?;
        assert_eq!(parsed.max_concurrent_streams, Some(250));
        assert_eq!(parsed.initial_window_size, Some(65535));
        assert_eq!(parsed.max_frame_size, Some(16384));

        let mut ack_then_settings = H2_SETTINGS_ACK.to_vec();
        ack_then_settings.extend_from_slice(&frame);
        assert_eq!(parse_h2_settings_frame(&ack_then_settings), Some(parsed));

        // Non-zero stream_id violates RFC 9113 §6.5 and must return None.
        let mut bad_stream = frame.clone();
        bad_stream[8] = 1;
        assert!(parse_h2_settings_frame(&bad_stream).is_none());

        assert!(
            parse_h2_settings_frame(&[0, 0, 5, 0x04, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5]).is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_udp_probe_parses_loopback_version_negotiation_and_proxy_fails_closed()
    -> Result<(), String> {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = server.local_addr().map_err(|e| e.to_string())?;

        let responder = tokio::spawn(async move {
            let mut req = vec![0u8; 2048];
            if let Ok((n, peer)) = server.recv_from(&mut req).await
                && n >= QUIC_INITIAL_MIN_BYTES
                && req[1..5] == [0x0a, 0x0a, 0x0a, 0x0a]
            {
                let dcid_len = req[5] as usize;
                let mut vn = vec![0x80, 0, 0, 0, 0, 0, dcid_len as u8];
                vn.extend_from_slice(&req[6..6 + dcid_len]);
                vn.extend_from_slice(&0x0000_0001u32.to_be_bytes());
                vn.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
                vn.extend_from_slice(&0x2a2a_2a2au32.to_be_bytes());
                drop(server.send_to(&vn, peer).await);
            }
        });

        let (outcome, rtt, versions) = probe_quic_udp(addr).await;
        let _ = responder.await;
        assert_eq!(outcome, QuicUdpOutcome::Reachable);
        assert!(rtt.is_some());
        assert_eq!(versions, vec!["quic-v1".to_owned(), "quic-v2".to_owned()]);

        let target = ProbeTarget::parse(
            "https://127.0.0.1:443/",
            Some("Loopback"),
            ProbePolicy {
                allow_local: true,
                allow_insecure_http: false,
            },
        )
        .map_err(|e| e.to_string())?;
        let proxied = probe_proto(
            &target,
            &ProtoProbeOptions {
                transport: TransportConfig {
                    proxy: ProxyMode::Explicit("http://127.0.0.1:8888".into()),
                    ..TransportConfig::default()
                },
                policy: ProbePolicy {
                    allow_local: true,
                    allow_insecure_http: false,
                },
                ..ProtoProbeOptions::default()
            },
        )
        .await;
        assert!(!proxied.ok);
        assert_eq!(proxied.error_class, Some(ProbeErrorClass::Proxy));
        Ok(())
    }

    #[tokio::test]
    async fn quic_grease_helpers_and_h2_read_bound_edges() -> Result<(), String> {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pkt = build_quic_grease_initial(dcid);
        assert_eq!(pkt.len(), QUIC_INITIAL_MIN_BYTES);
        assert_eq!(pkt[0] & 0x80, 0x80);
        assert_eq!(&pkt[1..5], &[0x0a, 0x0a, 0x0a, 0x0a]);
        assert_eq!(&pkt[6..14], &dcid);

        assert_eq!(format_quic_version(0x0000_0001), "quic-v1");
        assert_eq!(format_quic_version(0x6b33_43cf), "quic-v2");
        assert_eq!(format_quic_version(0x1234_5678), "0x12345678");

        let mut vn = vec![0x80, 0, 0, 0, 0, 0, 8];
        vn.extend_from_slice(&dcid);
        vn.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        assert_eq!(
            parse_quic_version_negotiation(&vn, &dcid),
            Some(vec!["quic-v1".to_owned()])
        );
        // Negative controls: mismatched DCID and truncated buffer must fail closed.
        assert!(parse_quic_version_negotiation(&vn, &[0u8; 8]).is_none());
        assert!(parse_quic_version_negotiation(&vn[..6], &dcid).is_none());

        // Exercise MAX_H2_READ_BYTES directly through read_h2_settings on duplex streams:
        // SETTINGS ending at MAX - 1 and exact MAX succeed; ending at MAX + 1 is truncated -> None.
        let mut settings_frame = vec![0x00, 0x00, 6, 0x04, 0x00, 0, 0, 0, 0];
        settings_frame.extend_from_slice(&[0x00, 0x03, 0x00, 0x00, 0x00, 100]);
        for (total_len, expect_some) in [
            (MAX_H2_READ_BYTES - 1, true),
            (MAX_H2_READ_BYTES, true),
            (MAX_H2_READ_BYTES + 1, false),
        ] {
            let pad_len = total_len - settings_frame.len() - 9;
            let mut payload = Vec::with_capacity(total_len);
            payload.extend_from_slice(&[
                (pad_len >> 16) as u8,
                (pad_len >> 8) as u8,
                pad_len as u8,
                0x00,
                0x00,
                0,
                0,
                0,
                0,
            ]);
            payload.resize(9 + pad_len, 0u8);
            payload.extend_from_slice(&settings_frame);
            assert_eq!(payload.len(), total_len);

            let (mut client, mut server) = tokio::io::duplex(MAX_H2_READ_BYTES + 1024);
            let srv = tokio::spawn(async move {
                let mut preface = vec![0u8; H2_CLIENT_PREFACE.len() + H2_EMPTY_SETTINGS.len()];
                drop(server.read_exact(&mut preface).await);
                drop(server.write_all(&payload).await);
                drop(server.shutdown().await);
            });
            let (parsed, _elapsed) = read_h2_settings(&mut client).await;
            let _ = srv.await;
            if expect_some {
                assert_eq!(
                    parsed.and_then(|s| s.max_concurrent_streams),
                    Some(100),
                    "expected H2 settings at byte length {total_len}"
                );
            } else {
                assert!(
                    parsed.is_none(),
                    "negative control: H2 settings ending at MAX_H2_READ_BYTES + 1 must be cut off"
                );
            }
        }
        Ok(())
    }
}
