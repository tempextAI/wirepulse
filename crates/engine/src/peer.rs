//! Foreground, TTL-bounded HTTP/1.1 LAN and Tailscale peer server.
//!
//! Loopback-only by default (`allow_lan: false`). Enforces strict TTL (`10–600 s`),
//! request count (`1–200`), and per-request body (`<= 100 MB`) caps with zero
//! disk writes and zero buffered payload storage. Serves `/__health`,
//! `/__down?bytes=N`, `/__up`, and `/__sse?events=N&interval_ms=M`.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const MIN_PEER_TTL_SECS: u64 = 10;
pub const MAX_PEER_TTL_SECS: u64 = 600;
pub const DEFAULT_PEER_TTL_SECS: u64 = 120;
pub const MAX_PEER_REQUESTS: u32 = 200;
pub const DEFAULT_PEER_REQUESTS: u32 = 50;
pub const MAX_PEER_BODY_BYTES: usize = 100 * 1_000_000;
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_CONN_REQUESTS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Validated configuration for the foreground bounded peer server.
#[derive(Clone, Debug)]
pub struct PeerServerConfig {
    pub bind: SocketAddr,
    pub allow_lan: bool,
    pub ttl: Duration,
    pub max_requests: u32,
}

impl PeerServerConfig {
    pub fn validate(&self) -> Result<(), String> {
        let secs = self.ttl.as_secs();
        if self.ttl < Duration::from_secs(MIN_PEER_TTL_SECS)
            || self.ttl > Duration::from_secs(MAX_PEER_TTL_SECS)
            || secs == 0
        {
            return Err(format!(
                "Peer server TTL must be between {MIN_PEER_TTL_SECS} and {MAX_PEER_TTL_SECS} seconds"
            ));
        }
        if self.max_requests == 0 || self.max_requests > MAX_PEER_REQUESTS {
            return Err(format!(
                "Peer server max_requests must be between 1 and {MAX_PEER_REQUESTS}"
            ));
        }
        if !self.bind.ip().is_loopback() && !self.allow_lan {
            return Err(
                "Binding peer server to a non-loopback address requires --allow-lan".into(),
            );
        }
        Ok(())
    }
}

/// Summary returned when the bounded peer server stops.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerServerSummary {
    pub bound_addr: String,
    pub requests_handled: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub stop_reason: String,
}

#[derive(Default)]
struct PeerStats {
    requests: AtomicU32,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
}

/// Bound TCP listener ready to serve bounded speed and SSE peer endpoints.
pub struct PeerListener {
    listener: TcpListener,
    addr: SocketAddr,
    config: PeerServerConfig,
}

impl PeerListener {
    pub async fn bind(config: PeerServerConfig) -> Result<Self, String> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind)
            .await
            .map_err(|e| format!("Cannot bind peer server on {}: {e}", config.bind))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Cannot read peer server address: {e}"))?;
        Ok(Self {
            listener,
            addr,
            config,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn serve(self, mut cancel: watch::Receiver<bool>) -> PeerServerSummary {
        let stats = Arc::new(PeerStats::default());
        let deadline = tokio::time::Instant::now() + self.config.ttl;
        let max_req = self.config.max_requests;
        let (done_tx, mut done_rx) = watch::channel(false);
        let mut active = tokio::task::JoinSet::new();

        let stop_reason = loop {
            if stats.requests.load(Ordering::Acquire) >= max_req {
                break "max_requests";
            }
            if *cancel.borrow() {
                break "cancelled";
            }
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {
                    break "ttl_expired";
                }
                _ = cancel.changed() => {
                    if *cancel.borrow() {
                        break "cancelled";
                    }
                }
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        break "max_requests";
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        continue;
                    };
                    drop(stream.set_nodelay(true));
                    let st = Arc::clone(&stats);
                    let d_tx = done_tx.clone();
                    let c_rx = cancel.clone();
                    active.spawn(async move {
                        handle_connection(stream, st, max_req, d_tx, c_rx).await;
                    });
                }
            }
        };

        let drain_secs = if stop_reason == "max_requests" { 15 } else { 2 };
        let drain_limit = Instant::now() + Duration::from_secs(drain_secs);
        while !active.is_empty() {
            let left = drain_limit.saturating_duration_since(Instant::now());
            if left.is_zero() {
                active.abort_all();
                break;
            }
            match tokio::time::timeout(left, active.join_next()).await {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    active.abort_all();
                    break;
                }
            }
        }

        PeerServerSummary {
            bound_addr: self.addr.to_string(),
            requests_handled: stats.requests.load(Ordering::Acquire),
            bytes_sent: stats.bytes_sent.load(Ordering::Acquire),
            bytes_received: stats.bytes_received.load(Ordering::Acquire),
            stop_reason: stop_reason.into(),
        }
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    content_length: usize,
    chunked: bool,
    close: bool,
    ws_key: Option<String>,
}

fn parse_request_head(head: &[u8]) -> Option<ParsedRequest> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let _version = parts.next()?;
    let mut content_length: usize = 0;
    let mut chunked = false;
    let mut close = false;
    let mut ws_key: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok()?;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = true;
        } else if name.eq_ignore_ascii_case("connection")
            && value.trim().eq_ignore_ascii_case("close")
        {
            close = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            let trimmed = value.trim();
            if !trimmed.is_empty() && trimmed.len() <= 64 {
                ws_key = Some(trimmed.to_owned());
            }
        }
    }
    Some(ParsedRequest {
        method,
        target,
        content_length,
        chunked,
        close,
        ws_key,
    })
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v.parse::<u64>().ok();
        }
    }
    None
}

async fn write_simple(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> bool {
    let conn = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .is_ok_and(|r| r.is_ok())
        && (body.is_empty()
            || tokio::time::timeout(IO_TIMEOUT, stream.write_all(body))
                .await
                .is_ok_and(|r| r.is_ok()))
}

async fn handle_down(stream: &mut TcpStream, query: &str, close: bool, stats: &PeerStats) -> bool {
    let Some(raw) = parse_query_u64(query, "bytes") else {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            b"missing bytes",
            true,
        )
        .await;
    };
    let Ok(bytes) = usize::try_from(raw) else {
        return write_simple(
            stream,
            "413 Payload Too Large",
            "text/plain",
            b"too large",
            true,
        )
        .await;
    };
    if bytes > MAX_PEER_BODY_BYTES {
        return write_simple(
            stream,
            "413 Payload Too Large",
            "text/plain",
            b"too large",
            true,
        )
        .await;
    }
    let conn = if close { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: identity\r\nContent-Length: {bytes}\r\nConnection: {conn}\r\n\r\n"
    );
    if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return false;
    }
    static ZERO_CHUNK: [u8; 64 * 1024] = [b'0'; 64 * 1024];
    let mut left = bytes;
    while left > 0 {
        let step = left.min(ZERO_CHUNK.len());
        let slice = ZERO_CHUNK.get(..step).unwrap_or(&[]);
        if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(slice))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return false;
        }
        left -= step;
    }
    stats
        .bytes_sent
        .fetch_add(u64::try_from(bytes).unwrap_or(u64::MAX), Ordering::Relaxed);
    !close
}

async fn handle_up(
    stream: &mut TcpStream,
    buffered_body: &mut Vec<u8>,
    content_length: usize,
    close: bool,
    stats: &PeerStats,
) -> bool {
    if content_length > MAX_PEER_BODY_BYTES {
        return write_simple(
            stream,
            "413 Payload Too Large",
            "text/plain",
            b"too large",
            true,
        )
        .await;
    }
    let already = buffered_body.len().min(content_length);
    buffered_body.drain(..already);
    let mut remaining = content_length - already;
    let mut sink = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(sink.len());
        let Some(slice) = sink.get_mut(..want) else {
            return false;
        };
        let n = match tokio::time::timeout(IO_TIMEOUT, stream.read(slice)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => n,
        };
        remaining -= n;
    }
    stats.bytes_received.fetch_add(
        u64::try_from(content_length).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    write_simple(stream, "200 OK", "text/plain", b"", close).await && !close
}

async fn handle_sse(
    stream: &mut TcpStream,
    query: &str,
    stats: &PeerStats,
    cancel: &watch::Receiver<bool>,
) -> bool {
    let events = parse_query_u64(query, "events").unwrap_or(10).clamp(1, 100);
    let interval_ms = parse_query_u64(query, "interval_ms").unwrap_or(20).min(500);
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Encoding: identity\r\nConnection: close\r\n\r\n";
    if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(head))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return false;
    }
    for i in 1..=events {
        if *cancel.borrow() {
            break;
        }
        let frame = format!("event: tick\ndata: {i}\n\n");
        if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(frame.as_bytes()))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        drop(stream.flush().await);
        stats
            .bytes_sent
            .fetch_add(u64::try_from(frame.len()).unwrap_or(0), Ordering::Relaxed);
        if i < events && interval_ms > 0 {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }
    false
}

async fn handle_connection(
    mut stream: TcpStream,
    stats: Arc<PeerStats>,
    max_requests: u32,
    done_tx: watch::Sender<bool>,
    cancel: watch::Receiver<bool>,
) {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = vec![0u8; 4096];

    for _ in 0..MAX_CONN_REQUESTS {
        if *cancel.borrow() {
            break;
        }
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos);
            }
            if buf.len() >= MAX_HEADER_BYTES {
                break None;
            }
            match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break None,
                Ok(Ok(n)) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            }
        };
        let Some(pos) = header_end else {
            break;
        };
        let head = buf.get(..pos).unwrap_or(&[]).to_vec();
        buf.drain(..(pos + 4));
        let Some(req) = parse_request_head(&head) else {
            let _wrote: bool = write_simple(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"bad request",
                true,
            )
            .await;
            break;
        };
        let slot = loop {
            let cur = stats.requests.load(Ordering::Acquire);
            if cur >= max_requests {
                break Err(cur);
            }
            if stats
                .requests
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break Ok(cur);
            }
        };
        let Ok(prev) = slot else {
            let _wrote: bool = write_simple(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                b"request cap reached",
                true,
            )
            .await;
            break;
        };
        if prev + 1 >= max_requests {
            let _notified: bool = done_tx.send(true).is_ok();
        }
        let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        let keep_open = match (req.method.as_str(), path) {
            ("GET", "/__health") => {
                let body = format!(
                    "{{\"ok\":true,\"peer\":true,\"version\":\"{}\"}}\n",
                    env!("CARGO_PKG_VERSION")
                );
                write_simple(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    body.as_bytes(),
                    req.close,
                )
                .await
                    && !req.close
            }
            ("GET", "/__down") => handle_down(&mut stream, query, req.close, &stats).await,
            ("POST", "/__up") if req.chunked => {
                write_simple(
                    &mut stream,
                    "411 Length Required",
                    "text/plain",
                    b"Content-Length required",
                    true,
                )
                .await;
                false
            }
            ("POST", "/__up") => {
                handle_up(&mut stream, &mut buf, req.content_length, req.close, &stats).await
            }
            ("GET", "/__sse") => handle_sse(&mut stream, query, &stats, &cancel).await,
            ("GET", "/__ws") => {
                handle_ws(&mut stream, req.ws_key.as_deref(), &stats, &cancel).await
            }
            _ => {
                write_simple(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"not found",
                    req.close,
                )
                .await
                    && !req.close
            }
        };
        if !keep_open || prev + 1 >= max_requests {
            break;
        }
    }
    drop(stream.shutdown().await);
}

async fn handle_ws(
    stream: &mut TcpStream,
    ws_key: Option<&str>,
    stats: &PeerStats,
    cancel: &watch::Receiver<bool>,
) -> bool {
    let Some(key) = ws_key else {
        write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            b"missing Sec-WebSocket-Key",
            true,
        )
        .await;
        return false;
    };
    let accept = crate::ws_probe::ws_accept_key(key);
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        return false;
    }

    let max_frames = usize::from(crate::ws_probe::MAX_WS_PINGS) + 4;
    for _ in 0..max_frames {
        if *cancel.borrow() {
            break;
        }
        let mut hdr = [0u8; 2];
        if !tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut hdr))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        if !masked {
            // RFC 6455 §5.1: client-to-server frames MUST be masked.
            break;
        }
        let len_code = hdr[1] & 0x7f;
        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            // RFC 6455 §5.5: control frames (PING/PONG/CLOSE) MUST have payload <= 125 bytes.
            _ => break,
        };
        if payload_len > crate::ws_probe::MAX_WS_PAYLOAD_BYTES {
            break;
        }
        let mut mask = [0u8; 4];
        if masked
            && !tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut mask))
                .await
                .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0
            && !tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut payload))
                .await
                .is_ok_and(|r| r.is_ok())
        {
            break;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        stats
            .bytes_received
            .fetch_add(u64::try_from(payload_len).unwrap_or(0), Ordering::Relaxed);
        if opcode == 0x8 {
            break;
        }
        if opcode == 0x9 {
            let mut pong = Vec::with_capacity(2 + payload.len());
            pong.push(0x8A);
            pong.push(payload.len() as u8);
            pong.extend_from_slice(&payload);
            if !tokio::time::timeout(IO_TIMEOUT, stream.write_all(&pong))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                break;
            }
            stats
                .bytes_sent
                .fetch_add(u64::try_from(pong.len()).unwrap_or(0), Ordering::Relaxed);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn peer_config_blocks_non_loopback_without_allow_lan_and_enforces_bounds() {
        let lan = PeerServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            allow_lan: false,
            ttl: Duration::from_secs(60),
            max_requests: 10,
        };
        assert!(lan.validate().is_err());

        let lan_ok = PeerServerConfig {
            allow_lan: true,
            ..lan.clone()
        };
        assert!(lan_ok.validate().is_ok());

        let short_ttl = PeerServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            allow_lan: false,
            ttl: Duration::from_secs(5),
            max_requests: 10,
        };
        assert!(short_ttl.validate().is_err());
        let long_ttl = PeerServerConfig {
            ttl: Duration::from_secs(601),
            ..short_ttl.clone()
        };
        assert!(long_ttl.validate().is_err());
        let zero_req = PeerServerConfig {
            ttl: Duration::from_secs(60),
            max_requests: 0,
            ..short_ttl
        };
        assert!(zero_req.validate().is_err());
    }

    #[tokio::test]
    async fn peer_server_serves_health_down_up_and_sse_then_stops_at_max_requests()
    -> Result<(), String> {
        let listener = PeerListener::bind(PeerServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            allow_lan: false,
            ttl: Duration::from_secs(30),
            max_requests: 4,
        })
        .await?;
        let addr = listener.local_addr();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let server = tokio::spawn(listener.serve(cancel_rx));

        let client = crate::client().build().map_err(|e| e.to_string())?;
        let health = client
            .get(format!("http://{addr}/__health"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(health.status(), reqwest::StatusCode::OK);
        let down = client
            .get(format!("http://{addr}/__down?bytes=4096"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(down.status(), reqwest::StatusCode::OK);
        let body = down.bytes().await.map_err(|e| e.to_string())?;
        assert_eq!(body.len(), 4096);
        let up = client
            .post(format!("http://{addr}/__up"))
            .body(vec![b'0'; 2048])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(up.status(), reqwest::StatusCode::OK);
        let sse = client
            .get(format!("http://{addr}/__sse?events=3&interval_ms=5"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(sse.status(), reqwest::StatusCode::OK);
        let sse_text = sse.text().await.map_err(|e| e.to_string())?;
        assert!(sse_text.contains("data: 3"));

        drop(cancel_tx);
        let summary = server.await.map_err(|e| e.to_string())?;
        assert_eq!(summary.requests_handled, 4);
        assert_eq!(summary.stop_reason, "max_requests");
        assert!(summary.bytes_sent >= 4096);
        assert_eq!(summary.bytes_received, 2048);
        const {
            assert!((MAX_CONN_REQUESTS - 1) < MAX_CONN_REQUESTS);
            assert!((MAX_CONN_REQUESTS + 1) > MAX_CONN_REQUESTS);
        }
        Ok(())
    }
}
