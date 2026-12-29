//! Deep TLS handshake, negotiated key-exchange group (classical `X25519` /
//! `secp256r1` / `secp384r1` under the default cross-platform `ring` backend,
//! plus ML-KEM detection and middlebox fallback when using an ML-KEM crypto
//! provider), leaf SHA-256 certificate fingerprinting, and TLS session
//! resumption speedup audit.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero credentials, SSRF-pinned via
//! `probe::resolve_pinned`, fails closed when proxied, and isolated from
//! ambient `SSL_CERT_*` unless the operator opted into `--use-env-ca`.

use crate::{
    IpFamily,
    probe::{ProbeErrorClass, ProbePolicy, ProbeTarget, SAMPLE_TIMEOUT, resolve_pinned, round1},
    transport::TransportConfig,
};
use rustls::HandshakeKind;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const H2_TICKET_PREFACE: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// Options controlling one single-use deep TLS / PQ / resumption audit.
#[derive(Clone, Debug, Default)]
pub struct TlsAuditOptions {
    pub ip_family: IpFamily,
    pub transport: TransportConfig,
    pub policy: ProbePolicy,
    pub test_resumption: bool,
    pub privacy: bool,
}

/// Structured output from a deep TLS & Post-Quantum handshake audit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TlsAuditReport {
    pub target: String,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ip: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher_suite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_exchange_group: Option<String>,
    pub post_quantum_kex: bool,
    pub pq_middlebox_intolerance: bool,
    pub cert_chain_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ms: Option<f64>,
    pub resumption_tested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resumption_succeeded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resumed_tls_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resumption_speedup_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct HandshakeOutcome {
    protocol_version: Option<String>,
    cipher_suite: Option<String>,
    alpn: Option<String>,
    key_exchange_group: Option<String>,
    post_quantum_kex: bool,
    cert_chain_len: usize,
    leaf_sha256: Option<String>,
    resumed: bool,
    tcp_ms: f64,
    tls_ms: f64,
}

fn sha256_hex(der: &[u8]) -> Option<String> {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13()?;
    let digest = suite.common.hash_provider.hash(der);
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        if write!(hex, "{b:02x}").is_err() {
            return None;
        }
    }
    Some(hex)
}

pub(crate) fn is_pq_group_name(name: &str) -> bool {
    name.to_ascii_uppercase().contains("MLKEM")
}

/// Read post-handshake records briefly so TLS 1.3 servers can deliver
/// `NewSessionTicket` frames into `rustls`'s in-memory session cache before
/// the second connection tests resumption.
async fn ingest_post_handshake_ticket(
    tls_stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    host: &str,
    alpn: Option<&str>,
) {
    let probe_bytes = if alpn == Some("h2") {
        H2_TICKET_PREFACE.to_vec()
    } else {
        format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
    };
    drop(
        tokio::time::timeout(
            Duration::from_millis(400),
            tls_stream.write_all(&probe_bytes),
        )
        .await,
    );
    let mut drain = vec![0u8; 512];
    drop(tokio::time::timeout(Duration::from_millis(500), tls_stream.read(&mut drain)).await);
}

async fn perform_tls_handshake(
    pinned: SocketAddr,
    host: &str,
    tls_cfg: Arc<rustls::ClientConfig>,
    collect_ticket: bool,
) -> Result<HandshakeOutcome, (ProbeErrorClass, String, Option<f64>)> {
    let tcp_start = Instant::now();
    let tcp = match tokio::time::timeout(SAMPLE_TIMEOUT, TcpStream::connect(pinned)).await {
        Ok(Ok(stream)) => stream,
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
    let connector = TlsConnector::from(tls_cfg);
    let mut tls_stream =
        match tokio::time::timeout(SAMPLE_TIMEOUT, connector.connect(server_name, tcp)).await {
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

    let (
        protocol_version,
        cipher_suite,
        alpn,
        key_exchange_group,
        post_quantum_kex,
        cert_chain_len,
        leaf_sha256,
        resumed,
    ) = {
        let (_, conn) = tls_stream.get_ref();
        let pv = conn.protocol_version().map(|v| format!("{v:?}"));
        let cs = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()));
        let alpn = conn
            .alpn_protocol()
            .map(|a| String::from_utf8_lossy(a).into_owned());
        let kex = conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()));
        let pq = kex.as_deref().is_some_and(is_pq_group_name);
        let certs = conn.peer_certificates().unwrap_or(&[]);
        let chain_len = certs.len();
        let leaf = certs.first().and_then(|c| sha256_hex(c.as_ref()));
        let resumed = matches!(conn.handshake_kind(), Some(HandshakeKind::Resumed));
        (pv, cs, alpn, kex, pq, chain_len, leaf, resumed)
    };

    if collect_ticket {
        ingest_post_handshake_ticket(&mut tls_stream, host, alpn.as_deref()).await;
    }

    Ok(HandshakeOutcome {
        protocol_version,
        cipher_suite,
        alpn,
        key_exchange_group,
        post_quantum_kex,
        cert_chain_len,
        leaf_sha256,
        resumed,
        tcp_ms,
        tls_ms,
    })
}

fn fail_report(
    target: &ProbeTarget,
    resolved_ip: Option<String>,
    tcp_ms: Option<f64>,
    resumption_tested: bool,
    class: ProbeErrorClass,
    msg: String,
) -> TlsAuditReport {
    TlsAuditReport {
        target: target.label.clone(),
        host: target.host.clone(),
        port: target.port,
        resolved_ip,
        ok: false,
        protocol_version: None,
        cipher_suite: None,
        alpn: None,
        key_exchange_group: None,
        post_quantum_kex: false,
        pq_middlebox_intolerance: false,
        cert_chain_len: 0,
        leaf_sha256: None,
        tcp_ms: tcp_ms.map(round1),
        tls_ms: None,
        resumption_tested,
        resumption_succeeded: None,
        resumed_tls_ms: None,
        resumption_speedup_ms: None,
        error_class: Some(class),
        error: Some(msg),
    }
}

/// Execute a single bounded deep TLS, PQ hybrid key-exchange, and optional
/// session-resumption audit against an SSRF-validated direct HTTPS target.
pub async fn audit_tls(target: &ProbeTarget, opts: &TlsAuditOptions) -> TlsAuditReport {
    if !target.https {
        return fail_report(
            target,
            None,
            None,
            opts.test_resumption,
            ProbeErrorClass::Tls,
            "Deep TLS audit requires an https:// target".into(),
        );
    }

    let validated = match opts.transport.validate() {
        Ok(v) => v,
        Err(e) => {
            return fail_report(
                target,
                None,
                None,
                opts.test_resumption,
                ProbeErrorClass::Tls,
                e.to_string(),
            );
        }
    };

    // Fail closed if proxy routing is configured rather than silently bypassing operator policy.
    match validated.proxy_for_url(&target.url) {
        Ok(Some(_)) => {
            return fail_report(
                target,
                None,
                None,
                opts.test_resumption,
                ProbeErrorClass::Proxy,
                "Deep TLS audit requires a direct connection; omit --proxy and --use-env-proxy"
                    .into(),
            );
        }
        Err(e) => {
            return fail_report(
                target,
                None,
                None,
                opts.test_resumption,
                ProbeErrorClass::Proxy,
                e.to_string(),
            );
        }
        Ok(None) => {}
    }

    let (pinned, _dns_ms) = match resolve_pinned(target, opts.ip_family, opts.policy).await {
        Ok(pair) => pair,
        Err((_, class, msg)) => {
            return fail_report(target, None, None, opts.test_resumption, class, msg);
        }
    };
    let resolved_ip = (!opts.privacy).then(|| pinned.ip().to_string());

    let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let pq_cfg =
        match validated.build_rustls_config_with_options(alpn.clone(), false, opts.test_resumption)
        {
            Ok(c) => c,
            Err(e) => {
                return fail_report(
                    target,
                    resolved_ip,
                    None,
                    opts.test_resumption,
                    ProbeErrorClass::Tls,
                    e.to_string(),
                );
            }
        };

    let pq_offered = pq_cfg
        .crypto_provider()
        .kx_groups
        .iter()
        .any(|g| is_pq_group_name(&format!("{:?}", g.name())));

    let (primary, pq_middlebox_intolerance, active_cfg) = match perform_tls_handshake(
        pinned,
        &target.host,
        Arc::clone(&pq_cfg),
        opts.test_resumption,
    )
    .await
    {
        Ok(h) => (h, false, pq_cfg),
        // Retry classical-only on TLS errors OR TLS timeouts after TCP succeeded
        // only when ML-KEM was actually offered (prevents false positives under ring).
        Err((
            class @ (ProbeErrorClass::Tls | ProbeErrorClass::Timeout),
            primary_err,
            Some(tcp_ms),
        )) if pq_offered => {
            let Ok(classical_cfg) =
                validated.build_rustls_config_with_options(alpn, true, opts.test_resumption)
            else {
                return fail_report(
                    target,
                    resolved_ip,
                    Some(tcp_ms),
                    opts.test_resumption,
                    class,
                    primary_err,
                );
            };
            match perform_tls_handshake(
                pinned,
                &target.host,
                Arc::clone(&classical_cfg),
                opts.test_resumption,
            )
            .await
            {
                Ok(h) => (h, true, classical_cfg),
                Err(_) => {
                    return fail_report(
                        target,
                        resolved_ip,
                        Some(tcp_ms),
                        opts.test_resumption,
                        class,
                        primary_err,
                    );
                }
            }
        }
        Err((class, msg, tcp_ms)) => {
            return fail_report(
                target,
                resolved_ip,
                tcp_ms,
                opts.test_resumption,
                class,
                msg,
            );
        }
    };

    let (resumption_succeeded, resumed_tls_ms, resumption_speedup_ms) = if opts.test_resumption {
        match perform_tls_handshake(pinned, &target.host, active_cfg, false).await {
            Ok(second) => {
                let speedup = second
                    .resumed
                    .then(|| round1((primary.tls_ms - second.tls_ms).max(0.0)));
                (Some(second.resumed), Some(round1(second.tls_ms)), speedup)
            }
            Err(_) => (Some(false), None, None),
        }
    } else {
        (None, None, None)
    };

    TlsAuditReport {
        target: target.label.clone(),
        host: target.host.clone(),
        port: target.port,
        resolved_ip,
        ok: true,
        protocol_version: primary.protocol_version,
        cipher_suite: primary.cipher_suite,
        alpn: primary.alpn,
        key_exchange_group: primary.key_exchange_group,
        post_quantum_kex: primary.post_quantum_kex,
        pq_middlebox_intolerance,
        cert_chain_len: primary.cert_chain_len,
        leaf_sha256: primary.leaf_sha256,
        tcp_ms: Some(round1(primary.tcp_ms)),
        tls_ms: Some(round1(primary.tls_ms)),
        resumption_tested: opts.test_resumption,
        resumption_succeeded,
        resumed_tls_ms,
        resumption_speedup_ms,
        error_class: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::ProxyMode;

    #[test]
    fn sha256_hex_and_pq_group_detection_match_vectors() -> Result<(), String> {
        let empty_hash = sha256_hex(b"").ok_or_else(|| "sha256 unavailable".to_owned())?;
        assert_eq!(
            empty_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(is_pq_group_name("X25519MLKEM768"));
        assert!(is_pq_group_name("secp256r1mlkem768"));
        assert!(!is_pq_group_name("X25519"));
        assert!(!is_pq_group_name("secp256r1"));
        Ok(())
    }

    #[tokio::test]
    async fn tls_audit_refuses_plaintext_proxy_and_ssrf_loopback_by_default() -> Result<(), String>
    {
        let http_target = ProbeTarget::parse(
            "http://127.0.0.1:8080/",
            Some("Plain"),
            ProbePolicy {
                allow_local: true,
                allow_insecure_http: true,
            },
        )
        .map_err(|e| e.to_string())?;
        let plain_rep = audit_tls(&http_target, &TlsAuditOptions::default()).await;
        assert!(!plain_rep.ok);
        assert_eq!(plain_rep.error_class, Some(ProbeErrorClass::Tls));

        let blocked_target = ProbeTarget::parse(
            "https://127.0.0.1:443/",
            Some("Loopback"),
            ProbePolicy {
                allow_local: true,
                allow_insecure_http: false,
            },
        )
        .map_err(|e| e.to_string())?;
        let ssrf_rep = audit_tls(
            &blocked_target,
            &TlsAuditOptions {
                policy: ProbePolicy::default(),
                privacy: true,
                ..TlsAuditOptions::default()
            },
        )
        .await;
        assert!(!ssrf_rep.ok);
        assert_eq!(ssrf_rep.error_class, Some(ProbeErrorClass::SsrfBlocked));
        assert!(ssrf_rep.resolved_ip.is_none());

        // Proxied audit fails closed rather than bypassing proxy policy.
        let proxied_rep = audit_tls(
            &blocked_target,
            &TlsAuditOptions {
                transport: TransportConfig {
                    proxy: ProxyMode::Explicit("http://127.0.0.1:8888".into()),
                    ..TransportConfig::default()
                },
                policy: ProbePolicy {
                    allow_local: true,
                    allow_insecure_http: false,
                },
                ..TlsAuditOptions::default()
            },
        )
        .await;
        assert!(!proxied_rep.ok);
        assert_eq!(proxied_rep.error_class, Some(ProbeErrorClass::Proxy));
        Ok(())
    }
}
