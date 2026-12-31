//! Path & DNS deep profiler (`wirepulse path`):
//! - RFC 8305 Happy-Eyeballs IPv4 vs IPv6 parallel TCP connect race
//! - Pure-Rust RFC 1035 DNS wire-format A/AAAA query over opt-in DoH to detect
//!   OS-stub vs DoH Anycast PoP drift (`anycast_drift_detected`).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero new external dependencies,
//! SSRF-checked on every resolved IP, fails closed when proxied, and isolated
//! from ambient `SSL_CERT_*` unless `--use-env-ca` is opted in.

use crate::{
    IpFamily,
    probe::{ProbeErrorClass, ProbePolicy, ProbeTarget, SAMPLE_TIMEOUT, round1, validate_ip},
    transport::{TransportConfig, ValidatedTransport},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Default public DoH resolver used only when the caller explicitly passes `--doh`.
pub const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";
/// Maximum DoH wire response size accepted (`16 KiB`).
const MAX_DOH_RESPONSE_BYTES: usize = 16 * 1024;

/// Options for one single-use Happy-Eyeballs path and DNS drift probe.
#[derive(Clone, Debug, Default)]
pub struct PathProbeOptions {
    pub policy: ProbePolicy,
    pub transport: TransportConfig,
    /// Optional DoH endpoint URL (`None` skips DoH comparison).
    pub doh_url: Option<String>,
    pub privacy: bool,
}

/// Measured Happy-Eyeballs dual-stack race and optional DoH Anycast drift report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PathProbeReport {
    pub scope: String,
    pub host: String,
    pub port: u16,
    pub ok: bool,
    pub dual_stack_available: bool,
    pub ipv4_resolved: usize,
    pub ipv6_resolved: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_tcp_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_tcp_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub winner_family: Option<String>,
    /// Positive when IPv6 TCP connect was slower than IPv4 (`ipv6 - ipv4`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v6_penalty_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os_ips: Vec<String>,
    pub doh_probed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_ips: Vec<String>,
    pub anycast_drift_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Build a minimal RFC 1035 wire-format DNS query for `qname` and `qtype`
/// (`1` = `A`, `28` = `AAAA`) with RD=1 and non-PII transaction ID.
pub fn build_dns_query(qname: &str, qtype: u16, txid: u16) -> Result<Vec<u8>, String> {
    let trimmed = qname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Invalid DNS query hostname length".into());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err("Invalid DNS label in hostname".into());
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    while offset < buf.len() && steps < 128 {
        steps += 1;
        let len = buf[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (offset + 2 <= buf.len()).then_some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None; // RFC 1035 reserved label type bits
        }
        let step = usize::from(len) + 1;
        offset = offset.checked_add(step)?;
    }
    None
}

/// Parse RFC 1035 `A` (`1`) and `AAAA` (`28`) answer records from a DNS wire response.
#[must_use]
pub fn parse_dns_response(buf: &[u8]) -> Option<Vec<IpAddr>> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None; // Require QR=1 response with RCODE=0 (NOERROR)
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount > 8 {
        return None;
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let mut offset = 12usize;

    for _ in 0..qdcount {
        offset = skip_dns_name(buf, offset)?;
        offset = offset.checked_add(4)?;
        if offset > buf.len() {
            return None;
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount.min(32) {
        offset = skip_dns_name(buf, offset)?;
        if offset + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rclass = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]));
        offset += 10;
        if offset + rdlen > buf.len() {
            return None;
        }
        let rdata = &buf[offset..offset + rdlen];
        offset += rdlen;
        if rclass != 1 {
            continue;
        }
        if rtype == 1 && rdata.len() == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        } else if rtype == 28 && rdata.len() == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
    }
    Some(ips)
}

async fn time_tcp_connect(sa: SocketAddr) -> Option<f64> {
    let start = Instant::now();
    let res = tokio::time::timeout(SAMPLE_TIMEOUT, TcpStream::connect(sa)).await;
    if matches!(res, Ok(Ok(_))) {
        Some(round1(start.elapsed().as_secs_f64() * 1000.0))
    } else {
        None
    }
}

async fn resolve_both_families(
    target: &ProbeTarget,
    policy: ProbePolicy,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), (ProbeErrorClass, String)> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        validate_ip(ip, policy.allow_local)
            .map_err(|r| (ProbeErrorClass::SsrfBlocked, r.to_owned()))?;
        let sa = SocketAddr::new(ip, target.port);
        return if ip.is_ipv4() {
            Ok((vec![sa], Vec::new()))
        } else {
            Ok((Vec::new(), vec![sa]))
        };
    }

    let iter = tokio::time::timeout(
        SAMPLE_TIMEOUT,
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|e| {
        (
            ProbeErrorClass::Timeout,
            format!("DNS lookup timed out ({e})"),
        )
    })?
    .map_err(|e| {
        (
            ProbeErrorClass::Dns,
            format!("DNS lookup failed: {}", e.kind()),
        )
    })?;

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for sa in iter {
        validate_ip(sa.ip(), policy.allow_local)
            .map_err(|r| (ProbeErrorClass::SsrfBlocked, r.to_owned()))?;
        if sa.is_ipv4() {
            v4.push(sa);
        } else {
            v6.push(sa);
        }
    }
    if v4.is_empty() && v6.is_empty() {
        return Err((ProbeErrorClass::Dns, "DNS returned no addresses".into()));
    }
    Ok((v4, v6))
}

async fn query_doh_one(
    client: &reqwest::Client,
    doh_url: &str,
    host: &str,
    qtype: u16,
) -> Result<(Vec<IpAddr>, f64), String> {
    let pkt = build_dns_query(host, qtype, 0x4200 ^ qtype)?;
    let start = Instant::now();
    let mut resp = client
        .post(doh_url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(pkt)
        .send()
        .await
        .map_err(|e| {
            format!(
                "DoH request failed ({})",
                if e.is_timeout() {
                    "timeout"
                } else {
                    "transport"
                }
            )
        })?;
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    if !resp.status().is_success() {
        return Err(format!(
            "DoH server returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    let mut body = Vec::with_capacity(512);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        format!(
            "DoH body read failed ({})",
            if e.is_timeout() {
                "timeout"
            } else {
                "transport"
            }
        )
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_DOH_RESPONSE_BYTES {
            return Err("DoH response exceeded 16 KiB safety cap".into());
        }
        body.extend_from_slice(&chunk);
    }
    let ips = parse_dns_response(&body).ok_or_else(|| "Malformed DoH wire response".to_owned())?;
    Ok((ips, elapsed))
}

async fn run_doh_comparison(
    validated: &ValidatedTransport,
    doh_raw: &str,
    host: &str,
    policy: ProbePolicy,
) -> Result<(Vec<IpAddr>, f64), (ProbeErrorClass, String)> {
    let doh_target = ProbeTarget::parse(doh_raw, None, policy)
        .map_err(|msg| (ProbeErrorClass::SsrfBlocked, msg))?;
    if matches!(
        validated.proxy_for_url(&doh_target.url),
        Ok(Some(_)) | Err(_)
    ) {
        return Err((
            ProbeErrorClass::Proxy,
            "Direct DoH comparison does not support HTTP proxies".into(),
        ));
    }
    let (pinned, _) = crate::probe::resolve_pinned(&doh_target, IpFamily::Auto, policy)
        .await
        .map_err(|(_, class, msg)| (class, msg))?;
    let base = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(4))
        .user_agent(concat!("wirepulse/", env!("CARGO_PKG_VERSION")))
        .resolve(&doh_target.host, pinned);
    let client = validated
        .apply_to_reqwest_with_proxy(base, None)
        .map_err(|e| (ProbeErrorClass::Tls, e.to_string()))?
        .build()
        .map_err(|e| {
            (
                ProbeErrorClass::Tls,
                format!(
                    "DoH client build failed ({})",
                    if e.is_builder() { "builder" } else { "init" }
                ),
            )
        })?;

    let (a_res, aaaa_res) = tokio::join!(
        query_doh_one(&client, &doh_target.url, host, 1),
        query_doh_one(&client, &doh_target.url, host, 28),
    );
    let mut all = Vec::new();
    let mut best_ms: Option<f64> = None;
    for (ips, ms) in [a_res, aaaa_res].into_iter().flatten() {
        all.extend(ips);
        best_ms = Some(best_ms.map_or(ms, |prev| prev.min(ms)));
    }
    let ms = best_ms.ok_or_else(|| {
        (
            ProbeErrorClass::Dns,
            "DoH A and AAAA queries both failed".to_owned(),
        )
    })?;
    Ok((all, round1(ms)))
}

fn fail_path_report(
    target: &ProbeTarget,
    privacy: bool,
    class: ProbeErrorClass,
    msg: String,
) -> PathProbeReport {
    PathProbeReport {
        scope: "path_dns_only".into(),
        host: if privacy {
            "redacted".into()
        } else {
            target.host.clone()
        },
        port: target.port,
        ok: false,
        dual_stack_available: false,
        ipv4_resolved: 0,
        ipv6_resolved: 0,
        ipv4_tcp_ms: None,
        ipv6_tcp_ms: None,
        winner_family: None,
        v6_penalty_ms: None,
        os_ips: Vec::new(),
        doh_probed: false,
        doh_ms: None,
        doh_ips: Vec::new(),
        anycast_drift_detected: false,
        error_class: Some(class),
        error: Some(msg),
    }
}

/// Run one Happy-Eyeballs IPv4 vs IPv6 race and optional DoH Anycast drift comparison.
pub async fn probe_path(target: &ProbeTarget, opts: &PathProbeOptions) -> PathProbeReport {
    let validated = match opts.transport.validate() {
        Ok(v) => v,
        Err(e) => {
            return fail_path_report(target, opts.privacy, ProbeErrorClass::Tls, e.to_string());
        }
    };
    if matches!(validated.proxy_for_url(&target.url), Ok(Some(_)) | Err(_)) {
        return fail_path_report(
            target,
            opts.privacy,
            ProbeErrorClass::Proxy,
            "Direct path/DNS probes do not support HTTP proxies".into(),
        );
    }

    let (v4_list, v6_list) = match resolve_both_families(target, opts.policy).await {
        Ok(pair) => pair,
        Err((class, msg)) => return fail_path_report(target, opts.privacy, class, msg),
    };

    let (v4_ms, v6_ms) = tokio::join!(
        async {
            match v4_list.first().copied() {
                Some(sa) => time_tcp_connect(sa).await,
                None => None,
            }
        },
        async {
            match v6_list.first().copied() {
                Some(sa) => time_tcp_connect(sa).await,
                None => None,
            }
        }
    );

    let winner_family = match (v4_ms, v6_ms) {
        (Some(a), Some(b)) => Some(if b <= a { "ipv6" } else { "ipv4" }.to_owned()),
        (Some(_), None) => Some("ipv4".into()),
        (None, Some(_)) => Some("ipv6".into()),
        (None, None) => None,
    };
    let v6_penalty_ms = match (v4_ms, v6_ms) {
        (Some(a), Some(b)) => Some(round1(b - a)),
        _ => None,
    };

    let os_ip_set: BTreeSet<IpAddr> = v4_list
        .iter()
        .chain(v6_list.iter())
        .map(SocketAddr::ip)
        .collect();

    let (doh_probed, doh_ms, doh_ip_set, doh_err) = match opts.doh_url.as_deref() {
        Some(doh_url) if target.host.parse::<IpAddr>().is_err() => {
            match run_doh_comparison(&validated, doh_url, &target.host, opts.policy).await {
                Ok((ips, ms)) => (
                    true,
                    Some(ms),
                    ips.into_iter().collect::<BTreeSet<_>>(),
                    None,
                ),
                Err((cls, msg)) => (true, None, BTreeSet::new(), Some((cls, msg))),
            }
        }
        _ => (false, None, BTreeSet::new(), None),
    };

    let anycast_drift_detected =
        doh_probed && !doh_ip_set.is_empty() && os_ip_set.is_disjoint(&doh_ip_set);
    let tcp_ok = v4_ms.is_some() || v6_ms.is_some();
    let ok = tcp_ok && doh_err.is_none();
    let (error_class, error) = if !tcp_ok {
        (
            Some(ProbeErrorClass::Connect),
            Some("Both IPv4 and IPv6 TCP connect attempts failed".into()),
        )
    } else if let Some((cls, msg)) = doh_err {
        (Some(cls), Some(msg))
    } else {
        (None, None)
    };

    PathProbeReport {
        scope: "path_dns_only".into(),
        host: if opts.privacy {
            "redacted".into()
        } else {
            target.host.clone()
        },
        port: target.port,
        ok,
        dual_stack_available: !v4_list.is_empty() && !v6_list.is_empty(),
        ipv4_resolved: v4_list.len(),
        ipv6_resolved: v6_list.len(),
        ipv4_tcp_ms: v4_ms,
        ipv6_tcp_ms: v6_ms,
        winner_family,
        v6_penalty_ms,
        os_ips: if opts.privacy {
            Vec::new()
        } else {
            os_ip_set.iter().map(ToString::to_string).collect()
        },
        doh_probed,
        doh_ms,
        doh_ips: if opts.privacy {
            Vec::new()
        } else {
            doh_ip_set.iter().map(ToString::to_string).collect()
        },
        anycast_drift_detected,
        error_class,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn dns_query_builder_and_response_parser_round_trip_a_and_aaaa() -> Result<(), String> {
        let query = build_dns_query("api.example.com", 1, 0x1234)?;
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert!(build_dns_query("", 1, 1).is_err());

        // Construct a synthetic RFC 1035 response with 1 A (198.51.100.7) and 1 AAAA (2001:db8::1).
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT=2
        // Answer 1: compressed pointer 0xC00C, TYPE A, CLASS IN, TTL 60, RDLEN 4
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
        // Answer 2: compressed pointer 0xC00C, TYPE AAAA, CLASS IN, TTL 60, RDLEN 16
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 1,
        ]);
        let ips = parse_dns_response(&resp).ok_or("failed to parse DNS response")?;
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0], IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!(
            ips[1],
            IpAddr::V6(
                "2001:db8::1"
                    .parse()
                    .map_err(|e: std::net::AddrParseError| e.to_string())?
            )
        );
        Ok(())
    }

    #[tokio::test]
    async fn path_probe_measures_loopback_ipv4_connect_and_redacts_privacy() -> Result<(), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let target = ProbeTarget::parse(&format!("http://{addr}"), None, policy)?;
        let rep = probe_path(
            &target,
            &PathProbeOptions {
                policy,
                privacy: true,
                ..PathProbeOptions::default()
            },
        )
        .await;
        let _ = accept_task.await;

        assert!(rep.ok);
        assert_eq!(rep.winner_family.as_deref(), Some("ipv4"));
        assert!(rep.ipv4_tcp_ms.is_some());
        assert_eq!(rep.host, "redacted");
        assert!(rep.os_ips.is_empty());
        Ok(())
    }
}
