//! Bounded, unprivileged network hop trace (`--hops`) using the OS `traceroute`
//! or `tracert` utility on an already-validated pinned IP address.
//!
//! Never runs by default, never invokes a shell, never passes hostnames (only
//! canonical `IpAddr` strings), enforces a strict output size cap and timeout,
//! and preserves `#![forbid(unsafe_code)]`.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Maximum TTL hops probed per endpoint.
pub const MAX_HOPS: u8 = 20;
/// Maximum stdout bytes read from the OS hop-trace tool (64 KiB).
pub const MAX_HOP_TRACE_OUTPUT_BYTES: usize = 64 * 1024;
/// Hard wall-clock deadline for one endpoint hop trace.
pub const HOP_TRACE_TIMEOUT: Duration = Duration::from_secs(12);

/// One hop row parsed from OS `traceroute` / `tracert` output.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HopEntry {
    pub hop: u8,
    pub ip: Option<String>,
    pub rtt_ms: Option<f64>,
}

/// Bounded path-routing summary for one probed endpoint.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HopTrace {
    pub hop_count: u8,
    pub reached_target: bool,
    pub hops: Vec<HopEntry>,
}

/// Remove intermediate and destination IP addresses while preserving hop count and RTTs.
pub fn redact_hop_trace(trace: &mut HopTrace) {
    for entry in &mut trace.hops {
        entry.ip = None;
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn parse_ms_token(tok: &str) -> Option<f64> {
    if tok == "<1" {
        return Some(0.5);
    }
    let cleaned = tok.trim_end_matches("ms");
    let v = cleaned.parse::<f64>().ok()?;
    (v.is_finite() && (0.0..=60_000.0).contains(&v)).then_some(round1(v))
}

fn parse_hop_line(line: &str) -> Option<HopEntry> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let hop = tokens.first()?.parse::<u8>().ok()?;
    if hop == 0 || hop > MAX_HOPS {
        return None;
    }
    let rest = tokens.get(1..)?;
    if rest.is_empty() {
        return None;
    }

    let mut ip: Option<String> = None;
    let mut rtt_ms: Option<f64> = None;
    let mut saw_star = false;

    let mut idx = 0;
    for _ in 0..rest.len() {
        let Some(&tok) = rest.get(idx) else {
            break;
        };
        if tok == "*" {
            saw_star = true;
            idx += 1;
            continue;
        }
        if ip.is_none() {
            let trimmed = tok.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']'));
            if let Ok(parsed) = trimmed.parse::<IpAddr>() {
                ip = Some(parsed.to_canonical().to_string());
                idx += 1;
                continue;
            }
        }
        if rtt_ms.is_none() {
            let next_is_ms = rest
                .get(idx + 1)
                .is_some_and(|n| n.eq_ignore_ascii_case("ms"));
            if next_is_ms {
                if let Some(ms) = parse_ms_token(tok) {
                    rtt_ms = Some(ms);
                    idx += 2;
                    continue;
                }
            } else if tok.ends_with("ms")
                && let Some(ms) = parse_ms_token(tok)
            {
                rtt_ms = Some(ms);
                idx += 1;
                continue;
            }
        }
        idx += 1;
    }

    if ip.is_none() && rtt_ms.is_none() && !saw_star {
        return None;
    }

    Some(HopEntry { hop, ip, rtt_ms })
}

/// Parse bounded `traceroute` (macOS/Linux/BSD) or `tracert` (Windows) stdout.
pub fn parse_traceroute_output(output: &str, target_ip: IpAddr) -> Option<HopTrace> {
    let canonical_target = target_ip.to_canonical();
    let mut hops = Vec::new();
    let mut reached_target = false;

    for line in output.lines().take(128) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(entry) = parse_hop_line(trimmed) {
            if entry
                .ip
                .as_deref()
                .and_then(|s| s.parse::<IpAddr>().ok())
                .is_some_and(|addr| addr.to_canonical() == canonical_target)
            {
                reached_target = true;
            }
            hops.push(entry);
            if hops.len() >= usize::from(MAX_HOPS) {
                break;
            }
        }
    }

    if hops.is_empty() {
        return None;
    }

    let hop_count = hops.last().map(|h| h.hop).unwrap_or(0).min(MAX_HOPS);

    Some(HopTrace {
        hop_count,
        reached_target,
        hops,
    })
}

fn traceroute_command(target_ip: IpAddr) -> (&'static str, Vec<String>) {
    let canonical = target_ip.to_canonical();
    let ip = canonical.to_string();
    let max_hops = MAX_HOPS.to_string();
    #[cfg(target_os = "windows")]
    {
        (
            "tracert",
            vec![
                "-d".into(),
                "-h".into(),
                max_hops,
                "-w".into(),
                "1000".into(),
                ip,
            ],
        )
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let bin = if canonical.is_ipv6() {
            "traceroute6"
        } else {
            "traceroute"
        };
        (
            bin,
            vec![
                "-n".into(),
                "-q".into(),
                "1".into(),
                "-w".into(),
                "1".into(),
                "-m".into(),
                max_hops,
                ip,
            ],
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "freebsd")))]
    {
        let family = if canonical.is_ipv6() { "-6" } else { "-4" };
        (
            "traceroute",
            vec![
                family.into(),
                "-n".into(),
                "-q".into(),
                "1".into(),
                "-w".into(),
                "1".into(),
                "-m".into(),
                max_hops,
                "--".into(),
                ip,
            ],
        )
    }
}

/// Run a bounded, non-shell OS hop trace against an already-validated pinned IP.
/// Preserves partial hops captured before `HOP_TRACE_TIMEOUT` and returns `None`
/// cleanly if the OS utility is absent or emits no valid hop lines.
pub async fn trace_hops(target_ip: IpAddr, privacy: bool) -> Option<HopTrace> {
    let (bin, args) = traceroute_command(target_ip);
    let mut cmd = Command::new(bin);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_HOP_TRACE_OUTPUT_BYTES).unwrap_or(u64::MAX);
    let mut limited = stdout.take(cap);
    let finished = tokio::time::timeout(HOP_TRACE_TIMEOUT, async {
        drop(limited.read_to_end(&mut bytes).await);
        // Close our read end of stdout before waiting so a noisy traceroute
        // exceeding MAX_HOP_TRACE_OUTPUT_BYTES gets EPIPE instead of blocking.
        drop(limited);
        drop(child.wait().await);
    })
    .await
    .is_ok();
    if !finished {
        drop(child.start_kill());
        drop(tokio::time::timeout(Duration::from_millis(500), child.wait()).await);
    }

    let text = String::from_utf8_lossy(&bytes);
    let mut trace = parse_traceroute_output(&text, target_ip)?;
    if privacy {
        redact_hop_trace(&mut trace);
    }
    Some(trace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_macos_linux_and_windows_traceroute_outputs_with_privacy_redaction()
    -> Result<(), &'static str> {
        let target_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let unix_sample = "\
traceroute to 198.51.100.10 (198.51.100.10), 20 hops max, 40 byte packets
 1  192.0.2.1  1.421 ms
 2  *
 3  203.0.113.5  8.654 ms
 4  198.51.100.10  14.210 ms
";
        let mut parsed =
            parse_traceroute_output(unix_sample, target_v4).ok_or("expected unix trace")?;
        assert_eq!(parsed.hop_count, 4);
        assert!(parsed.reached_target);
        assert_eq!(parsed.hops.len(), 4);
        assert_eq!(
            parsed.hops.first().and_then(|h| h.ip.as_deref()),
            Some("192.0.2.1")
        );
        assert_eq!(parsed.hops.first().and_then(|h| h.rtt_ms), Some(1.4));
        assert_eq!(parsed.hops.get(1).and_then(|h| h.ip.as_deref()), None);
        assert_eq!(parsed.hops.get(1).and_then(|h| h.rtt_ms), None);
        assert_eq!(parsed.hops.get(3).and_then(|h| h.rtt_ms), Some(14.2));

        redact_hop_trace(&mut parsed);
        assert!(parsed.hops.iter().all(|h| h.ip.is_none()));
        assert_eq!(parsed.hop_count, 4);
        assert!(parsed.reached_target);

        let windows_sample = "\
Tracing route to 198.51.100.10 over a maximum of 20 hops:

  1    <1 ms    <1 ms    <1 ms  192.0.2.1
  2     *        *        *     Request timed out.
  3    12 ms    13 ms    12 ms  198.51.100.10

Trace complete.
";
        let win =
            parse_traceroute_output(windows_sample, target_v4).ok_or("expected windows trace")?;
        assert_eq!(win.hop_count, 3);
        assert!(win.reached_target);
        assert_eq!(win.hops.first().and_then(|h| h.rtt_ms), Some(0.5));
        assert_eq!(
            win.hops.get(2).and_then(|h| h.ip.as_deref()),
            Some("198.51.100.10")
        );

        let target_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let v6_sample = "\
traceroute6 to 2001:db8::1 from 2001:db8::2, 20 hops max
 1  2001:db8::fe  2.1 ms
 2  2001:db8::1  11.9 ms
";
        let v6 = parse_traceroute_output(v6_sample, target_v6).ok_or("expected v6 trace")?;
        assert_eq!(v6.hop_count, 2);
        assert!(v6.reached_target);
        Ok(())
    }

    #[test]
    fn malformed_empty_and_unreached_outputs_handle_gracefully() -> Result<(), &'static str> {
        let target = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        assert!(parse_traceroute_output("", target).is_none());
        assert!(parse_traceroute_output("traceroute: unknown host\n", target).is_none());
        assert!(
            parse_traceroute_output("0 192.0.2.1 1.0 ms\n21 192.0.2.2 2.0 ms\n", target).is_none()
        );

        let partial = " 1  192.0.2.1  1.5 ms\n 2  *\n";
        let trace = parse_traceroute_output(partial, target).ok_or("expected partial trace")?;
        assert_eq!(trace.hop_count, 2);
        assert!(!trace.reached_target);

        let (bin, args) = traceroute_command(target);
        assert!(!bin.is_empty());
        assert!(args.iter().any(|a| a == "198.51.100.99"));

        // IPv4-mapped IPv6 addresses must canonicalize to IPv4 before selecting binary/family flags.
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 99).to_ipv6_mapped());
        let (mapped_bin, mapped_args) = traceroute_command(mapped);
        assert_eq!(mapped_bin, bin);
        assert_eq!(mapped_args, args);
        Ok(())
    }

    #[tokio::test]
    async fn trace_hops_on_loopback_stays_local_and_honors_privacy() -> Result<(), &'static str> {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Always assert the privacy redaction contract directly even on hosts lacking `traceroute`.
        let mut synthetic =
            parse_traceroute_output(" 1  127.0.0.1  0.2 ms\n", loopback).ok_or("parse loopback")?;
        assert_eq!(synthetic.hop_count, 1);
        assert!(synthetic.reached_target);
        assert_eq!(synthetic.hops[0].ip.as_deref(), Some("127.0.0.1"));
        redact_hop_trace(&mut synthetic);
        assert!(synthetic.hops.iter().all(|h| h.ip.is_none()));

        if let Some(trace) = trace_hops(loopback, true).await {
            assert!(trace.hop_count <= MAX_HOPS);
            assert!(
                trace.hops.iter().all(|h| h.ip.is_none()),
                "privacy=true must strip every hop IP"
            );
        }
        Ok(())
    }
}
