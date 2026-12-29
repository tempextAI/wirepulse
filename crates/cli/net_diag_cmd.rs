//! CLI handlers for network and local inference diagnostic probes:
//! - `tls` (deep TLS, negotiated KEX, middlebox fallback, and resumption audit)
//! - `proto` (HTTP/2 ALPN + RFC 9113 `SETTINGS` multiplex & stateless QUIC UDP/443)
//! - `local-probe` (zero-credential Ollama / MLX / oMLX / llama.cpp fleet radar)

use crate::{
    Result, denied,
    options::{Format, LocalProbeCommand, Options, ProtoCommand, Settings, TlsCommand},
    prometheus, report,
};
use serde_json::json;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use wirepulse_core::{
    LocalProbeGrant, MAX_DIAG_GRANT_DURATION, ProbePolicy, ProbeTarget, ProtoProbeGrant,
    TlsAuditGrant, default_local_hosts, redact_local_host_url, validate_local_host_url,
};

fn build_policy(args: &Options) -> ProbePolicy {
    ProbePolicy {
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    }
}

pub async fn run_tls(args: &Options, settings: &Settings, cmd: &TlsCommand) -> Result<ExitCode> {
    let policy = build_policy(args);
    let target = ProbeTarget::parse(&cmd.target, None, policy)?;
    if !target.https {
        return Err("`tls` audit requires an https:// target".into());
    }

    if args.dry_run {
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "target": if settings.private { serde_json::Value::Null } else { serde_json::Value::String(target.url) },
            "host": if settings.private { serde_json::Value::Null } else { serde_json::Value::String(target.host.clone()) },
            "port": target.port,
            "resumption": cmd.resumption,
            "privacy": settings.private,
        });
        if args.output.structured() {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            let host_lbl = if settings.private {
                "redacted"
            } else {
                &target.host
            };
            writeln!(
                out,
                "Dry run: TLS audit for {}:{} (resumption={})",
                host_lbl, target.port, cmd.resumption
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.offline {
        return denied(args, "Offline mode forbids TLS handshakes");
    }

    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let grant = TlsAuditGrant::new(target, settings.ip_family, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_resumption(cmd.resumption)
        .with_privacy(settings.private);
    let outcome = grant.run().await?;
    let code = u8::from(!outcome.ok);

    if args.output.structured() {
        report::response(&serde_json::to_value(&outcome)?, code)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "TLS Audit: {}:{} [{}]",
            outcome.host,
            outcome.port,
            if outcome.ok { "OK" } else { "FAILED" }
        )?;
        if outcome.ok {
            writeln!(
                out,
                "  Version: {}  Cipher: {}  ALPN: {}",
                outcome.protocol_version.as_deref().unwrap_or("unknown"),
                outcome.cipher_suite.as_deref().unwrap_or("unknown"),
                outcome.alpn.as_deref().unwrap_or("none"),
            )?;
            writeln!(
                out,
                "  KEX: {} (PQ: {}, PQ-middlebox-intolerant: {})  Chain: {}",
                outcome.key_exchange_group.as_deref().unwrap_or("unknown"),
                outcome.post_quantum_kex,
                outcome.pq_middlebox_intolerance,
                outcome.cert_chain_len,
            )?;
            if let Some(fp) = &outcome.leaf_sha256 {
                writeln!(out, "  Leaf SHA-256: {fp}")?;
            }
            if outcome.resumption_tested {
                writeln!(
                    out,
                    "  Resumption: {:?} (resumed_tls_ms={:?}, speedup_ms={:?})",
                    outcome.resumption_succeeded,
                    outcome.resumed_tls_ms,
                    outcome.resumption_speedup_ms,
                )?;
            }
        } else if let Some(err) = &outcome.error {
            writeln!(out, "  Error: {err}")?;
        }
    }
    Ok(ExitCode::from(code))
}

pub async fn run_proto(
    args: &Options,
    settings: &Settings,
    cmd: &ProtoCommand,
) -> Result<ExitCode> {
    let policy = build_policy(args);
    let target = ProbeTarget::parse(&cmd.target, None, policy)?;
    if !target.https {
        return Err("`proto` probe requires an https:// target".into());
    }

    if args.dry_run {
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "target": if settings.private { serde_json::Value::Null } else { serde_json::Value::String(target.url) },
            "host": if settings.private { serde_json::Value::Null } else { serde_json::Value::String(target.host.clone()) },
            "port": target.port,
            "quic_udp": cmd.quic_udp,
            "privacy": settings.private,
        });
        if args.output.structured() {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            let host_lbl = if settings.private {
                "redacted"
            } else {
                &target.host
            };
            writeln!(
                out,
                "Dry run: HTTP/2 + QUIC probe for {}:{} (quic_udp={})",
                host_lbl, target.port, cmd.quic_udp
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.offline {
        return denied(args, "Offline mode forbids protocol probes");
    }

    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let grant = ProtoProbeGrant::new(target, settings.ip_family, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_quic_udp(cmd.quic_udp)
        .with_privacy(settings.private);
    let outcome = grant.run().await?;
    let code = u8::from(!outcome.ok);

    if args.output.structured() {
        report::response(&serde_json::to_value(&outcome)?, code)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Proto Probe: {}:{} [{}]",
            outcome.host,
            outcome.port,
            if outcome.ok { "OK" } else { "FAILED" }
        )?;
        if outcome.ok {
            writeln!(
                out,
                "  ALPN: {}  HTTP/2: {} (downgrade: {})  MaxStreams: {:?}",
                outcome.alpn.as_deref().unwrap_or("none"),
                outcome.h2_negotiated,
                outcome.alpn_downgrade,
                outcome.h2_max_concurrent_streams,
            )?;
            if outcome.quic_probed {
                writeln!(
                    out,
                    "  QUIC UDP: reachable={:?} rtt_ms={:?} versions={:?} udp_443_blackhole={}",
                    outcome.quic_udp_reachable,
                    outcome.quic_udp_rtt_ms,
                    outcome.quic_versions,
                    outcome.udp_443_blackhole,
                )?;
            }
        } else if let Some(err) = &outcome.error {
            writeln!(out, "  Error: {err}")?;
        }
    }
    Ok(ExitCode::from(code))
}

pub async fn run_local_probe(
    args: &Options,
    settings: &Settings,
    cmd: &LocalProbeCommand,
) -> Result<ExitCode> {
    let allow_lan = cmd.allow_lan || args.allow_local;
    let hosts = if cmd.hosts.is_empty() {
        default_local_hosts()
    } else {
        cmd.hosts.clone()
    };
    for h in &hosts {
        validate_local_host_url(h, allow_lan)?;
    }

    if args.dry_run {
        let display_hosts: Vec<String> = hosts
            .iter()
            .map(|h| redact_local_host_url(h, settings.private).into_owned())
            .collect();
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "hosts": display_hosts,
            "allow_lan": allow_lan,
            "privacy": settings.private,
        });
        if args.output.structured() {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "Dry run: local-probe {} endpoint(s) (allow_lan={})",
                hosts.len(),
                allow_lan
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.offline {
        return denied(args, "Offline mode forbids local inference probes");
    }

    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let grant = LocalProbeGrant::new(hosts, allow_lan, duration)?.with_privacy(settings.private);
    let outcome = grant.run().await?;

    if args.output.chosen() == Some(Format::Prometheus) {
        let mut out = io::stdout().lock();
        prometheus::write_local_probe(&mut out, &outcome)?;
        return Ok(ExitCode::SUCCESS);
    }

    if args.output.structured() {
        report::response(&serde_json::to_value(&outcome)?, 0)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Local Inference Radar: {}/{} reachable, {} loaded model(s), {:.2} GiB VRAM",
            outcome.endpoints_reachable,
            outcome.endpoints_checked,
            outcome.total_loaded_models,
            outcome.total_vram_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        )?;
        for ep in &outcome.endpoints {
            if ep.reachable {
                writeln!(
                    out,
                    "  [OK] {} ({}) ttft={:.1}ms loaded={} total={}",
                    ep.url,
                    ep.runtime,
                    ep.ttft_ms.unwrap_or(0.0),
                    ep.loaded_count,
                    ep.available_count
                )?;
                for m in &ep.models {
                    writeln!(
                        out,
                        "    - {} (loaded={}, quant={})",
                        m.name,
                        m.loaded,
                        m.quantization.as_deref().unwrap_or("-")
                    )?;
                }
            } else {
                writeln!(
                    out,
                    "  [--] {} ({})",
                    ep.url,
                    ep.error.as_deref().unwrap_or("unreachable")
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
