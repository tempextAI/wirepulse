//! CLI handler for credential-free SSE cadence and proxy-buffering probes (`sse`).

use crate::{
    Result,
    options::{Format, Options, Settings, SseCommand},
    prometheus, report, trace_file,
};
use serde_json::json;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use wirepulse_core::{
    MAX_SSE_DURATION, ProbePolicy, ProbeTarget, SseGrant, SseReport, proxy_env_present,
    trace_id_from_raw,
};

fn fmt_opt_ms(v: Option<f64>) -> String {
    v.map_or_else(|| "-".into(), |ms| format!("{ms:.1} ms"))
}

fn print_dry_run(
    target: &ProbeTarget,
    cmd: &SseCommand,
    settings: &Settings,
    traceparent: Option<&str>,
    format: Format,
) -> Result<()> {
    let payload = json!({
        "ok": true,
        "dry_run": true,
        "scope": "sse_transport_cadence_only",
        "measures_inference": false,
        "target": target.url,
        "host": target.host,
        "max_events": cmd.max_events,
        "ip_family": settings.ip_family.as_str(),
        "proxied": settings.transport.is_proxied(),
        "proxy_env_present": proxy_env_present(),
        "trace_id": trace_id_from_raw(traceparent),
        "note": "Measures SSE transport cadence and proxy buffering only. Discards all event payloads immediately and sends no credentials."
    });
    if matches!(format, Format::Json | Format::Ndjson) {
        return report::json_line(&payload);
    }
    let mut out = io::stdout().lock();
    let sep = if settings.ascii { "-" } else { "—" };
    writeln!(
        out,
        "Dry run {sep} SSE cadence probe ({}, max {} events, IP: {})",
        target.url,
        cmd.max_events,
        settings.ip_family.as_str()
    )?;
    Ok(())
}

fn print_sse_report(rep: &SseReport, format: Format, ascii: bool, private: bool) -> Result<()> {
    if matches!(format, Format::Json | Format::Ndjson) {
        let mut val = serde_json::to_value(rep)?;
        if let Some(map) = val.as_object_mut() {
            map.insert("ok".into(), json!(rep.ok));
        }
        return report::response(&val, u8::from(!rep.ok));
    }
    let mut out = io::stdout().lock();
    if format == Format::Prometheus {
        return prometheus::write_sse(&mut out, rep, private);
    }
    if format == Format::Csv {
        writeln!(
            out,
            "host,ok,http_status,is_event_stream,unexpected_compression,events_received,ttfe_ms,p50_gap_ms,p95_gap_ms,max_gap_ms,burst_ratio,buffering_suspected"
        )?;
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{}",
            report::csv_field(&rep.host),
            rep.ok,
            rep.http_status.map_or_else(String::new, |c| c.to_string()),
            rep.is_event_stream,
            rep.unexpected_compression,
            rep.events_received,
            rep.ttfe_ms.map_or_else(String::new, |v| format!("{v:.1}")),
            rep.p50_gap_ms
                .map_or_else(String::new, |v| format!("{v:.1}")),
            rep.p95_gap_ms
                .map_or_else(String::new, |v| format!("{v:.1}")),
            rep.max_gap_ms
                .map_or_else(String::new, |v| format!("{v:.1}")),
            rep.burst_ratio
                .map_or_else(String::new, |v| format!("{v:.2}")),
            rep.buffering_suspected,
        )?;
        return Ok(());
    }
    if format == Format::Simple {
        writeln!(
            out,
            "{}\tok={}\tevents={}\tttfe={}\tp50={}\tp95={}\tburst={}\tbuffering={}",
            rep.host,
            rep.ok,
            rep.events_received,
            rep.ttfe_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}ms")),
            rep.p50_gap_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}ms")),
            rep.p95_gap_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}ms")),
            rep.burst_ratio
                .map_or_else(|| "-".into(), |v| format!("{v:.2}")),
            rep.buffering_suspected,
        )?;
        return Ok(());
    }
    let sep = if ascii { "-" } else { "—" };
    writeln!(
        out,
        "SSE cadence probe {sep} {} (transport only, zero payload retention)",
        rep.host
    )?;
    writeln!(
        out,
        "Status: {}   HTTP: {}   Events: {}   Bytes: {}",
        if rep.ok { "ok" } else { "error" },
        rep.http_status
            .map_or_else(|| "-".into(), |c| c.to_string()),
        rep.events_received,
        rep.bytes_read
    )?;
    writeln!(
        out,
        "TTFE: {}   Gap p50: {}   p95: {}   Max: {}",
        fmt_opt_ms(rep.ttfe_ms),
        fmt_opt_ms(rep.p50_gap_ms),
        fmt_opt_ms(rep.p95_gap_ms),
        fmt_opt_ms(rep.max_gap_ms),
    )?;
    if let Some(burst) = rep.burst_ratio {
        writeln!(out, "Burst ratio (<=2 ms): {:.0}%", burst * 100.0)?;
    }
    writeln!(
        out,
        "Buffering suspected: {}{}",
        if rep.buffering_suspected { "yes" } else { "no" },
        rep.buffering_reason
            .as_deref()
            .map_or_else(String::new, |r| format!(" ({r})")),
    )?;
    if let Some(err) = &rep.error {
        writeln!(out, "Error: {err}")?;
    }
    Ok(())
}

pub async fn run(args: &Options, settings: &Settings, cmd: &SseCommand) -> Result<ExitCode> {
    let policy = ProbePolicy {
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    };
    let target = ProbeTarget::parse(&cmd.url, None, policy)?;
    let traceparent = trace_file::resolve_traceparent(args)?;
    let format = args.output.chosen().unwrap_or_default();

    if args.dry_run {
        print_dry_run(&target, cmd, settings, traceparent.as_deref(), format)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids SSE network probes");
    }
    if args.no_save && args.trace_file.is_some() {
        return crate::denied(args, "--no-save forbids writing --trace-file");
    }

    let timeout = settings.timeout.min(MAX_SSE_DURATION);
    let mut grant = SseGrant::new(target, cmd.max_events, settings.ip_family, policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private);
    if let Some(tp) = traceparent.clone() {
        grant = grant.with_traceparent(tp)?;
    }
    let report = grant.run().await?;
    if let (Some(path), Some(tp)) = (args.trace_file.as_deref(), traceparent.as_deref()) {
        trace_file::write_trace_file(path, tp, "sse", None)?;
    }
    print_sse_report(&report, format, settings.ascii, settings.private)?;
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
