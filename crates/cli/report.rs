use crate::{
    Result,
    history::{self, Filter, Run},
    options::{Format, Settings},
    prometheus,
    quality::{self, HistoryStats, Insights, Ranges},
    sla::{Assertions, Thresholds},
};
use serde_json::{Value, json};
use wirepulse_core::{
    HttpStepEvent, ProbeTarget, ProxyMode, Route, THEMES, TransferDirection, now_utc_rfc3339_ms,
    proxy_env_present, redacted_proxy_url, trace_id_from_raw,
};

pub fn json_line(value: &Value) -> Result<()> {
    let code = u8::from(
        value.get("ok") == Some(&Value::Bool(false))
            || value.get("passed") == Some(&Value::Bool(false)),
    );
    response(value, code)
}

/// Keep the original result fields for scripts that predate the service envelope.
pub fn response(value: &Value, code: u8) -> Result<()> {
    let mut map = value.as_object().cloned().unwrap_or_default();
    map.insert("schema".into(), json!("wirepulse.cli/v1"));
    map.insert("tool".into(), json!(env!("CARGO_PKG_NAME")));
    map.insert("version".into(), json!(wirepulse_core::VERSION));
    map.insert("ok".into(), json!(code == 0));
    map.insert(
        "status".into(),
        json!(if code == 0 { "ok" } else { "error" }),
    );
    map.insert("exit_code".into(), json!(code));
    map.insert("payload".into(), value.clone());
    write_record(&Value::Object(map))
}

fn write_record(value: &Value) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

pub(crate) fn csv_field(text: &str) -> std::borrow::Cow<'_, str> {
    let formula = text.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || text.trim_start().starts_with(['=', '+', '-', '@']);
    if formula || text.contains([',', '"', '\n', '\r']) {
        let escaped = text.replace('"', "\"\"");
        let prefix = if formula { "'" } else { "" };
        std::borrow::Cow::Owned(format!("\"{prefix}{escaped}\""))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

fn route_id_for(row: &Run, private: bool) -> &'static str {
    if private || row.data.profile.server.is_empty() {
        return "";
    }
    quality::hosts(&row.data)
        .and_then(|(down, up)| {
            Route::ALL
                .into_iter()
                .find(|r| r.download_host() == down && r.upload_host() == up)
        })
        .map_or("", Route::id)
}

fn opt_f64(value: Option<f64>, decimals: usize) -> String {
    value
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map_or_else(String::new, |v| format!("{v:.decimals$}"))
}

fn plain_csv(out: &mut impl std::io::Write, row: &Run, full: bool, private: bool) -> Result<()> {
    let m = &row.data;
    if !full {
        writeln!(
            out,
            "{},{:.1},{:.1},{:.2},{:.2},{:.1},{:.1}",
            csv_field(&row.tested_at),
            m.ping_ms,
            m.jitter_ms,
            m.download_mbps,
            m.upload_mbps,
            m.down_mb,
            m.up_mb
        )?;
        return Ok(());
    }
    let diag = m.diagnostics.as_ref();
    let loaded = diag.and_then(|d| d.loaded.as_ref());
    let retry = diag.map_or("", |d| if d.retry { "true" } else { "false" });
    writeln!(
        out,
        "{},{:.1},{:.1},{:.2},{:.2},{:.1},{:.1},{},{},{},{},{},{}",
        csv_field(&row.tested_at),
        m.ping_ms,
        m.jitter_ms,
        m.download_mbps,
        m.upload_mbps,
        m.down_mb,
        m.up_mb,
        csv_field(route_id_for(row, private)),
        opt_f64(diag.map(|d| d.download_ms), 1),
        opt_f64(diag.map(|d| d.upload_ms), 1),
        opt_f64(loaded.and_then(|l| l.download_ms), 1),
        opt_f64(loaded.and_then(|l| l.upload_ms), 1),
        retry,
    )?;
    Ok(())
}

fn plain(
    out: &mut impl std::io::Write,
    row: &Run,
    format: Format,
    csv_full: bool,
    private: bool,
) -> Result<()> {
    let m = &row.data;
    if matches!(format, Format::Csv) {
        return plain_csv(out, row, csv_full, private);
    }
    if format == Format::Pretty {
        writeln!(
            out,
            "WirePulse   {}\nJitter: {:.1} ms",
            row.tested_at, m.jitter_ms
        )?;
    }
    writeln!(
        out,
        "Ping: {:.1} ms\nDownload: {:.2} Mbps\nUpload: {:.2} Mbps",
        m.ping_ms, m.download_mbps, m.upload_mbps
    )?;
    if format == Format::Pretty {
        if !m.profile.isp.is_empty() && !m.profile.edge.is_empty() {
            writeln!(
                out,
                "Provider: {}   Edge: {}",
                m.profile.isp, m.profile.edge
            )?;
        } else if !m.profile.isp.is_empty() {
            writeln!(out, "Provider: {}", m.profile.isp)?;
        } else if !m.profile.server.is_empty() {
            writeln!(out, "Server: {}", m.profile.server)?;
        }
    }
    Ok(())
}

fn header(out: &mut impl std::io::Write, format: Format, csv_full: bool) -> Result<()> {
    if format == Format::Csv {
        if csv_full {
            writeln!(
                out,
                "tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,route,download_ms,upload_ms,loaded_down_ms,loaded_up_ms,retry"
            )?;
        } else {
            writeln!(
                out,
                "tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb"
            )?;
        }
    }
    Ok(())
}

fn proxy_summary(settings: &Settings) -> String {
    match &settings.transport.proxy {
        ProxyMode::None => "none".into(),
        ProxyMode::Environment => "env".into(),
        ProxyMode::Explicit(raw) => {
            if settings.private {
                "explicit (redacted)".into()
            } else {
                redacted_proxy_url(raw).unwrap_or_else(|| "explicit".into())
            }
        }
    }
}

pub fn preview(
    settings: &Settings,
    direction: TransferDirection,
    watch: Option<(u64, u16)>,
    streams: u8,
    peer: Option<&ProbeTarget>,
    traceparent: Option<&str>,
) -> Result<()> {
    let route = settings.route;
    let (raw_down, raw_up) = if peer.is_some() {
        wirepulse_core::payload(settings.size)?
    } else {
        route.payload(settings.size)?
    };
    let down = if direction.includes_download() {
        raw_down
    } else {
        0
    };
    let up = if direction.includes_upload() {
        raw_up
    } else {
        0
    };
    let retry = if settings.fallback && peer.is_none() {
        let alternate = wirepulse_core::Route::Nuremberg;
        let (alt_down, alt_up) = alternate.payload(settings.size)?;
        let r_down = if direction.includes_download() {
            alt_down
        } else {
            0
        };
        let r_up = if direction.includes_upload() {
            alt_up
        } else {
            0
        };
        Some(json!({"route":alternate.id(), "payload_mb":r_down + r_up,
            "down_mb":r_down, "up_mb":r_up, "echo_possible":false,
            "download_host":alternate.download_host(), "upload_host":alternate.upload_host()}))
    } else {
        None
    };
    let probes = if settings.loaded_latency {
        wirepulse_core::MAX_LOADED_PROBES_PER_DIRECTION
    } else {
        0
    };
    let (route_id, download_host, upload_host) = if let Some(p) = peer {
        ("peer", p.host.as_str(), p.host.as_str())
    } else {
        (route.id(), route.download_host(), route.upload_host())
    };
    let mut doc = json!({"ok":true,"dry_run":true,"direction":direction.as_str(),
        "streams":streams,
        "down_mb":down,"up_mb":up,"fallback":settings.fallback,"saved":false,
        "route":route_id, "download_host":download_host, "upload_host":upload_host,
        "payload_mb":down + up, "possible_retry":retry, "echo_possible":false,
        "loaded_latency":settings.loaded_latency, "max_extra_probes_per_direction":probes,
        "ip_family":settings.ip_family.as_str(),
        "proxied":settings.transport.is_proxied(),
        "proxy":proxy_summary(settings),
        "proxy_env_present":proxy_env_present(),
        "ca_certs_count":settings.transport.ca_certs.len(),
        "use_env_ca":settings.transport.use_env_ca,
        "traffic_note":"Payload excludes headers, metadata, probes, retry and reply traffic"});
    if let Some(map) = doc.as_object_mut() {
        if let Some(p) = peer {
            map.insert("peer".into(), json!(p.url));
        }
        if let Some(tid) = trace_id_from_raw(traceparent) {
            map.insert("trace_id".into(), json!(tid));
        }
        if let Some((interval_secs, iterations)) = watch {
            let iters = u64::from(iterations);
            map.insert(
                "watch".into(),
                json!({
                    "interval_secs": interval_secs,
                    "iterations": iterations,
                    "total_down_mb": u64::from(down) * iters,
                    "total_up_mb": u64::from(up) * iters,
                    "total_payload_mb": u64::from(down + up) * iters,
                }),
            );
        }
    }
    json_line(&doc)
}

pub(crate) fn history_stats(
    settings: &Settings,
    limit: usize,
    format: Format,
    filter: &Filter,
) -> Result<()> {
    let (total, matched, runs) =
        history::read_filtered(&settings.path, limit, settings.private, filter)?;
    let stats = HistoryStats::compute(&runs, settings.private);
    if matches!(format, Format::Json | Format::Ndjson) {
        return json_line(&json!({
            "ok": true,
            "total_runs": total,
            "matched_runs": matched,
            "analyzed_runs": stats.count,
            "privacy_mode": settings.private,
            "stats": stats,
        }));
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if format == Format::Prometheus {
        return prometheus::write_history_stats(&mut out, &stats, settings.private);
    }
    if format == Format::Csv {
        writeln!(out, "metric,count,min,p50,p95,max,mean,stddev")?;
        for (name, metric) in [
            ("ping_ms", &stats.ping_ms),
            ("jitter_ms", &stats.jitter_ms),
            ("download_mbps", &stats.download_mbps),
            ("upload_mbps", &stats.upload_mbps),
        ] {
            if let Some(m) = metric {
                writeln!(
                    out,
                    "{name},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2}",
                    m.count, m.min, m.p50, m.p95, m.max, m.mean, m.stddev
                )?;
            }
        }
        return Ok(());
    }
    let dash = if settings.ascii { "-" } else { "—" };
    writeln!(
        out,
        "WirePulse {dash} History Stats ({} analyzed of {matched} matching, {total} total)",
        stats.count
    )?;
    if stats.count == 0 {
        writeln!(out, "No matching saved tests.")?;
        return Ok(());
    }
    if let (Some(first), Some(last)) = (&stats.first_at, &stats.last_at) {
        writeln!(out, "Window: {first} -> {last}")?;
    }
    writeln!(
        out,
        "{:<15} {:>5} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}",
        "Metric", "N", "Min", "p50", "p95", "Max", "Mean", "StdDev"
    )?;
    for (label, metric) in [
        ("Ping (ms)", &stats.ping_ms),
        ("Jitter (ms)", &stats.jitter_ms),
        ("Download (Mbps)", &stats.download_mbps),
        ("Upload (Mbps)", &stats.upload_mbps),
    ] {
        if let Some(m) = metric {
            writeln!(
                out,
                "{label:<15} {:>5} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>8.2}",
                m.count, m.min, m.p50, m.p95, m.max, m.mean, m.stddev
            )?;
        }
    }
    if !stats.by_route.is_empty() {
        writeln!(out, "\nBy route:")?;
        for r in &stats.by_route {
            writeln!(
                out,
                "  {:<10} n={:<4} p50 ping {:>6.1} ms  down {:>7.2} Mbps  up {:>7.2} Mbps",
                r.route,
                r.count,
                r.median_ping_ms.unwrap_or(0.0),
                r.median_download_mbps.unwrap_or(0.0),
                r.median_upload_mbps.unwrap_or(0.0),
            )?;
        }
    }
    Ok(())
}

pub(crate) fn watch_summary_json(
    settings: &Settings,
    interval_secs: u64,
    iterations: u16,
    runs: &[Run],
    sla: &Thresholds,
    all_passed: bool,
) -> Result<()> {
    let stats = HistoryStats::compute(runs, settings.private);
    let run_insights: Vec<Insights> = runs
        .iter()
        .map(|row| Insights::new(&row.data, &[], settings.private))
        .collect();
    let mut doc = json!({
        "ok": all_passed,
        "watch": true,
        "interval_secs": interval_secs,
        "iterations": iterations,
        "completed": runs.len(),
        "privacy_mode": settings.private,
        "runs": runs,
        "insights": run_insights,
        "stats": stats,
    });
    if sla.any()
        && let Some(map) = doc.as_object_mut()
    {
        let per_run: Vec<Assertions> = runs.iter().map(|r| sla.evaluate(Some(r))).collect();
        map.insert(
            "assertions".into(),
            json!({ "passed": all_passed, "per_run": per_run }),
        );
    }
    response(&doc, u8::from(!all_passed))
}

pub(crate) fn stream_watch_summary(
    settings: &Settings,
    interval_secs: u64,
    iterations: u16,
    runs: &[Run],
    all_passed: bool,
) -> Result<()> {
    let stats = HistoryStats::compute(runs, settings.private);
    write_record(&json!({
        "event": "watch_summary",
        "ts_utc": now_utc_rfc3339_ms(),
        "ok": all_passed,
        "interval_secs": interval_secs,
        "iterations": iterations,
        "completed": runs.len(),
        "stats": stats,
    }))
}

pub(crate) fn watch_summary_text(settings: &Settings, runs: &[Run]) -> Result<()> {
    let stats = HistoryStats::compute(runs, settings.private);
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let sep = if settings.ascii { "|" } else { "·" };
    let p_p50 = stats.ping_ms.as_ref().map_or(0.0, |m| m.p50);
    let d_p50 = stats.download_mbps.as_ref().map_or(0.0, |m| m.p50);
    let u_p50 = stats.upload_mbps.as_ref().map_or(0.0, |m| m.p50);
    writeln!(
        out,
        "Watch summary ({} runs): p50 ping {p_p50:.1} ms {sep} down {d_p50:.2} Mbps {sep} up {u_p50:.2} Mbps",
        stats.count
    )?;
    Ok(())
}

pub fn stream_progress(p: &wirepulse_core::Progress, run_id: &str, elapsed_ms: f64) -> Result<()> {
    let progress = if p.progress.is_finite() {
        p.progress.clamp(0.0, 1.0)
    } else {
        0.0
    };
    write_record(&json!({
        "event": "progress",
        "run_id": run_id,
        "ts_utc": now_utc_rfc3339_ms(),
        "elapsed_ms": (elapsed_ms * 10.0).round() / 10.0,
        "phase": p.phase,
        "status": p.status,
        "progress": progress,
        "ping_ms": p.ping_ms,
        "download_mbps": p.download_mbps,
        "upload_mbps": p.upload_mbps,
    }))
}

pub fn stream_http_step(ev: &HttpStepEvent) -> Result<()> {
    let val = serde_json::to_value(ev)?;
    write_record(&val)
}

pub fn stream_cancelled(code: u8, run_id: &str, elapsed_ms: f64) -> Result<()> {
    write_record(&json!({
        "event": "cancelled",
        "run_id": run_id,
        "ts_utc": now_utc_rfc3339_ms(),
        "elapsed_ms": (elapsed_ms * 10.0).round() / 10.0,
        "ok": false,
        "exit_code": code,
        "error_class": "cancelled",
    }))
}

pub fn config_show(settings: &Settings, format: Format) -> Result<()> {
    let theme_name = THEMES.get(settings.theme).copied().unwrap_or("default");
    let s = &settings.sources;
    let entry =
        |val: Value, src: crate::options::Source| json!({ "value": val, "source": src.as_str() });
    let doc = json!({
        "ok": true,
        "config_path": s.config_path,
        "config_loaded": s.config_loaded,
        "config_source": s.config.as_str(),
        "settings": {
            "db": entry(json!(settings.path), s.db),
            "size": entry(json!(settings.size), s.size),
            "route": entry(json!(settings.route.id()), s.route),
            "ip_family": entry(json!(settings.ip_family.as_str()), s.ip_family),
            "proxy": entry(json!(proxy_summary(settings)), s.proxy),
            "ca_certs_count": entry(json!(settings.transport.ca_certs.len()), s.ca_certs),
            "use_env_ca": entry(json!(settings.transport.use_env_ca), s.ca_certs),
            "timeout_ms": entry(json!(settings.timeout.as_millis()), s.timeout),
            "theme": entry(json!(theme_name), s.theme),
            "privacy": entry(json!(settings.private), s.privacy),
            "save_mode": entry(json!(settings.save.as_str()), s.save),
            "fallback": entry(json!(settings.fallback), s.fallback),
            "loaded_latency": entry(json!(settings.loaded_latency), s.loaded_latency),
            "latency_trends": entry(json!(settings.latency), s.latency),
            "no_color": entry(json!(settings.no_color), s.no_color),
            "ascii": entry(json!(settings.ascii), s.ascii),
        }
    });
    if matches!(format, Format::Json | Format::Ndjson) {
        return json_line(&doc);
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "Config file: {} ({}, {})",
        s.config_path.display(),
        if s.config_loaded {
            "loaded"
        } else {
            "not found"
        },
        s.config.as_str()
    )?;
    for (k, v, src) in [
        ("db", settings.path.display().to_string(), s.db),
        ("size", format!("{} MB", settings.size), s.size),
        ("route", settings.route.id().to_owned(), s.route),
        (
            "ip_family",
            settings.ip_family.as_str().to_owned(),
            s.ip_family,
        ),
        ("proxy", proxy_summary(settings), s.proxy),
        (
            "ca_certs",
            format!(
                "{} file(s), env={}",
                settings.transport.ca_certs.len(),
                settings.transport.use_env_ca
            ),
            s.ca_certs,
        ),
        (
            "timeout_ms",
            settings.timeout.as_millis().to_string(),
            s.timeout,
        ),
        ("theme", theme_name.to_owned(), s.theme),
        ("privacy", settings.private.to_string(), s.privacy),
        ("save_mode", settings.save.as_str().to_owned(), s.save),
        ("fallback", settings.fallback.to_string(), s.fallback),
        (
            "loaded_latency",
            settings.loaded_latency.to_string(),
            s.loaded_latency,
        ),
        ("latency_trends", settings.latency.to_string(), s.latency),
        ("no_color", settings.no_color.to_string(), s.no_color),
        ("ascii", settings.ascii.to_string(), s.ascii),
    ] {
        writeln!(out, "{k:<15} {v}  [{}]", src.as_str())?;
    }
    Ok(())
}

fn print_lines(
    out: &mut impl std::io::Write,
    lines: Vec<(String, String)>,
    ascii: bool,
) -> Result<()> {
    for (label, value) in lines {
        if ascii {
            writeln!(out, "{label}: {}", value.replace(" · ", " | "))?;
        } else {
            writeln!(out, "{label}: {value}")?;
        }
    }
    Ok(())
}

pub fn result(
    row: &Run,
    settings: &Settings,
    format: Format,
    sla: &Thresholds,
    stream: bool,
    run_id: Option<&str>,
) -> Result<bool> {
    result_with_header(row, settings, format, sla, stream, run_id, true)
}

pub(crate) fn result_with_header(
    row: &Run,
    settings: &Settings,
    format: Format,
    sla: &Thresholds,
    stream: bool,
    run_id: Option<&str>,
    include_header: bool,
) -> Result<bool> {
    let assertions: Option<Assertions> = sla.any().then(|| sla.evaluate(Some(row)));
    let passed = assertions.as_ref().is_none_or(|a| a.passed);
    if format == Format::Prometheus {
        let mut out = std::io::stdout().lock();
        prometheus::write_run(&mut out, row, settings, assertions.as_ref())?;
        return Ok(passed);
    }
    if matches!(format, Format::Simple | Format::Csv) {
        let mut out = std::io::stdout().lock();
        if include_header {
            header(&mut out, format, false)?;
        }
        plain(&mut out, row, format, false, settings.private)?;
        if format == Format::Simple
            && let Some(check) = &assertions
        {
            use std::io::Write;
            writeln!(out, "Assertions: {}", check.summary_line())?;
        }
        return Ok(passed);
    }
    let diag = row.data.diagnostics.as_ref();
    let proxied = diag.is_some_and(|d| d.proxied);
    let prior = if settings.private || proxied {
        Vec::new()
    } else {
        // An unreadable older record must not turn a completed transfer into a
        // test failure or encourage a second transfer.
        match history::prior_matching(&settings.path, row, 20) {
            Ok(rows) => rows,
            Err(_) => {
                if !settings.quiet {
                    eprintln!("Baseline unavailable: could not read prior history");
                }
                Vec::new()
            }
        }
    };
    let insights = Insights::new(&row.data, &prior, settings.private);
    if matches!(format, Format::Json | Format::Ndjson) {
        let mut data = serde_json::to_value(row)?;
        if let Some(map) = data.as_object_mut() {
            if stream {
                map.insert("event".into(), json!("result"));
                map.insert("ts_utc".into(), json!(now_utc_rfc3339_ms()));
                if let Some(id) = run_id {
                    map.insert("run_id".into(), json!(id));
                }
            }
            if let Some(started) = diag.and_then(|d| d.started_at_utc.as_ref()) {
                map.insert("started_at_utc".into(), json!(started));
            }
            if let Some(finished) = diag.and_then(|d| d.finished_at_utc.as_ref()) {
                map.insert("finished_at_utc".into(), json!(finished));
            }
            map.insert("proxied".into(), json!(proxied));
            map.insert("proxy_env_present".into(), json!(proxy_env_present()));
            map.insert("insights".into(), serde_json::to_value(&insights)?);
            if let Some(check) = &assertions {
                map.insert("assertions".into(), serde_json::to_value(check)?);
            }
            map.insert("ok".into(), json!(passed));
            map.insert("version".into(), json!(wirepulse_core::VERSION));
            map.insert("saved".into(), json!(row.id != 0));
            map.insert("privacy_mode".into(), json!(settings.private));
            map.insert(
                "db_path".into(),
                if settings.private || row.id == 0 {
                    Value::Null
                } else {
                    json!(settings.path)
                },
            );
        }
        response(&data, u8::from(!passed))?;
        return Ok(passed);
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    plain(&mut out, row, format, false, settings.private)?;
    if proxied {
        writeln!(out, "Proxied: yes (excluded from direct baseline)")?;
    }
    print_lines(&mut out, insights.lines(&row.data), settings.ascii)?;
    if let Some(check) = &assertions {
        writeln!(out, "Assertions: {}", check.summary_line())?;
    }
    writeln!(
        out,
        "Saved: {}",
        if row.id != 0 {
            "yes"
        } else {
            "no (--save to keep)"
        }
    )?;
    Ok(passed)
}

pub fn history(
    settings: &Settings,
    limit: usize,
    format: Format,
    filter: &Filter,
    csv_full: bool,
    sla: &Thresholds,
) -> Result<bool> {
    let (total, matched, runs) =
        history::read_filtered(&settings.path, limit, settings.private, filter)?;
    let assertions: Option<Assertions> = sla.any().then(|| sla.evaluate(runs.first()));
    let passed = assertions.as_ref().is_none_or(|a| a.passed);
    if !matches!(format, Format::Json | Format::Pretty) {
        let mut out = std::io::stdout().lock();
        header(&mut out, format, csv_full)?;
        for row in &runs {
            if format == Format::Ndjson {
                serde_json::to_writer(&mut out, &json!(row))?;
                use std::io::Write;
                writeln!(out)?;
            } else {
                plain(&mut out, row, format, csv_full, settings.private)?;
            }
        }
        if format == Format::Ndjson
            && let Some(check) = &assertions
        {
            write_record(
                &json!({"event": "assertions", "passed": check.passed, "checks": check.checks}),
            )?;
        } else if format == Format::Simple
            && let Some(check) = &assertions
        {
            use std::io::Write;
            writeln!(out, "Assertions: {}", check.summary_line())?;
        }
        return Ok(passed);
    }
    let ranges = Ranges::history(&runs);
    let latest = runs.split_first().map(|(run, tail)| {
        let prior = if settings.private {
            Vec::new()
        } else {
            history::prior_matching(&settings.path, run, 20).unwrap_or_else(|_| tail.to_vec())
        };
        Insights::new(&run.data, &prior, settings.private)
    });
    let mut down = 0.0;
    let mut down_n = 0_usize;
    let mut up = 0.0;
    let mut up_n = 0_usize;
    let mut peak_down = 0.0_f64;
    let mut peak_up = 0.0_f64;
    for run in &runs {
        if run.data.download_mbps.is_finite() && run.data.download_mbps >= 0.0 {
            down += run.data.download_mbps;
            down_n += 1;
            peak_down = peak_down.max(run.data.download_mbps);
        }
        if run.data.upload_mbps.is_finite() && run.data.upload_mbps >= 0.0 {
            up += run.data.upload_mbps;
            up_n += 1;
            peak_up = peak_up.max(run.data.upload_mbps);
        }
    }
    let avg_down = down / down_n.max(1) as f64;
    let avg_up = up / up_n.max(1) as f64;
    if format == Format::Json {
        let mut obj = json!({
            "ok": passed,
            "total_runs": total,
            "matched_runs": matched,
            "shown_runs": runs.len(),
            "offset": filter.offset,
            "privacy_mode": settings.private,
            "runs": runs,
            "latest_insights": latest,
            "stats": {
                "ranges": ranges,
                "avg_download_mbps": avg_down,
                "avg_upload_mbps": avg_up,
                "peak_download_mbps": peak_down,
                "peak_upload_mbps": peak_up,
            }
        });
        if let Some(check) = &assertions
            && let Some(map) = obj.as_object_mut()
        {
            map.insert("assertions".into(), serde_json::to_value(check)?);
        }
        response(&obj, u8::from(!passed))?;
        return Ok(passed);
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if matched != total {
        writeln!(
            out,
            "WirePulse   {} of {matched} matching ({total} total)",
            runs.len()
        )?;
    } else {
        writeln!(out, "WirePulse   {} of {total} runs", runs.len())?;
    }
    if let Some(check) = &assertions {
        writeln!(out, "Assertions: {}", check.summary_line())?;
    }
    if runs.is_empty() {
        writeln!(out, "No saved tests.")?;
        return Ok(passed);
    }
    writeln!(
        out,
        "Average: {avg_down:.2} down / {avg_up:.2} up   Peak: {peak_down:.2} down / {peak_up:.2} up (Mbps)"
    )?;
    print_lines(&mut out, ranges.lines(), settings.ascii)?;
    if let (Some(info), Some(run)) = (latest, runs.first()) {
        writeln!(out, "Latest run:")?;
        print_lines(&mut out, info.lines(&run.data), settings.ascii)?;
    }
    for row in runs {
        writeln!(
            out,
            "{}  {:>7.1} ms   {:>9.2} down   {:>9.2} up",
            row.tested_at, row.data.ping_ms, row.data.download_mbps, row.data.upload_mbps
        )?;
    }
    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn csv_escapes_delimiters_and_formulas_while_json_line_serializes() -> Result<()> {
        assert_eq!(csv_field("2026-12-18 12:00"), "2026-12-18 12:00");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        let formula_in = "=SUM(1,2)";
        let formula_out = "\"'=SUM(1,2)\"";
        assert_eq!(csv_field(formula_in), formula_out);
        assert_eq!(csv_field("\t1"), "\"'\t1\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        json_line(&json!({"ok": true, "checked": 1}))?;
        json_line(&json!({"passed": false}))?;
        Ok(())
    }

    #[test]
    fn unreadable_optional_history_never_suppresses_a_completed_run() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut args = crate::Options::try_parse_from(["speed", "--no-save", "--offline"])?;
        args.db = Some(dir.path().join("legacy.db"));
        let settings = Settings::load(&args)?;
        let db = history::History::open(&settings.path)?;
        rusqlite::Connection::open(&settings.path)?.execute(
            "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,isp) VALUES ('old',9,80,20,x'FF')", [],
        )?;
        assert!(history::read(&settings.path, 500, false).is_err());
        let mut row = Run::now(wirepulse_core::Measurement::default());
        result(
            &row,
            &settings,
            Format::Pretty,
            &Thresholds::default(),
            false,
            None,
        )?;
        row.id = db.save(&row)?;
        result(
            &row,
            &settings,
            Format::Pretty,
            &Thresholds::default(),
            false,
            None,
        )?;
        let failing = Thresholds {
            min_down: Some(10.0),
            ..Default::default()
        };
        assert!(!result(
            &row,
            &settings,
            Format::Simple,
            &failing,
            false,
            None
        )?);
        let mut buf = Vec::new();
        header(&mut buf, Format::Csv, true)?;
        row.data.profile.server = "speed.cloudflare.com".into();
        plain(&mut buf, &row, Format::Csv, true, false)?;
        let csv_full = String::from_utf8(buf).map_err(|e| e.to_string())?;
        assert!(csv_full.contains("loaded_down_ms") && csv_full.contains("cloudflare"));
        stream_progress(
            &wirepulse_core::Progress::default(),
            "0123456789abcdef",
            12.3,
        )?;
        stream_http_step(&wirepulse_core::HttpStepEvent {
            event: "http_step".into(),
            run_id: "0123456789abcdef".into(),
            ts_utc: "2026-12-20T23:00:00.000Z".into(),
            elapsed_ms: 1.5,
            phase: "ping".into(),
            method: "GET".into(),
            host: "redacted".into(),
            http_status: Some(200),
            bytes: 0,
            duration_ms: 1.5,
            proxied: false,
            trace_id: None,
            error_class: None,
        })?;
        stream_cancelled(130, "0123456789abcdef", 15.0)?;
        config_show(&settings, Format::Pretty)?;
        assert_eq!(history::read(&settings.path, 1, false)?.0, 2);
        Ok(())
    }
}
