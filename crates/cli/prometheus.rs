//! Zero-dependency Prometheus / OpenMetrics text exposition formatter.

use crate::{
    Result,
    history::Run,
    options::Settings,
    quality::{self, HistoryStats},
    sla::Assertions,
};
use std::io::Write;
use wirepulse_core::{
    ProbeReport, Route, SseReport,
    ai_accounts::{QuotaSnapshot, redact_identifier},
    compute_responsiveness,
};

fn metric_prefix() -> String {
    env!("CARGO_PKG_NAME").replace('-', "_")
}

fn escape_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn format_labels(labels: &[(&str, &str)]) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let mut out = String::from("{");
    for (idx, (k, v)) in labels.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&escape_label(v));
        out.push('"');
    }
    out.push('}');
    out
}

fn write_single_gauge(
    out: &mut impl Write,
    name: &str,
    help: &str,
    labels: &[(&str, &str)],
    value: f64,
) -> Result<()> {
    if !value.is_finite() {
        return Ok(());
    }
    writeln!(out, "# HELP {name} {help}")?;
    writeln!(out, "# TYPE {name} gauge")?;
    writeln!(out, "{name}{} {value}", format_labels(labels))?;
    Ok(())
}

fn write_series_gauge(
    out: &mut impl Write,
    name: &str,
    help: &str,
    samples: &[(Vec<(&str, String)>, f64)],
) -> Result<()> {
    let finite: Vec<_> = samples.iter().filter(|(_, v)| v.is_finite()).collect();
    if finite.is_empty() {
        return Ok(());
    }
    writeln!(out, "# HELP {name} {help}")?;
    writeln!(out, "# TYPE {name} gauge")?;
    for (labels, val) in finite {
        let refs: Vec<(&str, &str)> = labels.iter().map(|(k, v)| (*k, v.as_str())).collect();
        writeln!(out, "{name}{} {val}", format_labels(&refs))?;
    }
    Ok(())
}

fn run_route_label(row: &Run, private: bool) -> &'static str {
    if private {
        return "redacted";
    }
    if row.data.profile.server == "peer" {
        return "peer";
    }
    quality::hosts(&row.data)
        .and_then(|(down, up)| {
            Route::ALL
                .into_iter()
                .find(|r| r.download_host() == down && r.upload_host() == up)
        })
        .map_or("unknown", Route::id)
}

/// Emit Prometheus text metrics for one completed speed test measurement.
pub fn write_run(
    out: &mut impl Write,
    row: &Run,
    settings: &Settings,
    assertions: Option<&Assertions>,
) -> Result<()> {
    let prefix = metric_prefix();
    let route = run_route_label(row, settings.private);
    let labels = [("route", route)];
    let m = &row.data;
    write_single_gauge(
        out,
        &format!("{prefix}_ping_ms"),
        "Median idle HTTP latency in milliseconds.",
        &labels,
        m.ping_ms,
    )?;
    write_single_gauge(
        out,
        &format!("{prefix}_jitter_ms"),
        "Mean absolute successive HTTP RTT variation in milliseconds.",
        &labels,
        m.jitter_ms,
    )?;
    if m.down_mb > 0.0 {
        write_single_gauge(
            out,
            &format!("{prefix}_download_mbps"),
            "Measured download throughput in decimal megabits per second.",
            &labels,
            m.download_mbps,
        )?;
    }
    if m.up_mb > 0.0 {
        write_single_gauge(
            out,
            &format!("{prefix}_upload_mbps"),
            "Measured upload throughput in decimal megabits per second.",
            &labels,
            m.upload_mbps,
        )?;
    }
    write_single_gauge(
        out,
        &format!("{prefix}_down_mb"),
        "Download payload budget in decimal megabytes.",
        &labels,
        m.down_mb,
    )?;
    write_single_gauge(
        out,
        &format!("{prefix}_up_mb"),
        "Upload payload budget in decimal megabytes.",
        &labels,
        m.up_mb,
    )?;
    let diag = m.diagnostics.as_ref();
    write_single_gauge(
        out,
        &format!("{prefix}_streams"),
        "Parallel HTTP transfer stream count.",
        &labels,
        f64::from(diag.and_then(|d| d.streams).unwrap_or(1)),
    )?;
    let loaded = diag.and_then(|d| d.loaded.as_ref());
    if let Some(down_ms) = loaded.and_then(|l| l.download_ms) {
        write_single_gauge(
            out,
            &format!("{prefix}_loaded_download_ms"),
            "Median loaded HTTP latency during download in milliseconds.",
            &labels,
            down_ms,
        )?;
    }
    if let Some(up_ms) = loaded.and_then(|l| l.upload_ms) {
        write_single_gauge(
            out,
            &format!("{prefix}_loaded_upload_ms"),
            "Median loaded HTTP latency during upload in milliseconds.",
            &labels,
            up_ms,
        )?;
    }
    if let Some(resp) = compute_responsiveness(
        m.ping_ms,
        loaded.and_then(|l| l.download_ms),
        loaded.and_then(|l| l.upload_ms),
    ) {
        write_single_gauge(
            out,
            &format!("{prefix}_rpm_idle"),
            "Idle round-trips per minute derived from median ping.",
            &labels,
            f64::from(resp.rpm_idle),
        )?;
        if let Some(working) = resp.rpm_working {
            write_single_gauge(
                out,
                &format!("{prefix}_rpm_working"),
                "Working round-trips per minute under load.",
                &labels,
                f64::from(working),
            )?;
        }
        if let Some(added) = resp.max_added_ms {
            write_single_gauge(
                out,
                &format!("{prefix}_bufferbloat_added_ms"),
                "Maximum added latency under load in milliseconds.",
                &labels,
                added,
            )?;
        }
    }
    if let Some(check) = assertions {
        write_single_gauge(
            out,
            &format!("{prefix}_sla_passed"),
            "1 if all configured SLA threshold assertions passed, else 0.",
            &labels,
            if check.passed { 1.0 } else { 0.0 },
        )?;
    }
    Ok(())
}

/// Emit Prometheus text metrics for offline SQLite history statistics.
pub fn write_history_stats(
    out: &mut impl Write,
    stats: &HistoryStats,
    private: bool,
) -> Result<()> {
    let prefix = metric_prefix();
    write_single_gauge(
        out,
        &format!("{prefix}_history_runs_analyzed"),
        "Number of matching saved runs analyzed.",
        &[],
        stats.count as f64,
    )?;
    let mut stat_samples = Vec::new();
    for (metric, data) in [
        ("ping_ms", &stats.ping_ms),
        ("jitter_ms", &stats.jitter_ms),
        ("download_mbps", &stats.download_mbps),
        ("upload_mbps", &stats.upload_mbps),
    ] {
        if let Some(m) = data {
            for (stat, val) in [
                ("min", m.min),
                ("p50", m.p50),
                ("p95", m.p95),
                ("max", m.max),
                ("mean", m.mean),
                ("stddev", m.stddev),
            ] {
                stat_samples.push((
                    vec![("metric", metric.to_owned()), ("stat", stat.to_owned())],
                    val,
                ));
            }
        }
    }
    write_series_gauge(
        out,
        &format!("{prefix}_history_stat"),
        "Aggregate offline history statistics across analyzed speed tests.",
        &stat_samples,
    )?;
    if !private && !stats.by_route.is_empty() {
        let cap = stats.by_route.len();
        let mut counts = Vec::with_capacity(cap);
        let mut pings = Vec::with_capacity(cap);
        let mut downs = Vec::with_capacity(cap);
        let mut ups = Vec::with_capacity(cap);
        for r in &stats.by_route {
            let lbl = vec![("route", r.route.clone())];
            counts.push((lbl.clone(), r.count as f64));
            if let Some(v) = r.median_ping_ms {
                pings.push((lbl.clone(), v));
            }
            if let Some(v) = r.median_download_mbps {
                downs.push((lbl.clone(), v));
            }
            if let Some(v) = r.median_upload_mbps {
                ups.push((lbl, v));
            }
        }
        write_series_gauge(
            out,
            &format!("{prefix}_history_route_runs"),
            "Saved speed test count per route.",
            &counts,
        )?;
        write_series_gauge(
            out,
            &format!("{prefix}_history_route_p50_ping_ms"),
            "Median ping in milliseconds per route.",
            &pings,
        )?;
        write_series_gauge(
            out,
            &format!("{prefix}_history_route_p50_download_mbps"),
            "Median download throughput in Mbps per route.",
            &downs,
        )?;
        write_series_gauge(
            out,
            &format!("{prefix}_history_route_p50_upload_mbps"),
            "Median upload throughput in Mbps per route.",
            &ups,
        )?;
    }
    Ok(())
}

/// Emit Prometheus text metrics for an edge transport probe report.
pub fn write_probe(out: &mut impl Write, report: &ProbeReport, private: bool) -> Result<()> {
    let prefix = metric_prefix();
    let cap = report.results.len();
    let mut up = Vec::with_capacity(cap);
    let mut qos = Vec::with_capacity(cap);
    let mut warm = Vec::with_capacity(cap);
    let mut p95 = Vec::with_capacity(cap);
    let mut loss = Vec::with_capacity(cap);
    let mut dns = Vec::with_capacity(cap);
    let mut tcp = Vec::with_capacity(cap);
    let mut tls = Vec::with_capacity(cap);

    for (idx, item) in report.results.iter().enumerate() {
        let (target_lbl, host_lbl) = if private {
            (format!("target_{}", idx + 1), "redacted".to_owned())
        } else {
            (item.label.clone(), item.host.clone())
        };
        let lbl = vec![("target", target_lbl), ("host", host_lbl)];
        up.push((lbl.clone(), if item.transport_ok { 1.0 } else { 0.0 }));
        qos.push((lbl.clone(), f64::from(item.qos.score)));
        loss.push((lbl.clone(), item.loss_pct));
        if let Some(v) = item.warm_median_ms.or(item.cold_ms) {
            warm.push((lbl.clone(), v));
        }
        if let Some(v) = item.p95_ms {
            p95.push((lbl.clone(), v));
        }
        if let Some(v) = item.dns_ms {
            dns.push((lbl.clone(), v));
        }
        if let Some(v) = item.tcp_ms {
            tcp.push((lbl.clone(), v));
        }
        if let Some(v) = item.tls_ms {
            tls.push((lbl, v));
        }
    }

    write_series_gauge(
        out,
        &format!("{prefix}_probe_up"),
        "1 if edge transport probe succeeded, else 0.",
        &up,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_qos_score"),
        "Transport-only QoS score (0-100).",
        &qos,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_warm_median_ms"),
        "Median warm HTTP HEAD latency in milliseconds.",
        &warm,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_p95_ms"),
        "95th percentile HTTP HEAD latency in milliseconds.",
        &p95,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_loss_pct"),
        "Percentage of failed probe samples.",
        &loss,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_dns_ms"),
        "DNS resolution latency in milliseconds.",
        &dns,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_tcp_ms"),
        "TCP handshake latency in milliseconds.",
        &tcp,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_probe_tls_ms"),
        "TLS handshake latency in milliseconds.",
        &tls,
    )?;
    Ok(())
}

/// Emit Prometheus text metrics for an SSE cadence and buffering probe.
pub fn write_sse(out: &mut impl Write, report: &SseReport, private: bool) -> Result<()> {
    let prefix = metric_prefix();
    let host = if private {
        "redacted"
    } else {
        report.host.as_str()
    };
    let labels = [("host", host)];
    write_single_gauge(
        out,
        &format!("{prefix}_sse_up"),
        "1 if SSE cadence probe received at least one event cleanly, else 0.",
        &labels,
        if report.ok { 1.0 } else { 0.0 },
    )?;
    write_single_gauge(
        out,
        &format!("{prefix}_sse_events_received"),
        "Number of SSE event boundaries observed.",
        &labels,
        f64::from(report.events_received),
    )?;
    if let Some(ttfe) = report.ttfe_ms {
        write_single_gauge(
            out,
            &format!("{prefix}_sse_ttfe_ms"),
            "Time to first SSE event boundary in milliseconds.",
            &labels,
            ttfe,
        )?;
    }
    if let Some(p50) = report.p50_gap_ms {
        write_single_gauge(
            out,
            &format!("{prefix}_sse_p50_gap_ms"),
            "Median inter-event arrival gap in milliseconds.",
            &labels,
            p50,
        )?;
    }
    if let Some(p95) = report.p95_gap_ms {
        write_single_gauge(
            out,
            &format!("{prefix}_sse_p95_gap_ms"),
            "95th percentile inter-event arrival gap in milliseconds.",
            &labels,
            p95,
        )?;
    }
    if let Some(max_gap) = report.max_gap_ms {
        write_single_gauge(
            out,
            &format!("{prefix}_sse_max_gap_ms"),
            "Maximum inter-event arrival gap in milliseconds.",
            &labels,
            max_gap,
        )?;
    }
    if let Some(burst) = report.burst_ratio {
        write_single_gauge(
            out,
            &format!("{prefix}_sse_burst_ratio"),
            "Fraction of inter-event gaps at or below 2 milliseconds.",
            &labels,
            burst,
        )?;
    }
    write_single_gauge(
        out,
        &format!("{prefix}_sse_buffering_suspected"),
        "1 if proxy buffering or compressed event-stream was detected, else 0.",
        &labels,
        if report.buffering_suspected { 1.0 } else { 0.0 },
    )?;
    write_single_gauge(
        out,
        &format!("{prefix}_sse_unexpected_compression"),
        "1 if Content-Encoding was non-identity on text/event-stream, else 0.",
        &labels,
        if report.unexpected_compression {
            1.0
        } else {
            0.0
        },
    )?;
    Ok(())
}

fn is_redacted_account_id(id: &str) -> bool {
    id.strip_prefix("acct-").is_some_and(|hex| {
        (12..=16).contains(&hex.len())
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Emit Prometheus gauges for multi-account provider quotas and OAuth TTLs.
pub fn write_quotas(out: &mut impl Write, quotas: &[QuotaSnapshot], private: bool) -> Result<()> {
    let prefix = metric_prefix();
    let mut rem_samples = Vec::with_capacity(quotas.len());
    let mut reset_samples = Vec::with_capacity(quotas.len());
    let mut active_samples = Vec::with_capacity(quotas.len());
    let mut ttl_samples = Vec::with_capacity(quotas.len());

    for q in quotas {
        let acct = if private && !is_redacted_account_id(&q.account_id) {
            redact_identifier(&format!("{}:{}", q.provider_id, q.account_id))
        } else {
            q.account_id.clone()
        };
        let base = vec![
            ("provider", q.provider_id.clone()),
            ("account", acct),
            ("tier", q.plan_tier.label().to_owned()),
        ];
        active_samples.push((base.clone(), if q.active { 1.0 } else { 0.0 }));
        if let Some(ttl) = q.oauth_ttl_secs {
            ttl_samples.push((base.clone(), ttl as f64));
        }
        for w in &q.windows {
            let mut w_labels = base.clone();
            w_labels.push(("window", w.kind.as_str().to_owned()));
            if let Some(pct) = w.remaining_pct {
                rem_samples.push((w_labels.clone(), pct));
            }
            if let Some(secs) = w.reset_secs {
                reset_samples.push((w_labels, secs as f64));
            }
        }
    }

    write_series_gauge(
        out,
        &format!("{prefix}_provider_account_active"),
        "1 if the provider account slot is currently active, else 0.",
        &active_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_provider_quota_remaining_pct"),
        "Remaining quota percentage (0-100) for a provider account window.",
        &rem_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_provider_quota_reset_seconds"),
        "Seconds until a provider account quota window resets.",
        &reset_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_provider_oauth_ttl_seconds"),
        "Seconds remaining before OAuth credentials expire (<= 0 means expired).",
        &ttl_samples,
    )?;
    Ok(())
}

/// Emit Prometheus gauges for zero-credential local/LAN inference fleet discovery.
pub(crate) fn write_local_probe(
    out: &mut impl Write,
    report: &wirepulse_core::LocalProbeReport,
) -> Result<()> {
    let prefix = metric_prefix();
    let mut reach_samples = Vec::with_capacity(report.endpoints.len());
    let mut ttft_samples = Vec::with_capacity(report.endpoints.len());
    let mut loaded_samples = Vec::with_capacity(report.endpoints.len());
    let mut vram_samples = Vec::with_capacity(report.endpoints.len());

    for ep in &report.endpoints {
        let labels = vec![
            ("host", ep.host.clone()),
            ("port", ep.port.to_string()),
            ("runtime", ep.runtime.clone()),
        ];
        reach_samples.push((labels.clone(), if ep.reachable { 1.0 } else { 0.0 }));
        if let Some(ttft) = ep.ttft_ms {
            ttft_samples.push((labels.clone(), ttft));
        }
        loaded_samples.push((labels.clone(), ep.loaded_count as f64));
        vram_samples.push((labels, ep.total_vram_bytes as f64));
    }

    write_series_gauge(
        out,
        &format!("{prefix}_local_inference_reachable"),
        "1 if the local/LAN inference runtime responded, else 0.",
        &reach_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_local_inference_ttft_ms"),
        "Warm HTTP time-to-first-byte in milliseconds for local/LAN inference metadata.",
        &ttft_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_local_inference_loaded_models"),
        "Number of currently loaded models reported by the local/LAN runtime.",
        &loaded_samples,
    )?;
    write_series_gauge(
        out,
        &format!("{prefix}_local_inference_vram_bytes"),
        "Reported resident VRAM usage in bytes for loaded local models.",
        &vram_samples,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Options;
    use clap::Parser;
    use wirepulse_core::{Diagnostics, LoadedLatency, Measurement, Profile};

    #[test]
    fn prometheus_run_escapes_labels_redacts_privacy_and_skips_non_finite() -> Result<()> {
        assert_eq!(escape_label("a\"b\\c\nd\x07"), "a\\\"b\\\\c\\nd");
        let args = Options::try_parse_from(["wirepulse", "--offline", "--privacy"])?;
        let settings = Settings::load_without_prefs(&args)?;
        let row = Run::now(Measurement {
            ping_ms: 12.5,
            jitter_ms: 1.2,
            download_mbps: 250.5,
            upload_mbps: 0.0,
            down_mb: 25.0,
            up_mb: 0.0,
            profile: Profile {
                server: "speed.cloudflare.com".into(),
                ..Profile::default()
            },
            diagnostics: Some(Diagnostics {
                streams: Some(4),
                loaded: Some(LoadedLatency {
                    download_ms: Some(18.0),
                    upload_ms: None,
                    download_samples: 5,
                    upload_samples: 0,
                }),
                ..Diagnostics::default()
            }),
        });
        let mut buf = Vec::new();
        write_run(&mut buf, &row, &settings, None)?;
        let text = String::from_utf8(buf).map_err(|e| e.to_string())?;
        let prefix = metric_prefix();
        assert!(text.contains(&format!("{prefix}_ping_ms{{route=\"redacted\"}} 12.5")));
        assert!(text.contains(&format!("{prefix}_streams{{route=\"redacted\"}} 4")));
        assert!(text.contains(&format!(
            "{prefix}_download_mbps{{route=\"redacted\"}} 250.5"
        )));
        assert!(!text.contains("_upload_mbps{"));
        assert!(text.contains(&format!(
            "{prefix}_bufferbloat_added_ms{{route=\"redacted\"}} 5.5"
        )));
        assert!(!text.contains("cloudflare"));
        Ok(())
    }

    #[test]
    fn prometheus_stats_respects_privacy_and_emits_openmetrics_headers() -> Result<()> {
        let mut run = Run::now(Measurement {
            ping_ms: 10.0,
            jitter_ms: 1.0,
            download_mbps: 100.0,
            upload_mbps: 50.0,
            down_mb: 25.0,
            up_mb: 10.0,
            ..Measurement::default()
        });
        run.data.profile.server = "speed.cloudflare.com".into();
        let stats = HistoryStats::compute(&[run], false);
        let mut buf = Vec::new();
        write_history_stats(&mut buf, &stats, false)?;
        let text = String::from_utf8(buf).map_err(|e| e.to_string())?;
        assert!(text.contains("# HELP "));
        assert!(text.contains("# TYPE "));
        assert!(text.contains("route=\"cloudflare\""));

        let mut priv_buf = Vec::new();
        write_history_stats(&mut priv_buf, &stats, true)?;
        let priv_text = String::from_utf8(priv_buf).map_err(|e| e.to_string())?;
        assert!(!priv_text.contains("cloudflare"));
        Ok(())
    }

    #[test]
    fn prometheus_probe_and_sse_emit_metrics_and_redact_privacy() -> Result<()> {
        use wirepulse_core::{
            IpFamily, ProbeOutcome, QosInput, StatusClass, compute_transport_qos,
        };
        let qos = compute_transport_qos(&QosInput {
            transport_ok: true,
            rtt_ms: Some(16.4),
            p95_ms: Some(21.0),
            jitter_ms: Some(1.3),
            handshake_ms: Some(29.5),
            loss_pct: 0.0,
            reconnects: 0,
        });
        let expected_score = qos.score;
        let probe_report = ProbeReport {
            scope: "edge_transport_only".into(),
            measures_inference: false,
            samples_per_target: 5,
            ip_family: IpFamily::V4,
            proxied: false,
            proxy_env_present: false,
            trace_id: None,
            started_at_utc: "2026-12-26T00:00:00.000Z".into(),
            finished_at_utc: "2026-12-26T00:00:01.000Z".into(),
            results: vec![ProbeOutcome {
                label: "OpenAI".into(),
                target: "https://api.openai.com/v1/models".into(),
                host: "api.openai.com".into(),
                resolved_ip: Some("198.51.100.1".into()),
                ip_family: Some("ipv4".into()),
                http_version: Some("HTTP/2.0".into()),
                transport_ok: true,
                http_status: Some(401),
                status_class: Some(StatusClass::AuthRequired),
                dns_ms: Some(4.2),
                tcp_ms: Some(11.0),
                tls_ms: Some(18.5),
                http_header_ms: Some(12.5),
                cold_ms: Some(42.0),
                warm_median_ms: Some(16.4),
                median_ms: Some(16.4),
                p95_ms: Some(21.0),
                p99_ms: Some(22.5),
                jitter_ms: Some(1.3),
                samples: 5,
                samples_total: 5,
                loss_pct: 0.0,
                reconnects: 0,
                qos,
                hops: None,
                active: None,
                auth_note: None,
                models: Vec::new(),
                model_specs: Vec::new(),
                error_class: None,
                error: None,
            }],
        };
        let prefix = metric_prefix();
        let mut pub_buf = Vec::new();
        write_probe(&mut pub_buf, &probe_report, false)?;
        let pub_text = String::from_utf8(pub_buf).map_err(|e| e.to_string())?;
        assert!(pub_text.contains(&format!(
            "{prefix}_probe_qos_score{{target=\"OpenAI\",host=\"api.openai.com\"}} {expected_score}"
        )));
        assert!(pub_text.contains(&format!("{prefix}_probe_dns_ms")));

        let mut priv_buf = Vec::new();
        write_probe(&mut priv_buf, &probe_report, true)?;
        let priv_text = String::from_utf8(priv_buf).map_err(|e| e.to_string())?;
        assert!(priv_text.contains("target=\"target_1\",host=\"redacted\""));
        assert!(!priv_text.contains("openai"));

        let sse_report = SseReport {
            scope: "sse_transport_cadence_only".into(),
            measures_inference: false,
            target: "https://api.example.test/stream".into(),
            host: "api.example.test".into(),
            ok: true,
            http_status: Some(200),
            content_type: Some("text/event-stream".into()),
            content_encoding: Some("identity".into()),
            is_event_stream: true,
            unexpected_compression: false,
            resolved_ip: Some("198.51.100.2".into()),
            proxied: false,
            trace_id: None,
            started_at_utc: "2026-12-26T00:00:00.000Z".into(),
            finished_at_utc: "2026-12-26T00:00:01.000Z".into(),
            ttfe_ms: Some(32.5),
            elapsed_ms: 210.0,
            events_received: 6,
            bytes_read: 180,
            min_gap_ms: Some(15.0),
            p50_gap_ms: Some(20.0),
            p95_gap_ms: Some(24.0),
            max_gap_ms: Some(25.0),
            burst_ratio: Some(0.0),
            buffering_suspected: false,
            buffering_reason: None,
            error_class: None,
            error: None,
        };
        let mut sse_buf = Vec::new();
        write_sse(&mut sse_buf, &sse_report, false)?;
        let sse_text = String::from_utf8(sse_buf).map_err(|e| e.to_string())?;
        assert!(sse_text.contains(&format!("{prefix}_sse_up{{host=\"api.example.test\"}} 1")));
        assert!(sse_text.contains(&format!(
            "{prefix}_sse_ttfe_ms{{host=\"api.example.test\"}} 32.5"
        )));
        assert!(sse_text.contains(&format!(
            "{prefix}_sse_buffering_suspected{{host=\"api.example.test\"}} 0"
        )));
        let mut sse_priv = Vec::new();
        write_sse(&mut sse_priv, &sse_report, true)?;
        let sse_priv_text = String::from_utf8(sse_priv).map_err(|e| e.to_string())?;
        assert!(sse_priv_text.contains(&format!("{prefix}_sse_up{{host=\"redacted\"}} 1")));
        assert!(!sse_priv_text.contains("api.example.test"));

        let quotas = vec![wirepulse_core::ai_accounts::QuotaSnapshot {
            provider_id: "anthropic".into(),
            account_id: "claude-200x".into(),
            plan_tier: wirepulse_core::ai_accounts::PlanTier::Max200x,
            active: true,
            observed_at_utc: "2026-12-28T00:00:00.000Z".into(),
            provenance: wirepulse_core::ai_accounts::QuotaProvenance::ConfiguredEstimate,
            health: wirepulse_core::ai_accounts::QuotaHealth::Healthy,
            oauth_ttl_secs: Some(3600),
            windows: vec![wirepulse_core::ai_accounts::QuotaWindow {
                kind: wirepulse_core::ai_accounts::WindowKind::Rolling5h,
                used: Some(20.0),
                limit: Some(100.0),
                remaining_pct: Some(80.0),
                resets_at_utc: None,
                reset_secs: Some(1800),
            }],
            note: None,
        }];
        let mut q_buf = Vec::new();
        write_quotas(&mut q_buf, &quotas, false)?;
        let q_text = String::from_utf8(q_buf).map_err(|e| e.to_string())?;
        assert!(q_text.contains(&format!("{prefix}_provider_quota_remaining_pct")));
        assert!(q_text.contains("claude-200x"));

        let mut q_priv = Vec::new();
        write_quotas(&mut q_priv, &quotas, true)?;
        let q_priv_text = String::from_utf8(q_priv).map_err(|e| e.to_string())?;
        assert!(!q_priv_text.contains("claude-200x"));
        assert!(q_priv_text.contains("acct-"));
        Ok(())
    }
}
