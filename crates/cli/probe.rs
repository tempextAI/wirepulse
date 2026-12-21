//! CLI handler for credential-free edge transport probes (`probe`).

use crate::{
    Result,
    options::{Format, Options, ProbePresetArg, Settings},
    report,
    sla::{Assertions, Check, Thresholds},
};
use serde_json::json;
use std::{
    collections::HashSet,
    io::{self, Write},
    process::ExitCode,
    time::Duration,
};
use wirepulse_core::{
    MAX_PROBE_TARGETS, ProbeGrant, ProbeOutcome, ProbePolicy, ProbePreset, ProbeReport,
    ProbeTarget, new_run_id, now_utc_rfc3339_ms, proxy_env_present,
};

pub struct ProbeArgs<'a> {
    pub targets: &'a [String],
    pub preset: Option<ProbePresetArg>,
    pub set: Option<&'a str>,
    pub count: u8,
    pub allow_local: bool,
    pub allow_insecure_http: bool,
}

pub fn resolve_targets(
    probe: &ProbeArgs<'_>,
    settings: &Settings,
    policy: ProbePolicy,
) -> Result<Vec<ProbeTarget>> {
    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    if let Some(preset_arg) = probe.preset {
        let preset: ProbePreset = preset_arg.into();
        for &(label, url) in preset.targets() {
            let target = ProbeTarget::parse(url, Some(label), policy)?;
            if seen.insert(target.url.clone()) {
                resolved.push(target);
            }
        }
    }

    if let Some(set_name) = probe.set {
        let list = settings.probe_sets.get(set_name).ok_or_else(|| {
            if settings.probe_sets.is_empty() {
                format!(
                    "Unknown probe set `{set_name}` (no `probe_sets` configured in {})",
                    settings.sources.config_path.display()
                )
            } else {
                let names: Vec<&str> = settings.probe_sets.keys().map(String::as_str).collect();
                format!(
                    "Unknown probe set `{set_name}`. Configured sets: {}",
                    names.join(", ")
                )
            }
        })?;
        for raw in list {
            let target = ProbeTarget::parse(raw, None, policy)?;
            if seen.insert(target.url.clone()) {
                resolved.push(target);
            }
        }
    }

    for raw in probe.targets {
        let target = ProbeTarget::parse(raw, None, policy)?;
        if seen.insert(target.url.clone()) {
            resolved.push(target);
        }
    }

    if resolved.is_empty() {
        return Err("Specify one or more probe targets, --preset ai|dev, or --set <NAME>".into());
    }
    if resolved.len() > MAX_PROBE_TARGETS {
        return Err(format!(
            "At most {MAX_PROBE_TARGETS} unique probe targets are permitted per invocation (got {})",
            resolved.len()
        )
        .into());
    }
    Ok(resolved)
}

fn evaluate_probe_sla(report: &ProbeReport, sla: &Thresholds) -> Option<Assertions> {
    if !sla.any() {
        return None;
    }
    let mut checks = Vec::new();
    for item in &report.results {
        if let Some(max_ping) = sla.max_ping {
            let actual = item
                .transport_ok
                .then(|| item.effective_ping_ms())
                .flatten();
            checks.push(Check {
                metric: "ping_ms",
                op: "<=",
                threshold: max_ping,
                actual,
                passed: actual.is_some_and(|v| v <= max_ping),
            });
        }
        if let Some(max_jitter) = sla.max_jitter {
            let actual = item
                .transport_ok
                .then_some(item.jitter_ms)
                .flatten()
                .filter(|v| v.is_finite() && *v >= 0.0);
            checks.push(Check {
                metric: "jitter_ms",
                op: "<=",
                threshold: max_jitter,
                actual,
                passed: actual.is_some_and(|v| v <= max_jitter),
            });
        }
    }
    let passed = checks.iter().all(|c| c.passed);
    Some(Assertions { passed, checks })
}

fn fmt_opt_ms(val: Option<f64>) -> String {
    val.map_or_else(|| "-".into(), |v| format!("{v:.1}"))
}

fn print_dry_run(
    targets: &[ProbeTarget],
    probe: &ProbeArgs<'_>,
    settings: &Settings,
    format: Format,
) -> Result<()> {
    let payload = json!({
        "ok": true,
        "dry_run": true,
        "scope": "edge_transport_only",
        "measures_inference": false,
        "method": "HEAD",
        "samples_per_target": probe.count,
        "ip_family": settings.ip_family.as_str(),
        "allow_local": probe.allow_local,
        "allow_insecure_http": probe.allow_insecure_http,
        "proxied": settings.transport.is_proxied(),
        "proxy_env_present": proxy_env_present(),
        "ca_certs_count": settings.transport.ca_certs.len(),
        "use_env_ca": settings.transport.use_env_ca,
        "targets": targets,
        "note": "Measures edge transport latency only (DNS, TCP, TLS, cold HTTP HEAD header, warm RTT). Sends no API keys, tokens, or inference payloads."
    });
    if matches!(format, Format::Json | Format::Ndjson) {
        return report::json_line(&payload);
    }
    let mut out = io::stdout().lock();
    let sep = if settings.ascii { "-" } else { "—" };
    writeln!(
        out,
        "Dry run {sep} edge transport probe (no API keys, no model inference, {} HEAD samples/target, IP family: {})",
        probe.count,
        settings.ip_family.as_str()
    )?;
    for t in targets {
        writeln!(out, "  {:<16} {}", t.label, t.url)?;
    }
    Ok(())
}

fn status_cell(item: &ProbeOutcome) -> String {
    if item.transport_ok {
        match (item.http_status, item.status_class) {
            (Some(code), Some(cls)) => format!("{code} {}", cls.as_str()),
            (Some(code), None) => code.to_string(),
            _ => "ok".into(),
        }
    } else {
        item.error_class
            .map_or_else(|| "error".into(), |c| format!("err:{}", c.as_str()))
    }
}

struct PrintOpts<'a> {
    assertions: Option<&'a Assertions>,
    all_ok: bool,
    format: Format,
    privacy: bool,
    ascii: bool,
    stream: bool,
    run_id: Option<&'a str>,
}

fn print_report(probe_report: &ProbeReport, opts: &PrintOpts<'_>) -> Result<()> {
    if matches!(opts.format, Format::Json | Format::Ndjson) {
        let mut val = serde_json::to_value(probe_report)?;
        if let Some(map) = val.as_object_mut() {
            if opts.stream {
                map.insert("event".into(), json!("result"));
                map.insert("ts_utc".into(), json!(now_utc_rfc3339_ms()));
                if let Some(id) = opts.run_id {
                    map.insert("run_id".into(), json!(id));
                }
            }
            map.insert("ok".into(), json!(opts.all_ok));
            map.insert("privacy_mode".into(), json!(opts.privacy));
            if let Some(a) = opts.assertions {
                map.insert("assertions".into(), serde_json::to_value(a)?);
            }
        }
        return report::response(&val, u8::from(!opts.all_ok));
    }

    let mut out = io::stdout().lock();
    if opts.format == Format::Csv {
        writeln!(
            out,
            "label,host,transport_ok,http_status,status_class,dns_ms,tcp_ms,tls_ms,http_header_ms,cold_ms,warm_median_ms,jitter_ms,samples,error_class"
        )?;
        for item in &probe_report.results {
            writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                report::csv_field(&item.label),
                report::csv_field(&item.host),
                item.transport_ok,
                item.http_status.map_or_else(String::new, |c| c.to_string()),
                item.status_class.map_or("", |c| c.as_str()),
                item.dns_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.tcp_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.tls_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.http_header_ms
                    .map_or_else(String::new, |v| format!("{v:.1}")),
                item.cold_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.warm_median_ms
                    .map_or_else(String::new, |v| format!("{v:.1}")),
                item.jitter_ms
                    .map_or_else(String::new, |v| format!("{v:.1}")),
                item.samples,
                item.error_class.map_or("", |c| c.as_str()),
            )?;
        }
        return Ok(());
    }
    if opts.format == Format::Simple {
        for item in &probe_report.results {
            writeln!(
                out,
                "{}\t{}\tdns={}ms\ttcp={}ms\ttls={}ms\thdr={}ms\tcold={}ms\twarm={}ms\tjitter={}ms\t{}",
                item.label,
                item.host,
                fmt_opt_ms(item.dns_ms),
                fmt_opt_ms(item.tcp_ms),
                fmt_opt_ms(item.tls_ms),
                fmt_opt_ms(item.http_header_ms),
                fmt_opt_ms(item.cold_ms),
                fmt_opt_ms(item.warm_median_ms),
                fmt_opt_ms(item.jitter_ms),
                status_cell(item),
            )?;
        }
    } else {
        let sep = if opts.ascii { "-" } else { "—" };
        let proxy_note = if probe_report.proxied {
            ", proxied"
        } else {
            ""
        };
        writeln!(
            out,
            "Edge transport probe (DNS/TCP/TLS/HEAD only {sep} not model inference; {} samples/target, IP: {}{proxy_note})",
            probe_report.samples_per_target,
            probe_report.ip_family.as_str()
        )?;
        writeln!(
            out,
            "{:<14} {:<28} {:>6} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6}  Status",
            "Target", "Host", "DNS", "TCP", "TLS", "HDR", "Cold", "Warm", "Jit"
        )?;
        for item in &probe_report.results {
            writeln!(
                out,
                "{:<14} {:<28} {:>6} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6}  {}",
                item.label,
                item.host,
                fmt_opt_ms(item.dns_ms),
                fmt_opt_ms(item.tcp_ms),
                fmt_opt_ms(item.tls_ms),
                fmt_opt_ms(item.http_header_ms),
                fmt_opt_ms(item.cold_ms),
                fmt_opt_ms(item.warm_median_ms),
                fmt_opt_ms(item.jitter_ms),
                status_cell(item),
            )?;
        }
    }
    if let Some(a) = opts.assertions {
        writeln!(out, "Assertions: {}", a.summary_line())?;
    }
    Ok(())
}

pub async fn run(args: &Options, settings: &Settings, probe: &ProbeArgs<'_>) -> Result<ExitCode> {
    let policy = ProbePolicy {
        allow_local: probe.allow_local,
        allow_insecure_http: probe.allow_insecure_http,
    };
    let targets = resolve_targets(probe, settings, policy)?;
    let format = args.output.chosen().unwrap_or_default();

    if args.dry_run {
        print_dry_run(&targets, probe, settings, format)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids network probes");
    }

    let timeout = settings.timeout.min(Duration::from_secs(60));
    let run_id = new_run_id();
    let mut grant = ProbeGrant::new(targets, probe.count, settings.ip_family, policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private);
    let mut probe_report = if args.stream {
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(256);
        grant = grant.with_events(ev_tx, run_id.clone());
        let mut fut = std::pin::pin!(grant.run());
        let mut open = true;
        let result = loop {
            tokio::select! {
                res = &mut fut => break res,
                maybe = ev_rx.recv(), if open => {
                    match maybe {
                        Some(ev) => report::stream_http_step(&ev)?,
                        None => open = false,
                    }
                }
            }
        };
        while let Ok(ev) = ev_rx.try_recv() {
            report::stream_http_step(&ev)?;
        }
        result?
    } else {
        grant.run().await?
    };
    if settings.private {
        probe_report.redact();
    }

    let assertions = evaluate_probe_sla(&probe_report, &args.sla);
    let transport_all_ok = probe_report.results.iter().all(|r| r.transport_ok);
    let sla_ok = assertions.as_ref().is_none_or(|a| a.passed);
    let all_ok = transport_all_ok && sla_ok;

    print_report(
        &probe_report,
        &PrintOpts {
            assertions: assertions.as_ref(),
            all_ok,
            format,
            privacy: settings.private,
            ascii: settings.ascii,
            stream: args.stream,
            run_id: args.stream.then_some(run_id.as_str()),
        },
    )?;
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Options;
    use clap::Parser;
    use tempfile::tempdir;

    #[test]
    fn resolve_targets_supports_presets_and_config_probe_sets() -> Result<()> {
        let dir = tempdir()?;
        let cfg_path = dir.path().join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{"probe_sets":{"team":["api.anthropic.com","https://crates.io/"]}}"#,
        )?;
        let args = Options::try_parse_from([
            "wirepulse",
            "--config",
            &cfg_path.display().to_string(),
            "--offline",
            "--dry-run",
            "probe",
            "--set",
            "team",
            "api.github.com",
        ])?;
        let settings = Settings::load_without_prefs(&args)?;
        let probe_args = ProbeArgs {
            targets: &["api.github.com".to_owned()],
            preset: None,
            set: Some("team"),
            count: 3,
            allow_local: false,
            allow_insecure_http: false,
        };
        let list = resolve_targets(&probe_args, &settings, ProbePolicy::default())?;
        assert_eq!(list.len(), 3);
        assert_eq!(
            list.first().map(|t| t.host.as_str()),
            Some("api.anthropic.com")
        );
        assert_eq!(list.get(1).map(|t| t.host.as_str()), Some("crates.io"));
        assert_eq!(list.get(2).map(|t| t.host.as_str()), Some("api.github.com"));

        // Built-in AI preset resolves 6 unique HTTPS targets offline.
        let ai_args = ProbeArgs {
            targets: &[],
            preset: Some(ProbePresetArg::Ai),
            set: None,
            count: 3,
            allow_local: false,
            allow_insecure_http: false,
        };
        let ai_list = resolve_targets(&ai_args, &settings, ProbePolicy::default())?;
        assert_eq!(ai_list.len(), 6);
        assert!(ai_list.iter().all(|t| t.https));
        Ok(())
    }
}
