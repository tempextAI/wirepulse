//! CLI handler for credential-free edge transport probes (`probe`).

use crate::{
    Result,
    harness::{self, HarnessKind},
    options::{Format, Options, ProbePresetArg, Settings},
    prometheus, report,
    sla::{Assertions, Check, Thresholds},
    trace_file,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    time::Duration,
};
use wirepulse_core::{
    MAX_PROBE_TARGETS, ModelCost, ModelSpec, ProbeGrant, ProbeOutcome, ProbePolicy, ProbePreset,
    ProbeReport, ProbeTarget, new_run_id, now_utc_rfc3339_ms, proxy_env_present,
};

/// Maximum JSON target-feed payload size accepted via `--targets-json` (512 KiB).
pub const MAX_TARGETS_JSON_BYTES: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedModelCost {
    #[serde(default)]
    input: Option<f64>,
    #[serde(default)]
    output: Option<f64>,
    #[serde(default)]
    cache_read: Option<f64>,
    #[serde(default)]
    cache_write: Option<f64>,
    #[serde(default)]
    tier_threshold_tokens: Option<u64>,
    #[serde(default)]
    tier_input: Option<f64>,
    #[serde(default)]
    tier_output: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedModelSpec {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    family: Option<String>,
    #[serde(default)]
    api: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    context_window: Option<u64>,
    #[serde(default)]
    max_output: Option<u64>,
    #[serde(default)]
    cost: Option<FeedModelCost>,
    #[serde(default)]
    reasoning: Option<bool>,
    #[serde(default)]
    effort_levels: Vec<String>,
    #[serde(default)]
    reasoning_toggle: Option<bool>,
    #[serde(default)]
    temperature: Option<bool>,
    #[serde(default)]
    tool_call: Option<bool>,
    #[serde(default)]
    structured_output: Option<bool>,
    #[serde(default)]
    attachment: Option<bool>,
    #[serde(default)]
    open_weights: Option<bool>,
    #[serde(default)]
    input_modalities: Vec<String>,
    #[serde(default)]
    output_modalities: Vec<String>,
    #[serde(default)]
    knowledge_cutoff: Option<String>,
    #[serde(default)]
    release_date: Option<String>,
    #[serde(default)]
    compat_flags: Vec<String>,
}

impl From<FeedModelSpec> for ModelSpec {
    fn from(spec: FeedModelSpec) -> Self {
        Self {
            id: spec.id,
            name: spec.name,
            family: spec.family,
            api: spec.api,
            description: spec.description,
            context_window: spec.context_window,
            max_output: spec.max_output,
            cost: spec.cost.map(|c| ModelCost {
                input: c.input,
                output: c.output,
                cache_read: c.cache_read,
                cache_write: c.cache_write,
                tier_threshold_tokens: c.tier_threshold_tokens,
                tier_input: c.tier_input,
                tier_output: c.tier_output,
            }),
            reasoning: spec.reasoning,
            effort_levels: spec.effort_levels,
            reasoning_toggle: spec.reasoning_toggle,
            temperature: spec.temperature,
            tool_call: spec.tool_call,
            structured_output: spec.structured_output,
            attachment: spec.attachment,
            open_weights: spec.open_weights,
            input_modalities: spec.input_modalities,
            output_modalities: spec.output_modalities,
            knowledge_cutoff: spec.knowledge_cutoff,
            release_date: spec.release_date,
            compat_flags: spec.compat_flags,
            source: Some("targets-json feed".into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedEntry {
    url: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    auth_note: Option<String>,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    model_specs: Vec<FeedModelSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetsWrapper {
    targets: Vec<FeedEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvidersWrapper {
    providers: Vec<FeedEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FeedDocument {
    List(Vec<FeedEntry>),
    Targets(TargetsWrapper),
    Providers(ProvidersWrapper),
}

pub struct ProbeArgs<'a> {
    pub targets: &'a [String],
    pub preset: Option<ProbePresetArg>,
    pub set: Option<&'a str>,
    pub targets_json: Option<&'a Path>,
    pub harness: Option<HarnessKind>,
    pub count: u8,
    pub hops: bool,
    pub allow_local: bool,
    pub allow_insecure_http: bool,
}

/// Parse a credential-free JSON harness target feed (`[...]`, `{"targets":[...]}`,
/// or `{"providers":[...]}`). Rejects unknown/credential fields and enforces all
/// SSRF and URL validation rules.
pub fn parse_targets_json(raw: &[u8], policy: ProbePolicy) -> Result<Vec<ProbeTarget>> {
    if raw.len() > MAX_TARGETS_JSON_BYTES {
        return Err("Target feed exceeds the 512 KiB limit".into());
    }
    let doc: FeedDocument = serde_json::from_slice(raw).map_err(|_| {
        "Invalid --targets-json payload: expected JSON array or {\"targets\"|\"providers\":[...]} with only url, label, active, auth_note, models, and model_specs fields"
    })?;
    let entries = match doc {
        FeedDocument::List(list) => list,
        FeedDocument::Targets(wrapper) => wrapper.targets,
        FeedDocument::Providers(wrapper) => wrapper.providers,
    };
    if entries.is_empty() {
        return Err("--targets-json feed contains no targets".into());
    }
    if entries.len() > MAX_PROBE_TARGETS {
        return Err(format!(
            "At most {MAX_PROBE_TARGETS} targets are permitted in --targets-json (got {})",
            entries.len()
        )
        .into());
    }
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        let specs: Vec<ModelSpec> = entry.model_specs.into_iter().map(ModelSpec::from).collect();
        let target = ProbeTarget::parse(&entry.url, entry.label.as_deref(), policy)?
            .with_harness_metadata(entry.active, entry.models)
            .with_auth_note(entry.auth_note.as_deref())
            .with_model_specs(specs);
        parsed.push(target);
    }
    Ok(parsed)
}

fn open_targets_regular_file(path: &Path) -> Result<File> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err("--targets-json path cannot be a symbolic link".into());
    }
    if !meta.file_type().is_file() {
        return Err("--targets-json path must be a regular file".into());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const FLAGS: i32 = 0o100000 | 0o4000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        ))]
        opts.custom_flags(FLAGS);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err("--targets-json path must be a regular file".into());
    }
    Ok(file)
}

pub(crate) fn load_targets_json(path: &Path, policy: ProbePolicy) -> Result<Vec<ProbeTarget>> {
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_TARGETS_JSON_BYTES + 1).unwrap_or(u64::MAX);
    if path.as_os_str() == "-" {
        io::stdin().take(cap).read_to_end(&mut bytes)?;
    } else {
        let file = open_targets_regular_file(path)?;
        file.take(cap).read_to_end(&mut bytes)?;
    }
    parse_targets_json(&bytes, policy)
}

pub fn resolve_targets(
    probe: &ProbeArgs<'_>,
    settings: &Settings,
    policy: ProbePolicy,
) -> Result<Vec<ProbeTarget>> {
    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    if let Some(feed_path) = probe.targets_json {
        for target in load_targets_json(feed_path, policy)? {
            if seen.insert(target.url.clone()) {
                resolved.push(target);
            }
        }
    }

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

    if resolved.is_empty() && probe.harness.is_none() {
        return Err(
            "Specify one or more probe targets, --preset ai|dev, --set <NAME>, --harness auto, or --targets-json <PATH|->"
                .into(),
        );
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

pub(crate) fn evaluate_probe_sla(report: &ProbeReport, sla: &Thresholds) -> Option<Assertions> {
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
    let detected_harnesses: Vec<&'static str> = if probe.harness.is_some() {
        harness::detect_installed()
            .into_iter()
            .map(HarnessKind::as_str)
            .collect()
    } else {
        Vec::new()
    };
    let payload = json!({
        "ok": true,
        "dry_run": true,
        "scope": "edge_transport_only",
        "measures_inference": false,
        "method": "HEAD",
        "samples_per_target": probe.count,
        "hops": probe.hops,
        "targets_json": probe.targets_json.is_some(),
        "harness": probe.harness.map(HarnessKind::as_str),
        "detected_harnesses": detected_harnesses,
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
        "Dry run {sep} edge transport probe (no API keys, no model inference, {} HEAD samples/target, hops: {}, IP family: {})",
        probe.count,
        if probe.hops { "on" } else { "off" },
        settings.ip_family.as_str()
    )?;
    if let Some(kind) = probe.harness {
        let found = if detected_harnesses.is_empty() {
            "none found on PATH".to_owned()
        } else {
            detected_harnesses.join(", ")
        };
        writeln!(
            out,
            "  Harness discovery: {} (detected on PATH: {found}; skipped in --dry-run)",
            kind.as_str()
        )?;
    }
    for t in targets {
        let mut meta = String::new();
        if let Some(active) = t.active {
            meta.push_str(if active { "  [active]" } else { "  [inactive]" });
        }
        if !t.models.is_empty() {
            meta.push_str("  (");
            meta.push_str(&t.models.len().to_string());
            meta.push_str(" models)");
        }
        writeln!(out, "  {:<16} {}{meta}", t.label, t.url)?;
    }
    Ok(())
}

fn ascii_clean(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '·' => '|',
            '─' | '–' | '—' => '-',
            c if c.is_ascii() => c,
            _ => '?',
        })
        .collect()
}

pub(crate) fn status_cell(item: &ProbeOutcome) -> String {
    if item.transport_ok {
        let edge = match (item.http_status, item.status_class) {
            (Some(code), Some(cls)) => cls.edge_label(code),
            (Some(code), None) => format!("HTTP {code}"),
            _ => "OK".into(),
        };
        match item.active {
            Some(true) => format!("Active · {edge}"),
            Some(false) => {
                let expired = item
                    .auth_note
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains("expired"));
                if expired {
                    format!("Expired · {edge}")
                } else {
                    format!("Inactive · {edge}")
                }
            }
            None => edge,
        }
    } else {
        item.error_class
            .map_or_else(|| "err:unknown".into(), |c| format!("err:{}", c.as_str()))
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
    if opts.format == Format::Prometheus {
        return prometheus::write_probe(&mut out, probe_report, opts.privacy);
    }
    if opts.format == Format::Csv {
        writeln!(
            out,
            "label,host,transport_ok,http_status,status_class,dns_ms,tcp_ms,tls_ms,http_header_ms,cold_ms,warm_median_ms,p95_ms,p99_ms,jitter_ms,samples,samples_total,loss_pct,reconnects,qos_score,qos_band,hops,active,models,error_class"
        )?;
        for item in &probe_report.results {
            let models_joined = item.models.join(";");
            writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.1},{},{},{},{},{},{},{}",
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
                item.p95_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.p99_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                item.jitter_ms
                    .map_or_else(String::new, |v| format!("{v:.1}")),
                item.samples,
                item.samples_total,
                item.loss_pct,
                item.reconnects,
                item.qos.score,
                item.qos.band.as_str(),
                item.hops
                    .as_ref()
                    .map_or_else(String::new, |h| h.hop_count.to_string()),
                item.active.map_or_else(String::new, |a| a.to_string()),
                report::csv_field(&models_joined),
                item.error_class.map_or("", |c| c.as_str()),
            )?;
        }
        return Ok(());
    }
    if opts.format == Format::Simple {
        for item in &probe_report.results {
            let hops_cell = item
                .hops
                .as_ref()
                .map_or_else(|| "-".into(), |h| h.hop_count.to_string());
            let status_text = if opts.ascii {
                ascii_clean(&status_cell(item))
            } else {
                status_cell(item)
            };
            writeln!(
                out,
                "{}\t{}\tqos={}({})\tdns={}ms\ttcp={}ms\ttls={}ms\thdr={}ms\tcold={}ms\twarm={}ms\tp95={}ms\tjitter={}ms\tloss={:.1}%\thops={}\t{}",
                item.label,
                item.host,
                item.qos.score,
                item.qos.band.as_str(),
                fmt_opt_ms(item.dns_ms),
                fmt_opt_ms(item.tcp_ms),
                fmt_opt_ms(item.tls_ms),
                fmt_opt_ms(item.http_header_ms),
                fmt_opt_ms(item.cold_ms),
                fmt_opt_ms(item.warm_median_ms),
                fmt_opt_ms(item.p95_ms),
                fmt_opt_ms(item.jitter_ms),
                item.loss_pct,
                hops_cell,
                status_text,
            )?;
        }
    } else {
        let sep = if opts.ascii { "-" } else { "—" };
        let proxy_note = if probe_report.proxied {
            ", proxied"
        } else {
            ""
        };
        let show_hops = probe_report.results.iter().any(|r| r.hops.is_some());
        writeln!(
            out,
            "Edge transport probe (DNS/TCP/TLS/HEAD + transport QoS {sep} not model inference; {} samples/target, IP: {}{proxy_note})",
            probe_report.samples_per_target,
            probe_report.ip_family.as_str()
        )?;
        if show_hops {
            writeln!(
                out,
                "{:<14} {:>8} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6} {:>4}  Status",
                "Target", "QoS", "DNS", "TCP", "TLS", "Warm", "p95", "Jit", "Loss", "Hops"
            )?;
        } else {
            writeln!(
                out,
                "{:<14} {:>8} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6}  Status",
                "Target", "QoS", "DNS", "TCP", "TLS", "Warm", "p95", "Jit", "Loss"
            )?;
        }
        for item in &probe_report.results {
            let qos_cell = format!("{} {}", item.qos.score, qos_short(item.qos.band));
            let loss_cell = format!("{:.0}%", item.loss_pct);
            let status_text = if opts.ascii {
                ascii_clean(&status_cell(item))
            } else {
                status_cell(item)
            };
            if show_hops {
                let hops_cell = item
                    .hops
                    .as_ref()
                    .map_or_else(|| "-".into(), |h| h.hop_count.to_string());
                writeln!(
                    out,
                    "{:<14} {:>8} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6} {:>4}  {}",
                    item.label,
                    qos_cell,
                    fmt_opt_ms(item.dns_ms),
                    fmt_opt_ms(item.tcp_ms),
                    fmt_opt_ms(item.tls_ms),
                    fmt_opt_ms(item.warm_median_ms.or(item.cold_ms)),
                    fmt_opt_ms(item.p95_ms),
                    fmt_opt_ms(item.jitter_ms),
                    loss_cell,
                    hops_cell,
                    status_text,
                )?;
            } else {
                writeln!(
                    out,
                    "{:<14} {:>8} {:>6} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6}  {}",
                    item.label,
                    qos_cell,
                    fmt_opt_ms(item.dns_ms),
                    fmt_opt_ms(item.tcp_ms),
                    fmt_opt_ms(item.tls_ms),
                    fmt_opt_ms(item.warm_median_ms.or(item.cold_ms)),
                    fmt_opt_ms(item.p95_ms),
                    fmt_opt_ms(item.jitter_ms),
                    loss_cell,
                    status_text,
                )?;
            }
            if item.active.is_some() || item.auth_note.is_some() || !item.models.is_empty() {
                let mut parts = Vec::new();
                if let Some(note) = &item.auth_note {
                    parts.push(if opts.ascii {
                        ascii_clean(note)
                    } else {
                        note.clone()
                    });
                } else if let Some(active) = item.active {
                    parts.push(format!("active={}", if active { "yes" } else { "no" }));
                }
                if !item.models.is_empty() {
                    let preview: Vec<&str> =
                        item.models.iter().take(4).map(String::as_str).collect();
                    let extra = item.models.len().saturating_sub(preview.len());
                    if extra > 0 {
                        parts.push(format!(
                            "models({}): {}, +{extra} more",
                            item.models.len(),
                            preview.join(", ")
                        ));
                    } else {
                        parts.push(format!(
                            "models({}): {}",
                            item.models.len(),
                            preview.join(", ")
                        ));
                    }
                }
                writeln!(out, "  {}", parts.join("  "))?;
            }
        }
    }
    if let Some(a) = opts.assertions {
        writeln!(out, "Assertions: {}", a.summary_line())?;
    }
    Ok(())
}

fn qos_short(band: wirepulse_core::QosBand) -> &'static str {
    match band {
        wirepulse_core::QosBand::Excellent => "EXC",
        wirepulse_core::QosBand::Good => "GOOD",
        wirepulse_core::QosBand::Fair => "FAIR",
        wirepulse_core::QosBand::Poor => "POOR",
    }
}

pub async fn run(args: &Options, settings: &Settings, probe: &ProbeArgs<'_>) -> Result<ExitCode> {
    let policy = ProbePolicy {
        allow_local: probe.allow_local,
        allow_insecure_http: probe.allow_insecure_http,
    };
    let mut targets = resolve_targets(probe, settings, policy)?;
    let format = args.output.chosen().unwrap_or_default();

    if args.dry_run {
        print_dry_run(&targets, probe, settings, format)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids network probes");
    }
    if args.no_save && args.trace_file.is_some() {
        return crate::denied(args, "--no-save forbids writing --trace-file");
    }

    if let Some(kind) = probe.harness {
        let discovered = harness::discover(kind, policy).await?;
        for incoming in discovered.targets {
            if let Some(existing) = targets.iter_mut().find(|t| t.url == incoming.url) {
                if existing.active.is_none() {
                    existing.active = incoming.active;
                }
                if existing.auth_note.is_none() {
                    existing.auth_note = incoming.auth_note;
                }
                if existing.models.is_empty() {
                    existing.models = incoming.models;
                    if existing.model_specs.is_empty() {
                        existing.model_specs = incoming.model_specs;
                    }
                } else if existing.model_specs.is_empty() {
                    existing.model_specs = incoming
                        .model_specs
                        .into_iter()
                        .filter(|spec| existing.models.contains(&spec.id))
                        .collect();
                }
            } else if targets.len() < MAX_PROBE_TARGETS {
                targets.push(incoming);
            }
        }
    }
    if targets.is_empty() {
        return Err("No valid probe targets resolved".into());
    }

    let timeout = settings.timeout.min(Duration::from_secs(60));
    let run_id = new_run_id();
    let traceparent = trace_file::resolve_traceparent(args)?;
    let mut grant = ProbeGrant::new(targets, probe.count, settings.ip_family, policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .with_hops(probe.hops);
    if let Some(tp) = traceparent.clone() {
        grant = grant.with_traceparent(tp)?;
    }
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
    if let (Some(path), Some(tp)) = (args.trace_file.as_deref(), traceparent.as_deref()) {
        trace_file::write_trace_file(path, tp, "probe", Some(&run_id))?;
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
            targets_json: None,
            harness: None,
            count: 3,
            hops: false,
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

        // Built-in AI preset resolves 7 unique HTTPS targets offline (including xAI).
        let ai_args = ProbeArgs {
            targets: &[],
            preset: Some(ProbePresetArg::Ai),
            set: None,
            targets_json: None,
            harness: None,
            count: 3,
            hops: false,
            allow_local: false,
            allow_insecure_http: false,
        };
        let ai_list = resolve_targets(&ai_args, &settings, ProbePolicy::default())?;
        assert_eq!(ai_list.len(), 7);
        assert!(ai_list.iter().all(|t| t.https));
        assert!(ai_list.iter().all(|t| t.url.contains("/models")));

        // Open-standard --targets-json parser accepts array/object forms and rejects secret fields.
        let policy = ProbePolicy::default();
        let array_feed = r#"[{"label":"OpenAI","url":"https://api.openai.com/v1/models","active":true,"auth_note":"opencode · valid (1h)","models":["gpt-5","o4-mini"]}]"#.as_bytes();
        let parsed = parse_targets_json(array_feed, policy)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.first().and_then(|t| t.active), Some(true));
        assert_eq!(
            parsed.first().and_then(|t| t.auth_note.as_deref()),
            Some("opencode · valid (1h)")
        );
        assert_eq!(parsed.first().map(|t| t.models.len()), Some(2));

        let providers_feed = br#"{"providers":[{"url":"https://api.x.ai/v1/models","label":"xAI","active":true,"models":["grok-4"]}]}"#;
        assert_eq!(parse_targets_json(providers_feed, policy)?.len(), 1);

        let targets_feed = br#"{"targets":[{"url":"https://api.anthropic.com/v1/models"}]}"#;
        assert_eq!(parse_targets_json(targets_feed, policy)?.len(), 1);

        // Unknown credential fields must fail closed immediately (including inside model_specs).
        let with_secret = br#"[{"url":"https://api.openai.com/","api_key":"sk-nope"}]"#;
        assert!(parse_targets_json(with_secret, policy).is_err());
        let with_spec_secret = br#"[{"url":"https://api.openai.com/","model_specs":[{"id":"gpt-5","api_key":"sk-nope"}]}]"#;
        assert!(parse_targets_json(with_spec_secret, policy).is_err());
        let with_valid_specs = br#"[{"url":"https://api.openai.com/v1/models","label":"OpenAI","model_specs":[{"id":"gpt-5","context_window":1050000,"max_output":128000,"cost":{"input":2.0,"output":10.0},"effort_levels":["low","high"],"temperature":false}]}]"#;
        let spec_parsed = parse_targets_json(with_valid_specs, policy)?;
        assert_eq!(spec_parsed.first().map(|t| t.model_specs.len()), Some(1));
        assert_eq!(
            spec_parsed
                .first()
                .and_then(|t| t.models.first())
                .map(String::as_str),
            Some("gpt-5")
        );
        let with_headers =
            br#"[{"url":"https://api.openai.com/","headers":{"Authorization":"Bearer x"}}]"#;
        assert!(parse_targets_json(with_headers, policy).is_err());
        assert!(parse_targets_json(b"[]", policy).is_err());
        let oversized = vec![b' '; MAX_TARGETS_JSON_BYTES + 1];
        assert!(parse_targets_json(&oversized, policy).is_err());

        // File-based loading via --targets-json + symlink rejection.
        let feed_file = dir.path().join("providers.json");
        std::fs::write(&feed_file, providers_feed)?;
        let feed_args = ProbeArgs {
            targets: &[],
            preset: None,
            set: None,
            targets_json: Some(&feed_file),
            harness: None,
            count: 3,
            hops: false,
            allow_local: false,
            allow_insecure_http: false,
        };
        let from_file = resolve_targets(&feed_args, &settings, policy)?;
        assert_eq!(from_file.len(), 1);
        assert_eq!(from_file.first().map(|t| t.label.as_str()), Some("xAI"));
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&feed_file, &link)?;
            assert!(load_targets_json(&link, policy).is_err());
        }
        Ok(())
    }
}
