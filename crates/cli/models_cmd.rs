//! Agent-ready CLI commands for querying local model catalogues, refreshing
//! `models.dev` on demand, and verifying AI endpoint transport QoS alongside
//! current model specifications (`wirepulse models [list|refresh|verify]`).

use crate::{
    Result,
    catalog::{self, ModelCatalog},
    harness::{self, HarnessKind},
    options::{
        Format, ModelFilterArgs, ModelsAction, ModelsCommand, ModelsVerifyArgs, Options,
        ProbePresetArg, SaveMode, Settings,
    },
    probe::{self, ProbeArgs},
    report, trace_file,
};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
    time::Duration,
};
use wirepulse_core::{
    CatalogRefreshGrant, EndpointModelReport, MAX_MODEL_CATALOG_BYTES, MAX_PROBE_TARGETS,
    MODEL_CATALOG_URL, ModelCatalogEntry, ModelFilter, ModelSpec, ProbeGrant, ProbePolicy,
    ProbeReport, ProbeTarget, now_utc_rfc3339_ms, proxy_env_present, summarize_verification,
};

impl ModelFilterArgs {
    pub fn to_filter(&self) -> ModelFilter {
        ModelFilter {
            provider: self.provider.clone(),
            query: self.query.clone(),
            min_context: self.min_context,
            max_input_cost: self.max_input_cost,
            reasoning: self.reasoning,
            tool_call: self.tools,
            structured_output: self.structured,
            open_weights: self.open_weights,
            limit: usize::from(self.limit),
        }
    }
}

pub(crate) fn provider_key_for_target(target: &ProbeTarget) -> String {
    let host = target.host.to_ascii_lowercase();
    if host.contains("anthropic") {
        "anthropic".into()
    } else if host.contains("openai") {
        "openai".into()
    } else if host.contains("googleapis") || host.contains("gemini") {
        "google".into()
    } else if host.contains("groq") {
        "groq".into()
    } else if host.contains("mistral") {
        "mistral".into()
    } else if host.contains("openrouter") {
        "openrouter".into()
    } else if host.contains("x.ai") {
        "xai".into()
    } else if host.contains("deepseek") {
        "deepseek".into()
    } else if host.contains("moonshot") {
        "moonshotai".into()
    } else {
        target.label.trim().to_ascii_lowercase()
    }
}

/// Build an offline/local model list JSON payload for both CLI and MCP callers.
pub(crate) fn build_local_list_payload(
    filter: &ModelFilter,
    targets_json: Option<&Path>,
) -> Result<Value> {
    let (cache_path, cache_present, cache_updated_utc, sources) = catalog::cache_metadata();
    let catalog = ModelCatalog::load_local();

    let (total_matching, entries): (usize, Vec<ModelCatalogEntry>) =
        if let Some(path) = targets_json {
            let feed_targets = probe::load_targets_json(path, ProbePolicy::default())?;
            let mut matched = Vec::new();
            for target in feed_targets {
                let pid = provider_key_for_target(&target);
                if !filter.matches_provider(&pid) && !filter.matches_provider(&target.label) {
                    continue;
                }
                let specs: Vec<ModelSpec> = if !target.model_specs.is_empty() {
                    target.model_specs
                } else {
                    catalog.enrich_models(&pid, &target.models)
                };
                for spec in specs {
                    if filter.matches(&spec) {
                        matched.push(ModelCatalogEntry {
                            provider: target.label.clone(),
                            spec,
                        });
                    }
                }
            }
            let total = matched.len();
            matched.truncate(filter.capped_limit());
            (total, matched)
        } else {
            catalog.list_entries(filter)
        };

    Ok(json!({
        "ok": true,
        "scope": "local_model_catalog",
        "network_requests": 0,
        "cache_path": cache_path.map(|p| p.display().to_string()),
        "cache_present": cache_present,
        "cache_updated_utc": cache_updated_utc,
        "sources": sources,
        "total_matching": total_matching,
        "returned": entries.len(),
        "models": entries,
        "refresh_hint": "Run `wirepulse models refresh` to download the latest models.dev catalogue on demand."
    }))
}

fn format_tokens(n: Option<u64>) -> String {
    match n {
        Some(v) if v >= 1_000_000 => format!("{}.{}M", v / 1_000_000, (v % 1_000_000) / 100_000),
        Some(v) if v >= 1_000 => format!("{}k", v / 1_000),
        Some(v) => v.to_string(),
        None => "-".into(),
    }
}

fn format_cost(spec: &ModelSpec) -> String {
    match &spec.cost {
        Some(c) => match (c.input, c.output) {
            (Some(i), Some(o)) => format!("${i:.2}/${o:.2}"),
            (Some(i), None) => format!("${i:.2}/-"),
            (None, Some(o)) => format!("-/${o:.2}"),
            (None, None) => "-".into(),
        },
        None => "-".into(),
    }
}

fn capability_tags(spec: &ModelSpec) -> String {
    let mut tags = Vec::new();
    if spec.reasoning == Some(true) {
        tags.push("reason");
    }
    if spec.tool_call == Some(true) {
        tags.push("tools");
    }
    if spec.structured_output == Some(true) {
        tags.push("json");
    }
    if spec.open_weights == Some(true) {
        tags.push("open");
    }
    if tags.is_empty() {
        "-".into()
    } else {
        tags.join(",")
    }
}

fn print_models_list(payload: &Value, format: Format, ascii: bool) -> Result<()> {
    if matches!(format, Format::Json | Format::Ndjson) {
        return report::json_line(payload);
    }
    let entries: Vec<ModelCatalogEntry> = serde_json::from_value(
        payload
            .get("models")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )?;
    let total = payload
        .get("total_matching")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut out = io::stdout().lock();
    if format == Format::Csv {
        writeln!(
            out,
            "provider,id,name,release_date,context_window,max_output,input_cost,output_cost,reasoning,tool_call,structured_output,open_weights,source"
        )?;
        for entry in &entries {
            let s = &entry.spec;
            let in_c = s
                .cost
                .as_ref()
                .and_then(|c| c.input)
                .map_or_else(String::new, |v| format!("{v:.4}"));
            let out_c = s
                .cost
                .as_ref()
                .and_then(|c| c.output)
                .map_or_else(String::new, |v| format!("{v:.4}"));
            writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{},{},{},{}",
                report::csv_field(&entry.provider),
                report::csv_field(&s.id),
                report::csv_field(s.name.as_deref().unwrap_or("")),
                report::csv_field(s.release_date.as_deref().unwrap_or("")),
                s.context_window.map_or_else(String::new, |v| v.to_string()),
                s.max_output.map_or_else(String::new, |v| v.to_string()),
                in_c,
                out_c,
                s.reasoning.map_or_else(String::new, |v| v.to_string()),
                s.tool_call.map_or_else(String::new, |v| v.to_string()),
                s.structured_output
                    .map_or_else(String::new, |v| v.to_string()),
                s.open_weights.map_or_else(String::new, |v| v.to_string()),
                report::csv_field(s.source.as_deref().unwrap_or("")),
            )?;
        }
        return Ok(());
    }
    if format == Format::Simple {
        for entry in &entries {
            writeln!(
                out,
                "{}\t{}\trel={}\tctx={}\tout={}\tcost={}\tcaps={}",
                entry.provider,
                entry.spec.id,
                entry.spec.release_date.as_deref().unwrap_or("-"),
                format_tokens(entry.spec.context_window),
                format_tokens(entry.spec.max_output),
                format_cost(&entry.spec),
                capability_tags(&entry.spec),
            )?;
        }
        return Ok(());
    }
    let sep = if ascii { "|" } else { "·" };
    writeln!(
        out,
        "Local model catalogue {sep} {total} matching (showing {}) {sep} offline",
        entries.len()
    )?;
    if entries.is_empty() {
        writeln!(
            out,
            "No local models matched. Run `wirepulse models refresh` on demand to populate the local cache."
        )?;
        return Ok(());
    }
    writeln!(
        out,
        "{:<18} {:<30} {:<10} {:>6} {:>6} {:>13}  Caps",
        "Provider", "Model", "Released", "Ctx", "Out", "In/Out 1M"
    )?;
    for entry in &entries {
        let id: String = entry.spec.id.chars().take(30).collect();
        let provider: String = entry.provider.chars().take(18).collect();
        writeln!(
            out,
            "{:<18} {:<30} {:<10} {:>6} {:>6} {:>13}  {}",
            provider,
            id,
            entry.spec.release_date.as_deref().unwrap_or("-"),
            format_tokens(entry.spec.context_window),
            format_tokens(entry.spec.max_output),
            format_cost(&entry.spec),
            capability_tags(&entry.spec),
        )?;
    }
    Ok(())
}

/// Build the offline dry-run preview for `models refresh`.
pub(crate) fn refresh_dry_run_payload(settings: &Settings) -> Value {
    json!({
        "ok": true,
        "dry_run": true,
        "scope": "model_catalog_refresh",
        "url": MODEL_CATALOG_URL,
        "max_bytes": MAX_MODEL_CATALOG_BYTES,
        "timeout_secs": 15,
        "cache_path": catalog::local_cache_path().map(|p| p.display().to_string()),
        "ip_family": settings.ip_family.as_str(),
        "proxied": settings.transport.is_proxied(),
        "proxy_env_present": proxy_env_present(),
        "would_save": settings.save != SaveMode::Disabled,
        "note": "Anonymous HTTPS GET to models.dev with no redirects, retries, or credentials."
    })
}

/// Download and atomically save the public `models.dev` catalogue on demand.
pub(crate) async fn execute_refresh(
    settings: &Settings,
    save_to_disk: bool,
) -> Result<(Vec<u8>, Value)> {
    let timeout = settings.timeout.min(Duration::from_secs(30));
    let grant = CatalogRefreshGrant::new(timeout)?
        .with_ip_family(settings.ip_family)
        .with_transport(settings.transport.clone());
    let bytes = grant.run().await?;
    let (providers, models) = catalog::raw_catalog_stats(&bytes).map_err(str::to_owned)?;
    let updated_utc = now_utc_rfc3339_ms();
    let cache_path = if save_to_disk {
        Some(catalog::write_refreshed_cache(&bytes)?)
    } else {
        None
    };
    let summary = json!({
        "ok": true,
        "scope": "model_catalog_refresh",
        "url": MODEL_CATALOG_URL,
        "bytes": bytes.len(),
        "providers": providers,
        "models": models,
        "updated_utc": updated_utc,
        "saved": cache_path.is_some(),
        "cache_path": cache_path.map(|p| p.display().to_string()),
    });
    Ok((bytes, summary))
}

async fn run_refresh(args: &Options, settings: &Settings, format: Format) -> Result<ExitCode> {
    if args.dry_run {
        let preview = refresh_dry_run_payload(settings);
        if matches!(format, Format::Json | Format::Ndjson) {
            report::json_line(&preview)?;
        } else {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "Dry run — models refresh ({MODEL_CATALOG_URL}, max {} MiB, cache: {})",
                MAX_MODEL_CATALOG_BYTES / (1024 * 1024),
                catalog::local_cache_path()
                    .map_or_else(|| "none".into(), |p| p.display().to_string())
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids refreshing the model catalogue");
    }
    if args.no_save {
        return crate::denied(args, "--no-save forbids writing the local model cache");
    }
    let (_, payload) = execute_refresh(settings, true).await?;
    if matches!(format, Format::Json | Format::Ndjson) {
        report::json_line(&payload)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Refreshed {} providers ({} models, {} bytes) -> {}",
            payload["providers"].as_u64().unwrap_or(0),
            payload["models"].as_u64().unwrap_or(0),
            payload["bytes"].as_u64().unwrap_or(0),
            payload["cache_path"].as_str().unwrap_or("-"),
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn enrich_targets_from_catalog(targets: &mut [ProbeTarget], catalog: &ModelCatalog) {
    for target in targets.iter_mut() {
        let pid = provider_key_for_target(target);
        if target.models.is_empty()
            && let Some(public_key) = catalog::public_list_key(&pid)
        {
            target.models = catalog.models_for_provider(public_key);
        }
        if target.model_specs.is_empty() && !target.models.is_empty() {
            target.model_specs = catalog.enrich_models(&pid, &target.models);
        }
    }
}

pub(crate) struct VerifyRequest<'a> {
    pub targets: &'a [String],
    pub preset: Option<ProbePresetArg>,
    pub set: Option<&'a str>,
    pub targets_json: Option<&'a Path>,
    pub harness: Option<HarnessKind>,
    pub filter: &'a ModelFilter,
    pub count: u8,
    pub hops: bool,
    pub refresh: bool,
    pub allow_local: bool,
    pub allow_insecure_http: bool,
    pub traceparent: Option<&'a str>,
}

fn resolve_verify_targets(
    req: &VerifyRequest<'_>,
    settings: &Settings,
    policy: ProbePolicy,
) -> Result<Vec<ProbeTarget>> {
    let default_preset = if req.targets.is_empty()
        && req.preset.is_none()
        && req.set.is_none()
        && req.targets_json.is_none()
        && req.harness.is_none()
    {
        Some(ProbePresetArg::Ai)
    } else {
        req.preset
    };
    let probe_args = ProbeArgs {
        targets: req.targets,
        preset: default_preset,
        set: req.set,
        targets_json: req.targets_json,
        harness: req.harness,
        count: req.count,
        hops: req.hops,
        allow_local: req.allow_local,
        allow_insecure_http: req.allow_insecure_http,
    };
    let mut targets = probe::resolve_targets(&probe_args, settings, policy)?;
    if req.filter.provider.is_some() {
        targets.retain(|t| {
            let pid = provider_key_for_target(t);
            req.filter.matches_provider(&pid)
                || req.filter.matches_provider(&t.label)
                || req.filter.matches_provider(&t.host)
        });
    }
    Ok(targets)
}

pub(crate) fn verify_dry_run_payload(
    req: &VerifyRequest<'_>,
    settings: &Settings,
    policy: ProbePolicy,
) -> Result<Value> {
    let mut targets = resolve_verify_targets(req, settings, policy)?;
    let catalog = ModelCatalog::load_local();
    enrich_targets_from_catalog(&mut targets, &catalog);
    let preview_targets: Vec<Value> = targets
        .iter()
        .map(|t| {
            let matching_models = t
                .model_specs
                .iter()
                .filter(|s| req.filter.matches(s))
                .count();
            json!({
                "label": t.label,
                "url": t.url,
                "host": t.host,
                "cached_models": t.models.len(),
                "matching_models": matching_models,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "dry_run": true,
        "scope": "edge_transport_and_catalog_metadata",
        "measures_inference": false,
        "samples_per_target": req.count,
        "hops": req.hops,
        "refresh_catalog": req.refresh,
        "refresh_url": req.refresh.then_some(MODEL_CATALOG_URL),
        "ip_family": settings.ip_family.as_str(),
        "proxied": settings.transport.is_proxied(),
        "targets": preview_targets,
    }))
}

pub(crate) async fn execute_verify(
    req: &VerifyRequest<'_>,
    settings: &Settings,
    policy: ProbePolicy,
) -> Result<(ProbeReport, Vec<EndpointModelReport>, bool)> {
    let mut targets = resolve_verify_targets(req, settings, policy)?;
    let mut catalog = ModelCatalog::load_local();
    let mut catalog_refreshed = false;
    if req.refresh {
        let save_disk = settings.save != SaveMode::Disabled;
        let (bytes, _) = execute_refresh(settings, save_disk).await?;
        catalog.ingest_opencode_catalog(&bytes);
        catalog_refreshed = true;
    }
    if let Some(kind) = req.harness {
        let discovered = harness::discover(kind, policy).await?;
        for incoming in discovered.targets {
            if req.filter.provider.is_some() {
                let pid = provider_key_for_target(&incoming);
                if !req.filter.matches_provider(&pid)
                    && !req.filter.matches_provider(&incoming.label)
                {
                    continue;
                }
            }
            if let Some(existing) = targets.iter_mut().find(|t| t.url == incoming.url) {
                if existing.active.is_none() {
                    existing.active = incoming.active;
                }
                if existing.models.is_empty() {
                    existing.models = incoming.models;
                    existing.model_specs = incoming.model_specs;
                }
            } else if targets.len() < MAX_PROBE_TARGETS {
                targets.push(incoming);
            }
        }
    }
    if targets.is_empty() {
        return Err("No matching provider endpoints to verify".into());
    }
    enrich_targets_from_catalog(&mut targets, &catalog);

    let timeout = settings.timeout.min(Duration::from_secs(60));
    let mut grant = ProbeGrant::new(targets, req.count, settings.ip_family, policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .with_hops(req.hops);
    if let Some(tp) = req.traceparent {
        grant = grant.with_traceparent(tp.to_owned())?;
    }
    let mut probe_report = grant.run().await?;
    if settings.private {
        probe_report.redact();
    }
    let verified = summarize_verification(&probe_report, req.filter);
    Ok((probe_report, verified, catalog_refreshed))
}

async fn run_verify(
    args: &Options,
    settings: &Settings,
    cmd: &ModelsVerifyArgs,
    format: Format,
) -> Result<ExitCode> {
    let policy = ProbePolicy {
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    };
    let traceparent = trace_file::resolve_traceparent(args)?;
    let filter = cmd.filter.to_filter();
    let req = VerifyRequest {
        targets: &cmd.targets,
        preset: cmd.preset,
        set: cmd.set.as_deref(),
        targets_json: args.targets_json.as_deref(),
        harness: args.harness,
        filter: &filter,
        count: cmd.count,
        hops: cmd.hops,
        refresh: cmd.refresh,
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
        traceparent: traceparent.as_deref(),
    };
    if args.dry_run {
        let preview = verify_dry_run_payload(&req, settings, policy)?;
        if matches!(format, Format::Json | Format::Ndjson) {
            report::json_line(&preview)?;
        } else {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "Dry run — models verify ({} samples/target, hops: {}, refresh: {})",
                req.count,
                if req.hops { "on" } else { "off" },
                if req.refresh { "on" } else { "off" },
            )?;
            if let Some(list) = preview["targets"].as_array() {
                for t in list {
                    writeln!(
                        out,
                        "  {:<16} {} ({} matching cached models)",
                        t["label"].as_str().unwrap_or(""),
                        t["url"].as_str().unwrap_or(""),
                        t["matching_models"].as_u64().unwrap_or(0),
                    )?;
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids endpoint and model verification");
    }
    if args.no_save && args.trace_file.is_some() {
        return crate::denied(args, "--no-save forbids writing --trace-file");
    }

    let (probe_report, verified, catalog_refreshed) =
        execute_verify(&req, settings, policy).await?;
    if let (Some(path), Some(tp)) = (args.trace_file.as_deref(), traceparent.as_deref()) {
        trace_file::write_trace_file(path, tp, "models verify", None)?;
    }
    let assertions = probe::evaluate_probe_sla(&probe_report, &args.sla);
    let transport_all_ok = probe_report.results.iter().all(|r| r.transport_ok);
    let sla_ok = assertions.as_ref().is_none_or(|a| a.passed);
    let all_ok = transport_all_ok && sla_ok;

    if matches!(format, Format::Json | Format::Ndjson) {
        let mut doc = json!({
            "ok": all_ok,
            "scope": "edge_transport_and_catalog_metadata",
            "measures_inference": false,
            "catalog_refreshed": catalog_refreshed,
            "privacy_mode": settings.private,
            "verified": verified,
            "probe_report": probe_report,
        });
        if let Some(a) = &assertions
            && let Some(map) = doc.as_object_mut()
        {
            map.insert("assertions".into(), serde_json::to_value(a)?);
        }
        report::response(&doc, u8::from(!all_ok))?;
    } else {
        print_verify_text(&verified, format, settings.ascii, assertions.as_ref())?;
    }
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_verify_text(
    verified: &[EndpointModelReport],
    format: Format,
    ascii: bool,
    assertions: Option<&crate::sla::Assertions>,
) -> Result<()> {
    let mut out = io::stdout().lock();
    if format == Format::Csv {
        writeln!(
            out,
            "provider,host,transport_ok,qos_score,qos_band,warm_median_ms,p95_ms,loss_pct,verified_model_count,top_models,error_class"
        )?;
        for row in verified {
            let top: Vec<&str> = row
                .verified_models
                .iter()
                .take(5)
                .map(|m| m.id.as_str())
                .collect();
            writeln!(
                out,
                "{},{},{},{},{},{},{},{:.1},{},{},{}",
                report::csv_field(&row.provider),
                report::csv_field(&row.host),
                row.transport_ok,
                row.qos_score,
                row.qos_band.as_str(),
                row.warm_median_ms
                    .map_or_else(String::new, |v| format!("{v:.1}")),
                row.p95_ms.map_or_else(String::new, |v| format!("{v:.1}")),
                row.loss_pct,
                row.verified_models.len(),
                report::csv_field(&top.join(";")),
                row.error_class.map_or("", |c| c.as_str()),
            )?;
        }
        return Ok(());
    }
    if format == Format::Simple {
        for row in verified {
            writeln!(
                out,
                "{}\t{}\tok={}\tqos={}({})\twarm={}ms\tp95={}ms\tloss={:.1}%\tmodels={}",
                row.provider,
                row.host,
                row.transport_ok,
                row.qos_score,
                row.qos_band.as_str(),
                row.warm_median_ms
                    .map_or_else(|| "-".into(), |v| format!("{v:.1}")),
                row.p95_ms.map_or_else(|| "-".into(), |v| format!("{v:.1}")),
                row.loss_pct,
                row.verified_models.len(),
            )?;
        }
        return Ok(());
    }
    let sep = if ascii { "-" } else { "—" };
    writeln!(
        out,
        "Endpoint QoS and model verification (edge transport + catalogue metadata {sep} not inference)"
    )?;
    writeln!(
        out,
        "{:<16} {:>9} {:>7} {:>7} {:>6} {:>7}  Top Models",
        "Provider", "QoS", "Warm", "p95", "Loss", "Models"
    )?;
    for row in verified {
        let top: Vec<&str> = row
            .verified_models
            .iter()
            .take(3)
            .map(|m| m.id.as_str())
            .collect();
        writeln!(
            out,
            "{:<16} {:>3} {:<5} {:>7} {:>7} {:>5.0}% {:>7}  {}",
            row.provider,
            row.qos_score,
            row.qos_band.as_str(),
            row.warm_median_ms
                .map_or_else(|| "-".into(), |v| format!("{v:.1}")),
            row.p95_ms.map_or_else(|| "-".into(), |v| format!("{v:.1}")),
            row.loss_pct,
            row.verified_models.len(),
            if top.is_empty() {
                "-".to_owned()
            } else {
                top.join(", ")
            },
        )?;
    }
    if let Some(a) = assertions {
        writeln!(out, "Assertions: {}", a.summary_line())?;
    }
    Ok(())
}

pub async fn run(args: &Options, settings: &Settings, cmd: &ModelsCommand) -> Result<ExitCode> {
    let format = args.output.chosen().unwrap_or_default();
    match cmd.action.as_ref() {
        None => {
            let payload =
                build_local_list_payload(&ModelFilter::default(), args.targets_json.as_deref())?;
            print_models_list(&payload, format, settings.ascii)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(ModelsAction::List(list_args)) => {
            let filter = list_args.filter.to_filter();
            let payload = build_local_list_payload(&filter, args.targets_json.as_deref())?;
            print_models_list(&payload, format, settings.ascii)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(ModelsAction::Refresh) => run_refresh(args, settings, format).await,
        Some(ModelsAction::Verify(verify_args)) => {
            run_verify(args, settings, verify_args, format).await
        }
        Some(ModelsAction::Estimate(estimate_args)) => {
            crate::estimate_cmd::run(args, settings, estimate_args)
        }
    }
}
