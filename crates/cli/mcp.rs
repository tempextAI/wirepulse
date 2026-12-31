//! Zero-dependency stdio JSON-RPC 2.0 Model Context Protocol (MCP) server.
//!
//! Defaults strictly to offline, read-only agent tools (`speed_routes`,
//! `speed_history`, `speed_stats`, `speed_doctor`, `models_list`,
//! `accounts_list`, `quota_status`, `routing_recommend`). Active network tools
//! (`endpoint_probe`, `sse_probe`, `models_verify`, `models_refresh`) fail
//! closed unless the operator explicitly starts `wirepulse mcp` with
//! `--allow-probes` and/or `--allow-refresh` (and without `--offline`).

use crate::{
    Result, history,
    models_cmd::{self, VerifyRequest},
    options::{McpCommand, Options, ProbePresetArg, SaveMode, Settings},
    probe::{self, ProbeArgs},
    quality::HistoryStats,
    routes,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, Write},
    process::ExitCode,
    time::Duration,
};
use wirepulse_core::{
    DEFAULT_SSE_EVENTS, MAX_SSE_DURATION, MAX_SSE_EVENTS, ModelFilter, ProbeGrant, ProbePolicy,
    ProbeTarget, SseGrant, VERSION,
    ai_accounts::{
        DiscoveryOptions, RouteCandidate, RoutingPolicy, discover_accounts_and_quotas, score_routes,
    },
    inspect_agent_env, inspect_dual_stack, proxy_env_present,
};

const MAX_MCP_LINE_BYTES: usize = 64 * 1024;
const MAX_MCP_MESSAGES: usize = 10_000;
const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";

#[derive(Deserialize)]
struct RpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Clone, Copy)]
pub(crate) struct McpPolicy {
    pub(crate) offline: bool,
    pub(crate) no_save: bool,
    pub(crate) allow_probes: bool,
    pub(crate) allow_refresh: bool,
    pub(crate) allow_local: bool,
    pub(crate) allow_insecure_http: bool,
}

fn negotiate_protocol(params: &Value) -> &'static str {
    match params.get("protocolVersion").and_then(Value::as_str) {
        Some("2024-11-05") => "2024-11-05",
        Some("2025-03-26") => "2025-03-26",
        Some("2025-06-18") => "2025-06-18",
        _ => DEFAULT_PROTOCOL_VERSION,
    }
}

fn tool_definitions() -> Value {
    let mut doc = json!({
        "tools": [
            {
                "name": "speed_routes",
                "description": "List direct Cloudflare and six regional speed-test routes with payload budgets and a local time-zone suggestion. Strictly offline.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "size_mb": { "type": "integer", "enum": [25, 50, 100] },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "speed_history",
                "description": "Read saved local SQLite speed-test history with optional route/date filtering. Redacts identifiers by default.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "route": { "type": "string" },
                        "since": { "type": "string" },
                        "until": { "type": "string" },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "speed_stats",
                "description": "Compute offline min, p50, p95, max, mean, stddev, and per-route statistics over saved local SQLite speed-test history (capped at 5000 rows). Operator --privacy cannot be disabled by callers; defaults to privacy=true.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 5000 },
                        "route": { "type": "string" },
                        "since": { "type": "string" },
                        "until": { "type": "string" },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "speed_doctor",
                "description": "Inspect offline SQLite health, ambient proxy/CA configuration, and local IPv4/IPv6/VPN interface balance with zero outbound packets.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "agent_env": { "type": "boolean" },
                        "dual_stack": { "type": "boolean" },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "models_list",
                "description": "Query and filter the local/cached AI model catalogue (pricing, context window, max output, reasoning, tool_call, structured_output, release date). Strictly offline.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "provider": { "type": "string" },
                        "query": { "type": "string" },
                        "min_context": { "type": "integer", "minimum": 1 },
                        "max_input_cost": { "type": "number", "minimum": 0 },
                        "reasoning": { "type": "boolean" },
                        "tools": { "type": "boolean" },
                        "structured": { "type": "boolean" },
                        "open_weights": { "type": "boolean" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                    }
                }
            },
            {
                "name": "accounts_list",
                "description": "List discovered and registered multi-account AI provider slots (non-secret metadata only; honors operator --privacy floor).",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "provider": { "type": "string" },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "quota_status",
                "description": "Inspect active provider quota windows, OAuth TTLs, and provenance across all discovered and registered accounts.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "provider": { "type": "string" },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "routing_recommend",
                "description": "Rank eligible provider and account slots by active quota, OAuth TTL, and latency policy.",
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "provider": { "type": "string" },
                        "model": { "type": "string" },
                        "min_quota_pct": { "type": "number", "minimum": 0, "maximum": 100 },
                        "min_oauth_ttl_secs": { "type": "integer", "minimum": 0 },
                        "privacy": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "models_refresh",
                "description": "Download the current public models.dev catalogue on demand (16 MiB cap, anonymous GET, zero redirects) and update the local 0600 cache. Requires --allow-refresh unless dry_run=true.",
                "annotations": { "readOnlyHint": false, "idempotentHint": true, "openWorldHint": true },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "dry_run": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "endpoint_probe",
                "description": "Measure credential-free edge transport latency (DNS, TCP, TLS, HEAD, warm RTT, p95, p99, loss, transport QoS) for AI or developer endpoints. Requires --allow-probes unless dry_run=true.",
                "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "preset": { "type": "string", "enum": ["ai", "dev"] },
                        "targets": { "type": "array", "items": { "type": "string" }, "maxItems": 16 },
                        "count": { "type": "integer", "minimum": 1, "maximum": 30 },
                        "hops": { "type": "boolean" },
                        "privacy": { "type": "boolean" },
                        "dry_run": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "sse_probe",
                "description": "Measure credential-free Server-Sent Events cadence (time-to-first-event, inter-event jitter, compression, and reverse-proxy buffering) with zero event-body retention. Requires --allow-probes unless dry_run=true.",
                "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["url"],
                    "properties": {
                        "url": { "type": "string" },
                        "max_events": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 },
                        "privacy": { "type": "boolean" },
                        "dry_run": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "models_verify",
                "description": "Combine credential-free endpoint transport QoS verification with filtered current model specifications. Requires --allow-probes unless dry_run=true.",
                "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "preset": { "type": "string", "enum": ["ai", "dev"] },
                        "targets": { "type": "array", "items": { "type": "string" }, "maxItems": 16 },
                        "provider": { "type": "string" },
                        "query": { "type": "string" },
                        "min_context": { "type": "integer", "minimum": 1 },
                        "max_input_cost": { "type": "number", "minimum": 0 },
                        "reasoning": { "type": "boolean" },
                        "tools": { "type": "boolean" },
                        "structured": { "type": "boolean" },
                        "open_weights": { "type": "boolean" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                        "count": { "type": "integer", "minimum": 1, "maximum": 30 },
                        "hops": { "type": "boolean" },
                        "refresh": { "type": "boolean" },
                        "dry_run": { "type": "boolean" }
                    }
                }
            }
        ]
    });
    if let Some(arr) = doc.get_mut("tools").and_then(Value::as_array_mut) {
        arr.extend(crate::mcp_diag::extra_tool_definitions());
    }
    doc
}

fn mcp_tool_result(payload: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": is_error,
    })
}

fn parse_preset(val: Option<&str>) -> std::result::Result<Option<ProbePresetArg>, String> {
    match val {
        None => Ok(None),
        Some("ai") => Ok(Some(ProbePresetArg::Ai)),
        Some("dev") => Ok(Some(ProbePresetArg::Dev)),
        Some(other) => Err(format!("Unknown preset `{other}`; choose `ai` or `dev`")),
    }
}

fn parse_targets(val: Option<&Value>) -> std::result::Result<Vec<String>, String> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| "`targets` must be an array of hostnames or URLs".to_owned())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "Each entry in `targets` must be a string".to_owned())?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_filter(args: &Value) -> ModelFilter {
    ModelFilter {
        provider: args
            .get("provider")
            .and_then(Value::as_str)
            .map(str::to_owned),
        query: args.get("query").and_then(Value::as_str).map(str::to_owned),
        min_context: args.get("min_context").and_then(Value::as_u64),
        max_input_cost: args.get("max_input_cost").and_then(Value::as_f64),
        reasoning: args
            .get("reasoning")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tool_call: args.get("tools").and_then(Value::as_bool).unwrap_or(false),
        structured_output: args
            .get("structured")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        open_weights: args
            .get("open_weights")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        limit: args
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(50),
    }
}

fn parse_count(args: &Value) -> std::result::Result<u8, String> {
    let raw = args.get("count").and_then(Value::as_u64).unwrap_or(3);
    let count = u8::try_from(raw).map_err(|_| "count must be between 1 and 30".to_owned())?;
    if !(1..=30).contains(&count) {
        return Err("count must be between 1 and 30".into());
    }
    Ok(count)
}

fn tool_speed_routes(args: &Value, settings: &Settings) -> std::result::Result<Value, String> {
    let size = args
        .get("size_mb")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(settings.size);
    let private = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    routes::routes_json(settings.route, size, private).map_err(|e| e.to_string())
}

fn tool_speed_history(args: &Value, settings: &Settings) -> std::result::Result<Value, String> {
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(20)
        .clamp(1, 200);
    let route = match args.get("route").and_then(Value::as_str) {
        Some(raw) => Some(raw.parse::<wirepulse_core::Route>()?),
        None => None,
    };
    let privacy = settings.private || args.get("privacy").and_then(Value::as_bool).unwrap_or(true);
    let filter = history::Filter {
        since: args.get("since").and_then(Value::as_str).map(str::to_owned),
        until: args.get("until").and_then(Value::as_str).map(str::to_owned),
        route,
        offset: 0,
    };
    let (total_saved, total_matching, mut runs) =
        history::read_filtered(&settings.path, limit, privacy, &filter)
            .map_err(|e| e.to_string())?;
    if privacy {
        for r in &mut runs {
            r.redact();
        }
    }
    Ok(json!({
        "ok": true,
        "privacy_mode": privacy,
        "total_saved": total_saved,
        "total_matching": total_matching,
        "returned": runs.len(),
        "runs": runs,
    }))
}

fn parse_opt_str(args: &Value, key: &str) -> std::result::Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_opt_bool(args: &Value, key: &str) -> std::result::Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("`{key}` must be a boolean")),
    }
}

fn tool_speed_stats(args: &Value, settings: &Settings) -> std::result::Result<Value, String> {
    let limit = match args.get("limit") {
        None | Some(Value::Null) => 5000,
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| "`limit` must be an integer between 1 and 5000".to_owned())?;
            if !(1..=5000).contains(&n) {
                return Err("`limit` must be between 1 and 5000".into());
            }
            n
        }
    };
    let route = match parse_opt_str(args, "route")? {
        Some(raw) => Some(raw.parse::<wirepulse_core::Route>()?),
        None => None,
    };
    let privacy = settings.private || parse_opt_bool(args, "privacy")?.unwrap_or(true);
    let filter = history::Filter {
        since: parse_opt_str(args, "since")?,
        until: parse_opt_str(args, "until")?,
        route,
        offset: 0,
    };
    let (total_saved, total_matching, runs) =
        history::read_filtered(&settings.path, limit, privacy, &filter)
            .map_err(|e| e.to_string())?;
    let stats = HistoryStats::compute(&runs, privacy);
    Ok(json!({
        "ok": true,
        "privacy_mode": privacy,
        "total_saved": total_saved,
        "total_matching": total_matching,
        "analyzed": stats.count,
        "stats": stats,
    }))
}

async fn tool_speed_doctor(
    args: &Value,
    settings: &Settings,
) -> std::result::Result<Value, String> {
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let check_env = args
        .get("agent_env")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let check_dual = args
        .get("dual_stack")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let (sqlite, storage_err) = match history::check(&settings.path) {
        Ok(state) => (state, None),
        Err(err) => ("error", Some(err.to_string())),
    };
    let mut doc = json!({
        "ok": storage_err.is_none(),
        "version": VERSION,
        "sqlite": sqlite,
        "network": "skipped",
        "proxy_env_present": proxy_env_present(),
        "proxied": settings.transport.is_proxied(),
    });
    if let Some(map) = doc.as_object_mut() {
        if check_env {
            let env_rep = inspect_agent_env(&settings.transport.ca_certs, privacy);
            if env_rep.has_errors() {
                map.insert("ok".into(), json!(false));
            }
            map.insert(
                "agent_env".into(),
                serde_json::to_value(env_rep).map_err(|e| e.to_string())?,
            );
        }
        if check_dual {
            let ds = inspect_dual_stack(&[], privacy).await;
            map.insert(
                "dual_stack".into(),
                serde_json::to_value(ds).map_err(|e| e.to_string())?,
            );
        }
        if let Some(err) = storage_err {
            map.insert("error".into(), json!(err));
        }
    }
    Ok(doc)
}

async fn tool_models_refresh(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if dry_run {
        return Ok(models_cmd::refresh_dry_run_payload(settings));
    }
    if policy.offline {
        return Err("Offline mode forbids models_refresh (pass dry_run=true to preview)".into());
    }
    if policy.no_save || settings.save == SaveMode::Disabled {
        return Err("--no-save forbids writing the local model cache".into());
    }
    if !policy.allow_refresh {
        return Err(
            "models_refresh is disabled by default; start `wirepulse mcp --allow-refresh` to permit on-demand updates"
                .into(),
        );
    }
    let (_, summary) = models_cmd::execute_refresh(settings, true)
        .await
        .map_err(|e| e.to_string())?;
    Ok(summary)
}

enum EndpointProbePlan {
    DryRun(Value),
    Execute {
        grant: Box<ProbeGrant>,
        privacy: bool,
    },
}

fn prepare_endpoint_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<EndpointProbePlan, String> {
    let targets_raw = parse_targets(args.get("targets"))?;
    let mut preset = parse_preset(args.get("preset").and_then(Value::as_str))?;
    if targets_raw.is_empty() && preset.is_none() {
        preset = Some(ProbePresetArg::Ai);
    }
    let count = parse_count(args)?;
    let hops = args.get("hops").and_then(Value::as_bool).unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let probe_args = ProbeArgs {
        targets: &targets_raw,
        preset,
        set: None,
        targets_json: None,
        harness: None,
        count,
        hops,
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let targets =
        probe::resolve_targets(&probe_args, settings, probe_policy).map_err(|e| e.to_string())?;
    if dry_run {
        return Ok(EndpointProbePlan::DryRun(json!({
            "ok": true,
            "dry_run": true,
            "scope": "edge_transport_only",
            "measures_inference": false,
            "samples_per_target": count,
            "hops": hops,
            "targets": targets,
        })));
    }
    if policy.offline {
        return Err("Offline mode forbids endpoint_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "endpoint_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit edge transport probes"
                .into(),
        );
    }
    let timeout = settings.timeout.min(Duration::from_secs(60));
    let grant = ProbeGrant::new(targets, count, settings.ip_family, probe_policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(privacy)
        .with_hops(hops);
    Ok(EndpointProbePlan::Execute {
        grant: Box::new(grant),
        privacy,
    })
}

async fn tool_endpoint_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    match prepare_endpoint_probe(args, settings, policy)? {
        EndpointProbePlan::DryRun(preview) => Ok(preview),
        EndpointProbePlan::Execute { grant, privacy } => {
            let mut rep = grant.run().await?;
            if privacy {
                rep.redact();
            }
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
    }
}

enum SseProbePlan {
    DryRun(Value),
    Execute { grant: Box<SseGrant> },
}

fn prepare_sse_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<SseProbePlan, String> {
    let url = args
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "`url` must be a non-empty string".to_owned())?;
    let max_events_raw = args
        .get("max_events")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(DEFAULT_SSE_EVENTS));
    let max_events = u16::try_from(max_events_raw)
        .ok()
        .filter(|v| (1..=MAX_SSE_EVENTS).contains(v))
        .ok_or_else(|| format!("max_events must be between 1 and {MAX_SSE_EVENTS}"))?;
    let timeout = match args.get("timeout_ms").and_then(Value::as_u64) {
        Some(ms) if (1_000..=30_000).contains(&ms) => Duration::from_millis(ms),
        Some(_) => return Err("timeout_ms must be between 1000 and 30000".into()),
        None => settings.timeout.min(MAX_SSE_DURATION),
    };
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let target = ProbeTarget::parse(url, None, probe_policy)?;
    if dry_run {
        return Ok(SseProbePlan::DryRun(json!({
            "ok": true,
            "dry_run": true,
            "scope": "sse_cadence_only",
            "retains_event_bodies": false,
            "url": if privacy { Value::Null } else { Value::String(target.url) },
            "host": if privacy { Value::Null } else { Value::String(target.host) },
            "max_events": max_events,
            "timeout_ms": u64::try_from(timeout.as_millis()).unwrap_or(30_000),
        })));
    }
    if policy.offline {
        return Err("Offline mode forbids sse_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "sse_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit SSE cadence probes"
                .into(),
        );
    }
    let grant = SseGrant::new(
        target,
        max_events,
        settings.ip_family,
        probe_policy,
        timeout,
    )?
    .with_transport(settings.transport.clone())
    .with_privacy(privacy);
    Ok(SseProbePlan::Execute {
        grant: Box::new(grant),
    })
}

async fn tool_sse_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    match prepare_sse_probe(args, settings, policy)? {
        SseProbePlan::DryRun(preview) => Ok(preview),
        SseProbePlan::Execute { grant } => {
            let rep = grant.run().await?;
            serde_json::to_value(rep).map_err(|e| e.to_string())
        }
    }
}

async fn tool_models_verify(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let targets_raw = parse_targets(args.get("targets"))?;
    let preset = parse_preset(args.get("preset").and_then(Value::as_str))?;
    let filter = parse_filter(args);
    let count = parse_count(args)?;
    let hops = args.get("hops").and_then(Value::as_bool).unwrap_or(false);
    let refresh = args
        .get("refresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let req = VerifyRequest {
        targets: &targets_raw,
        preset,
        set: None,
        targets_json: None,
        harness: None,
        filter: &filter,
        count,
        hops,
        refresh,
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
        traceparent: None,
    };
    if dry_run {
        return models_cmd::verify_dry_run_payload(&req, settings, probe_policy)
            .map_err(|e| e.to_string());
    }
    if policy.offline {
        return Err("Offline mode forbids models_verify (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "models_verify is disabled by default; start `wirepulse mcp --allow-probes` to permit endpoint verification"
                .into(),
        );
    }
    if refresh && !policy.allow_refresh {
        return Err(
            "models_verify with refresh=true requires both --allow-probes and --allow-refresh"
                .into(),
        );
    }
    let (probe_report, verified, catalog_refreshed) =
        models_cmd::execute_verify(&req, settings, probe_policy)
            .await
            .map_err(|e| e.to_string())?;
    let all_ok = probe_report.results.iter().all(|r| r.transport_ok);
    Ok(json!({
        "ok": all_ok,
        "scope": "edge_transport_and_catalog_metadata",
        "measures_inference": false,
        "catalog_refreshed": catalog_refreshed,
        "verified": verified,
        "probe_report": probe_report,
    }))
}

async fn tool_accounts_list(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let privacy = settings.private || parse_opt_bool(args, "privacy")?.unwrap_or(true);
    let provider_filter = parse_opt_str(args, "provider")?;
    let report = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: policy.offline,
        privacy,
        provider_filter,
        ..DiscoveryOptions::default()
    })
    .await?;
    Ok(json!({
        "ok": true,
        "observed_at_utc": report.observed_at_utc,
        "offline": report.offline,
        "privacy": report.privacy,
        "sources_checked": report.sources_checked,
        "count": report.accounts.len(),
        "accounts": report.accounts,
    }))
}

async fn tool_quota_status(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let privacy = settings.private || parse_opt_bool(args, "privacy")?.unwrap_or(true);
    let provider_filter = parse_opt_str(args, "provider")?;
    let report = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: policy.offline,
        privacy,
        provider_filter,
        ..DiscoveryOptions::default()
    })
    .await?;
    Ok(json!({
        "ok": true,
        "observed_at_utc": report.observed_at_utc,
        "offline": report.offline,
        "privacy": report.privacy,
        "sources_checked": report.sources_checked,
        "count": report.quotas.len(),
        "quotas": report.quotas,
    }))
}

async fn tool_routing_recommend(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let privacy = settings.private || parse_opt_bool(args, "privacy")?.unwrap_or(true);
    let provider_filter = parse_opt_str(args, "provider")?;
    let model_filter = parse_opt_str(args, "model")?;
    let min_quota_pct = match args.get("min_quota_pct") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_f64()
                .filter(|n| n.is_finite() && (0.0..=100.0).contains(n))
                .ok_or_else(|| "`min_quota_pct` must be a number between 0 and 100".to_owned())?,
        ),
    };
    let min_oauth_ttl_secs = match args.get("min_oauth_ttl_secs") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_i64()
                .filter(|n| *n >= 0)
                .ok_or_else(|| "`min_oauth_ttl_secs` must be a non-negative integer".to_owned())?,
        ),
    };
    let report = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: policy.offline,
        privacy,
        provider_filter: provider_filter.clone(),
        ..DiscoveryOptions::default()
    })
    .await?;
    let candidates: Vec<RouteCandidate> = report
        .quotas
        .iter()
        .map(|q| RouteCandidate {
            provider_id: q.provider_id.clone(),
            account_id: q.account_id.clone(),
            model_id: model_filter.clone(),
            plan_tier: q.plan_tier.clone(),
            active: q.active,
            health: q.health,
            remaining_pct: q.min_remaining_pct(),
            oauth_ttl_secs: q.oauth_ttl_secs,
            warm_median_ms: None,
            transport_qos: None,
            sse_buffering_ratio: None,
            input_cost_per_million: None,
        })
        .collect();
    let recs = score_routes(
        &candidates,
        &RoutingPolicy {
            provider_filter,
            model_filter,
            min_quota_pct,
            min_oauth_ttl_secs,
            max_ttfb_ms: None,
            max_buffering_ratio: None,
        },
    );
    Ok(json!({
        "ok": true,
        "offline": report.offline,
        "privacy": report.privacy,
        "count": recs.len(),
        "recommendations": recs,
    }))
}

async fn dispatch_tool(
    name: &str,
    arguments: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> Value {
    let outcome: std::result::Result<Value, String> = match name {
        "speed_routes" => tool_speed_routes(arguments, settings),
        "speed_history" => tool_speed_history(arguments, settings),
        "speed_stats" => tool_speed_stats(arguments, settings),
        "speed_doctor" => tool_speed_doctor(arguments, settings).await,
        "models_list" => {
            let filter = parse_filter(arguments);
            models_cmd::build_local_list_payload(&filter, None).map_err(|e| e.to_string())
        }
        "accounts_list" => tool_accounts_list(arguments, settings, policy).await,
        "quota_status" => tool_quota_status(arguments, settings, policy).await,
        "routing_recommend" => tool_routing_recommend(arguments, settings, policy).await,
        "models_refresh" => tool_models_refresh(arguments, settings, policy).await,
        "endpoint_probe" => tool_endpoint_probe(arguments, settings, policy).await,
        "sse_probe" => tool_sse_probe(arguments, settings, policy).await,
        "models_verify" => tool_models_verify(arguments, settings, policy).await,
        other => {
            match crate::mcp_diag::dispatch_diag_tool(other, arguments, settings, policy).await {
                Some(res) => res,
                None => Err(format!("Unknown MCP tool `{other}`")),
            }
        }
    };
    match outcome {
        Ok(val) => mcp_tool_result(&val, false),
        Err(msg) => mcp_tool_result(&json!({ "ok": false, "error": msg }), true),
    }
}

async fn handle_request(req: RpcRequest, settings: &Settings, policy: McpPolicy) -> Option<Value> {
    let id = req.id?;
    if req.jsonrpc.as_deref().is_some_and(|v| v != "2.0") {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32600, "message": "Invalid Request: expected jsonrpc 2.0" }
        }));
    }
    match req.method.as_str() {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": negotiate_protocol(&req.params),
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "wirepulse",
                    "version": VERSION
                },
                "instructions": "Offline-first speed, endpoint QoS, and model verification server. Network tools fail closed unless explicitly opted in."
            }
        })),
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": tool_definitions()
        })),
        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(Value::as_str) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Missing string tool name" }
                }));
            };
            let arguments = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Tool arguments must be a JSON object" }
                }));
            }
            let result = dispatch_tool(name, &arguments, settings, policy).await;
            Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        })),
    }
}

fn read_bounded_line(reader: &mut impl BufRead, out: &mut Vec<u8>) -> io::Result<Option<bool>> {
    out.clear();
    let mut too_long = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(if out.is_empty() && !too_long {
                None
            } else {
                Some(!too_long)
            });
        }
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(buf.len(), |pos| pos + 1);
        let slice = buf.get(..take).unwrap_or(&[]);
        if !too_long {
            if out.len().saturating_add(slice.len()) > MAX_MCP_LINE_BYTES {
                too_long = true;
                out.clear();
            } else {
                out.extend_from_slice(slice);
            }
        }
        reader.consume(take);
        if newline_pos.is_some() {
            return Ok(Some(!too_long));
        }
    }
}

fn write_rpc_line(reply: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(reply)?;
    bytes.push(b'\n');
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.flush()?;
    Ok(())
}

pub async fn run(args: &Options, settings: &Settings, cmd: &McpCommand) -> Result<ExitCode> {
    let policy = McpPolicy {
        offline: args.offline,
        no_save: args.no_save,
        allow_probes: cmd.allow_probes,
        allow_refresh: cmd.allow_refresh,
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    };
    let mut reader = BufReader::new(io::stdin());
    let mut line_buf = Vec::with_capacity(4096);

    for _ in 0..MAX_MCP_MESSAGES {
        let Some(within_cap) = read_bounded_line(&mut reader, &mut line_buf)? else {
            break;
        };
        if !within_cap {
            write_rpc_line(&json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Request line exceeds 64 KiB cap" }
            }))?;
            continue;
        }
        let text = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                write_rpc_line(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Invalid UTF-8 in JSON-RPC request" }
                }))?;
                continue;
            }
        };
        if text.is_empty() {
            continue;
        }
        match serde_json::from_str::<RpcRequest>(text) {
            Ok(req) => {
                if let Some(reply) = handle_request(req, settings, policy).await {
                    write_rpc_line(&reply)?;
                }
            }
            Err(_) => {
                write_rpc_line(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error" }
                }))?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn prepare_endpoint_probe_rejects_offline_and_disabled_probes() -> Result<()> {
        let args = Options::try_parse_from(["wirepulse", "--offline"])?;
        let settings = Settings::load_without_prefs(&args)?;
        let offline_policy = McpPolicy {
            offline: true,
            no_save: false,
            allow_probes: true,
            allow_refresh: false,
            allow_local: false,
            allow_insecure_http: false,
        };
        assert!(prepare_endpoint_probe(&json!({}), &settings, offline_policy).is_err());

        let disabled_policy = McpPolicy {
            offline: false,
            allow_probes: false,
            ..offline_policy
        };
        assert!(prepare_endpoint_probe(&json!({}), &settings, disabled_policy).is_err());

        let preview = prepare_endpoint_probe(&json!({"dry_run": true}), &settings, disabled_policy)
            .map_err(|e| format!("dry_run failed: {e}"))?;
        assert!(matches!(preview, EndpointProbePlan::DryRun(_)));
        Ok(())
    }

    #[test]
    fn tools_list_includes_sse_probe_and_gates_offline_and_probes() -> Result<()> {
        let list = tool_definitions();
        let tools = list
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("tools array missing")?;
        assert_eq!(tools.len(), 23);
        for expected in [
            "sse_probe",
            "accounts_list",
            "quota_status",
            "routing_recommend",
            "speed_statusline",
            "speed_card",
            "speed_diff",
            "models_estimate",
            "playbook_validate",
            "tls_audit",
            "proto_probe",
            "local_probe",
            "ws_probe",
            "path_probe",
            "mcp_probe",
        ] {
            assert!(
                tools
                    .iter()
                    .any(|t| t.get("name").and_then(Value::as_str) == Some(expected)),
                "missing expected MCP tool `{expected}`"
            );
        }

        let args = Options::try_parse_from(["wirepulse", "--offline", "--privacy"])?;
        let settings = Settings::load_without_prefs(&args)?;
        let disabled_policy = McpPolicy {
            offline: false,
            no_save: false,
            allow_probes: false,
            allow_refresh: false,
            allow_local: false,
            allow_insecure_http: false,
        };
        assert!(
            prepare_sse_probe(
                &json!({"url": "https://api.example.com/v1/stream"}),
                &settings,
                disabled_policy
            )
            .is_err()
        );
        let preview = prepare_sse_probe(
            &json!({"url": "https://api.example.com/v1/stream", "dry_run": true, "privacy": false}),
            &settings,
            disabled_policy,
        )
        .map_err(|e| format!("sse dry_run failed: {e}"))?;
        match preview {
            SseProbePlan::DryRun(val) => {
                assert_eq!(val.get("ok").and_then(Value::as_bool), Some(true));
                // Operator --privacy is a floor even if caller passes privacy: false.
                assert!(val.get("url").is_some_and(Value::is_null));
                assert!(val.get("host").is_some_and(Value::is_null));
            }
            SseProbePlan::Execute { .. } => return Err("expected DryRun preview".into()),
        }
        Ok(())
    }
}
