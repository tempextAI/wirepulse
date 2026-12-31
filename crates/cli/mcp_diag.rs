//! Diagnostics MCP tool definitions and handlers (`speed_statusline`, `speed_card`,
//! `speed_diff`, `models_estimate`, `playbook_validate` strictly offline read-only;
//! `tls_audit`, `proto_probe`, `local_probe`, `ws_probe`, `path_probe`, `mcp_probe`
//! opt-in behind `--allow-probes`).

use crate::{
    card, diff_cmd,
    estimate_cmd::{self, EstimateRequest},
    mcp::McpPolicy,
    options::Settings,
    playbook, statusline,
};
use serde_json::{Value, json};
use std::time::Duration;
use wirepulse_core::{
    DEFAULT_DOH_URL, DEFAULT_WS_PINGS, LocalProbeGrant, MAX_DIAG_GRANT_DURATION, MAX_LOCAL_HOSTS,
    MAX_WS_PAYLOAD_BYTES, MAX_WS_PINGS, McpHttpProbeGrant, PathProbeGrant, ProbePolicy,
    ProbeTarget, ProtoProbeGrant, TlsAuditGrant, WsProbeGrant, default_local_hosts,
    parse_ws_target, redact_local_host_url, validate_local_host_url,
};

pub(crate) fn extra_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "speed_statusline",
            "description": "Return the compact zero-packet offline statusline summary (latest speed, ping, bufferbloat grade, and local account count).",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }),
        json!({
            "name": "speed_card",
            "description": "Render an offline privacy-redacted Markdown and WCAG AA SVG proof card from the latest saved run.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "privacy": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "speed_diff",
            "description": "Compare two saved runs offline (latest two by default, or explicit numeric run IDs) and classify local, proxy, or upstream edge regressions.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "left_id": { "type": "integer", "minimum": 1 },
                    "right_id": { "type": "integer", "minimum": 1 },
                    "privacy": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "tls_audit",
            "description": "Audit TLS version, cipher, ALPN, negotiated key exchange (and ML-KEM / middlebox fallback when using an ML-KEM crypto provider), leaf SHA-256 fingerprint, and optional session resumption. Requires --allow-probes unless dry_run=true.",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "target": { "type": "string" },
                    "resumption": { "type": "boolean" },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "proto_probe",
            "description": "Probe HTTP/2 ALPN negotiation, RFC 9113 SETTINGS_MAX_CONCURRENT_STREAMS, and optional stateless QUIC UDP/443 reachability. Requires --allow-probes unless dry_run=true.",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "target": { "type": "string" },
                    "quic_udp": { "type": "boolean" },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "local_probe",
            "description": "Discover zero-credential local (and opt-in --allow-local LAN) Ollama, MLX, oMLX, and llama.cpp models, VRAM residency, and warm TTFT. Requires --allow-probes unless dry_run=true.",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "hosts": { "type": "array", "items": { "type": "string" }, "maxItems": 16 },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                }
            }
        }),
        json!({
            "name": "models_estimate",
            "description": "Estimate multi-agent, multi-turn USD model cost offline using local tiered pricing metadata and rank cheaper capability-matching alternatives.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["model"],
                "properties": {
                    "model": { "type": "string" },
                    "provider": { "type": "string" },
                    "input_tokens": { "type": "integer", "minimum": 0 },
                    "output_tokens": { "type": "integer", "minimum": 0 },
                    "cache_read_tokens": { "type": "integer", "minimum": 0 },
                    "cache_write_tokens": { "type": "integer", "minimum": 0 },
                    "agents": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "turns": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "alternatives": { "type": "integer", "minimum": 0, "maximum": 20 }
                }
            }
        }),
        json!({
            "name": "playbook_validate",
            "description": "Validate a `.wirepulse.toml` or JSON diagnostic playbook string strictly offline and return parsed checks without sending packets.",
            "annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["content"],
                "properties": {
                    "content": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "ws_probe",
            "description": "Probe RFC 6455 WebSocket upgrade transparency and masked PING/PONG jitter (wss:// default; ws:// requires --allow-insecure-http). Requires --allow-probes unless dry_run=true.",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["target"],
                "properties": {
                    "target": { "type": "string" },
                    "pings": { "type": "integer", "minimum": 1, "maximum": 30 },
                    "payload_bytes": { "type": "integer", "minimum": 0, "maximum": 125 },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                }
            }
        }),
        json!({
            "name": "path_probe",
            "description": "Run a Happy-Eyeballs IPv4 vs IPv6 TCP connect race and opt-in DoH Anycast drift check. Requires --allow-probes unless dry_run=true.",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["target"],
                "properties": {
                    "target": { "type": "string" },
                    "doh": { "type": "boolean" },
                    "doh_url": { "type": "string" },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                }
            }
        }),
        json!({
            "name": "mcp_probe",
            "description": "Probe a remote zero-credential Streamable HTTP MCP server for initialize/ping/tools-list latency and tool schema token tax. Requires --allow-probes unless dry_run=true (stdio exec is never allowed over MCP).",
            "annotations": { "readOnlyHint": true, "idempotentHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "privacy": { "type": "boolean" },
                    "dry_run": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000 }
                }
            }
        }),
    ]
}

fn parse_timeout(args: &Value, settings: &Settings) -> std::result::Result<Duration, String> {
    match args.get("timeout_ms") {
        None | Some(Value::Null) => Ok(settings.timeout.min(MAX_DIAG_GRANT_DURATION)),
        Some(v) => {
            let ms = v
                .as_u64()
                .ok_or_else(|| "timeout_ms must be an integer between 1000 and 30000".to_owned())?;
            if (1_000..=30_000).contains(&ms) {
                Ok(Duration::from_millis(ms))
            } else {
                Err("timeout_ms must be between 1000 and 30000".into())
            }
        }
    }
}

fn parse_optional_run_id(args: &Value, field: &str) -> std::result::Result<Option<String>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let id = v
                .as_i64()
                .filter(|&n| n >= 1)
                .ok_or_else(|| format!("`{field}` must be a positive integer run ID"))?;
            Ok(Some(id.to_string()))
        }
    }
}

fn tool_speed_statusline(settings: &Settings) -> std::result::Result<Value, String> {
    let summary = statusline::build_statusline(settings).map_err(|e| e.to_string())?;
    serde_json::to_value(summary).map_err(|e| e.to_string())
}

fn tool_speed_card(args: &Value, settings: &Settings) -> std::result::Result<Value, String> {
    let privacy = settings.private || args.get("privacy").and_then(Value::as_bool).unwrap_or(true);
    let mut run = card::load_card_run(settings, None).map_err(|e| e.to_string())?;
    if privacy {
        run.redact();
    }
    Ok(json!({
        "ok": true,
        "privacy": privacy,
        "markdown": card::render_markdown(&run, privacy),
        "svg": card::render_svg(&run, privacy),
    }))
}

fn tool_speed_diff(args: &Value, settings: &Settings) -> std::result::Result<Value, String> {
    let privacy = settings.private || args.get("privacy").and_then(Value::as_bool).unwrap_or(true);
    let left_id = parse_optional_run_id(args, "left_id")?;
    let right_id = parse_optional_run_id(args, "right_id")?;
    let rep = diff_cmd::load_pair(settings, left_id.as_deref(), right_id.as_deref(), privacy)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

async fn tool_tls_audit(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let raw_target = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| "tls_audit requires string `target`".to_owned())?;
    let resumption = args
        .get("resumption")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: false,
    };
    let target = ProbeTarget::parse(raw_target, None, probe_policy)?;
    if !target.https {
        return Err("tls_audit requires an https:// target".into());
    }
    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "host": if privacy { Value::Null } else { Value::String(target.host) },
            "port": target.port,
            "resumption": resumption,
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids tls_audit (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "tls_audit is disabled by default; start `wirepulse mcp --allow-probes` to permit TLS audits"
                .into(),
        );
    }
    let grant = TlsAuditGrant::new(target, settings.ip_family, probe_policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_resumption(resumption)
        .with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

async fn tool_proto_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let raw_target = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| "proto_probe requires string `target`".to_owned())?;
    let quic_udp = args
        .get("quic_udp")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: false,
    };
    let target = ProbeTarget::parse(raw_target, None, probe_policy)?;
    if !target.https {
        return Err("proto_probe requires an https:// target".into());
    }
    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "host": if privacy { Value::Null } else { Value::String(target.host) },
            "port": target.port,
            "quic_udp": quic_udp,
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids proto_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "proto_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit protocol probes"
                .into(),
        );
    }
    let grant = ProtoProbeGrant::new(target, settings.ip_family, probe_policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_quic_udp(quic_udp)
        .with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

async fn tool_local_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let hosts: Vec<String> = match args.get("hosts") {
        None => default_local_hosts(),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "`hosts` must be an array of URLs".to_owned())?;
            if arr.len() > MAX_LOCAL_HOSTS {
                return Err(format!("`hosts` exceeds max of {MAX_LOCAL_HOSTS}"));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "Each host in `hosts` must be a string".to_owned())?;
                out.push(s.to_owned());
            }
            out
        }
    };
    let allow_lan = policy.allow_local;
    for h in &hosts {
        validate_local_host_url(h, allow_lan)?;
    }
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    if dry_run {
        let display_hosts: Vec<String> = hosts
            .iter()
            .map(|h| redact_local_host_url(h, privacy).into_owned())
            .collect();
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "hosts": display_hosts,
            "allow_lan": allow_lan,
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids local_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "local_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit local inference probes"
                .into(),
        );
    }
    let grant = LocalProbeGrant::new(hosts, allow_lan, timeout)?.with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

fn parse_bounded_u64(
    args: &Value,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> std::result::Result<u64, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("`{key}` must be a non-negative integer"))?;
            if (min..=max).contains(&n) {
                Ok(n)
            } else {
                Err(format!("`{key}` must be between {min} and {max}"))
            }
        }
    }
}

fn tool_models_estimate(args: &Value) -> std::result::Result<Value, String> {
    let model = args
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "models_estimate requires a non-empty string `model`".to_owned())?;
    let agents =
        u32::try_from(parse_bounded_u64(args, "agents", 1, 1, 1000)?).map_err(|e| e.to_string())?;
    let turns =
        u32::try_from(parse_bounded_u64(args, "turns", 1, 1, 1000)?).map_err(|e| e.to_string())?;
    let alternatives = usize::try_from(parse_bounded_u64(args, "alternatives", 3, 0, 20)?)
        .map_err(|e| e.to_string())?;
    let req = EstimateRequest {
        model: model.to_owned(),
        provider: args
            .get("provider")
            .and_then(Value::as_str)
            .map(str::to_owned),
        input_tokens: parse_bounded_u64(args, "input_tokens", 50_000, 0, 100_000_000)?,
        output_tokens: parse_bounded_u64(args, "output_tokens", 4_000, 0, 100_000_000)?,
        cache_read_tokens: parse_bounded_u64(args, "cache_read_tokens", 0, 0, 100_000_000)?,
        cache_write_tokens: parse_bounded_u64(args, "cache_write_tokens", 0, 0, 100_000_000)?,
        agents,
        turns,
        alternatives,
    };
    estimate_cmd::build_estimate_payload(&req).map_err(|e| e.to_string())
}

fn tool_playbook_validate(args: &Value) -> std::result::Result<Value, String> {
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| "playbook_validate requires string `content`".to_owned())?;
    if content.len() > 256 * 1024 {
        return Err("Playbook content exceeds 256 KiB cap".into());
    }
    let spec = playbook::parse_playbook_str(content).map_err(|e| e.to_string())?;
    Ok(json!({
        "ok": true,
        "name": spec.name,
        "check_count": spec.checks.len(),
        "checks": spec.checks,
    }))
}

async fn tool_ws_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let raw_target = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| "ws_probe requires string `target`".to_owned())?;
    let pings = u8::try_from(parse_bounded_u64(
        args,
        "pings",
        u64::from(DEFAULT_WS_PINGS),
        1,
        u64::from(MAX_WS_PINGS),
    )?)
    .map_err(|e| e.to_string())?;
    let payload_bytes = usize::try_from(parse_bounded_u64(
        args,
        "payload_bytes",
        32,
        0,
        u64::try_from(MAX_WS_PAYLOAD_BYTES).unwrap_or(125),
    )?)
    .map_err(|e| e.to_string())?;
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let target = parse_ws_target(raw_target, probe_policy)?;
    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "host": if privacy { Value::Null } else { Value::String(target.host) },
            "port": target.port,
            "pings": pings,
            "payload_bytes": payload_bytes,
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids ws_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "ws_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit WebSocket probes"
                .into(),
        );
    }
    let grant = WsProbeGrant::new(
        target,
        settings.ip_family,
        probe_policy,
        pings,
        payload_bytes,
        timeout,
    )?
    .with_transport(settings.transport.clone())
    .with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

async fn tool_path_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let raw_target = args
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| "path_probe requires string `target`".to_owned())?;
    let doh_flag = args.get("doh").and_then(Value::as_bool).unwrap_or(false);
    let doh_url = args
        .get("doh_url")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| doh_flag.then(|| DEFAULT_DOH_URL.to_owned()));
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let target = ProbeTarget::parse(raw_target, None, probe_policy)?;
    if let Some(ref url) = doh_url {
        ProbeTarget::parse(url, None, probe_policy)?;
    }
    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "host": if privacy { Value::Null } else { Value::String(target.host) },
            "port": target.port,
            "doh_enabled": doh_url.is_some(),
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids path_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "path_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit path probes"
                .into(),
        );
    }
    let grant = PathProbeGrant::new(target, probe_policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_doh_url(doh_url)
        .with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

async fn tool_mcp_probe(
    args: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> std::result::Result<Value, String> {
    let raw_url = args
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "mcp_probe requires string `url`".to_owned())?;
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let privacy = settings.private
        || args
            .get("privacy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let timeout = parse_timeout(args, settings)?;
    let probe_policy = ProbePolicy {
        allow_local: policy.allow_local,
        allow_insecure_http: policy.allow_insecure_http,
    };
    let target = ProbeTarget::parse(raw_url, None, probe_policy)?;
    if dry_run {
        return Ok(json!({
            "ok": true,
            "dry_run": true,
            "transport": "streamable-http",
            "url": if privacy { Value::Null } else { Value::String(target.url) },
            "privacy": privacy,
        }));
    }
    if policy.offline {
        return Err("Offline mode forbids mcp_probe (pass dry_run=true to preview)".into());
    }
    if !policy.allow_probes {
        return Err(
            "mcp_probe is disabled by default; start `wirepulse mcp --allow-probes` to permit remote MCP HTTP probes"
                .into(),
        );
    }
    let grant = McpHttpProbeGrant::new(target, settings.ip_family, probe_policy, timeout)?
        .with_transport(settings.transport.clone())
        .with_privacy(privacy);
    let rep = grant.run().await?;
    serde_json::to_value(rep).map_err(|e| e.to_string())
}

pub(crate) async fn dispatch_diag_tool(
    name: &str,
    arguments: &Value,
    settings: &Settings,
    policy: McpPolicy,
) -> Option<std::result::Result<Value, String>> {
    match name {
        "speed_statusline" => Some(tool_speed_statusline(settings)),
        "speed_card" => Some(tool_speed_card(arguments, settings)),
        "speed_diff" => Some(tool_speed_diff(arguments, settings)),
        "models_estimate" => Some(tool_models_estimate(arguments)),
        "playbook_validate" => Some(tool_playbook_validate(arguments)),
        "tls_audit" => Some(tool_tls_audit(arguments, settings, policy).await),
        "proto_probe" => Some(tool_proto_probe(arguments, settings, policy).await),
        "local_probe" => Some(tool_local_probe(arguments, settings, policy).await),
        "ws_probe" => Some(tool_ws_probe(arguments, settings, policy).await),
        "path_probe" => Some(tool_path_probe(arguments, settings, policy).await),
        "mcp_probe" => Some(tool_mcp_probe(arguments, settings, policy).await),
        _ => None,
    }
}
