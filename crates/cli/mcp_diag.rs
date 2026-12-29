//! Diagnostics MCP tool definitions and handlers (`speed_statusline`, `speed_card`,
//! `speed_diff` strictly offline read-only; `tls_audit`, `proto_probe`,
//! `local_probe` opt-in behind `--allow-probes`).

use crate::{card, diff_cmd, mcp::McpPolicy, options::Settings, statusline};
use serde_json::{Value, json};
use std::time::Duration;
use wirepulse_core::{
    LocalProbeGrant, MAX_DIAG_GRANT_DURATION, MAX_LOCAL_HOSTS, ProbePolicy, ProbeTarget,
    ProtoProbeGrant, TlsAuditGrant, default_local_hosts, redact_local_host_url,
    validate_local_host_url,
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
        "tls_audit" => Some(tool_tls_audit(arguments, settings, policy).await),
        "proto_probe" => Some(tool_proto_probe(arguments, settings, policy).await),
        "local_probe" => Some(tool_local_probe(arguments, settings, policy).await),
        _ => None,
    }
}
