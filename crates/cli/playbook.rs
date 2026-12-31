//! Declarative `.wirepulse.toml` / JSON Diagnostic Playbooks with JUnit XML
//! and SARIF 2.1.0 CI scorecards (`wirepulse playbook`).
//!
//! Zero external TOML dependency: supports strict JSON and a clean, bounded
//! `[playbook]` + `[[checks]]` TOML subset (`256 KiB` cap, symlink-refused).
//! Refuses `--output` writes under `--no-save` (exit `3`) and uses atomic
//! symlink-refused writes from `card::write_card_output`.

use crate::{
    Result, card, denied, history,
    options::{Format, Options, PlaybookCommand, PlaybookFormat, SaveMode, Settings},
    report, statusline,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    time::Instant,
};
use wirepulse_core::{
    DEFAULT_DOH_URL, LocalProbeGrant, MAX_DIAG_GRANT_DURATION, MAX_WS_PINGS, McpHttpProbeGrant,
    PathProbeGrant, ProbePolicy, ProbeTarget, ProtoProbeGrant, TlsAuditGrant, VERSION,
    WsProbeGrant, now_utc_rfc3339_ms, parse_ws_target,
};

const MAX_PLAYBOOK_BYTES: u64 = 256 * 1024;
const MAX_PLAYBOOK_CHECKS: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlaybookSpec {
    #[serde(default = "default_playbook_name")]
    pub name: String,
    #[serde(default)]
    pub checks: Vec<PlaybookCheck>,
}

fn default_playbook_name() -> String {
    "wirepulse-playbook".into()
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlaybookCheck {
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_down_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ping_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_pq: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_h2: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_schema_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pings: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct CheckResult {
    pub id: String,
    pub kind: String,
    pub passed: bool,
    pub skipped: bool,
    pub duration_ms: f64,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlaybookReport {
    pub ok: bool,
    pub name: String,
    pub observed_at_utc: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub results: Vec<CheckResult>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckKind {
    Statusline,
    HistorySla,
    Tls,
    Proto,
    Ws,
    Path,
    LocalProbe,
    McpHttp,
}

impl CheckKind {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "statusline" => Some(Self::Statusline),
            "history_sla" => Some(Self::HistorySla),
            "tls" => Some(Self::Tls),
            "proto" => Some(Self::Proto),
            "ws" => Some(Self::Ws),
            "path" => Some(Self::Path),
            "local_probe" => Some(Self::LocalProbe),
            "mcp_http" => Some(Self::McpHttp),
            _ => None,
        }
    }

    const fn is_offline(self) -> bool {
        matches!(self, Self::Statusline | Self::HistorySla)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckField {
    Id,
    Kind,
    Target,
    MinDownMbps,
    MaxPingMs,
    MaxRttMs,
    RequirePq,
    RequireH2,
    Doh,
    MaxSchemaTokens,
    Pings,
}

const CHECK_FIELDS: &[(&str, CheckField)] = &[
    ("id", CheckField::Id),
    ("kind", CheckField::Kind),
    ("target", CheckField::Target),
    ("min_down_mbps", CheckField::MinDownMbps),
    ("max_ping_ms", CheckField::MaxPingMs),
    ("max_rtt_ms", CheckField::MaxRttMs),
    ("require_pq", CheckField::RequirePq),
    ("require_h2", CheckField::RequireH2),
    ("doh", CheckField::Doh),
    ("max_schema_tokens", CheckField::MaxSchemaTokens),
    ("pings", CheckField::Pings),
];

fn lookup_check_field(key: &str) -> Option<CheckField> {
    CHECK_FIELDS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, f)| *f)
}

fn is_offline_check(kind: &str) -> bool {
    CheckKind::parse(kind).is_some_and(CheckKind::is_offline)
}

fn is_supported_kind(kind: &str) -> bool {
    CheckKind::parse(kind).is_some()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if ch == '\\' && in_double {
            escape = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_double && !in_single {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string(val: &str) -> Result<String> {
    let trimmed = val.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        Ok(serde_json::from_str::<String>(trimmed)?)
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        Ok(trimmed[1..trimmed.len() - 1].to_owned())
    } else {
        Err(format!("Expected quoted string value, got `{trimmed}`").into())
    }
}

fn apply_check_kv(check: &mut PlaybookCheck, key: &str, raw_val: &str) -> Result<()> {
    let v = raw_val.trim();
    let Some(field) = lookup_check_field(key) else {
        return Err(format!("Unknown playbook check field `{key}`").into());
    };
    match field {
        CheckField::Id => check.id = parse_toml_string(v)?,
        CheckField::Kind => check.kind = parse_toml_string(v)?,
        CheckField::Target => check.target = Some(parse_toml_string(v)?),
        CheckField::MinDownMbps => {
            check.min_down_mbps = Some(
                v.parse::<f64>()
                    .map_err(|e| format!("Invalid min_down_mbps `{v}`: {e}"))?,
            );
        }
        CheckField::MaxPingMs => {
            check.max_ping_ms = Some(
                v.parse::<f64>()
                    .map_err(|e| format!("Invalid max_ping_ms `{v}`: {e}"))?,
            );
        }
        CheckField::MaxRttMs => {
            check.max_rtt_ms = Some(
                v.parse::<f64>()
                    .map_err(|e| format!("Invalid max_rtt_ms `{v}`: {e}"))?,
            );
        }
        CheckField::RequirePq => {
            check.require_pq = Some(
                v.parse::<bool>()
                    .map_err(|e| format!("Invalid require_pq `{v}`: {e}"))?,
            );
        }
        CheckField::RequireH2 => {
            check.require_h2 = Some(
                v.parse::<bool>()
                    .map_err(|e| format!("Invalid require_h2 `{v}`: {e}"))?,
            );
        }
        CheckField::Doh => {
            check.doh = Some(
                v.parse::<bool>()
                    .map_err(|e| format!("Invalid doh `{v}`: {e}"))?,
            );
        }
        CheckField::MaxSchemaTokens => {
            check.max_schema_tokens = Some(
                v.parse::<usize>()
                    .map_err(|e| format!("Invalid max_schema_tokens `{v}`: {e}"))?,
            );
        }
        CheckField::Pings => {
            check.pings = Some(
                v.parse::<u8>()
                    .map_err(|e| format!("Invalid pings `{v}`: {e}"))?,
            );
        }
    }
    Ok(())
}

/// Parse a playbook from strict JSON or the `[playbook]` / `[[checks]]` TOML subset.
pub(crate) fn parse_playbook_str(text: &str) -> Result<PlaybookSpec> {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let spec: PlaybookSpec = serde_json::from_str(trimmed)?;
        validate_playbook_spec(&spec)?;
        return Ok(spec);
    }
    let mut spec = PlaybookSpec {
        name: default_playbook_name(),
        checks: Vec::new(),
    };
    let mut in_check = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[playbook]" {
            in_check = false;
            continue;
        }
        if line == "[[checks]]" {
            in_check = true;
            spec.checks.push(PlaybookCheck::default());
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("Invalid playbook syntax on line {}", idx + 1).into());
        };
        let key = k.trim();
        if in_check {
            if let Some(last) = spec.checks.last_mut() {
                apply_check_kv(last, key, v)?;
            }
        } else if key == "name" {
            spec.name = parse_toml_string(v)?;
        } else {
            return Err(format!("Unknown top-level playbook field `{key}`").into());
        }
    }
    validate_playbook_spec(&spec)?;
    Ok(spec)
}

pub(crate) fn validate_playbook_spec(spec: &PlaybookSpec) -> Result<()> {
    if spec.name.trim().is_empty() {
        return Err("Playbook `name` cannot be empty".into());
    }
    if spec.checks.is_empty() {
        return Err("Playbook must define at least one check under [[checks]]".into());
    }
    if spec.checks.len() > MAX_PLAYBOOK_CHECKS {
        return Err(format!("Playbook exceeds max of {MAX_PLAYBOOK_CHECKS} checks").into());
    }
    for check in &spec.checks {
        if check.id.trim().is_empty() {
            return Err("Every playbook check requires a non-empty `id`".into());
        }
        if !is_supported_kind(&check.kind) {
            return Err(format!(
                "Unsupported playbook check kind `{}` (expected statusline, history_sla, tls, proto, ws, path, local_probe, or mcp_http)",
                check.kind
            )
            .into());
        }
        if !is_offline_check(&check.kind)
            && check.kind != "local_probe"
            && check.target.as_deref().is_none_or(|t| t.trim().is_empty())
        {
            return Err(format!(
                "Playbook check `{}` (kind `{}`) requires a `target`",
                check.id, check.kind
            )
            .into());
        }
        if let Some(p) = check.pings
            && !(1..=MAX_WS_PINGS).contains(&p)
        {
            return Err(format!("Check `{}` pings must be 1..={MAX_WS_PINGS}", check.id).into());
        }
        for (label, val) in [
            ("min_down_mbps", check.min_down_mbps),
            ("max_ping_ms", check.max_ping_ms),
            ("max_rtt_ms", check.max_rtt_ms),
        ] {
            if let Some(n) = val
                && (!n.is_finite() || n < 0.0)
            {
                return Err(format!(
                    "Check `{}` field `{label}` must be a finite non-negative number",
                    check.id
                )
                .into());
            }
        }
    }
    Ok(())
}

fn read_playbook_file(path: &Path) -> Result<PlaybookSpec> {
    let mut raw = Vec::new();
    if path.as_os_str() == "-" {
        io::stdin()
            .take(MAX_PLAYBOOK_BYTES + 1)
            .read_to_end(&mut raw)?;
    } else {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err("Refusing symlinked playbook file".into());
        }
        if !meta.is_file() {
            return Err("Playbook path is not a regular file".into());
        }
        if meta.len() > MAX_PLAYBOOK_BYTES {
            return Err("Playbook file exceeds 256 KiB cap".into());
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(card::platform_nofollow_nonblock());
        }
        let file = opts.open(path)?;
        let fmeta = file.metadata()?;
        if !fmeta.is_file() {
            return Err("Playbook path is not a regular file".into());
        }
        if fmeta.len() > MAX_PLAYBOOK_BYTES {
            return Err("Playbook file exceeds 256 KiB cap".into());
        }
        file.take(MAX_PLAYBOOK_BYTES + 1).read_to_end(&mut raw)?;
    }
    if (raw.len() as u64) > MAX_PLAYBOOK_BYTES {
        return Err("Playbook input exceeds 256 KiB cap".into());
    }
    let text = String::from_utf8(raw).map_err(|e| format!("Playbook is not valid UTF-8: {e}"))?;
    parse_playbook_str(&text)
}

fn eval_statusline_check(check: &PlaybookCheck, settings: &Settings) -> CheckResult {
    let started = Instant::now();
    match statusline::build_statusline(settings) {
        Ok(sl) => CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed: sl.ok,
            skipped: false,
            duration_ms: (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
            message: sl.pill,
        },
        Err(err) => CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed: false,
            skipped: false,
            duration_ms: (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
            message: err.to_string(),
        },
    }
}

fn eval_history_sla_check(check: &PlaybookCheck, settings: &Settings) -> CheckResult {
    let started = Instant::now();
    let elapsed = || (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let Ok((_, rows)) = history::read(&settings.path, 1, settings.private) else {
        return CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed: false,
            skipped: false,
            duration_ms: elapsed(),
            message: "Unable to read local SQLite history".into(),
        };
    };
    let Some(latest) = rows.first() else {
        return CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed: false,
            skipped: false,
            duration_ms: elapsed(),
            message: "No saved runs in SQLite history".into(),
        };
    };
    let mut failures = Vec::new();
    if let Some(min_down) = check.min_down_mbps
        && latest.data.download_mbps < min_down
    {
        failures.push(format!(
            "download {:.1} Mbps < {:.1} Mbps",
            latest.data.download_mbps, min_down
        ));
    }
    if let Some(max_ping) = check.max_ping_ms
        && latest.data.ping_ms > max_ping
    {
        failures.push(format!(
            "ping {:.1} ms > {:.1} ms",
            latest.data.ping_ms, max_ping
        ));
    }
    let passed = failures.is_empty();
    let message = if passed {
        format!(
            "Latest run ok (down={:.1} Mbps, ping={:.1} ms)",
            latest.data.download_mbps, latest.data.ping_ms
        )
    } else {
        failures.join("; ")
    };
    CheckResult {
        id: check.id.clone(),
        kind: check.kind.clone(),
        passed,
        skipped: false,
        duration_ms: elapsed(),
        message,
    }
}

async fn eval_tls_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let target = ProbeTarget::parse(check.target.as_deref().unwrap_or_default(), None, policy)?;
    let rep = TlsAuditGrant::new(target, settings.ip_family, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .run()
        .await?;
    let pq_ok = !check.require_pq.unwrap_or(false) || rep.post_quantum_kex;
    Ok((
        rep.ok && pq_ok,
        format!(
            "tls ok={} pq={} version={}",
            rep.ok,
            rep.post_quantum_kex,
            rep.protocol_version.as_deref().unwrap_or("unknown")
        ),
    ))
}

async fn eval_proto_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let target = ProbeTarget::parse(check.target.as_deref().unwrap_or_default(), None, policy)?;
    let rep = ProtoProbeGrant::new(target, settings.ip_family, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .run()
        .await?;
    let h2_ok = !check.require_h2.unwrap_or(false) || rep.h2_negotiated;
    Ok((
        rep.ok && h2_ok,
        format!("proto ok={} h2={}", rep.ok, rep.h2_negotiated),
    ))
}

async fn eval_ws_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let target = parse_ws_target(check.target.as_deref().unwrap_or_default(), policy)?;
    let pings = check.pings.unwrap_or(3);
    let rep = WsProbeGrant::new(target, settings.ip_family, policy, pings, 32, duration)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .run()
        .await?;
    let rtt_ok = check
        .max_rtt_ms
        .is_none_or(|cap| rep.p95_rtt_ms.is_some_and(|v| v <= cap));
    Ok((
        rep.ok && rtt_ok,
        format!(
            "ws ok={} p95_ms={:?} loss={:.1}%",
            rep.ok, rep.p95_rtt_ms, rep.loss_pct
        ),
    ))
}

async fn eval_path_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let target = ProbeTarget::parse(check.target.as_deref().unwrap_or_default(), None, policy)?;
    let doh = check
        .doh
        .unwrap_or(false)
        .then(|| DEFAULT_DOH_URL.to_owned());
    let rep = PathProbeGrant::new(target, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_doh_url(doh)
        .with_privacy(settings.private)
        .run()
        .await?;
    Ok((
        rep.ok,
        format!(
            "path ok={} winner={} drift={}",
            rep.ok,
            rep.winner_family.as_deref().unwrap_or("none"),
            rep.anycast_drift_detected
        ),
    ))
}

async fn eval_local_probe_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let hosts = check
        .target
        .as_deref()
        .map_or_else(wirepulse_core::default_local_hosts, |h| vec![h.to_owned()]);
    let rep = LocalProbeGrant::new(hosts, policy.allow_local, duration)?
        .with_privacy(settings.private)
        .run()
        .await?;
    Ok((
        rep.endpoints_reachable > 0,
        format!(
            "local_probe reachable={}/{} loaded={}",
            rep.endpoints_reachable, rep.endpoints_checked, rep.total_loaded_models
        ),
    ))
}

async fn eval_mcp_http_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> std::result::Result<(bool, String), String> {
    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let target = ProbeTarget::parse(check.target.as_deref().unwrap_or_default(), None, policy)?;
    let rep = McpHttpProbeGrant::new(target, settings.ip_family, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_privacy(settings.private)
        .run()
        .await?;
    let tax_ok = check
        .max_schema_tokens
        .is_none_or(|cap| rep.estimated_token_tax <= cap);
    Ok((
        rep.ok && tax_ok,
        format!(
            "mcp_http ok={} tools={} token_tax={}",
            rep.ok, rep.tool_count, rep.estimated_token_tax
        ),
    ))
}

async fn eval_network_check(
    check: &PlaybookCheck,
    settings: &Settings,
    policy: ProbePolicy,
) -> CheckResult {
    let started = Instant::now();
    let elapsed = || (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let outcome = match CheckKind::parse(&check.kind) {
        Some(CheckKind::Tls) => eval_tls_check(check, settings, policy).await,
        Some(CheckKind::Proto) => eval_proto_check(check, settings, policy).await,
        Some(CheckKind::Ws) => eval_ws_check(check, settings, policy).await,
        Some(CheckKind::Path) => eval_path_check(check, settings, policy).await,
        Some(CheckKind::LocalProbe) => eval_local_probe_check(check, settings, policy).await,
        Some(CheckKind::McpHttp) => eval_mcp_http_check(check, settings, policy).await,
        _ => Err(format!("Unsupported check kind `{}`", check.kind)),
    };
    match outcome {
        Ok((passed, message)) => CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed,
            skipped: false,
            duration_ms: elapsed(),
            message,
        },
        Err(err) => CheckResult {
            id: check.id.clone(),
            kind: check.kind.clone(),
            passed: false,
            skipped: false,
            duration_ms: elapsed(),
            message: err,
        },
    }
}

pub(crate) fn render_junit(rep: &PlaybookReport) -> String {
    let mut xml = String::with_capacity(256 + rep.results.len() * 140);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"{}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">",
        card::xml_escape(&rep.name),
        rep.total,
        rep.failed,
        rep.skipped
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" skipped=\"{}\">",
        card::xml_escape(&rep.name),
        rep.total,
        rep.failed,
        rep.skipped
    );
    for r in &rep.results {
        let _ = write!(
            xml,
            "    <testcase classname=\"{}\" name=\"{}\" time=\"{:.3}\">",
            card::xml_escape(&r.kind),
            card::xml_escape(&r.id),
            r.duration_ms / 1000.0
        );
        if r.skipped {
            let _ = write!(
                xml,
                "<skipped message=\"{}\"/>",
                card::xml_escape(&r.message)
            );
        } else if !r.passed {
            let _ = write!(
                xml,
                "<failure message=\"{}\"/>",
                card::xml_escape(&r.message)
            );
        }
        xml.push_str("</testcase>\n");
    }
    xml.push_str("  </testsuite>\n</testsuites>\n");
    xml
}

pub(crate) fn render_sarif(rep: &PlaybookReport) -> Value {
    let results: Vec<Value> = rep
        .results
        .iter()
        .map(|r| {
            let level = if r.passed {
                "note"
            } else if r.skipped {
                "warning"
            } else {
                "error"
            };
            json!({
                "ruleId": format!("wirepulse/{}", r.kind),
                "level": level,
                "message": { "text": format!("{}: {}", r.id, r.message) },
                "properties": {
                    "check_id": r.id,
                    "kind": r.kind,
                    "passed": r.passed,
                    "skipped": r.skipped,
                    "duration_ms": r.duration_ms,
                }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "WirePulse",
                    "version": VERSION,
                    "informationUri": "https://github.com/tempextAI/wirepulse"
                }
            },
            "results": results
        }]
    })
}

pub async fn run(args: &Options, settings: &Settings, cmd: &PlaybookCommand) -> Result<ExitCode> {
    if cmd.output.is_some() && settings.save == SaveMode::Disabled && !args.dry_run {
        return denied(
            args,
            "Writing --output playbook scorecard is forbidden under --no-save",
        );
    }
    let spec = read_playbook_file(&cmd.file)?;
    let effective_fmt = if matches!(args.output.chosen(), Some(Format::Json | Format::Ndjson)) {
        PlaybookFormat::Json
    } else {
        cmd.playbook_format
    };
    if args.dry_run {
        let checks: Vec<Value> = spec
            .checks
            .iter()
            .map(|c| {
                json!({
                    "id": c.id,
                    "kind": c.kind,
                    "offline_capable": is_offline_check(&c.kind),
                    "has_target": c.target.is_some(),
                })
            })
            .collect();
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "name": spec.name,
            "check_count": spec.checks.len(),
            "format": format!("{effective_fmt:?}").to_ascii_lowercase(),
            "would_write_output": cmd.output.is_some(),
            "checks": checks,
        });
        if args.output.structured() || effective_fmt == PlaybookFormat::Json {
            report::response(&preview, 0)?;
        } else {
            writeln!(
                io::stdout().lock(),
                "Dry run: playbook `{}` ({} check(s), format={effective_fmt:?})",
                spec.name,
                spec.checks.len()
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    let policy = ProbePolicy {
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    };
    let mut results = Vec::with_capacity(spec.checks.len());
    for check in &spec.checks {
        let res = if check.kind == "statusline" {
            eval_statusline_check(check, settings)
        } else if check.kind == "history_sla" {
            eval_history_sla_check(check, settings)
        } else if args.offline {
            CheckResult {
                id: check.id.clone(),
                kind: check.kind.clone(),
                passed: false,
                skipped: true,
                duration_ms: 0.0,
                message: "Skipped under --offline mode".into(),
            }
        } else {
            eval_network_check(check, settings, policy).await
        };
        results.push(res);
    }
    let passed = results.iter().filter(|r| r.passed).count();
    let skipped = results.iter().filter(|r| r.skipped).count();
    let failed = results.iter().filter(|r| !r.passed && !r.skipped).count();
    let ok = failed == 0 && (!args.offline || skipped == 0);
    let rep = PlaybookReport {
        ok,
        name: spec.name,
        observed_at_utc: now_utc_rfc3339_ms(),
        total: results.len(),
        passed,
        failed,
        skipped,
        results,
    };
    let code = u8::from(!ok);

    let rendered = match effective_fmt {
        PlaybookFormat::Json => {
            let val = serde_json::to_value(&rep)?;
            if let Some(out_path) = &cmd.output {
                card::write_card_output(
                    out_path,
                    &format!("{}\n", serde_json::to_string_pretty(&val)?),
                )?;
            }
            report::response(&val, code)?;
            return Ok(ExitCode::from(code));
        }
        PlaybookFormat::Junit => render_junit(&rep),
        PlaybookFormat::Sarif => {
            format!("{}\n", serde_json::to_string_pretty(&render_sarif(&rep))?)
        }
        PlaybookFormat::Text => {
            let mut buf = format!(
                "Playbook `{}`: {} passed, {} failed, {} skipped [{}]\n",
                rep.name,
                rep.passed,
                rep.failed,
                rep.skipped,
                if rep.ok { "PASS" } else { "FAIL" }
            );
            for r in &rep.results {
                let tag = if r.passed {
                    "PASS"
                } else if r.skipped {
                    "SKIP"
                } else {
                    "FAIL"
                };
                let _ = writeln!(
                    buf,
                    "  [{tag}] {} ({}) {:.1}ms — {}",
                    r.id, r.kind, r.duration_ms, r.message
                );
            }
            buf
        }
    };
    if let Some(out_path) = &cmd.output {
        card::write_card_output(out_path, &rendered)?;
    } else {
        io::stdout().lock().write_all(rendered.as_bytes())?;
    }
    Ok(ExitCode::from(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_playbook_and_renders_escaped_junit_and_sarif() -> std::result::Result<(), String>
    {
        let toml_text = r#"
[playbook]
name = "ci-preflight <alpha>"

[[checks]]
id = "status"
kind = "statusline"

[[checks]]
id = "edge-tls"
kind = "tls"
target = "https://example.com"
require_pq = true
"#;
        let spec = parse_playbook_str(toml_text).map_err(|e| e.to_string())?;
        assert_eq!(spec.name, "ci-preflight <alpha>");
        assert_eq!(spec.checks.len(), 2);
        assert_eq!(spec.checks[1].require_pq, Some(true));

        let rep = PlaybookReport {
            ok: false,
            name: spec.name,
            observed_at_utc: "2026-12-29T00:00:00Z".into(),
            total: 2,
            passed: 1,
            failed: 1,
            skipped: 0,
            results: vec![
                CheckResult {
                    id: "status".into(),
                    kind: "statusline".into(),
                    passed: true,
                    skipped: false,
                    duration_ms: 1.2,
                    message: "ok".into(),
                },
                CheckResult {
                    id: "edge-tls".into(),
                    kind: "tls".into(),
                    passed: false,
                    skipped: false,
                    duration_ms: 12.5,
                    message: "pq=<missing>".into(),
                },
            ],
        };
        let junit = render_junit(&rep);
        assert!(junit.contains("ci-preflight &lt;alpha&gt;"));
        assert!(junit.contains("pq=&lt;missing&gt;"));
        let sarif = render_sarif(&rep);
        assert_eq!(sarif["version"], json!("2.1.0"));
        assert_eq!(sarif["runs"][0]["results"][1]["level"], json!("error"));
        Ok(())
    }
}
