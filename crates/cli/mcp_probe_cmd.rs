//! CLI handlers for protocol and MCP diagnostics:
//! - `ws` (RFC 6455 bidirectional WebSocket upgrade & `PING`/`PONG` jitter)
//! - `path` (RFC 8305 Happy-Eyeballs IPv4/IPv6 race & opt-in DoH Anycast drift)
//! - `mcp-probe` (zero-credential Streamable HTTP MCP probe or opt-in `--stdio`
//!   cold-start, dirty-stdout, and schema-tax measurement gated by `--allow-exec`)

use crate::{
    Result, denied,
    options::{McpProbeCommand, Options, PathCommand, Settings, WsCommand},
    report,
};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    process::{ExitCode, Stdio},
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wirepulse_core::{
    DEFAULT_DOH_URL, MAX_DIAG_GRANT_DURATION, MAX_MCP_PROBE_BYTES, McpHttpProbeGrant,
    McpProbeReport, PathProbeGrant, ProbeErrorClass, ProbePolicy, ProbeTarget, WsProbeGrant,
    extract_jsonrpc_value, measure_tools_schema_tax, now_utc_rfc3339_ms, parse_ws_target,
    sanitize_display_text,
};

const STDIO_MAX_READ_LINES: usize = 64;
const STDIO_STEP_TIMEOUT: Duration = Duration::from_secs(8);

fn build_policy(args: &Options) -> ProbePolicy {
    ProbePolicy {
        allow_local: args.allow_local,
        allow_insecure_http: args.allow_insecure_http,
    }
}

pub async fn run_ws(args: &Options, settings: &Settings, cmd: &WsCommand) -> Result<ExitCode> {
    let policy = build_policy(args);
    let target = parse_ws_target(&cmd.target, policy)?;
    if args.dry_run {
        let scheme = if target.https { "wss" } else { "ws" };
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "scope": "websocket_rfc6455_probe",
            "scheme": scheme,
            "host": if settings.private { Value::Null } else { Value::String(target.host.clone()) },
            "port": target.port,
            "pings": cmd.pings,
            "payload_bytes": cmd.payload_bytes,
            "privacy": settings.private,
        });
        if args.output.structured() {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            let host_lbl = if settings.private {
                "redacted"
            } else {
                &target.host
            };
            writeln!(
                out,
                "Dry run: WebSocket probe {scheme}://{host_lbl}:{} (pings={}, payload={} B)",
                target.port, cmd.pings, cmd.payload_bytes
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return denied(args, "Offline mode forbids WebSocket probes");
    }

    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let grant = WsProbeGrant::new(
        target,
        settings.ip_family,
        policy,
        cmd.pings,
        usize::from(cmd.payload_bytes),
        duration,
    )?
    .with_transport(settings.transport.clone())
    .with_privacy(settings.private);
    let outcome = grant.run().await?;
    let code = u8::from(!outcome.ok);
    if args.output.structured() {
        report::response(&serde_json::to_value(&outcome)?, code)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "WebSocket Probe: {}:{} [{}]",
            outcome.host,
            outcome.port,
            if outcome.ok { "OK" } else { "FAILED" }
        )?;
        if outcome.ok {
            writeln!(
                out,
                "  Upgrade: HTTP {:?} ({:?} ms)  Pongs: {}/{} ({:.1}% loss, {} B payload)",
                outcome.upgrade_status,
                outcome.upgrade_ms,
                outcome.pongs_received,
                outcome.pings_sent,
                outcome.loss_pct,
                outcome.payload_bytes
            )?;
            writeln!(
                out,
                "  RTT min={:?} ms  p50={:?} ms  p95={:?} ms  p99={:?} ms  jitter={:?} ms",
                outcome.min_rtt_ms,
                outcome.p50_rtt_ms,
                outcome.p95_rtt_ms,
                outcome.p99_rtt_ms,
                outcome.jitter_ms
            )?;
        } else {
            writeln!(
                out,
                "  Error: {} (proxy_stripped_upgrade={})",
                outcome.error.as_deref().unwrap_or("probe failed"),
                outcome.proxy_stripped_upgrade
            )?;
        }
    }
    Ok(ExitCode::from(code))
}

pub async fn run_path(args: &Options, settings: &Settings, cmd: &PathCommand) -> Result<ExitCode> {
    let policy = build_policy(args);
    let target = ProbeTarget::parse(&cmd.target, None, policy)?;
    let doh_url = cmd
        .doh_url
        .clone()
        .or_else(|| cmd.doh.then(|| DEFAULT_DOH_URL.to_owned()));
    if let Some(ref url) = doh_url {
        ProbeTarget::parse(url, None, policy)?;
    }
    if args.dry_run {
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "scope": "happy_eyeballs_and_dns_drift",
            "host": if settings.private { Value::Null } else { Value::String(target.host.clone()) },
            "port": target.port,
            "doh_enabled": doh_url.is_some(),
            "privacy": settings.private,
        });
        if args.output.structured() {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            let host_lbl = if settings.private {
                "redacted"
            } else {
                &target.host
            };
            writeln!(
                out,
                "Dry run: Path & DNS probe {}:{} (doh={})",
                host_lbl,
                target.port,
                doh_url.is_some()
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return denied(args, "Offline mode forbids path and DNS probes");
    }

    let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
    let grant = PathProbeGrant::new(target, policy, duration)?
        .with_transport(settings.transport.clone())
        .with_doh_url(doh_url)
        .with_privacy(settings.private);
    let outcome = grant.run().await?;
    let code = u8::from(!outcome.ok);
    if args.output.structured() {
        report::response(&serde_json::to_value(&outcome)?, code)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Path & DNS Probe: {}:{} [{}]",
            outcome.host,
            outcome.port,
            if outcome.ok { "OK" } else { "FAILED" }
        )?;
        writeln!(
            out,
            "  Dual-stack: {}  IPv4={} ({:?} ms)  IPv6={} ({:?} ms)  Winner: {}  v6_penalty: {:?} ms",
            outcome.dual_stack_available,
            outcome.ipv4_resolved,
            outcome.ipv4_tcp_ms,
            outcome.ipv6_resolved,
            outcome.ipv6_tcp_ms,
            outcome.winner_family.as_deref().unwrap_or("none"),
            outcome.v6_penalty_ms,
        )?;
        if outcome.doh_probed {
            writeln!(
                out,
                "  DoH: {:?} ms  Anycast drift: {}",
                outcome.doh_ms, outcome.anycast_drift_detected
            )?;
        }
        if let Some(err) = &outcome.error {
            writeln!(out, "  Error: {err}")?;
        }
    }
    Ok(ExitCode::from(code))
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn empty_stdio_report(label: String) -> McpProbeReport {
    McpProbeReport {
        scope: "mcp_transport_and_schema_tax".into(),
        transport: "stdio".into(),
        target: label,
        observed_at_utc: now_utc_rfc3339_ms(),
        ok: false,
        http_status: None,
        content_type: Some("application/json".into()),
        session_id_present: false,
        protocol_version: None,
        server_name: None,
        initialize_ms: None,
        ping_ms: None,
        tools_list_ms: None,
        tool_count: 0,
        schema_bytes: 0,
        estimated_token_tax: 0,
        dirty_stdout_bytes: 0,
        error_class: None,
        error: None,
    }
}

async fn read_bounded_stdout_line(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    out: &mut Vec<u8>,
) -> std::result::Result<usize, String> {
    out.clear();
    let mut total = 0usize;
    loop {
        let buf = match tokio::time::timeout(STDIO_STEP_TIMEOUT, reader.fill_buf()).await {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => return Err(format!("Failed reading MCP stdio output: {err}")),
            Err(elapsed) => {
                return Err(format!("Timed out waiting for MCP stdio reply: {elapsed}"));
            }
        };
        if buf.is_empty() {
            return Ok(total);
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let take = nl.map_or(buf.len(), |pos| pos + 1);
        if total.saturating_add(take) > MAX_MCP_PROBE_BYTES {
            return Err("MCP stdio response line exceeded 2 MiB cap".into());
        }
        out.extend_from_slice(&buf[..take]);
        total = total.saturating_add(take);
        reader.consume(take);
        if nl.is_some() {
            return Ok(total);
        }
    }
}

async fn read_rpc_reply(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    expected_id: u64,
    dirty_stdout_bytes: &mut usize,
) -> std::result::Result<Value, String> {
    let mut line = Vec::with_capacity(4096);
    for _ in 0..STDIO_MAX_READ_LINES {
        let n = read_bounded_stdout_line(reader, &mut line).await?;
        if n == 0 {
            return Err("MCP stdio child closed stdout before replying".into());
        }
        let trimmed = String::from_utf8_lossy(&line);
        let text = trimmed.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(val) = extract_jsonrpc_value(text.as_bytes()) {
            let matches_id = val.get("id").and_then(Value::as_u64) == Some(expected_id);
            if matches_id {
                return Ok(val);
            }
            continue;
        }
        *dirty_stdout_bytes = dirty_stdout_bytes.saturating_add(n);
    }
    Err("MCP stdio child emitted too many non-matching stdout lines".into())
}

async fn send_rpc_line(
    stdin: &mut tokio::process::ChildStdin,
    payload: &Value,
) -> std::result::Result<(), String> {
    let mut bytes = serde_json::to_vec(payload).map_err(|e| format!("Encode RPC: {e}"))?;
    bytes.push(b'\n');
    stdin
        .write_all(&bytes)
        .await
        .map_err(|e| format!("Write MCP stdin: {e}"))?;
    stdin
        .flush()
        .await
        .map_err(|e| format!("Flush MCP stdin: {e}"))
}

async fn run_stdio_probe(
    program: &str,
    prog_args: &[String],
    timeout: Duration,
    privacy: bool,
) -> McpProbeReport {
    let label = if privacy {
        "redacted".to_owned()
    } else {
        program.to_owned()
    };
    let mut report = empty_stdio_report(label);
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(prog_args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    if let Ok(home) = std::env::var("HOME") {
        cmd.env("HOME", home);
    }
    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            report.error_class = Some(ProbeErrorClass::Transport);
            report.error = Some(format!("Failed to spawn stdio MCP server: {err}"));
            return report;
        }
    };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        drop(child.kill().await);
        report.error_class = Some(ProbeErrorClass::Transport);
        report.error = Some("Failed to attach stdin/stdout pipes".into());
        return report;
    };
    let mut reader = BufReader::new(stdout);
    let outcome = tokio::time::timeout(
        timeout,
        drive_stdio_session(&mut stdin, &mut reader, started, &mut report),
    )
    .await;
    drop(stdin);
    drop(child.kill().await);
    drop(child.wait().await);
    match outcome {
        Ok(Ok(())) => report.ok = true,
        Ok(Err(msg)) => {
            report.error_class = Some(ProbeErrorClass::Transport);
            report.error = Some(msg);
        }
        Err(elapsed) => {
            report.error_class = Some(ProbeErrorClass::Timeout);
            report.error = Some(format!("MCP stdio probe timed out: {elapsed}"));
        }
    }
    report
}

async fn drive_stdio_session(
    stdin: &mut tokio::process::ChildStdin,
    reader: &mut BufReader<tokio::process::ChildStdout>,
    spawn_started: Instant,
    report: &mut McpProbeReport,
) -> std::result::Result<(), String> {
    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "wirepulse-mcp-probe", "version": "1.0" }
        }
    });
    send_rpc_line(stdin, &init).await?;
    let init_reply = read_rpc_reply(reader, 1, &mut report.dirty_stdout_bytes).await?;
    report.initialize_ms = Some(round1(spawn_started.elapsed().as_secs_f64() * 1000.0));
    if init_reply.get("error").is_some() || init_reply.get("result").is_none() {
        return Err("MCP stdio initialize returned a JSON-RPC error or missing result".into());
    }
    if let Some(res) = init_reply.get("result") {
        report.protocol_version = res
            .get("protocolVersion")
            .and_then(Value::as_str)
            .map(|s| sanitize_display_text(s, 64))
            .filter(|s| !s.is_empty());
        report.server_name = res
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
            .map(|s| sanitize_display_text(s, 96))
            .filter(|s| !s.is_empty());
    }

    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    drop(send_rpc_line(stdin, &initialized).await);

    let t_ping = Instant::now();
    send_rpc_line(stdin, &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})).await?;
    if read_rpc_reply(reader, 2, &mut report.dirty_stdout_bytes)
        .await
        .is_ok()
    {
        report.ping_ms = Some(round1(t_ping.elapsed().as_secs_f64() * 1000.0));
    }

    let t_tools = Instant::now();
    send_rpc_line(
        stdin,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
    )
    .await?;
    let tools_reply = read_rpc_reply(reader, 3, &mut report.dirty_stdout_bytes).await?;
    report.tools_list_ms = Some(round1(t_tools.elapsed().as_secs_f64() * 1000.0));
    if tools_reply.get("error").is_some() {
        return Err("MCP stdio tools/list returned a JSON-RPC error".into());
    }
    let (count, bytes, tokens) = measure_tools_schema_tax(&tools_reply);
    report.tool_count = count;
    report.schema_bytes = bytes;
    report.estimated_token_tax = tokens;
    Ok(())
}

fn print_mcp_probe_text(report: &McpProbeReport) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "MCP Probe ({}): {} [{}]",
        report.transport,
        report.target,
        if report.ok { "OK" } else { "FAILED" }
    )?;
    if report.ok {
        writeln!(
            out,
            "  Server: {} (protocol {})  Session-ID: {}",
            report.server_name.as_deref().unwrap_or("unknown"),
            report.protocol_version.as_deref().unwrap_or("unknown"),
            report.session_id_present
        )?;
        writeln!(
            out,
            "  Timing: init={:?} ms  ping={:?} ms  tools/list={:?} ms",
            report.initialize_ms, report.ping_ms, report.tools_list_ms
        )?;
        writeln!(
            out,
            "  Schema tax: {} tools  {} bytes  ~{} tokens  dirty_stdout={} B",
            report.tool_count,
            report.schema_bytes,
            report.estimated_token_tax,
            report.dirty_stdout_bytes
        )?;
    } else if let Some(err) = &report.error {
        writeln!(out, "  Error: {err}")?;
    }
    Ok(())
}

pub async fn run_mcp_probe(
    args: &Options,
    settings: &Settings,
    cmd: &McpProbeCommand,
) -> Result<ExitCode> {
    match (&cmd.url, &cmd.stdio) {
        (Some(_), Some(_)) => Err("Choose --url or --stdio, not both".into()),
        (None, None) => Err("Specify either --url <HTTPS_URL> or --stdio <CMD>".into()),
        (Some(url_raw), None) => {
            let policy = build_policy(args);
            let target = ProbeTarget::parse(url_raw, None, policy)?;
            if args.dry_run {
                let preview = json!({
                    "ok": true,
                    "dry_run": true,
                    "transport": "streamable-http",
                    "target": if settings.private { Value::Null } else { Value::String(target.url) },
                    "privacy": settings.private,
                });
                if args.output.structured() {
                    report::response(&preview, 0)?;
                } else {
                    writeln!(io::stdout().lock(), "Dry run: MCP HTTP probe")?;
                }
                return Ok(ExitCode::SUCCESS);
            }
            if args.offline {
                return denied(args, "Offline mode forbids remote MCP HTTP probes");
            }
            let duration = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
            let grant = McpHttpProbeGrant::new(target, settings.ip_family, policy, duration)?
                .with_transport(settings.transport.clone())
                .with_privacy(settings.private);
            let outcome = grant.run().await?;
            let code = u8::from(!outcome.ok);
            if args.output.structured() {
                report::response(&serde_json::to_value(&outcome)?, code)?;
            } else {
                print_mcp_probe_text(&outcome)?;
            }
            Ok(ExitCode::from(code))
        }
        (None, Some(program)) => {
            if args.dry_run {
                let preview = json!({
                    "ok": true,
                    "dry_run": true,
                    "transport": "stdio",
                    "program": if settings.private { "redacted" } else { program.as_str() },
                    "arg_count": cmd.stdio_args.len(),
                    "allow_exec": cmd.allow_exec,
                    "privacy": settings.private,
                });
                if args.output.structured() {
                    report::response(&preview, 0)?;
                } else {
                    writeln!(
                        io::stdout().lock(),
                        "Dry run: MCP stdio probe (allow_exec={})",
                        cmd.allow_exec
                    )?;
                }
                return Ok(ExitCode::SUCCESS);
            }
            if !cmd.allow_exec {
                return denied(
                    args,
                    "`mcp-probe --stdio` spawns a local command and requires explicit --allow-exec",
                );
            }
            let timeout = settings.timeout.min(MAX_DIAG_GRANT_DURATION);
            let outcome =
                run_stdio_probe(program, &cmd.stdio_args, timeout, settings.private).await;
            let code = u8::from(!outcome.ok);
            if args.output.structured() {
                report::response(&serde_json::to_value(&outcome)?, code)?;
            } else {
                print_mcp_probe_text(&outcome)?;
            }
            Ok(ExitCode::from(code))
        }
    }
}
