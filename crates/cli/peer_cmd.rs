//! CLI handler for the foreground, TTL-bounded LAN/Tailscale peer server (`peer serve`).

use crate::{
    Result,
    options::{Options, PeerAction, PeerCommand, Settings},
    report,
};
use serde_json::json;
use std::{
    io::{self, Write},
    net::SocketAddr,
    process::ExitCode,
    time::Duration,
};
use tokio::sync::watch;
use wirepulse_core::{PeerListener, PeerServerConfig};

pub async fn run(args: &Options, settings: &Settings, cmd: &PeerCommand) -> Result<ExitCode> {
    let PeerAction::Serve {
        bind,
        allow_lan,
        ttl_secs,
        max_requests,
    } = &cmd.action;

    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| format!("Invalid --bind socket address `{bind}` (expected IP:PORT): {e}"))?;
    let cfg = PeerServerConfig {
        bind: addr,
        allow_lan: *allow_lan,
        ttl: Duration::from_secs(*ttl_secs),
        max_requests: *max_requests,
    };
    cfg.validate()?;

    if args.dry_run {
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "bind": addr.to_string(),
            "allow_lan": *allow_lan,
            "ttl_secs": *ttl_secs,
            "max_requests": *max_requests,
            "endpoints": ["/__health", "/__down?bytes=N", "/__up", "/__sse"],
        });
        if args.output.structured() {
            report::json_line(&preview)?;
        } else {
            let mut out = io::stdout().lock();
            let sep = if settings.ascii { "-" } else { "—" };
            writeln!(
                out,
                "Dry run {sep} would start foreground peer server on {addr} (ttl={ttl_secs}s, max_requests={max_requests}, allow_lan={allow_lan})"
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(args, "Offline mode forbids starting the peer server");
    }

    let listener = PeerListener::bind(cfg).await?;
    let local = listener.local_addr();
    let url = format!("http://{local}");
    if args.output.structured() {
        report::json_line(&json!({
            "ok": true,
            "event": "listening",
            "bound_addr": local.to_string(),
            "url": url,
            "allow_lan": *allow_lan,
            "ttl_secs": *ttl_secs,
            "max_requests": *max_requests,
        }))?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Listening on {url} (ttl={ttl_secs}s, max_requests={max_requests})"
        )?;
        out.flush()?;
    }

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut stop = std::pin::pin!(crate::wait_interrupt());
    let mut serve_fut = std::pin::pin!(listener.serve(cancel_rx));
    let (summary, signal_code) = tokio::select! {
        summary = &mut serve_fut => (summary, None),
        res = &mut stop => {
            let code = res?;
            let _stopped: bool = cancel_tx.send(true).is_ok();
            (serve_fut.await, Some(code))
        }
    };

    if args.output.structured() {
        report::json_line(&json!({
            "ok": true,
            "event": "stopped",
            "summary": summary,
        }))?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "Peer server stopped ({}): {} requests, {} B sent, {} B received",
            summary.stop_reason,
            summary.requests_handled,
            summary.bytes_sent,
            summary.bytes_received,
        )?;
    }

    Ok(match signal_code {
        Some(code) => ExitCode::from(code),
        None => ExitCode::SUCCESS,
    })
}
