#![forbid(unsafe_code)]
mod accounts_cmd;
mod card;
mod catalog;
mod diag_options;
mod diff_cmd;
mod estimate_cmd;
mod harness;
mod history;
mod mcp;
mod mcp_diag;
mod mcp_probe_cmd;
mod models_cmd;
mod net_diag_cmd;
mod options;
mod peer_cmd;
mod playbook;
mod probe;
mod prometheus;
mod quality;
mod report;
mod routes;
mod sla;
mod sse_cmd;
mod statusline;
mod support;
mod trace_file;
#[cfg(feature = "tui")]
mod ui;
mod validate;

use crate::{
    history::{Filter, History, Run},
    options::{Action, ConfigAction, Format, HistoryAction, Options, SaveMode, Settings},
    report::json_line,
};
use clap::{CommandFactory, Parser};
use serde_json::json;
use std::{
    io::{self, IsTerminal},
    process::ExitCode,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use wirepulse_core::{
    AgentEnvReport, Grant, PeerMeasureGrant, ProbePolicy, ProbeTarget, VERSION, inspect_agent_env,
    inspect_dual_stack, new_run_id, proxy_env_present,
};

#[derive(Debug)]
enum CliError {
    Io(io::Error),
    Db(rusqlite::Error),
    Json(serde_json::Error),
    Engine(wirepulse_engine::Error),
    #[cfg(test)]
    Timeout(tokio::time::error::Elapsed),
    Join(tokio::task::JoinError),
    Int(std::num::TryFromIntError),
    #[cfg(test)]
    Clap(clap::Error),
    Message(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Db(e) => e.fmt(f),
            Self::Json(e) => e.fmt(f),
            Self::Engine(e) => e.fmt(f),
            #[cfg(test)]
            Self::Timeout(e) => e.fmt(f),
            Self::Join(e) => e.fmt(f),
            Self::Int(e) => e.fmt(f),
            #[cfg(test)]
            Self::Clap(e) => e.fmt(f),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Db(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::Engine(e) => Some(e),
            #[cfg(test)]
            Self::Timeout(e) => Some(e),
            Self::Join(e) => Some(e),
            Self::Int(e) => Some(e),
            #[cfg(test)]
            Self::Clap(e) => Some(e),
            Self::Message(_) => None,
        }
    }
}

impl From<io::Error> for CliError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl From<rusqlite::Error> for CliError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Db(err)
    }
}
impl From<serde_json::Error> for CliError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}
impl From<wirepulse_engine::Error> for CliError {
    fn from(err: wirepulse_engine::Error) -> Self {
        Self::Engine(err)
    }
}
#[cfg(test)]
impl From<tokio::time::error::Elapsed> for CliError {
    fn from(err: tokio::time::error::Elapsed) -> Self {
        Self::Timeout(err)
    }
}
impl From<tokio::task::JoinError> for CliError {
    fn from(err: tokio::task::JoinError) -> Self {
        Self::Join(err)
    }
}
impl From<std::num::TryFromIntError> for CliError {
    fn from(err: std::num::TryFromIntError) -> Self {
        Self::Int(err)
    }
}
#[cfg(test)]
impl From<clap::Error> for CliError {
    fn from(err: clap::Error) -> Self {
        Self::Clap(err)
    }
}
impl From<String> for CliError {
    fn from(msg: String) -> Self {
        Self::Message(msg)
    }
}
impl From<&'static str> for CliError {
    fn from(msg: &'static str) -> Self {
        Self::Message(msg.to_owned())
    }
}

type Result<T> = std::result::Result<T, CliError>;

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    let args = Options::parse();
    match dispatch(&args).await {
        Ok(code) => code,
        Err(CliError::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(CliError::Json(e)) if e.io_error_kind() == Some(io::ErrorKind::BrokenPipe) => {
            ExitCode::SUCCESS
        }
        Err(e) => {
            if args.output.structured() {
                if let Err(err) = report::response(&json!({"ok":false,"error":e.to_string()}), 2) {
                    eprintln!("Output: {err}");
                }
            } else {
                eprintln!("wirepulse: {e}");
            }
            ExitCode::from(2)
        }
    }
}

fn denied(args: &Options, message: &str) -> Result<ExitCode> {
    if args.output.structured() {
        report::response(&json!({"ok": false, "error": message}), 3)?;
    } else {
        eprintln!("wirepulse: {message}");
    }
    Ok(ExitCode::from(3))
}

async fn dispatch(args: &Options) -> Result<ExitCode> {
    validate::check_modes(args)?;
    if args.man {
        clap_mangen::Man::new(Options::command()).render(&mut io::stdout())?;
        return Ok(ExitCode::SUCCESS);
    }
    match args.command.as_ref() {
        Some(Action::Version) => json_line(&json!({"ok":true,"version":VERSION}))?,
        Some(Action::Completions { shell }) => clap_complete::generate(
            *shell,
            &mut Options::command(),
            "wirepulse",
            &mut io::stdout(),
        ),
        _ => return local(args).await,
    }
    Ok(ExitCode::SUCCESS)
}

async fn doctor(args: &Options) -> Result<ExitCode> {
    if args.offline && !args.loopback_port.is_empty() {
        return denied(args, "Offline mode forbids loopback socket checks");
    }
    let settings = Settings::load_without_prefs(args)?;
    let (storage, storage_err) = match history::check(&settings.path) {
        Ok(state) => (state, None),
        Err(err) => ("error", Some(err.to_string())),
    };
    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    let skip_network = args.offline || args.dry_run;
    let (network, net_err) = if skip_network {
        ("skipped", None)
    } else {
        match tokio::time::timeout(
            settings.timeout.min(Duration::from_secs(8)),
            wirepulse_engine::probe_with_transport(&settings.transport),
        )
        .await
        {
            Ok(Ok(())) => ("ok", None),
            Ok(Err(err)) => ("error", Some(err.to_string())),
            Err(_) => ("timeout", Some("Diagnostics probe timed out".into())),
        }
    };
    let agent_env: Option<AgentEnvReport> = args
        .agent_env
        .then(|| inspect_agent_env(&settings.transport.ca_certs, settings.private));
    let dual_stack = if args.dual_stack || !args.loopback_port.is_empty() {
        Some(inspect_dual_stack(&args.loopback_port, settings.private).await)
    } else {
        None
    };
    let ca_err = agent_env.as_ref().and_then(|rep| {
        rep.has_errors().then(|| {
            rep.issues
                .iter()
                .find(|i| i.severity == wirepulse_core::IssueSeverity::Error)
                .map_or_else(
                    || "Agent environment check failed".into(),
                    |i| i.message.clone(),
                )
        })
    });
    let error = storage_err.or(net_err).or(ca_err);
    let ok = error.is_none();
    let mut doc = json!({
        "ok": ok,
        "version": VERSION,
        "sqlite": storage,
        "terminal": terminal,
        "network": network,
        "proxy_env_present": proxy_env_present(),
        "proxied": settings.transport.is_proxied(),
    });
    if let Some(map) = doc.as_object_mut() {
        if let Some(rep) = &agent_env {
            map.insert("agent_env".into(), serde_json::to_value(rep)?);
        }
        if let Some(rep) = &dual_stack {
            map.insert("dual_stack".into(), serde_json::to_value(rep)?);
        }
        if let Some(err) = &error {
            map.insert("error".into(), json!(err));
        }
    }
    json_line(&doc)?;
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn prune_history(args: &Options, settings: &Settings, before: &str) -> Result<ExitCode> {
    if args.no_save {
        return denied(args, "--no-save forbids pruning history");
    }
    if args.dry_run {
        let would_delete = history::prune_preview(&settings.path, before)?;
        if args.output.structured() {
            json_line(&json!({
                "ok": true,
                "dry_run": true,
                "before": before,
                "would_delete": would_delete,
                "deleted": 0,
            }))?;
        } else {
            use std::io::Write;
            let mut out = io::stdout().lock();
            writeln!(out, "Would delete {would_delete} row(s) before {before}.")?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    if settings.save != SaveMode::Automatic {
        return denied(
            args,
            "Pruning history requires --save (or use --dry-run to preview)",
        );
    }
    let deleted = history::prune_before(&settings.path, before)?;
    if args.output.structured() {
        json_line(&json!({
            "ok": true,
            "before": before,
            "deleted": deleted,
        }))?;
    } else {
        use std::io::Write;
        let mut out = io::stdout().lock();
        writeln!(out, "Deleted {deleted} row(s) before {before}.")?;
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_single_measurement(
    args: &Options,
    settings: &Settings,
    format: Option<Format>,
    traceparent: Option<&str>,
) -> Result<std::result::Result<(Run, String), u8>> {
    let run_id = new_run_id();
    let started = Instant::now();
    let streams = args.streams.unwrap_or(1);
    let (ev_tx, ev_rx) = if args.stream {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let grant = if let Some(peer_raw) = &args.peer {
        let policy = ProbePolicy {
            allow_local: args.allow_local,
            allow_insecure_http: args.allow_insecure_http,
        };
        let target = ProbeTarget::parse(peer_raw, Some("Peer"), policy)?;
        let mut pg = PeerMeasureGrant::new(
            target,
            settings.size,
            settings.private,
            policy,
            settings.timeout,
        )?
        .with_ip_family(settings.ip_family)
        .with_direction(args.direction())
        .with_streams(streams)?
        .with_transport(settings.transport.clone())
        .with_loaded_latency(settings.loaded_latency);
        if let Some(tp) = traceparent {
            pg = pg.with_traceparent(tp.to_owned())?;
        }
        if let Some(tx) = ev_tx {
            pg = pg.with_events(tx, run_id.clone());
        }
        MeasureGrant::Peer(Box::new(pg))
    } else {
        let mut g = Grant::for_route(
            settings.size,
            settings.private,
            settings.fallback,
            settings.timeout,
            settings.route,
        )?
        .with_ip_family(settings.ip_family)
        .with_direction(args.direction())
        .with_streams(streams)?
        .with_transport(settings.transport.clone());
        if let Some(tp) = traceparent {
            g = g.with_traceparent(tp.to_owned())?;
        }
        if settings.loaded_latency {
            g = g.with_loaded_latency()?;
        }
        if let Some(tx) = ev_tx {
            g = g.with_events(tx, run_id.clone());
        }
        MeasureGrant::Route(Box::new(g))
    };
    let mode = if args.stream {
        ProgressMode::NdjsonStream
    } else if matches!(format, None | Some(Format::Pretty))
        && !settings.quiet
        && io::stderr().is_terminal()
    {
        ProgressMode::Interactive {
            plain: settings.ascii || settings.no_color,
        }
    } else {
        ProgressMode::Quiet
    };
    let result = match run_one_shot(grant, mode, ev_rx, &run_id, started).await? {
        OneShot::Done(result) => *result,
        OneShot::Interrupted(code) => {
            if args.stream {
                report::stream_cancelled(code, &run_id, started.elapsed().as_secs_f64() * 1000.0)?;
            }
            return Ok(Err(code));
        }
    };
    let mut run = Run::now(result);
    if settings.private {
        run.redact();
    }
    if settings.save == SaveMode::Automatic {
        run.id = History::open(&settings.path)?.save(&run)?;
    }
    if let (Some(path), Some(tp)) = (args.trace_file.as_deref(), traceparent) {
        trace_file::write_trace_file(path, tp, "run", Some(&run_id))?;
    }
    Ok(Ok((run, run_id)))
}

async fn run_cli_measurement(
    args: &Options,
    settings: &Settings,
    format: Option<Format>,
) -> Result<ExitCode> {
    if args.offline {
        return denied(args, "Offline mode forbids network tests");
    }
    if args.no_save && args.trace_file.is_some() {
        return denied(args, "--no-save forbids writing --trace-file");
    }
    let traceparent = trace_file::resolve_traceparent(args)?;
    let Some(interval_secs) = args.watch else {
        let (run, run_id) =
            match run_single_measurement(args, settings, format, traceparent.as_deref()).await? {
                Ok(pair) => pair,
                Err(code) => return Ok(ExitCode::from(code)),
            };
        let passed = report::result(
            &run,
            settings,
            format.unwrap_or_default(),
            &args.sla,
            args.stream,
            args.stream.then_some(run_id.as_str()),
        )?;
        return Ok(if passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    };

    let iterations = args.iterations.unwrap_or(3);
    let chosen_fmt = format.unwrap_or_default();
    let mut runs = Vec::with_capacity(usize::from(iterations));
    let mut all_passed = true;
    for iter in 1..=iterations {
        let (run, run_id) =
            match run_single_measurement(args, settings, format, traceparent.as_deref()).await? {
                Ok(pair) => pair,
                Err(code) => return Ok(ExitCode::from(code)),
            };
        let passed = if chosen_fmt == Format::Json {
            !args.sla.any() || args.sla.evaluate(Some(&run)).passed
        } else {
            report::result_with_header(
                &run,
                settings,
                chosen_fmt,
                &args.sla,
                args.stream,
                args.stream.then_some(run_id.as_str()),
                iter == 1,
            )?
        };
        all_passed &= passed;
        runs.push(run);
        if iter < iterations {
            let sleep_started = Instant::now();
            let sleep = tokio::time::sleep(Duration::from_secs(interval_secs));
            tokio::select! {
                () = sleep => {}
                stop = wait_interrupt() => {
                    let code = stop?;
                    if args.stream {
                        report::stream_cancelled(
                            code,
                            &run_id,
                            sleep_started.elapsed().as_secs_f64() * 1000.0,
                        )?;
                    }
                    return Ok(ExitCode::from(code));
                }
            }
        }
    }
    match chosen_fmt {
        Format::Json => {
            report::watch_summary_json(
                settings,
                interval_secs,
                iterations,
                &runs,
                &args.sla,
                all_passed,
            )?;
        }
        Format::Ndjson => {
            report::stream_watch_summary(settings, interval_secs, iterations, &runs, all_passed)?;
        }
        Format::Pretty | Format::Simple | Format::Tui if runs.len() > 1 => {
            report::watch_summary_text(settings, &runs)?;
        }
        _ => {}
    }
    Ok(if all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn history_filter(args: &Options) -> Filter {
    Filter {
        since: args.since.clone(),
        until: args.until.clone(),
        route: args.route,
        offset: args.offset,
    }
}

fn run_history_cmd(
    args: &Options,
    settings: &Settings,
    format: Option<Format>,
    limit: Option<usize>,
    action: Option<&HistoryAction>,
) -> Result<ExitCode> {
    match action {
        Some(HistoryAction::Prune { before }) => prune_history(args, settings, before),
        Some(HistoryAction::Stats { limit: stats_limit }) => {
            let filter = history_filter(args);
            report::history_stats(
                settings,
                stats_limit.or(limit).unwrap_or(0),
                format.unwrap_or_default(),
                &filter,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        None => {
            let filter = history_filter(args);
            let passed = report::history(
                settings,
                limit.unwrap_or(20),
                format.unwrap_or_default(),
                &filter,
                args.csv_full,
                &args.sla,
            )?;
            Ok(if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

#[cfg(feature = "tui")]
async fn launch_dashboard(args: &Options, settings: Settings) -> Result<ExitCode> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("Use a terminal for the dashboard, --cli for a test, or --help".into());
    }
    let feed_targets = match &args.targets_json {
        Some(path) => probe::load_targets_json(path, wirepulse_core::ProbePolicy::default())?,
        None => Vec::new(),
    };
    ui::run(settings, feed_targets, args.harness).await?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(feature = "tui"))]
async fn launch_dashboard(_args: &Options, _settings: Settings) -> Result<ExitCode> {
    Err(
        "This headless build omits the interactive dashboard (`--no-default-features`). Use `run`, `--cli`, `history`, or download a prebuilt binary."
            .into(),
    )
}

fn run_dry_preview(args: &Options, settings: &Settings) -> Result<()> {
    let watch = args.watch.map(|secs| (secs, args.iterations.unwrap_or(3)));
    let peer_target = match &args.peer {
        Some(raw) => {
            let policy = ProbePolicy {
                allow_local: args.allow_local,
                allow_insecure_http: args.allow_insecure_http,
            };
            let parsed = ProbeTarget::parse(raw, Some("Peer"), policy)?;
            if !parsed.is_origin_root() {
                return Err("--peer URL must point to the origin root (no path suffix)".into());
            }
            Some(parsed)
        }
        None => None,
    };
    let tp = trace_file::resolve_traceparent(args)?;
    report::preview(
        settings,
        args.direction(),
        watch,
        args.streams.unwrap_or(1),
        peer_target.as_ref(),
        tp.as_deref(),
    )
}

async fn dispatch_without_prefs(
    args: &Options,
    format: Option<Format>,
) -> Result<Option<ExitCode>> {
    if args.doctor || matches!(args.command, Some(Action::Doctor)) {
        return Ok(Some(doctor(args).await?));
    }
    let Some(cmd) = args.command.as_ref() else {
        return Ok(None);
    };
    match cmd {
        Action::SupportSummary => {
            let settings = Settings::load_without_prefs(args)?;
            support::print(&settings, format.unwrap_or_default())?;
            Ok(Some(ExitCode::SUCCESS))
        }
        Action::Probe(probe_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            let probe_args = probe::ProbeArgs {
                targets: &probe_cmd.targets,
                preset: probe_cmd.preset,
                set: probe_cmd.set.as_deref(),
                targets_json: args.targets_json.as_deref(),
                harness: args.harness,
                count: probe_cmd.count,
                hops: probe_cmd.hops,
                allow_local: args.allow_local,
                allow_insecure_http: args.allow_insecure_http,
            };
            Ok(Some(probe::run(args, &settings, &probe_args).await?))
        }
        Action::Models(models_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(models_cmd::run(args, &settings, models_cmd).await?))
        }
        Action::Accounts(accounts_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                accounts_cmd::run_accounts(args, &settings, accounts_cmd).await?,
            ))
        }
        Action::Quota(quota_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                accounts_cmd::run_quota(args, &settings, quota_cmd).await?,
            ))
        }
        Action::Route(route_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                accounts_cmd::run_route(args, &settings, route_cmd).await?,
            ))
        }
        Action::Mcp(mcp_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(mcp::run(args, &settings, mcp_cmd).await?))
        }
        Action::Sse(sse_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(sse_cmd::run(args, &settings, sse_cmd).await?))
        }
        Action::Peer(peer_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(peer_cmd::run(args, &settings, peer_cmd).await?))
        }
        other => dispatch_diagnostics_without_prefs(args, other).await,
    }
}

async fn dispatch_diagnostics_without_prefs(
    args: &Options,
    cmd: &Action,
) -> Result<Option<ExitCode>> {
    match cmd {
        Action::Tls(tls_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(net_diag_cmd::run_tls(args, &settings, tls_cmd).await?))
        }
        Action::Proto(proto_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                net_diag_cmd::run_proto(args, &settings, proto_cmd).await?,
            ))
        }
        Action::LocalProbe(lp_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                net_diag_cmd::run_local_probe(args, &settings, lp_cmd).await?,
            ))
        }
        Action::Statusline(sl_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(statusline::run(args, &settings, sl_cmd)?))
        }
        Action::Card(card_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(card::run(args, &settings, card_cmd)?))
        }
        Action::Diff(diff_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(diff_cmd::run(args, &settings, diff_cmd)?))
        }
        Action::Ws(ws_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(mcp_probe_cmd::run_ws(args, &settings, ws_cmd).await?))
        }
        Action::Path(path_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                mcp_probe_cmd::run_path(args, &settings, path_cmd).await?,
            ))
        }
        Action::McpProbe(mp_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(
                mcp_probe_cmd::run_mcp_probe(args, &settings, mp_cmd).await?,
            ))
        }
        Action::Playbook(pb_cmd) => {
            let settings = Settings::load_without_prefs(args)?;
            Ok(Some(playbook::run(args, &settings, pb_cmd).await?))
        }
        _ => Ok(None),
    }
}

async fn local(args: &Options) -> Result<ExitCode> {
    let format = args.output.chosen();
    if let Some(code) = dispatch_without_prefs(args, format).await? {
        return Ok(code);
    }
    let settings = Settings::load(args)?;
    match args.command.as_ref() {
        Some(Action::Config {
            action: ConfigAction::Show,
        }) => report::config_show(&settings, format.unwrap_or_default())?,
        Some(Action::Routes { probe: true }) => return routes::probe_all(args, &settings).await,
        Some(Action::Routes { probe: false }) => {
            routes::list(&settings, args.output.structured())?;
        }
        Some(Action::Init) => {
            let initialize = !args.dry_run && !args.no_save;
            if initialize {
                History::open(&settings.path)?;
            }
            json_line(&json!({"ok":true,"created_or_opened":initialize}))?;
        }
        Some(Action::History { limit, action }) => {
            return run_history_cmd(args, &settings, format, *limit, action.as_ref());
        }
        _ if args.history.is_some() => {
            return run_history_cmd(args, &settings, format, args.history, None);
        }
        _ if args.dry_run => run_dry_preview(args, &settings)?,
        Some(Action::Run) => return run_cli_measurement(args, &settings, format).await,
        _ if args.cli || format.is_some_and(|f| f != Format::Tui) => {
            return run_cli_measurement(args, &settings, format).await;
        }
        _ => return launch_dashboard(args, settings).await,
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy)]
enum ProgressMode {
    Quiet,
    Interactive { plain: bool },
    NdjsonStream,
}

enum OneShot {
    Done(Box<wirepulse_core::Measurement>),
    Interrupted(u8),
}

pub(crate) async fn wait_interrupt() -> io::Result<u8> {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        return tokio::select! {
            res = tokio::signal::ctrl_c() => res.map(|()| 130),
            _ = term.recv() => Ok(143),
        };
    }
    tokio::signal::ctrl_c().await.map(|()| 130)
}

enum MeasureGrant {
    Route(Box<Grant>),
    Peer(Box<PeerMeasureGrant>),
}

impl MeasureGrant {
    async fn run(
        self,
        progress: watch::Sender<wirepulse_core::Progress>,
    ) -> std::result::Result<wirepulse_core::Measurement, String> {
        match self {
            Self::Route(g) => g.run(progress).await,
            Self::Peer(g) => g.run(progress).await,
        }
    }
}

async fn run_one_shot(
    grant: MeasureGrant,
    mode: ProgressMode,
    mut ev_rx: Option<tokio::sync::mpsc::Receiver<wirepulse_core::HttpStepEvent>>,
    run_id: &str,
    started: Instant,
) -> Result<OneShot> {
    use std::io::Write;
    const MAX_ONE_SHOT_UPDATES: usize = 65_536;
    let (tx, mut rx) = watch::channel(Default::default());
    let mut measure = std::pin::pin!(grant.run(tx));
    let mut stop_signal = std::pin::pin!(wait_interrupt());
    let mut watching = !matches!(mode, ProgressMode::Quiet);
    let mut updates = 0usize;
    let mut drew = false;
    let outcome = loop {
        if updates >= MAX_ONE_SHOT_UPDATES {
            watching = false;
        }
        tokio::select! {
            stop = &mut stop_signal => {
                let code = stop?;
                break Ok(OneShot::Interrupted(code));
            }
            result = &mut measure => break result.map(|m| OneShot::Done(Box::new(m))).map_err(Into::into),
            maybe_ev = async {
                match ev_rx.as_mut() {
                    Some(chan) => chan.recv().await,
                    None => std::future::pending().await,
                }
            }, if ev_rx.is_some() => {
                match maybe_ev {
                    Some(ev) => report::stream_http_step(&ev)?,
                    None => ev_rx = None,
                }
            }
            changed = rx.changed(), if watching => {
                if changed.is_ok() {
                    updates = updates.saturating_add(1);
                    let p = rx.borrow_and_update().clone();
                    match mode {
                        ProgressMode::Quiet => {}
                        ProgressMode::NdjsonStream => {
                            report::stream_progress(&p, run_id, started.elapsed().as_secs_f64() * 1000.0)?;
                        }
                        ProgressMode::Interactive { plain } => {
                            let ratio = if p.progress.is_finite() { p.progress.clamp(0.0, 1.0) } else { 0.0 };
                            let pct = format!("{:>3.0}", ratio * 100.0);
                            let mut err = io::stderr().lock();
                            if plain {
                                let msg: String = p.status.chars().take(31).collect();
                                drop(write!(err, "\r[{pct}%] {msg:<31}"));
                            } else {
                                drop(write!(err, "\r\x1b[2K[{pct}%] {}", p.status));
                            }
                            drop(err.flush());
                            drew = true;
                        }
                    }
                } else {
                    watching = false;
                }
            }
        }
    };
    if let Some(chan) = ev_rx.as_mut() {
        while let Ok(ev) = chan.try_recv() {
            report::stream_http_step(&ev)?;
        }
    }
    if let ProgressMode::Interactive { plain } = mode
        && drew
    {
        let mut err = io::stderr().lock();
        if plain {
            drop(write!(err, "\r{}\r", " ".repeat(38)));
        } else {
            drop(write!(err, "\r\x1b[2K"));
        }
        drop(err.flush());
    }
    outcome
}
