#![forbid(unsafe_code)]
mod catalog;
mod harness;
mod history;
mod mcp;
mod models_cmd;
mod options;
mod probe;
mod quality;
mod report;
mod routes;
mod sla;
mod support;
#[cfg(feature = "tui")]
mod ui;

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
    AgentEnvReport, Grant, MAX_CA_CERT_FILES, MAX_LOOPBACK_PORTS, Route, VERSION,
    inspect_agent_env, inspect_dual_stack, new_run_id, proxy_env_present,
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

fn check_transport_and_doctor(
    args: &Options,
    is_doctor: bool,
    is_probe: bool,
    is_models: bool,
    is_mcp: bool,
    is_one_shot: bool,
) -> Result<()> {
    if args.proxy.is_some() && args.use_env_proxy {
        return Err("Choose --proxy or --use-env-proxy, not both".into());
    }
    if args.ca_cert.len() > MAX_CA_CERT_FILES {
        return Err(format!("At most {MAX_CA_CERT_FILES} --ca-cert files are permitted").into());
    }
    if args.loopback_port.len() > MAX_LOOPBACK_PORTS {
        return Err(
            format!("At most {MAX_LOOPBACK_PORTS} --loopback-port values are permitted").into(),
        );
    }
    if (args.agent_env || args.dual_stack || !args.loopback_port.is_empty()) && !is_doctor {
        return Err("--agent-env, --dual-stack and --loopback-port apply only to doctor".into());
    }
    let has_transport =
        args.proxy.is_some() || args.use_env_proxy || !args.ca_cert.is_empty() || args.use_env_ca;
    let allowed_none = args.command.is_none() && args.history.is_none() && !args.man;
    let is_tui_launch = allowed_none
        && !args.cli
        && !args.dry_run
        && !is_doctor
        && matches!(args.output.chosen(), None | Some(Format::Tui));
    if let Some(feed) = &args.targets_json {
        if !is_probe && !is_models && !is_tui_launch {
            return Err(
                "--targets-json applies only to probe, models, or the interactive dashboard".into(),
            );
        }
        if !is_probe && !is_models && feed.as_os_str() == "-" {
            return Err(
                "--targets-json - (stdin) cannot be used with the interactive dashboard; pass a JSON file path"
                    .into(),
            );
        }
    }
    if args.harness.is_some() && !is_probe && !is_models && !is_tui_launch {
        return Err("--harness applies only to probe, models, or the interactive dashboard".into());
    }
    if has_transport
        && !is_doctor
        && !is_probe
        && !is_models
        && !is_mcp
        && !is_one_shot
        && !allowed_none
        && !matches!(
            args.command,
            Some(Action::Run | Action::Routes { .. } | Action::Config { .. })
        )
    {
        return Err(
            "--proxy, --use-env-proxy, --ca-cert and --use-env-ca apply only to run, routes, probe, models, mcp, doctor and config"
                .into(),
        );
    }
    Ok(())
}

fn check_route_and_sla(
    args: &Options,
    is_one_shot: bool,
    is_history: bool,
    is_prune: bool,
    is_probe_like: bool,
) -> Result<()> {
    if args.sla.any() && (!is_one_shot && !is_history && !is_probe_like || is_prune) {
        return Err(
            "Threshold assertions apply only to one-shot runs, probes, models verify and history"
                .into(),
        );
    }
    if is_probe_like
        && (args.sla.min_down.is_some()
            || args.sla.min_up.is_some()
            || args.sla.max_loaded_delta.is_some())
    {
        return Err(
            "--min-down, --min-up and --max-loaded-delta apply only to speed tests and history"
                .into(),
        );
    }
    if args.loaded_latency
        && (args.fallback
            || args.route.unwrap_or_default() != Route::Cloudflare
            || args.doctor
            || args.history.is_some()
            || !matches!(args.command, None | Some(Action::Run)))
    {
        return Err("--loaded-latency needs a direct Cloudflare test without --fallback".into());
    }
    if let Some(route) = args.route {
        if args.fallback && route != Route::Cloudflare {
            return Err("Choose a regional --route or --fallback, not both".into());
        }
        if args.doctor
            || is_prune
            || !matches!(
                args.command,
                None | Some(
                    Action::Run
                        | Action::Routes { .. }
                        | Action::History { .. }
                        | Action::Config { .. }
                )
            )
        {
            return Err("--route applies only to tests, route previews, history and config".into());
        }
    }
    Ok(())
}

fn check_measurement(args: &Options) -> Result<()> {
    args.sla.validate()?;
    if args.ipv4 && args.ipv6 {
        return Err("Choose --ipv4 or --ipv6, not both".into());
    }
    if args.download_only && args.upload_only {
        return Err("Choose --download-only or --upload-only, not both".into());
    }
    if args.download_only && args.sla.min_up.is_some() {
        return Err("--min-up cannot be used with --download-only".into());
    }
    if args.upload_only && args.sla.min_down.is_some() {
        return Err("--min-down cannot be used with --upload-only".into());
    }
    let is_history = args.history.is_some()
        || matches!(args.command, Some(Action::History { action: None, .. }));
    let is_stats = matches!(
        args.command,
        Some(Action::History {
            action: Some(HistoryAction::Stats { .. }),
            ..
        })
    );
    let is_prune = matches!(
        args.command,
        Some(Action::History {
            action: Some(HistoryAction::Prune { .. }),
            ..
        })
    );
    if let Some(Action::History {
        limit: Some(_),
        action: Some(HistoryAction::Prune { .. }),
    }) = args.command.as_ref()
    {
        return Err("Do not pass a row limit to history prune".into());
    }
    if let Some(Action::History {
        limit: Some(_),
        action: Some(HistoryAction::Stats { limit: Some(_) }),
    }) = args.command.as_ref()
    {
        return Err(
            "Specify either `history <N> stats` or `history stats --limit <N>`, not both".into(),
        );
    }
    let format = args.output.chosen();
    let is_doctor = args.doctor || matches!(args.command, Some(Action::Doctor));
    let is_probe = matches!(args.command, Some(Action::Probe { .. }));
    let is_models = matches!(args.command, Some(Action::Models(_)));
    let is_models_verify = matches!(
        args.command,
        Some(Action::Models(ref cmd)) if matches!(cmd.action, Some(crate::options::ModelsAction::Verify(_)))
    );
    let is_mcp = matches!(args.command, Some(Action::Mcp(_)));
    let is_one_shot = !args.man
        && (args.cli
            || matches!(args.command, Some(Action::Run))
            || (args.command.is_none()
                && args.history.is_none()
                && !args.doctor
                && (args.dry_run || format.is_some_and(|f| f != Format::Tui))));
    if args.iterations.is_some() && args.watch.is_none() {
        return Err("Use --iterations together with --watch".into());
    }
    if args.watch.is_some() && !is_one_shot {
        return Err("--watch applies only to one-shot speed tests (`run` or `--cli`)".into());
    }
    if (args.download_only || args.upload_only) && !is_one_shot {
        return Err(
            "--download-only and --upload-only apply only to one-shot speed tests (`run` or `--cli`)"
                .into(),
        );
    }
    check_transport_and_doctor(args, is_doctor, is_probe, is_models, is_mcp, is_one_shot)?;
    if args.stream && ((!is_one_shot && !is_probe) || format != Some(Format::Ndjson)) {
        return Err("--stream requires --ndjson on a one-shot run or probe".into());
    }
    if (args.since.is_some() || args.until.is_some() || args.offset > 0) && !is_history && !is_stats
    {
        return Err("--since, --until and --offset apply only to history".into());
    }
    if args.csv_full && !is_history {
        return Err("--csv-full applies only to history list".into());
    }
    if args.csv_full && format != Some(Format::Csv) {
        return Err("--csv-full requires --csv".into());
    }
    check_route_and_sla(
        args,
        is_one_shot,
        is_history,
        is_prune,
        is_probe || is_models_verify,
    )
}

fn check_modes(args: &Options) -> Result<()> {
    // Global flags on opposite sides of a subcommand can bypass Clap conflicts.
    if args.save && args.no_save {
        return Err("Choose --save or --no-save, not both".into());
    }
    if args.privacy && args.no_privacy {
        return Err("Choose --privacy or --no-privacy, not both".into());
    }
    if args.color && args.no_color {
        return Err("Choose --color or --no-color, not both".into());
    }
    if args.unicode && args.no_unicode {
        return Err("Choose --unicode or --no-unicode, not both".into());
    }
    if args.output.count() > 1 {
        return Err("Choose only one output format".into());
    }
    if args.man && (args.command.is_some() || args.cli || args.history.is_some() || args.doctor) {
        return Err("Use --man without a command or another mode".into());
    }
    check_measurement(args)?;
    if args.output.structured()
        && (args.man || matches!(args.command, Some(Action::Completions { .. })))
    {
        return Err("Manual pages and completion scripts require text output".into());
    }
    if args.output.chosen() == Some(Format::Tui)
        && (args.cli || args.history.is_some() || args.doctor || args.command.is_some())
    {
        return Err("Use --format tui without a command or another mode".into());
    }
    if args.command.is_some() && (args.cli || args.history.is_some() || args.doctor) {
        return Err("Use a command or a mode flag, not both".into());
    }
    Ok(())
}

async fn dispatch(args: &Options) -> Result<ExitCode> {
    check_modes(args)?;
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
) -> Result<std::result::Result<(Run, String), u8>> {
    let run_id = new_run_id();
    let started = Instant::now();
    let grant = Grant::for_route(
        settings.size,
        settings.private,
        settings.fallback,
        settings.timeout,
        settings.route,
    )?
    .with_ip_family(settings.ip_family)
    .with_direction(args.direction())
    .with_transport(settings.transport.clone());
    let grant = if settings.loaded_latency {
        grant.with_loaded_latency()?
    } else {
        grant
    };
    let (grant, ev_rx) = if args.stream {
        let (ev_tx, ev_rx) = tokio::sync::mpsc::channel(256);
        (grant.with_events(ev_tx, run_id.clone()), Some(ev_rx))
    } else {
        (grant, None)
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
    let Some(interval_secs) = args.watch else {
        let (run, run_id) = match run_single_measurement(args, settings, format).await? {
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
        let (run, run_id) = match run_single_measurement(args, settings, format).await? {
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

async fn local(args: &Options) -> Result<ExitCode> {
    if args.doctor || matches!(args.command, Some(Action::Doctor)) {
        return doctor(args).await;
    }
    let format = args.output.chosen();
    if matches!(args.command, Some(Action::SupportSummary)) {
        let settings = Settings::load_without_prefs(args)?;
        support::print(&settings, format.unwrap_or_default())?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(Action::Probe {
        targets,
        preset,
        set,
        count,
        hops,
        allow_local,
        allow_insecure_http,
    }) = args.command.as_ref()
    {
        let settings = Settings::load_without_prefs(args)?;
        let probe_args = probe::ProbeArgs {
            targets,
            preset: *preset,
            set: set.as_deref(),
            targets_json: args.targets_json.as_deref(),
            harness: args.harness,
            count: *count,
            hops: *hops,
            allow_local: *allow_local,
            allow_insecure_http: *allow_insecure_http,
        };
        return probe::run(args, &settings, &probe_args).await;
    }
    if let Some(Action::Models(cmd)) = args.command.as_ref() {
        let settings = Settings::load_without_prefs(args)?;
        return models_cmd::run(args, &settings, cmd).await;
    }
    if let Some(Action::Mcp(cmd)) = args.command.as_ref() {
        let settings = Settings::load_without_prefs(args)?;
        return mcp::run(args, &settings, cmd).await;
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
        _ if args.dry_run => {
            let watch = args.watch.map(|secs| (secs, args.iterations.unwrap_or(3)));
            report::preview(&settings, args.direction(), watch)?;
        }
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

async fn run_one_shot(
    grant: Grant,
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
