//! CLI flag and mode combination validation (no I/O, no network access).

use crate::{
    Result,
    options::{Action, Format, HistoryAction, ModelsAction, Options},
};
use wirepulse_core::{MAX_CA_CERT_FILES, MAX_LOOPBACK_PORTS, Route, W3cTraceparent};

#[derive(Clone, Copy)]
struct ModeFlags {
    format: Option<Format>,
    is_history: bool,
    is_stats: bool,
    is_prune: bool,
    is_doctor: bool,
    is_probe: bool,
    is_models: bool,
    is_models_verify: bool,
    is_mcp: bool,
    is_sse: bool,
    is_tls: bool,
    is_proto: bool,
    is_local_probe: bool,
    is_ws: bool,
    is_path: bool,
    is_mcp_probe: bool,
    is_playbook: bool,
    is_quota: bool,
    is_routes_probe: bool,
    is_one_shot: bool,
}

impl ModeFlags {
    fn from_options(args: &Options) -> Self {
        let format = args.output.chosen();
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
        let is_doctor = args.doctor || matches!(args.command, Some(Action::Doctor));
        let is_probe = matches!(args.command, Some(Action::Probe(_)));
        let is_models = matches!(args.command, Some(Action::Models(_)));
        let is_models_verify = matches!(
            args.command,
            Some(Action::Models(ref cmd)) if matches!(cmd.action, Some(ModelsAction::Verify(_)))
        );
        let is_mcp = matches!(args.command, Some(Action::Mcp(_)));
        let is_sse = matches!(args.command, Some(Action::Sse(_)));
        let is_tls = matches!(args.command, Some(Action::Tls(_)));
        let is_proto = matches!(args.command, Some(Action::Proto(_)));
        let is_local_probe = matches!(args.command, Some(Action::LocalProbe(_)));
        let is_ws = matches!(args.command, Some(Action::Ws(_)));
        let is_path = matches!(args.command, Some(Action::Path(_)));
        let is_mcp_probe = matches!(args.command, Some(Action::McpProbe(_)));
        let is_playbook = matches!(args.command, Some(Action::Playbook(_)));
        let is_quota = matches!(args.command, Some(Action::Quota(_)));
        let is_routes_probe = matches!(args.command, Some(Action::Routes { probe: true }));
        let is_one_shot = !args.man
            && (args.cli
                || matches!(args.command, Some(Action::Run))
                || (args.command.is_none()
                    && args.history.is_none()
                    && !args.doctor
                    && (args.dry_run || format.is_some_and(|f| f != Format::Tui))));
        Self {
            format,
            is_history,
            is_stats,
            is_prune,
            is_doctor,
            is_probe,
            is_models,
            is_models_verify,
            is_mcp,
            is_sse,
            is_tls,
            is_proto,
            is_local_probe,
            is_ws,
            is_path,
            is_mcp_probe,
            is_playbook,
            is_quota,
            is_routes_probe,
            is_one_shot,
        }
    }
}

impl ModeFlags {
    const fn supports_transport(self, args: &Options, allowed_none: bool) -> bool {
        self.is_doctor
            || self.is_probe
            || self.is_models
            || self.is_mcp
            || self.is_sse
            || self.is_tls
            || self.is_proto
            || self.is_ws
            || self.is_path
            || self.is_mcp_probe
            || self.is_playbook
            || self.is_one_shot
            || allowed_none
            || matches!(
                args.command,
                Some(Action::Run | Action::Routes { .. } | Action::Config { .. })
            )
    }

    const fn forbids_direct_proxy(self) -> bool {
        self.is_tls || self.is_proto || self.is_ws || self.is_path
    }
}

fn check_transport_and_doctor(args: &Options, m: ModeFlags) -> Result<()> {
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
    if (args.agent_env || args.dual_stack || !args.loopback_port.is_empty()) && !m.is_doctor {
        return Err("--agent-env, --dual-stack and --loopback-port apply only to doctor".into());
    }
    let has_proxy = args.proxy.is_some() || args.use_env_proxy;
    let has_ca = !args.ca_cert.is_empty() || args.use_env_ca;
    if has_proxy && m.forbids_direct_proxy() {
        return Err(
            "--proxy and --use-env-proxy are not supported on direct `tls`, `proto`, `ws`, or `path` audits"
                .into(),
        );
    }
    let has_transport = has_proxy || has_ca;
    let allowed_none = args.command.is_none() && args.history.is_none() && !args.man;
    let is_tui_launch = allowed_none
        && !args.cli
        && !args.dry_run
        && !m.is_doctor
        && matches!(m.format, None | Some(Format::Tui));
    if let Some(feed) = &args.targets_json {
        if !m.is_probe && !m.is_models && !is_tui_launch {
            return Err(
                "--targets-json applies only to probe, models, or the interactive dashboard".into(),
            );
        }
        if !m.is_probe && !m.is_models && feed.as_os_str() == "-" {
            return Err(
                "--targets-json - (stdin) cannot be used with the interactive dashboard; pass a JSON file path"
                    .into(),
            );
        }
    }
    if args.harness.is_some() && !m.is_probe && !m.is_models && !is_tui_launch {
        return Err("--harness applies only to probe, models, or the interactive dashboard".into());
    }
    if has_transport && !m.supports_transport(args, allowed_none) {
        return Err(
            "--proxy, --use-env-proxy, --ca-cert and --use-env-ca apply only to run, routes, probe, tls, proto, ws, path, mcp-probe, playbook, models, mcp, sse, doctor and config"
                .into(),
        );
    }
    Ok(())
}

fn check_route_and_sla(args: &Options, m: ModeFlags) -> Result<()> {
    let is_probe_like = m.is_probe || m.is_models_verify;
    if args.sla.any() && (!m.is_one_shot && !m.is_history && !is_probe_like || m.is_prune) {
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
            || (args.peer.is_none() && args.route.unwrap_or_default() != Route::Cloudflare)
            || args.doctor
            || args.history.is_some()
            || !matches!(args.command, None | Some(Action::Run)))
    {
        return Err(
            "--loaded-latency needs a direct Cloudflare or --peer test without --fallback".into(),
        );
    }
    if let Some(route) = args.route {
        if args.fallback && route != Route::Cloudflare {
            return Err("Choose a regional --route or --fallback, not both".into());
        }
        if args.doctor
            || m.is_prune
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

fn check_stream_peer_and_trace(args: &Options, m: ModeFlags) -> Result<()> {
    if let Some(raw_tp) = &args.traceparent {
        W3cTraceparent::parse(raw_tp)?;
    }
    if (args.traceparent.is_some() || args.trace_file.is_some())
        && !m.is_one_shot
        && !m.is_probe
        && !m.is_models_verify
        && !m.is_routes_probe
        && !m.is_sse
    {
        return Err(
            "--traceparent and --trace-file apply only to run, probe, models verify, routes --probe and sse"
                .into(),
        );
    }
    if args.streams.is_some() && !m.is_one_shot {
        return Err("--streams applies only to one-shot speed tests (`run` or `--cli`)".into());
    }
    if args.peer.is_some() {
        if !m.is_one_shot {
            return Err("--peer applies only to one-shot speed tests (`run` or `--cli`)".into());
        }
        if args.route.is_some() {
            return Err("Choose --peer or --route, not both".into());
        }
        if args.fallback {
            return Err("--peer cannot be combined with --fallback".into());
        }
    }
    if args.allow_insecure_http && (m.is_tls || m.is_proto || m.is_local_probe) {
        return Err("--allow-insecure-http does not apply to tls, proto, or local-probe".into());
    }
    if (args.allow_local || args.allow_insecure_http)
        && !m.is_probe
        && !m.is_models_verify
        && !m.is_mcp
        && !m.is_sse
        && !m.is_tls
        && !m.is_proto
        && !m.is_local_probe
        && !m.is_ws
        && !m.is_path
        && !m.is_mcp_probe
        && !m.is_playbook
        && !(m.is_one_shot && args.peer.is_some())
    {
        return Err(
            "--allow-local and --allow-insecure-http apply only to probe, tls, proto, local-probe, ws, path, mcp-probe, playbook, models verify, mcp, sse and run --peer"
                .into(),
        );
    }
    if m.format == Some(Format::Prometheus) {
        if !m.is_one_shot
            && !m.is_stats
            && !m.is_probe
            && !m.is_sse
            && !m.is_quota
            && !m.is_local_probe
        {
            return Err(
                "--prometheus applies only to one-shot runs, history stats, probe, sse, local-probe and quota"
                    .into(),
            );
        }
        if args.watch.is_some() {
            return Err("--prometheus cannot be combined with --watch".into());
        }
    }
    Ok(())
}

fn check_history_and_watch(args: &Options, m: ModeFlags) -> Result<()> {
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
    if args.iterations.is_some() && args.watch.is_none() {
        return Err("Use --iterations together with --watch".into());
    }
    if args.watch.is_some() && !m.is_one_shot {
        return Err("--watch applies only to one-shot speed tests (`run` or `--cli`)".into());
    }
    if (args.download_only || args.upload_only) && !m.is_one_shot {
        return Err(
            "--download-only and --upload-only apply only to one-shot speed tests (`run` or `--cli`)"
                .into(),
        );
    }
    if args.stream && ((!m.is_one_shot && !m.is_probe) || m.format != Some(Format::Ndjson)) {
        return Err("--stream requires --ndjson on a one-shot run or probe".into());
    }
    if (args.since.is_some() || args.until.is_some() || args.offset > 0)
        && !m.is_history
        && !m.is_stats
    {
        return Err("--since, --until and --offset apply only to history".into());
    }
    if args.csv_full && !m.is_history {
        return Err("--csv-full applies only to history list".into());
    }
    if args.csv_full && m.format != Some(Format::Csv) {
        return Err("--csv-full requires --csv".into());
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
    let m = ModeFlags::from_options(args);
    check_stream_peer_and_trace(args, m)?;
    check_history_and_watch(args, m)?;
    check_transport_and_doctor(args, m)?;
    check_route_and_sla(args, m)
}

pub fn check_modes(args: &Options) -> Result<()> {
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
