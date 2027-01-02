use super::*;
use crate::options::Options;
use clap::Parser;
#[test]
fn browsing_updates_all_readings_and_never_saves_a_read_only_run() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let db = History::open(&path)?;
    for i in [1, 2] {
        let mut measurement = Measurement {
            ping_ms: f64::from(i),
            download_mbps: 100.0 * f64::from(i),
            upload_mbps: 50.0 * f64::from(i),
            ..Default::default()
        };
        measurement.profile.protocol = format!("HTTP/{i}");
        db.save(&Run::now(measurement))?;
    }
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--no-save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    assert_eq!(app.view.download_mbps, Some(200.0));
    app.input(Key::Down)?;
    assert_eq!(
        (
            app.view.ping_ms,
            app.view.download_mbps,
            app.view.upload_mbps
        ),
        (Some(1.0), Some(100.0), Some(50.0))
    );
    assert!(app.view.profile.iter().any(|(_, v)| v == "HTTP/1"));
    app.input(Key::Privacy)?;
    assert!(!app.view.profile.iter().any(|(_, v)| v.contains("HTTP")));
    app.input(Key::Delete)?;
    assert!(!app.view.confirm_delete);
    app.finish(
        Measurement {
            download_mbps: 12.34,
            ..Default::default()
        },
        true,
    )?;
    assert_eq!(app.view.download_mbps, Some(12.34));
    app.input(Key::Save)?;
    assert!(!app.view.confirm_save);
    app.input(Key::Insights)?;
    let report = app.view.insights.as_ref().ok_or("no unsaved insights")?;
    assert!(report.lines.iter().any(|(key, _)| key == "Timing"));
    assert!(!report.lines.iter().any(|(key, _)| key == "Down host"));
    app.input(Key::Privacy)?;
    assert!(app.view.insights.is_none());
    app.input(Key::Clear)?;
    assert_eq!(app.view.confirm_clear, Some(3));
    app.input(Key::Enter)?;
    assert!(app.history.is_empty() && app.unsaved.is_none());
    assert!(app.view.download_mbps.is_none());
    assert_eq!(db.latest()?.len(), 2);
    assert!(db.pref("privacy")?.is_none());
    Ok(())
}

#[test]
fn load_toggle_requires_confirmation_to_leave_a_regional_route() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--privacy",
        "--no-save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    assert!(!app.view.loaded_latency);
    app.input(Key::LoadedLatency)?;
    assert!(app.view.loaded_latency && app.active.is_none());
    app.input(Key::Routes)?;
    app.input(Key::Down)?;
    app.input(Key::Enter)?;
    assert!(app.view.regional && !app.view.loaded_latency);
    app.input(Key::Size)?;
    assert_eq!(app.view.up_mb, 15);
    app.view.phase = Phase::Error;
    app.input(Key::LoadedLatency)?;
    assert_eq!(app.view.confirm_load, Some(20));
    app.input(Key::Escape)?;
    assert!(app.view.regional && !app.view.loaded_latency);
    app.input(Key::LoadedLatency)?;
    app.input(Key::Enter)?;
    assert_eq!(app.view.up_mb, 20);
    assert_eq!(app.view.phase, Phase::Idle);
    assert_eq!(app.settings.route, Route::Cloudflare);
    assert!(app.view.loaded_latency && !app.view.regional && app.active.is_none());
    app.input(Key::Run)?;
    assert!(app.active.is_none() && app.view.status.contains("--offline"));
    assert!(!path.exists());
    Ok(())
}

#[test]
fn load_prompt_never_enables_fallback_probes_or_starts_a_test() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fallback.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--fallback",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    app.input(Key::LoadedLatency)?;
    app.input(Key::Run)?;
    assert!(app.settings.fallback && !app.view.loaded_latency && app.active.is_none());
    app.input(Key::LoadedLatency)?;
    app.input(Key::Enter)?;
    assert!(!app.settings.fallback && app.view.loaded_latency && app.active.is_none());
    Ok(())
}

#[tokio::test]
async fn cancelling_an_active_transfer_restores_the_selected_run_without_saving() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    app.finish(
        Measurement {
            download_mbps: 42.25,
            ..Default::default()
        },
        true,
    )?;
    let (tx, progress) = watch::channel(Progress::default());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _held_until_cancelled = stop;
        let _progress = tx;
        std::future::pending().await
    });
    app.active = Some(Active {
        task,
        progress,
        private: false,
    });
    app.view.phase = Phase::Download;
    app.view.download_mbps = Some(99.0);
    app.input(Key::Clear)?;
    assert!(app.view.confirm_clear.is_none() && app.active.is_some());
    app.input(Key::Escape)?;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), stopped)
            .await?
            .is_err()
    );
    assert!(app.active.is_none());
    assert_eq!(app.view.download_mbps, Some(42.25));
    assert_eq!(app.view.progress, 0.0);
    assert_eq!(history::read(&path, 0, false)?.0, 1);
    Ok(())
}

#[test]
fn dashboard_distinguishes_missing_jitter_from_measured_zero() {
    let mut run = Run::now(Measurement::default());
    assert_eq!(row(&run, false).jitter_ms, 0.0);
    run.jitter_recorded = false;
    assert!(row(&run, false).jitter_ms.is_nan());
    assert!(row(&run, true).jitter_ms.is_nan());
}

#[tokio::test]
async fn rejected_writes_keep_the_last_saved_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    app.finish(Measurement::default(), true)?;
    app.db = History::preferences(&path)?;
    let previous_theme = app.view.theme;
    let previous_size = app.view.down_mb;
    app.input(Key::Clear)?;
    app.input(Key::Enter)?;
    assert!(app.view.status.contains("Clear failed"));
    assert_eq!(app.history.len(), 1);
    assert!(app.input(Key::Theme).is_err());
    assert_eq!(app.view.theme, previous_theme);
    assert!(app.input(Key::Size).is_err());
    assert_eq!(app.view.down_mb, previous_size);
    app.input(Key::Delete)?;
    assert!(app.input(Key::Enter).is_err());
    assert!(app.view.confirm_delete);
    app.input(Key::Escape)?;
    let (_, progress) = watch::channel(Progress::default());
    let task = tokio::spawn(async {
        Ok(Measurement {
            download_mbps: 123.0,
            ..Default::default()
        })
    });
    const MAX_YIELDS: usize = 100;
    for _ in 0..MAX_YIELDS {
        if task.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(task.is_finished());
    app.active = Some(Active {
        task,
        progress,
        private: true,
    });
    assert!(app.tick().await.is_err());
    assert!(app.active.is_none());
    assert_eq!(app.view.download_mbps, Some(0.0));
    assert_eq!(app.history.len(), 1);
    Ok(())
}

#[test]
fn clear_includes_older_rows_and_preserves_preferences_and_later_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    let db = History::open(&path)?;
    db.set_pref("theme", "default")?;
    let row = Run::now(Measurement::default());
    for _ in 0..500 {
        db.save(&row)?;
    }
    app.history = db.latest()?;
    app.finish(Measurement::default(), false)?;
    assert_eq!(app.history.len(), 500);
    app.input(Key::Clear)?;
    assert_eq!(app.view.confirm_clear, Some(501));
    app.input(Key::Escape)?;
    assert_eq!(db.result_count()?, 501);
    let replacement = db.save(&row)?;
    app.input(Key::Clear)?;
    assert_eq!(app.history.first().map(|r| r.id), Some(replacement));
    assert_eq!(app.view.confirm_clear, Some(502));
    let later = db.save(&row)?;
    app.input(Key::Enter)?;
    assert_eq!(app.view.status, "Clear failed. Review rows");
    assert_eq!(app.history.first().map(|r| r.id), Some(later));
    assert_eq!(app.view.history.len(), 500);
    assert_eq!(db.result_count()?, 503);
    app.input(Key::Clear)?;
    app.input(Key::Enter)?;
    assert!(app.history.is_empty() && app.view.history.is_empty());
    assert!(app.view.ping_ms.is_none() && app.view.typical.is_none());
    assert_eq!(db.result_count()?, 0);
    assert_eq!(db.pref("theme")?.as_deref(), Some("default"));
    Ok(())
}

#[test]
fn privacy_applies_to_saved_data_and_delete_requires_confirmation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--save",
        "--privacy",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    app.input(Key::Run)?;
    assert!(app.active.is_none());
    let sample = Measurement {
        profile: Profile {
            ip: "192.0.2.2".into(),
            ..Profile::default()
        },
        ..Measurement::default()
    };
    app.finish(sample, true)?;
    app.input(Key::Privacy)?;
    assert!(
        app.history
            .first()
            .is_some_and(|r| r.data.profile.ip != "192.0.2.2")
    );
    app.input(Key::Delete)?;
    app.input(Key::Escape)?;
    assert_eq!(history::read(&path, 1, false)?.0, 1);
    app.input(Key::Delete)?;
    app.input(Key::Enter)?;
    assert_eq!(history::read(&path, 1, false)?.0, 0);
    Ok(())
}

#[tokio::test]
async fn endpoints_overlay_stays_zero_traffic_on_open_cycles_sets_and_respects_offline()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("config.json");
    let over_cap: Vec<String> = (0..(MAX_PROBE_TARGETS + 4))
        .map(|i| format!("https://ep{i}.example.com/"))
        .collect();
    let cfg_body = serde_json::json!({
        "probe_sets": {
            "team": ["api.github.com", "https://api.github.com/"],
            "large": over_cap
        }
    });
    std::fs::write(&cfg, serde_json::to_string(&cfg_body)?)?;
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--no-save",
        "--config",
        cfg.to_str().ok_or("config path")?,
    ])?;
    let mut app = App::open(Settings::load(&args)?)?;
    assert!(app.view.endpoints.is_none());

    app.input(Key::Endpoints)?;
    let ep = app
        .view
        .endpoints
        .as_ref()
        .ok_or("expected endpoints overlay")?;
    assert_eq!(ep.set_name, "ai");
    assert_eq!(ep.rows.len(), 7);
    assert!(!ep.running);
    assert!(app.active_probe.is_none());

    // Offline probe trigger, harness sync, and hops toggle stay blocked with zero spawned tasks.
    app.input(Key::Hops)?;
    assert!(app.view.endpoints.as_ref().is_some_and(|e| !e.hops_enabled));
    app.input(Key::Run)?;
    assert!(app.active_probe.is_none());
    assert!(app.view.endpoints.as_ref().is_some_and(|e| !e.running));
    app.input(Key::Harness)?;
    assert!(app.active_probe.is_none());
    assert!(app.view.endpoints.as_ref().is_some_and(|e| !e.running));

    // Set cycling (F/Tab): ai -> harness -> dev -> large (capped) -> team (deduplicated).
    app.input(Key::Down)?;
    assert_eq!(app.view.endpoints.as_ref().map(|e| e.cursor), Some(1));
    app.input(Key::Tab)?;
    assert_eq!(
        app.view.endpoints.as_ref().map(|e| e.set_name.as_str()),
        Some("harness")
    );
    app.input(Key::Tab)?;
    assert_eq!(
        app.view.endpoints.as_ref().map(|e| e.set_name.as_str()),
        Some("dev")
    );
    app.input(Key::Tab)?;
    assert_eq!(
        app.view.endpoints.as_ref().map(|e| e.set_name.as_str()),
        Some("large")
    );
    assert_eq!(
        app.view.endpoints.as_ref().map(|e| e.rows.len()),
        Some(MAX_PROBE_TARGETS)
    );
    app.input(Key::Tab)?;
    assert_eq!(
        app.view.endpoints.as_ref().map(|e| e.set_name.as_str()),
        Some("team")
    );
    assert_eq!(app.view.endpoints.as_ref().map(|e| e.rows.len()), Some(1));

    app.input(Key::Escape)?;
    assert!(app.view.endpoints.is_none());

    // Harness flag opens directly on "harness" set with zero startup or preview network calls.
    let mut harness_app =
        App::open_with_feed(Settings::load(&args)?, Vec::new(), Some(HarnessKind::Auto))?;
    harness_app.input(Key::Endpoints)?;
    assert_eq!(
        harness_app
            .view
            .endpoints
            .as_ref()
            .map(|e| e.set_name.as_str()),
        Some("harness")
    );
    assert!(harness_app.active_probe.is_none());

    // Harness feed targets open first under "feed" preserving active flag, auth note, and models offline.
    let feed = vec![
        ProbeTarget::parse(
            "https://api.openai.com/v1/models",
            Some("OpenAI"),
            ProbePolicy::default(),
        )?
        .with_harness_metadata(Some(true), vec!["gpt-5".into(), "o4-mini".into()])
        .with_auth_note(Some("opencode · valid (35m)"))
        .with_model_specs(vec![
            wirepulse_core::ModelSpec {
                id: "gpt-5".into(),
                name: Some("GPT-5".into()),
                context_window: Some(1_050_000),
                max_output: Some(128_000),
                cost: Some(wirepulse_core::ModelCost {
                    input: Some(2.0),
                    output: Some(10.0),
                    cache_read: Some(0.1),
                    cache_write: Some(2.5),
                    ..wirepulse_core::ModelCost::default()
                }),
                reasoning: Some(true),
                effort_levels: vec!["low".into(), "high".into(), "max".into()],
                temperature: Some(false),
                tool_call: Some(true),
                structured_output: Some(true),
                input_modalities: vec!["text".into(), "image".into()],
                ..wirepulse_core::ModelSpec::default()
            },
            wirepulse_core::ModelSpec {
                id: "o4-mini".into(),
                context_window: Some(200_000),
                ..wirepulse_core::ModelSpec::default()
            },
        ]),
    ];
    let mut feed_app = App::open_with_feed(Settings::load(&args)?, feed, None)?;
    feed_app.input(Key::Endpoints)?;
    let ep = feed_app
        .view
        .endpoints
        .as_ref()
        .ok_or("expected feed overlay")?;
    assert_eq!(ep.set_name, "feed");
    assert_eq!(ep.rows.len(), 1);
    let first = ep.rows.first().ok_or("missing feed row")?;
    assert_eq!(first.active, Some(true));
    assert!(first.status.contains("active"));
    assert!(first.models.contains("opencode · valid (35m)"));
    assert!(first.models.contains("gpt-5"));
    assert_eq!(first.model_rows.len(), 2);
    assert!(feed_app.active_probe.is_none());

    // Two-level drill-down: Providers -> Models (Enter) -> ModelDetail (Enter) -> Back -> Escape -> closed.
    feed_app.input(Key::Enter)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.drill),
        Some(wirepulse_dashboard::EndpointsDrill::Models)
    );
    feed_app.input(Key::Down)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.model_cursor),
        Some(1)
    );
    feed_app.input(Key::Up)?;
    feed_app.input(Key::Enter)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.drill),
        Some(wirepulse_dashboard::EndpointsDrill::ModelDetail)
    );
    feed_app.input(Key::Down)?;
    assert_eq!(
        feed_app
            .view
            .endpoints
            .as_ref()
            .map(|e| e.model_detail_offset),
        Some(1)
    );
    feed_app.input(Key::Back)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.drill),
        Some(wirepulse_dashboard::EndpointsDrill::Models)
    );
    feed_app.input(Key::Escape)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.drill),
        Some(wirepulse_dashboard::EndpointsDrill::Providers)
    );
    feed_app.input(Key::Models)?;
    assert_eq!(
        feed_app.view.endpoints.as_ref().map(|e| e.drill),
        Some(wirepulse_dashboard::EndpointsDrill::Models)
    );
    feed_app.input(Key::Back)?;
    feed_app.input(Key::Escape)?;
    assert!(feed_app.view.endpoints.is_none());

    let sample_outcome = |code: u16, active: Option<bool>, note: Option<&str>| ProbeOutcome {
        label: "OpenAI".into(),
        target: "https://api.openai.com/v1/models".into(),
        host: "api.openai.com".into(),
        transport_ok: true,
        http_status: Some(code),
        status_class: Some(wirepulse_core::StatusClass::from_status(code)),
        resolved_ip: Some("203.0.113.10".into()),
        ip_family: Some("ipv4".into()),
        http_version: Some("HTTP/1.1".into()),
        dns_ms: Some(5.0),
        tcp_ms: Some(12.0),
        tls_ms: Some(18.0),
        http_header_ms: Some(9.0),
        cold_ms: Some(39.0),
        warm_median_ms: Some(15.0),
        median_ms: Some(15.0),
        p95_ms: Some(17.0),
        p99_ms: Some(18.0),
        jitter_ms: Some(1.2),
        samples: 3,
        samples_total: 3,
        loss_pct: 0.0,
        reconnects: 0,
        qos: wirepulse_core::compute_transport_qos(&wirepulse_core::QosInput {
            transport_ok: true,
            rtt_ms: Some(15.0),
            p95_ms: Some(17.0),
            jitter_ms: Some(1.2),
            handshake_ms: Some(30.0),
            loss_pct: 0.0,
            reconnects: 0,
        }),
        hops: None,
        active,
        auth_note: note.map(ToOwned::to_owned),
        models: vec!["gpt-5".into()],
        model_specs: Vec::new(),
        error_class: None,
        error: None,
    };
    let row404 = App::outcome_to_row(&sample_outcome(404, None, None));
    assert_eq!(row404.status, "Edge 404");
    assert!(!row404.status.contains("not_found"));
    assert!(row404.detail.contains("HTTP 404 edge reachable"));

    let row401_active = App::outcome_to_row(&sample_outcome(
        401,
        Some(true),
        Some("opencode · valid (35m)"),
    ));
    assert_eq!(row401_active.status, "Active · Auth 401");
    assert!(row401_active.models.contains("opencode · valid (35m)"));

    let row405_expired = App::outcome_to_row(&sample_outcome(
        405,
        Some(false),
        Some("opencode · expired (15d ago)"),
    ));
    assert_eq!(row405_expired.status, "Expired · Edge 405");
    Ok(())
}

#[test]
fn waterfall_overlay_opens_offline_scrolls_switches_to_providers_and_closes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let args = Options::try_parse_from([
        "wirepulse",
        "--offline",
        "--no-save",
        "--db",
        path.to_str().ok_or("path")?,
    ])?;

    let mut app = App::open(Settings::load(&args)?)?;

    // Empty-preview fallback before any probe: zero network transfer, preview rows have no timings.
    app.input(Key::Waterfall)?;
    assert!(app.active.is_none());
    assert!(app.active_probe.is_none());
    let preview_wf = app
        .view
        .waterfall
        .as_ref()
        .ok_or("missing preview waterfall")?;
    assert!(!preview_wf.rows.is_empty());
    assert!(preview_wf.rows.iter().all(|row| row.total_ms.is_none()));
    app.input(Key::Escape)?;
    assert!(app.view.waterfall.is_none());

    // Build rows through App::outcome_to_row so phase capture is verified end-to-end.
    let make_outcome = |label: &str, host: &str, phases: (f64, f64, f64, f64)| ProbeOutcome {
        label: label.into(),
        target: format!("https://{host}/v1/models"),
        host: host.into(),
        transport_ok: true,
        http_status: Some(200),
        status_class: Some(wirepulse_core::StatusClass::from_status(200)),
        resolved_ip: Some("203.0.113.10".into()),
        ip_family: Some("ipv4".into()),
        http_version: Some("HTTP/2".into()),
        dns_ms: Some(phases.0),
        tcp_ms: Some(phases.1),
        tls_ms: Some(phases.2),
        http_header_ms: Some(phases.3),
        cold_ms: Some(phases.0 + phases.1 + phases.2 + phases.3),
        warm_median_ms: Some(phases.3),
        median_ms: Some(phases.3),
        p95_ms: Some(phases.3 + 5.0),
        p99_ms: Some(phases.3 + 8.0),
        jitter_ms: Some(1.5),
        samples: 3,
        samples_total: 3,
        loss_pct: 0.0,
        reconnects: 0,
        qos: wirepulse_core::compute_transport_qos(&wirepulse_core::QosInput {
            transport_ok: true,
            rtt_ms: Some(phases.3),
            p95_ms: Some(phases.3 + 5.0),
            jitter_ms: Some(1.5),
            handshake_ms: Some(phases.1 + phases.2),
            loss_pct: 0.0,
            reconnects: 0,
        }),
        hops: None,
        active: Some(true),
        auth_note: None,
        models: vec!["gpt-5".into()],
        model_specs: Vec::new(),
        error_class: None,
        error: None,
    };

    let openai = App::outcome_to_row(&make_outcome(
        "OpenAI",
        "api.openai.com",
        (11.0, 22.0, 33.0, 44.0),
    ));
    let anthropic = App::outcome_to_row(&make_outcome(
        "Anthropic",
        "api.anthropic.com",
        (14.0, 25.0, 36.0, 50.0),
    ));
    let gemini = App::outcome_to_row(&make_outcome(
        "Google Gemini",
        "generativelanguage.googleapis.com",
        (9.0, 18.0, 24.0, 31.0),
    ));
    assert_eq!(
        (openai.dns_ms, openai.tcp_ms, openai.tls_ms, openai.ttfb_ms),
        (Some(11.0), Some(22.0), Some(33.0), Some(44.0))
    );
    app.last_probe_rows = vec![openai, anthropic, gemini];

    // Press F: opens Waterfall offline with zero active probe or speed run.
    app.input(Key::Waterfall)?;
    assert!(app.active.is_none());
    assert!(app.active_probe.is_none());
    let wf = app
        .view
        .waterfall
        .as_ref()
        .ok_or("missing waterfall overlay")?;
    assert_eq!(wf.rows.len(), 3);
    assert_eq!(wf.cursor, 0);
    assert_eq!(wf.rows[0].dns_ms, Some(11.0));
    assert_eq!(wf.rows[0].tcp_ms, Some(22.0));
    assert_eq!(wf.rows[0].tls_ms, Some(33.0));
    assert_eq!(wf.rows[0].ttfb_ms, Some(44.0));
    assert_eq!(wf.rows[0].total_ms, Some(110.0));

    // Scroll with Down, Up, End, Home, PageDown, PageUp.
    app.input(Key::Down)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(1));
    app.input(Key::Up)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(0));
    app.input(Key::End)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(2));
    app.input(Key::Home)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(0));
    app.input(Key::PageDown)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(2));
    app.input(Key::PageUp)?;
    assert_eq!(app.view.waterfall.as_ref().map(|w| w.cursor), Some(0));

    // Run is blocked while Waterfall is open (zero network transfer).
    app.input(Key::Run)?;
    assert!(app.active.is_none());
    assert!(app.view.waterfall.is_some());

    // Privacy toggles live while keeping Waterfall open.
    let before_privacy = app.view.privacy;
    app.input(Key::Privacy)?;
    assert_eq!(app.view.privacy, !before_privacy);
    assert!(app.view.waterfall.is_some());

    // Press N inside Waterfall switches cleanly into Providers overlay.
    app.input(Key::Endpoints)?;
    assert!(app.view.waterfall.is_none());
    assert!(app.view.endpoints.is_some());
    app.input(Key::Escape)?;
    assert!(app.view.endpoints.is_none());

    // Reopen Waterfall and close with F.
    app.input(Key::Waterfall)?;
    assert!(app.view.waterfall.is_some());
    app.input(Key::Waterfall)?;
    assert!(app.view.waterfall.is_none());
    Ok(())
}
