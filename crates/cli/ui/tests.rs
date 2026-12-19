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
        "test",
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
        "speed",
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
    // Reopen read-only to force SQLite write failures even under a privileged user.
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
        "speed",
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
