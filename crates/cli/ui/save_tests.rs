use super::*;
use crate::options::Options;
use clap::Parser;
use std::path::Path;

fn settings(path: &Path, flags: &[&str]) -> Result<Settings> {
    let mut args = Options::try_parse_from(
        ["speed", "--offline", "--no-privacy"]
            .into_iter()
            .chain(flags.iter().copied()),
    )?;
    args.db = Some(path.to_owned());
    Settings::load(&args)
}

fn sample() -> Measurement {
    Measurement {
        download_mbps: 44.25,
        down_mb: 25.0,
        up_mb: 10.0,
        profile: Profile {
            isp: "Synthetic".into(),
            ..Profile::default()
        },
        ..Measurement::default()
    }
}

#[test]
fn default_save_requires_confirmation_and_only_writes_one_result() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("data/test.db");
    let mut app = App::open(settings(&path, &[])?)?;
    app.input(Key::Size)?;
    app.input(Key::Save)?;
    assert!(!app.view.confirm_save);
    app.finish(sample(), false)?;
    app.input(Key::Save)?;
    assert!(app.view.confirm_save);
    app.input(Key::Escape)?;
    assert!(app.unsaved.is_some() && !home.path().join("data").exists());
    app.input(Key::Save)?;
    app.input(Key::Enter)?;
    assert!(app.db.is_none() && app.unsaved.is_none() && app.view.read_only);
    assert_eq!(app.view.download_mbps, Some(44.25));
    assert_eq!(app.view.status, "Result saved");
    app.input(Key::Save)?;
    assert!(!app.view.confirm_save);
    app.input(Key::Theme)?;
    app.input(Key::Delete)?;
    assert!(!app.view.confirm_delete);
    app.finish(sample(), false)?;
    assert!(app.unsaved.is_some());
    app.input(Key::Clear)?;
    app.input(Key::Enter)?;
    assert!(app.history.is_empty());
    let db = History::open(&path)?;
    assert_eq!(db.result_count()?, 1);
    assert_eq!(
        db.latest()?.first().ok_or("missing run")?.data.profile.isp,
        "Synthetic"
    );
    assert!(db.pref("theme")?.is_none() && db.pref("size")?.is_none());
    Ok(())
}

#[test]
fn manual_save_honors_privacy_during_and_after_measurement() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let mut app = App::open(settings(&path, &[])?)?;
    app.finish(sample(), true)?;
    app.input(Key::Save)?;
    app.input(Key::Enter)?;
    app.finish(sample(), false)?;
    app.input(Key::Privacy)?;
    app.input(Key::Save)?;
    app.input(Key::Enter)?;
    app.input(Key::Privacy)?;
    let rows = History::open(&path)?.latest()?;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.data.profile.isp.is_empty()));
    assert!(app.view.profile.is_empty());
    Ok(())
}

#[test]
fn browsing_and_route_changes_preserve_the_pending_test() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let db = History::open(&path)?;
    db.save(&Run::now(Measurement::default()))?;
    let mut app = App::open(settings(&path, &[])?)?;
    app.finish(sample(), false)?;
    app.input(Key::Up)?;
    assert_eq!(app.view.download_mbps, Some(0.0));
    assert_eq!(
        app.selection().ok_or("no selection")?.0.data.download_mbps,
        0.0
    );
    app.input(Key::Routes)?;
    app.input(Key::Down)?;
    app.input(Key::Enter)?;
    app.input(Key::Save)?;
    assert!(app.view.confirm_save);
    assert_eq!(app.view.download_mbps, Some(44.25));
    app.input(Key::Enter)?;
    let rows = db.latest()?;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.first().ok_or("missing result")?.data.download_mbps,
        44.25
    );
    Ok(())
}

#[test]
fn empty_database_stays_empty_until_manual_confirmation() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("empty.db");
    std::fs::write(&path, [])?;
    let mut app = App::open(settings(&path, &[])?)?;
    app.finish(sample(), false)?;
    app.input(Key::Save)?;
    assert_eq!(history::check(&path)?, "not initialized");
    assert_eq!(std::fs::metadata(&path)?.len(), 0);
    app.input(Key::Enter)?;
    assert_eq!(history::read(&path, 0, false)?.0, 1);
    Ok(())
}

#[test]
fn failed_manual_save_keeps_result_for_retry() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let mut app = App::open(settings(&path, &[])?)?;
    app.finish(sample(), false)?;
    std::fs::create_dir(&path)?;
    app.input(Key::Save)?;
    app.input(Key::Enter)?;
    assert!(app.view.status.contains("Save failed"));
    assert!(app.unsaved.is_some() && app.history.is_empty());
    std::fs::remove_dir(&path)?;
    app.input(Key::Save)?;
    app.input(Key::Enter)?;
    assert_eq!(History::open(&path)?.result_count()?, 1);
    Ok(())
}

#[test]
fn one_shot_saving_is_opt_in_on_either_side_of_run() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    for flags in [&["run"][..], &["--cli"], &["--json"]] {
        assert_eq!(settings(&path, flags)?.save, SaveMode::Manual);
    }
    for flags in [["--save", "run"], ["run", "--save"], ["--cli", "--save"]] {
        assert_eq!(settings(&path, &flags)?.save, SaveMode::Automatic);
    }
    assert_eq!(
        settings(&path, &["run", "--no-save"])?.save,
        SaveMode::Disabled
    );
    assert!(!path.exists());
    Ok(())
}

#[test]
fn unsaved_run_opens_details_and_returns_on_up_from_top_row() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let db = History::open(&path)?;
    db.save(&Run::now(Measurement {
        download_mbps: 5.0,
        ..Measurement::default()
    }))?;
    db.save(&Run::now(Measurement {
        download_mbps: 10.0,
        ..Measurement::default()
    }))?;
    let mut app = App::open(settings(&path, &["--no-save"])?)?;
    app.finish(sample(), false)?;
    app.input(Key::Enter)?;
    assert!(app.view.details);
    assert_eq!(
        app.view.current.as_ref().map(|r| r.download_mbps),
        Some(44.25)
    );
    app.input(Key::PageDown)?;
    assert_eq!(app.view.details_offset, 1);
    app.input(Key::PageDown)?;
    assert_eq!(app.view.details_offset, 1);
    app.input(Key::PageUp)?;
    assert_eq!(app.view.details_offset, 0);
    app.input(Key::Escape)?;
    app.input(Key::Down)?;
    assert_eq!(app.view.phase, Phase::Idle);
    assert_eq!(app.view.selected, 0);
    assert_eq!(app.view.download_mbps, Some(10.0));
    assert!(app.unsaved.is_some());
    app.input(Key::Down)?;
    assert_eq!(app.view.selected, 1);
    assert_eq!(app.view.download_mbps, Some(5.0));
    app.input(Key::Up)?;
    assert_eq!(app.view.selected, 0);
    app.input(Key::Up)?;
    assert_eq!(app.view.phase, Phase::Done);
    assert_eq!(app.view.download_mbps, Some(44.25));
    Ok(())
}

#[test]
fn browsing_history_before_unsaved_completion_resets_selection_to_newest() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let db = History::open(&path)?;
    for rate in [5.0, 10.0, 20.0] {
        db.save(&Run::now(Measurement {
            download_mbps: rate,
            down_mb: 25.0,
            up_mb: 10.0,
            ..Measurement::default()
        }))?;
    }
    let mut app = App::open(settings(&path, &["--no-save"])?)?;
    app.input(Key::Down)?;
    app.input(Key::Down)?;
    assert_eq!(app.view.selected, 2);
    app.finish(sample(), false)?;
    assert_eq!(app.view.selected, 0);
    app.input(Key::Down)?;
    assert_eq!(app.view.selected, 0);
    assert_eq!(app.view.download_mbps, Some(20.0));
    Ok(())
}

#[test]
fn cycle_size_updates_status_syncs_settings_and_recovers_from_error() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let mut app = App::open(settings(&path, &[])?)?;
    app.view.phase = Phase::Error;
    app.view.status = "Temporary failure".into();
    app.input(Key::Size)?;
    assert_eq!(
        (app.settings.size, app.view.down_mb, app.view.up_mb),
        (50, 50, 20)
    );
    assert_eq!(app.view.phase, Phase::Idle);
    assert_eq!(app.view.status, "Size: ↓50 MB ↑20 MB");
    app.finish(sample(), false)?;
    app.input(Key::Size)?;
    assert_eq!(
        (app.settings.size, app.view.down_mb, app.view.up_mb),
        (100, 100, 25)
    );
    assert_eq!(app.view.phase, Phase::Done);
    assert_eq!(app.view.status, "Size: ↓100 ↑25 MB · W to save");
    Ok(())
}

#[test]
fn legacy_zero_and_non_finite_payloads_omit_payload_details_and_insights() {
    let legacy = row(&Run::now(Measurement::default()), false);
    assert!(legacy.size.is_empty());
    assert!(!legacy.details.iter().any(|(k, _)| k == "Payload"));
    let non_finite = Measurement {
        down_mb: f64::INFINITY,
        up_mb: 10.0,
        ..Measurement::default()
    };
    let report = Insights::new(&non_finite, &[], false);
    assert!(
        !report
            .lines(&non_finite)
            .iter()
            .any(|(k, _)| k == "Payload")
    );
}

#[test]
fn theme_trends_and_privacy_toggles_report_status_and_preserve_unsaved_hint() -> Result<()> {
    let home = tempfile::tempdir()?;
    let path = home.path().join("test.db");
    let mut app = App::open(settings(&path, &[])?)?;
    app.input(Key::Theme)?;
    assert!(app.view.status.starts_with("Theme: "));
    app.input(Key::Trends)?;
    assert_eq!(app.view.status, "Trends: latency & jitter");
    app.input(Key::Privacy)?;
    assert_eq!(app.view.status, "Privacy on · profile hidden");
    app.finish(sample(), false)?;
    app.input(Key::Theme)?;
    assert!(app.view.status.starts_with("Theme: "));
    assert!(app.view.status.ends_with(" · W to save"));
    Ok(())
}
