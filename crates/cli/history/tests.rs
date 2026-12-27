use super::*;
use serde_json::{json, to_value};
use wirepulse_core::LoadedLatency;

fn diagnostics() -> Diagnostics {
    Diagnostics {
        download_ms: 503.25,
        upload_ms: 80.5,
        echo_bytes: BASE_REPLY_BYTES,
        retry: false,
        prior_download_bytes: 0,
        prior_upload_bytes: 0,
        loaded: Some(LoadedLatency {
            download_ms: Some(12.75),
            upload_ms: None,
            download_samples: 3,
            upload_samples: 0,
        }),
        ..Diagnostics::default()
    }
}

#[test]
fn clear_results_rolls_back_when_the_confirmed_count_changes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut db = History::open(&dir.path().join("clear.db"))?;
    let run = Run::now(Measurement::default());
    let first = db.save(&run)?;
    let newest = db.save(&run)?;
    let (version, confirmed, _) = db.clear_preview()?;
    db.delete(first)?;
    assert!(db.clear_results(confirmed, version).is_err());
    assert_eq!(db.latest()?.first().map(|r| r.id), Some(newest));
    Ok(())
}

#[test]
fn clear_rejects_a_reused_legacy_id_even_if_count_matches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("legacy.db");
    let writer = Connection::open(&path)?;
    writer.execute_batch("CREATE TABLE results(id INTEGER PRIMARY KEY, tested_at TEXT, ping_ms REAL, download_mbps REAL, upload_mbps REAL); INSERT INTO results VALUES (1,'old',1,2,3);")?;
    let mut db = History::open(&path)?;
    let (version, _, _) = db.clear_preview()?;
    writer.execute_batch("DELETE FROM results; INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps) VALUES ('replacement',4,5,6);")?;
    assert!(db.clear_results(1, version).is_err());
    let rows = db.latest()?;
    let retained = rows.first().ok_or("missing replacement")?;
    assert_eq!(
        (retained.id, retained.tested_at.as_str()),
        (1, "replacement")
    );
    Ok(())
}

#[test]
fn preferences_are_read_only_and_private_runs_discard_identifiers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("local/history.db");
    assert!(History::preferences(&path)?.is_none());
    let store = History::open(&path)?;
    let mut run = Run::now(Measurement {
        profile: Profile {
            isp: "Example Fiber".into(),
            ip: "192.0.2.3".into(),
            server: "private.example".into(),
            ..Default::default()
        },
        down_mb: 50.0,
        up_mb: 20.0,
        diagnostics: Some(diagnostics()),
        ..Default::default()
    });
    run.redact();
    store.save(&run)?;
    store.set_pref("privacy", "true")?;
    let prefs = History::preferences(&path)?.ok_or("missing preferences")?;
    assert!(prefs.set_pref("privacy", "false").is_err());
    assert_eq!(prefs.pref("privacy")?.as_deref(), Some("true"));
    let rows = prefs.latest()?;
    let saved = &rows.first().ok_or("missing private row")?.data;
    assert_eq!(to_value(&saved.profile)?, to_value(Profile::default())?);
    assert_eq!(to_value(&saved.diagnostics)?, to_value(diagnostics())?);
    let raw: String = store
        .0
        .query_row("SELECT diagnostics FROM results", [], |r| r.get(0))?;
    assert_eq!(raw, serde_json::to_string(&diagnostics())?);
    Ok(())
}

#[test]
fn legacy_columns_match_sqlite_case_and_survive_migration() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("legacy.db");
    Connection::open(&path)?.execute_batch(
        "CREATE TABLE results(IP TEXT, id INTEGER PRIMARY KEY, tested_at TEXT,
            upload_mbps REAL, ping_ms REAL, download_mbps REAL, extra TEXT);
         INSERT INTO results VALUES('192.0.2.7',7,'old',4,2,3,'ignored');",
    )?;
    let (_, runs) = read(&path, 1, false)?;
    let run = runs.first().ok_or("missing legacy row")?;
    assert_eq!(run.data.profile.ip, "192.0.2.7");
    assert_eq!(run.data.download_mbps, 3.0);
    assert_eq!(run.data.jitter_ms, 0.0);
    assert!(!run.jitter_recorded);
    assert!(run.data.diagnostics.is_none());
    assert_eq!(columns(&Connection::open(&path)?)?.len(), 7);
    let db = History::open(&path)?;
    let migrated = db.latest()?;
    let old = migrated.first().ok_or("lost row")?;
    assert!(!old.jitter_recorded);
    assert_eq!(old.data.jitter_ms, 0.0);
    assert_eq!(old.data.profile.ip, "192.0.2.7");
    assert!(old.data.diagnostics.is_none());
    assert!(
        read(&path, 1, true)?
            .1
            .first()
            .ok_or("lost row")?
            .data
            .profile
            .ip
            .is_empty()
    );
    Ok(())
}

#[test]
fn mixed_case_diagnostics_survive_private_reads_and_reopening() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mixed.db");
    let conn = Connection::open(&path)?;
    conn.execute_batch(
        "CREATE TABLE results(DiAgNoStIcS TEXT, ID INTEGER PRIMARY KEY, tested_at TEXT,
            ping_ms REAL, download_mbps REAL, upload_mbps REAL, SERVER TEXT, down_mb REAL, up_mb REAL);",
    )?;
    let mut imported = to_value(diagnostics())?;
    imported
        .as_object_mut()
        .ok_or("expected diagnostics object")?
        .insert("server".into(), "private.example".into());
    conn.execute(
        "INSERT INTO results VALUES(?,1,'old',1,2,3,?,50,20)",
        [
            imported.to_string(),
            Route::Cloudflare.download_host().to_owned(),
        ],
    )?;
    let (_, private) = read(&path, 1, true)?;
    let data = &private.first().ok_or("missing private import")?.data;
    assert_eq!(to_value(&data.diagnostics)?, to_value(diagnostics())?);
    let json = serde_json::to_string(data)?;
    assert!(!json.contains("private.example"));
    assert!(!json.contains(Route::Cloudflare.download_host()));
    let db = History::open(&path)?;
    let rows = db.latest()?;
    let public = rows.first().ok_or("missing public import")?;
    assert_eq!(
        public.data.profile.server,
        Route::Cloudflare.download_host()
    );
    db.save(public)?;
    let reopened = History::open(&path)?.latest()?;
    assert_eq!(reopened.len(), 2);
    for row in reopened {
        assert_eq!(to_value(row.data.diagnostics)?, to_value(diagnostics())?);
    }
    Ok(())
}

#[test]
fn invalid_optional_diagnostics_do_not_hide_results() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("invalid.db");
    let db = History::open(&path)?;
    let id = db.save(&Run::now(Measurement {
        down_mb: 25.0,
        up_mb: 10.0,
        ..Measurement::default()
    }))?;
    let absent: bool =
        db.0.query_row("SELECT diagnostics IS NULL FROM results", [], |r| r.get(0))?;
    assert!(absent);
    let mut negative = diagnostics();
    negative.download_ms = -1.0;
    let mut bad_loaded = diagnostics();
    bad_loaded
        .loaded
        .as_mut()
        .ok_or("missing loaded latency")?
        .download_ms = Some(-1.0);
    let mut bad_count = diagnostics();
    bad_count
        .loaded
        .as_mut()
        .ok_or("missing loaded latency")?
        .download_samples = u32::MAX;
    let mut excessive = diagnostics();
    excessive.echo_bytes = u64::MAX;
    let valid = serde_json::to_string(&diagnostics())?;
    for invalid in [
        "{".to_owned(),
        format!("{valid}{}", " ".repeat(MAX_DIAGNOSTICS_BYTES)),
        serde_json::to_string(&negative)?,
        serde_json::to_string(&bad_loaded)?,
        serde_json::to_string(&bad_count)?,
        serde_json::to_string(&excessive)?,
    ] {
        db.0.execute("UPDATE results SET diagnostics=?", [invalid])?;
        let (_, rows) = read(&path, 1, false)?;
        let row = rows.first().ok_or("invalid diagnostics hid a result")?;
        assert_eq!(row.id, id);
        assert!(row.data.diagnostics.is_none());
    }
    db.0.execute("UPDATE results SET diagnostics=?", [valid.as_bytes()])?;
    let rows = db.latest()?;
    assert!(
        rows.first()
            .ok_or("blob hid a result")?
            .data
            .diagnostics
            .is_none()
    );
    Ok(())
}

#[test]
fn private_diagnostics_match_a_possible_route_without_host_fields() -> Result<()> {
    let db = History(Connection::open_in_memory()?);
    db.0.execute_batch(
        "CREATE TABLE results(id INTEGER PRIMARY KEY, tested_at TEXT, ping_ms REAL,
            download_mbps REAL, upload_mbps REAL, down_mb REAL, up_mb REAL, diagnostics TEXT);",
    )?;
    let direct = diagnostics();
    let regional = Diagnostics {
        echo_bytes: 20 * MB + BASE_REPLY_BYTES,
        loaded: None,
        ..diagnostics()
    };
    let fallback = Diagnostics {
        echo_bytes: 30 * MB + BASE_REPLY_BYTES,
        retry: true,
        prior_download_bytes: 50 * MB,
        prior_upload_bytes: 20 * MB,
        loaded: None,
        ..diagnostics()
    };
    for (down, up, d) in [(25, 10, direct), (25, 10, regional), (50, 15, fallback)] {
        db.0.execute(
            "INSERT INTO results VALUES(NULL,'old',12,1,1,?,?,?)",
            params![down, up, serde_json::to_string(&d)?],
        )?;
        let runs = query(&db.0, 1, true)?;
        let data = &runs.first().ok_or("missing private run")?.data;
        assert_eq!(to_value(&data.profile)?, to_value(Profile::default())?);
        assert_eq!(to_value(&data.diagnostics)?, to_value(d)?);
    }
    let with_host = Connection::open_in_memory()?;
    with_host.execute_batch(
        "CREATE TABLE results(id INTEGER PRIMARY KEY, tested_at TEXT, ping_ms REAL,
            download_mbps REAL, upload_mbps REAL, down_mb REAL, up_mb REAL, server TEXT, diagnostics TEXT);",
    )?;
    let current = Diagnostics {
        echo_bytes: BASE_REPLY_BYTES,
        loaded: None,
        ..diagnostics()
    };
    let legacy = Diagnostics {
        echo_bytes: 20 * MB + BASE_REPLY_BYTES,
        loaded: None,
        ..diagnostics()
    };
    for (server, d) in [
        ("nbg1-speed.hetzner.com / speedtest.cesnet.cz", current),
        ("nbg1-speed.hetzner.com / postman-echo.com", legacy),
    ] {
        with_host.execute(
            "INSERT INTO results VALUES(NULL,'old',12,1,1,25,10,?,?)",
            params![server, serde_json::to_string(&d)?],
        )?;
        let runs = query(&with_host, 1, false)?;
        assert_eq!(
            to_value(&runs.first().ok_or("missing host run")?.data.diagnostics)?,
            to_value(d)?
        );
    }
    Ok(())
}

#[test]
fn contradictory_diagnostics_do_not_hide_the_measurement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("contradictions.db");
    let db = History::open(&path)?;
    let cloud = Route::Cloudflare.download_host();
    let regional = "nbg1-speed.hetzner.com / speedtest.cesnet.cz";
    let loaded = to_value(diagnostics().loaded)?;
    for (server, up, patch) in [
        (regional, 10, json!({"prior_download_bytes": 1})),
        (regional, 10, json!({"prior_upload_bytes": 1})),
        ("", 10, json!({"retry": true, "loaded": &loaded})),
        (
            "",
            10,
            json!({"retry": true, "prior_download_bytes": 25 * MB + 1}),
        ),
        (
            regional,
            10,
            json!({"retry": true, "prior_upload_bytes": 10 * MB + 1}),
        ),
        (
            regional,
            10,
            json!({"retry":true, "prior_download_bytes":1}),
        ),
        (cloud, 10, json!({"download_ms":1, "loaded": &loaded})),
        (cloud, 10, json!({"download_ms":160, "loaded": &loaded})),
        (
            cloud,
            10,
            json!({"download_ms":450, "loaded": {"download_ms":100, "download_samples":4, "upload_ms":null, "upload_samples":0}}),
        ),
        (
            regional,
            10,
            json!({"retry":true, "prior_download_bytes":25 * MB, "prior_upload_bytes":1}),
        ),
        (cloud, 10, json!({"download_ms": 0})),
        (cloud, 10, json!({"upload_ms": 0})),
        (regional, 10, json!({"loaded": &loaded})),
        ("", 15, json!({"loaded": &loaded})),
        (cloud, 10, json!({"echo_bytes": BASE_REPLY_BYTES + 1})),
        (regional, 10, json!({"echo_bytes": BASE_REPLY_BYTES + 1})),
        (
            "",
            10,
            json!({"echo_bytes": 20 * MB + BASE_REPLY_BYTES + 1}),
        ),
        (cloud, 10, json!({"retry": true})),
        (
            regional,
            10,
            json!({"retry": true, "prior_upload_bytes": 1}),
        ),
        (
            "hil-speed.hetzner.com / laxspeed.sharktech.net",
            10,
            json!({"retry": true}),
        ),
        (
            "hil-speed.hetzner.com / postman-echo.com",
            10,
            json!({"retry": true}),
        ),
    ] {
        let down = if up == 15 { 50 } else { 25 };
        let mut d = to_value(Diagnostics {
            loaded: None,
            ..diagnostics()
        })?;
        d.as_object_mut()
            .ok_or("expected diagnostics object")?
            .extend(patch.as_object().ok_or("expected patch object")?.clone());
        db.0.execute(
            "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics)
             VALUES('old',12,1,1,?,?,?,?)",
            params![down, up, server, d.to_string()],
        )?;
        let id = db.0.last_insert_rowid();
        for private in [false, true] {
            let (_, rows) = read(&path, 1, private)?;
            let row = rows.first().ok_or("invalid diagnostics hid a result")?;
            assert_eq!(row.id, id, "{patch}");
            assert_eq!(row.data.ping_ms, 12.0, "{patch}");
            assert!(row.data.diagnostics.is_none(), "{patch}");
        }
    }
    Ok(())
}

#[test]
fn jitter_distinguishes_null_from_measured_zero_without_changing_json() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("jitter.db");
    let db = History::open(&path)?;
    db.0.execute(
        "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps) VALUES('old',2,3,4)",
        [],
    )?;
    let measured = Run::now(Measurement::default());
    assert!(measured.jitter_recorded);
    let measured_id = db.save(&measured)?;
    let (_, rows) = read(&path, 0, true)?;
    let measured = rows.first().ok_or("missing measured row")?;
    assert_eq!(measured.id, measured_id);
    assert!(measured.jitter_recorded);
    let old = rows.get(1).ok_or("missing legacy NULL row")?;
    assert!(!old.jitter_recorded);
    for row in [measured, old] {
        assert_eq!(row.data.jitter_ms, 0.0);
        let json = to_value(row)?;
        assert_eq!(
            json.get("jitter_ms").and_then(serde_json::Value::as_f64),
            Some(0.0)
        );
        assert!(json.get("jitter_recorded").is_none());
    }
    db.save(old)?;
    assert!(
        !db.latest()?
            .first()
            .ok_or("missing copied row")?
            .jitter_recorded
    );
    Ok(())
}

#[test]
fn import_then_redact_and_delete_only_selected_run() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    Connection::open(&path)?.execute_batch("CREATE TABLE results(id INTEGER PRIMARY KEY,tested_at TEXT,ping_ms REAL,download_mbps REAL,upload_mbps REAL,ip TEXT); INSERT INTO results VALUES(1,'old',2,3,4,'192.0.2.4');")?;
    assert_eq!(
        read(&path, 0, false)?
            .1
            .first()
            .ok_or("missing row")?
            .data
            .profile
            .ip,
        "192.0.2.4"
    );
    let db = History::open(&path)?;
    let id = db.save(&Run::now(Measurement {
        download_mbps: 12.3,
        down_mb: 25.0,
        up_mb: 10.0,
        diagnostics: Some(Diagnostics {
            loaded: None,
            ..diagnostics()
        }),
        ..Measurement::default()
    }))?;
    let (count, latest) = read(&path, 1, true)?;
    assert_eq!(count, 2);
    assert_eq!(latest.len(), 1);
    let data = &latest.first().ok_or("missing row")?.data;
    assert_eq!(data.download_mbps, 12.3);
    let details = data.diagnostics.as_ref().ok_or("missing diagnostics")?;
    assert!(details.loaded.is_none());
    assert_eq!(details.echo_bytes, diagnostics().echo_bytes);
    db.delete(id)?;
    let remaining = read(&path, 0, true)?.1;
    assert_eq!(remaining.first().ok_or("old row lost")?.id, 1);
    assert!(!serde_json::to_string(&remaining)?.contains("192.0.2.4"));
    assert!(db.delete(id).is_err());
    Ok(())
}

#[test]
fn proxied_runs_round_trip_utc_diagnostics_and_stay_isolated_in_prior_matching() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proxied.db");
    let db = History::open(&path)?;

    let make_run = |down_mbps: f64, proxied: bool| {
        let mut r = Run::now(Measurement {
            ping_ms: 10.0,
            jitter_ms: 1.0,
            download_mbps: down_mbps,
            upload_mbps: 50.0,
            down_mb: 25.0,
            up_mb: 10.0,
            profile: Profile {
                server: Route::Cloudflare.download_host().into(),
                ..Profile::default()
            },
            diagnostics: Some(Diagnostics {
                download_ms: 1000.0,
                upload_ms: 1000.0,
                started_at_utc: Some("2026-12-20T23:00:00.000Z".into()),
                finished_at_utc: Some("2026-12-20T23:00:02.500Z".into()),
                proxied,
                ..Diagnostics::default()
            }),
        });
        r.tested_at = "2026-12-20 18:00".into();
        r
    };

    db.save(&make_run(100.0, false))?;
    db.save(&make_run(110.0, false))?;
    db.save(&make_run(5.0, true))?;
    db.save(&make_run(120.0, false))?;

    let target_direct = make_run(115.0, false);
    let priors = prior_matching(&path, &target_direct, 20)?;
    assert_eq!(priors.len(), 3);
    assert!(priors.iter().all(|r| r.data.download_mbps >= 100.0));

    let target_proxied = make_run(12.0, true);
    assert!(prior_matching(&path, &target_proxied, 20)?.is_empty());

    let (_, rows) = read(&path, 4, false)?;
    let proxied_row = rows
        .iter()
        .find(|r| r.data.download_mbps == 5.0)
        .ok_or("missing saved proxied row")?;
    let diag = proxied_row
        .data
        .diagnostics
        .as_ref()
        .ok_or("missing diagnostics on proxied row")?;
    assert!(diag.proxied);
    assert_eq!(
        diag.started_at_utc.as_deref(),
        Some("2026-12-20T23:00:00.000Z")
    );
    assert_eq!(
        diag.finished_at_utc.as_deref(),
        Some("2026-12-20T23:00:02.500Z")
    );

    // Non-TEXT (BLOB) and oversized diagnostics rows must never error or OOM prior_matching.
    db.0.execute(
        "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics)
         VALUES('2026-12-20 18:01',10,130,50,25,10,?,x'FF')",
        [Route::Cloudflare.download_host()],
    )?;
    let huge = format!(
        "{{\"proxied\":true,\"pad\":\"{}\"}}",
        "a".repeat(MAX_DIAGNOSTICS_BYTES + 64)
    );
    db.0.execute(
        "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics)
         VALUES('2026-12-20 18:02',10,140,50,25,10,?,?)",
        params![Route::Cloudflare.download_host(), huge],
    )?;
    // Tampered UTC timestamp in proxied row drops diagnostics on read() yet stays excluded from direct baselines.
    let bad_utc_proxied = serde_json::to_string(&Diagnostics {
        download_ms: 1000.0,
        upload_ms: 1000.0,
        started_at_utc: Some("not-a-timestamp\u{202e}".into()),
        finished_at_utc: Some("2026-12-20T23:00:02.500Z".into()),
        proxied: true,
        ..Diagnostics::default()
    })?;
    db.0.execute(
        "INSERT INTO results(tested_at,ping_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics)
         VALUES('2026-12-20 18:03',10,150,50,25,10,?,?)",
        params![Route::Cloudflare.download_host(), bad_utc_proxied],
    )?;
    let (_, latest_bad_utc) = read(&path, 1, false)?;
    let bad_row = latest_bad_utc.first().ok_or("missing bad-utc row")?;
    assert_eq!(bad_row.data.download_mbps, 150.0);
    assert!(bad_row.data.diagnostics.is_none());

    let priors_after = prior_matching(&path, &target_direct, 20)?;
    assert_eq!(priors_after.len(), 5);
    assert!(prior_matching(&path, &target_direct, 0)?.is_empty());
    Ok(())
}

#[test]
fn clear_scrubs_deleted_pii_bidi_is_stripped_and_symlinks_are_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history.db");
    let mut db = History::open(&path)?;
    let marker = "UniqueSecretProvider987654";
    let mut m = Measurement {
        down_mb: 25.0,
        up_mb: 10.0,
        download_mbps: 100.0,
        upload_mbps: 40.0,
        ping_ms: 12.0,
        ..Measurement::default()
    };
    m.profile.isp = format!("{marker}\u{202e}spoof");
    m.profile.server = "speed.cloudflare.com".into();
    db.save(&Run::now(m))?;
    let loaded = read(&path, 1, false)?.1;
    let isp = &loaded.first().ok_or("missing row")?.data.profile.isp;
    assert!(!isp.contains('\u{202e}'));
    assert!(isp.contains(marker));
    let (version, count, _) = db.clear_preview()?;
    db.clear_results(count, version)?;
    drop(db);
    let raw = fs::read(&path)?;
    assert!(
        !raw.windows(marker.len()).any(|w| w == marker.as_bytes()),
        "deleted PII remained on disk after clear_results"
    );
    #[cfg(unix)]
    {
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(History::preferences(&link).is_err());
        assert!(read(&link, 1, false).is_err());
        assert!(check(&link).is_err());
        assert!(prune_preview(&link, "2026-12-18").is_err());
        assert!(prune_before(&link, "2026-12-18").is_err());
    }
    Ok(())
}

#[test]
fn filtered_history_and_prune_before_preserve_preferences_and_scrub_deleted_pii() -> Result<()> {
    for bad in [
        "",
        "not-a-date",
        "2026-13-01",
        "2026-12-32",
        "2026-12-18 25:00",
        "2026-12-18 10:99",
        "2026-12-18 10:00:99",
    ] {
        assert!(validate_timestamp(bad, false).is_err(), "{bad:?}");
    }
    assert_eq!(validate_timestamp("2026-12-18", false)?, "2026-12-18 00:00");
    assert_eq!(
        validate_timestamp("2026-12-18", true)?,
        "2026-12-18 23:59:59"
    );
    assert_eq!(
        validate_timestamp("2026-12-18T09:15:30", false)?,
        "2026-12-18 09:15:30"
    );
    assert_eq!(
        validate_timestamp("2026-12-18 09:15:00", false)?,
        "2026-12-18 09:15"
    );
    assert_eq!(validate_timestamp("2024-02-29", false)?, "2024-02-29 00:00");
    assert!(validate_timestamp("2026-02-29", false).is_err());
    assert!(validate_timestamp("2026-04-31", false).is_err());

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("filter.db");
    assert_eq!(prune_preview(&path, "2026-12-18")?, 0);
    assert_eq!(prune_before(&path, "2026-12-18")?, 0);
    assert!(!path.exists());

    let db = History::open(&path)?;
    db.set_pref("theme", "nord")?;
    let marker = "OldPrunedProvider777";
    for (ts, server, isp) in [
        ("2026-12-10 08:00", "speed.cloudflare.com", marker),
        (
            "2026-12-15 12:30",
            "hil-speed.hetzner.com / laxspeed.sharktech.net",
            "RegionalISP",
        ),
        ("2026-12-18 14:45", "speed.cloudflare.com", "KeepISP"),
    ] {
        let mut run = Run::now(Measurement {
            ping_ms: 10.0,
            download_mbps: 150.0,
            upload_mbps: 50.0,
            down_mb: 25.0,
            up_mb: 10.0,
            profile: Profile {
                isp: isp.into(),
                server: server.into(),
                ..Profile::default()
            },
            ..Measurement::default()
        });
        run.tested_at = ts.into();
        db.save(&run)?;
    }
    drop(db);

    let (total, matched, rows) = read_filtered(
        &path,
        10,
        false,
        &Filter {
            since: Some("2026-12-12".into()),
            until: Some("2026-12-18".into()),
            route: Some(Route::Cloudflare),
            offset: 0,
        },
    )?;
    assert_eq!((total, matched, rows.len()), (3, 1, 1));
    assert_eq!(
        rows.first().ok_or("missing filtered row")?.tested_at,
        "2026-12-18 14:45"
    );

    let (_, hil_matched, hil_rows) = read_filtered(
        &path,
        10,
        false,
        &Filter {
            route: Some(Route::Hillsboro),
            ..Filter::default()
        },
    )?;
    assert_eq!((hil_matched, hil_rows.len()), (1, 1));

    let (_, _, paged) = read_filtered(
        &path,
        1,
        false,
        &Filter {
            offset: 1,
            ..Filter::default()
        },
    )?;
    assert_eq!(
        paged.first().ok_or("missing paged row")?.tested_at,
        "2026-12-15 12:30"
    );

    assert_eq!(prune_preview(&path, "2026-12-15")?, 1);
    assert_eq!(prune_before(&path, "2026-12-15")?, 1);
    let raw = fs::read(&path)?;
    assert!(
        !raw.windows(marker.len()).any(|w| w == marker.as_bytes()),
        "pruned PII remained in SQLite file"
    );
    let reopened = History::open(&path)?;
    assert_eq!(reopened.result_count()?, 2);
    assert_eq!(reopened.pref("theme")?.as_deref(), Some("nord"));
    Ok(())
}

#[test]
fn directional_retry_diagnostics_accept_valid_upload_fallback_and_reject_tampered_download_only()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directional.db");
    History::open(&path)?;
    let conn = Connection::open(&path)?;
    let valid_up_fallback = serde_json::json!({
        "download_ms": 0.0,
        "upload_ms": 812.5,
        "echo_bytes": 0,
        "retry": true,
        "prior_download_bytes": 0,
        "prior_upload_bytes": 20_000_000,
        "loaded": null
    })
    .to_string();
    let tampered_down_retry = serde_json::json!({
        "download_ms": 400.0,
        "upload_ms": 0.0,
        "echo_bytes": 0,
        "retry": true,
        "prior_download_bytes": 25_000_000,
        "prior_upload_bytes": 10_000_000,
        "loaded": null
    })
    .to_string();
    conn.execute(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics) VALUES
         ('2026-12-25 10:00', 18.0, 1.0, 0.0, 145.0, 0, 15, 'nbg1-speed.hetzner.com / speedtest.cesnet.cz', ?1),
         ('2026-12-25 10:05', 18.0, 1.0, 480.0, 0.0, 25, 0, 'nbg1-speed.hetzner.com / speedtest.cesnet.cz', ?2)",
        rusqlite::params![valid_up_fallback, tampered_down_retry],
    )?;
    drop(conn);

    let (_, rows) = read(&path, 10, false)?;
    assert_eq!(rows.len(), 2);
    // Newest row is tampered download-only retry -> diagnostics rejected as None.
    assert!(rows[0].data.diagnostics.is_none());
    // Older row is valid upload-only fallback from Cloudflare 50MB (20MB up) to Nuremberg (15MB up).
    let accepted = rows[1]
        .data
        .diagnostics
        .as_ref()
        .ok_or("valid upload-only fallback diagnostics rejected")?;
    assert!(accepted.retry);
    assert_eq!(accepted.prior_upload_bytes, 20_000_000);
    Ok(())
}

#[test]
fn prepare_filter_and_multistream_diagnostics_respect_bounds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("multi.db");
    let _ = History::open(&path)?;
    let conn = Connection::open(&path)?;
    let bad_filter = Filter {
        since: Some("not-a-timestamp".into()),
        ..Filter::default()
    };
    assert!(prepare_filter(&conn, &bad_filter).is_err());

    // 4-stream peer upload allows up to 4 * BASE_REPLY_BYTES echo reply, not 5 * BASE_REPLY_BYTES.
    let valid_peer_multi = serde_json::json!({
        "download_ms": 200.0,
        "upload_ms": 150.0,
        "echo_bytes": BASE_REPLY_BYTES * 4,
        "retry": false,
        "prior_download_bytes": 0,
        "prior_upload_bytes": 0,
        "loaded": null,
        "streams": 4
    })
    .to_string();
    let oversized_peer_multi = serde_json::json!({
        "download_ms": 200.0,
        "upload_ms": 150.0,
        "echo_bytes": BASE_REPLY_BYTES * 4 + 1,
        "retry": false,
        "prior_download_bytes": 0,
        "prior_upload_bytes": 0,
        "loaded": null,
        "streams": 4
    })
    .to_string();
    // 3-stream fallback retry with non-16KiB-multiple partial upload bytes is accepted.
    let valid_multi_retry = serde_json::json!({
        "download_ms": 400.0,
        "upload_ms": 300.0,
        "echo_bytes": BASE_REPLY_BYTES * 3,
        "retry": true,
        "prior_download_bytes": 25_000_000,
        "prior_upload_bytes": 3_333_334,
        "loaded": null,
        "streams": 3
    })
    .to_string();
    conn.execute(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics) VALUES
         ('2026-12-26 10:00', 5.0, 0.5, 900.0, 800.0, 25, 10, 'peer', ?1),
         ('2026-12-26 10:01', 5.0, 0.5, 900.0, 800.0, 25, 10, 'peer', ?2),
         ('2026-12-26 10:02', 18.0, 1.0, 480.0, 145.0, 25, 10, 'nbg1-speed.hetzner.com / speedtest.cesnet.cz', ?3)",
        rusqlite::params![valid_peer_multi, oversized_peer_multi, valid_multi_retry],
    )?;
    drop(conn);

    let (_, rows) = read(&path, 10, false)?;
    assert_eq!(rows.len(), 3);
    let r_retry = rows
        .first()
        .and_then(|r| r.data.diagnostics.as_ref())
        .ok_or("valid 3-stream retry diagnostics rejected")?;
    assert_eq!(r_retry.streams, Some(3));
    assert_eq!(r_retry.prior_upload_bytes, 3_333_334);
    assert!(rows.get(1).is_some_and(|r| r.data.diagnostics.is_none()));
    let r_peer = rows
        .get(2)
        .and_then(|r| r.data.diagnostics.as_ref())
        .ok_or("valid 4-stream peer diagnostics rejected")?;
    assert_eq!(r_peer.echo_bytes, BASE_REPLY_BYTES * 4);
    Ok(())
}
