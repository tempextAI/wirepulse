use serde_json::Value;
use std::process::{Command, Output};
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run(home: &std::path::Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("WIREPULSE_CONFIG")
        .env_remove("WIREPULSE_THEME")
        .args(args)
        .output()
}

fn parse_json(out: &Output) -> Result<Value, serde_json::Error> {
    serde_json::from_slice(&out.stdout)
}

#[test]
fn offline_discovery_doctor_config_and_support_summary_stay_read_only() -> TestResult {
    let dir = tempdir()?;
    let db = dir.path().join(".wirepulse/history.db");

    let ver = run(dir.path(), &["version"])?;
    assert_eq!(ver.status.code(), Some(0));
    let vjson = parse_json(&ver)?;
    assert_eq!(vjson["schema"], "wirepulse.cli/v1");
    assert_eq!(vjson["tool"], "wirepulse");
    assert_eq!(vjson["version"], env!("CARGO_PKG_VERSION"));

    let doc = run(dir.path(), &["--doctor", "--offline"])?;
    assert_eq!(doc.status.code(), Some(0));
    let djson = parse_json(&doc)?;
    assert_eq!(djson["ok"], true);
    assert_eq!(djson["sqlite"], "not created");
    assert_eq!(djson["network"], "skipped");

    let cfg = run(dir.path(), &["config", "show", "--json", "--offline"])?;
    assert_eq!(cfg.status.code(), Some(0));
    let cjson = parse_json(&cfg)?;
    assert_eq!(cjson["settings"]["ip_family"]["value"], "auto");
    assert_eq!(cjson["settings"]["size"]["source"], "default");

    let sup = run(dir.path(), &["support-summary", "--json", "--offline"])?;
    assert_eq!(sup.status.code(), Some(0));
    let sjson = parse_json(&sup)?;
    assert_eq!(sjson["sqlite"], "not created");
    assert_eq!(sjson["saved_runs"], 0);

    let dry = run(
        dir.path(),
        &["run", "--offline", "--dry-run", "--size", "50", "--ipv4"],
    )?;
    assert_eq!(dry.status.code(), Some(0));
    let rjson = parse_json(&dry)?;
    assert_eq!(rjson["down_mb"], 50);
    assert_eq!(rjson["ip_family"], "ipv4");

    assert!(
        !db.exists(),
        "read-only offline commands must not create history.db"
    );
    Ok(())
}

#[test]
fn offline_policy_denials_and_flag_conflicts_enforce_exit_codes() -> TestResult {
    let dir = tempdir()?;

    let denied_run = run(dir.path(), &["run", "--offline", "--json"])?;
    assert_eq!(denied_run.status.code(), Some(3));
    assert_eq!(parse_json(&denied_run)?["exit_code"], 3);

    let denied_prune = run(
        dir.path(),
        &["history", "prune", "--before", "2026-01-01", "--offline"],
    )?;
    assert_eq!(denied_prune.status.code(), Some(3));

    let bad_stream = run(
        dir.path(),
        &["history", "--ndjson", "--stream", "--offline"],
    )?;
    assert_eq!(bad_stream.status.code(), Some(2));

    let bad_ip = run(dir.path(), &["run", "--ipv4", "--ipv6", "--offline"])?;
    assert_eq!(bad_ip.status.code(), Some(2));

    let bad_route = run(
        dir.path(),
        &["run", "--route", "hil", "--fallback", "--offline"],
    )?;
    assert_eq!(bad_route.status.code(), Some(2));
    Ok(())
}

#[test]
fn completions_and_man_page_generate_cleanly() -> TestResult {
    let dir = tempdir()?;
    let comp = run(dir.path(), &["completions", "zsh"])?;
    assert_eq!(comp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&comp.stdout).contains("#compdef wirepulse"));

    let man = run(dir.path(), &["--man"])?;
    assert_eq!(man.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&man.stdout).contains(".TH wirepulse"));
    Ok(())
}
