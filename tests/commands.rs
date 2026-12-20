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

#[test]
fn probe_offline_dry_run_ssrf_and_loopback_behavior() -> TestResult {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let dir = tempdir()?;
    let db_dir = dir.path().join(".wirepulse");

    // 1. Offline dry-run for built-in AI preset writes nothing and stamps transport-only scope.
    let dry = run(
        dir.path(),
        &[
            "probe",
            "--preset",
            "ai",
            "--offline",
            "--dry-run",
            "--json",
        ],
    )?;
    assert_eq!(dry.status.code(), Some(0));
    let dry_json = parse_json(&dry)?;
    assert_eq!(dry_json["ok"], true);
    assert_eq!(dry_json["schema"], "wirepulse.cli/v1");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["scope"], "edge_transport_only");
    assert_eq!(dry_json["measures_inference"], false);
    assert_eq!(dry_json["targets"].as_array().map(Vec::len), Some(6));
    assert!(!db_dir.exists());

    // 2. Offline live probe is denied with exit code 3.
    let denied = run(
        dir.path(),
        &["probe", "--preset", "ai", "--offline", "--json"],
    )?;
    assert_eq!(denied.status.code(), Some(3));
    assert_eq!(parse_json(&denied)?["exit_code"], 3);

    // 3. SSRF metadata and WHATWG non-canonical forms are rejected even with opt-in flags.
    let rfc6598_imds = format!("http://{}.{}.{}.{}/latest", 100, 100, 100, 200);
    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://0xa9fea9fe/latest",
        "http://2852039166/latest",
        rfc6598_imds.as_str(),
        "http://[fd00:ec2::254]/",
    ] {
        let ssrf = run(
            dir.path(),
            &[
                "probe",
                blocked,
                "--allow-local",
                "--allow-insecure-http",
                "--offline",
                "--dry-run",
            ],
        )?;
        assert_eq!(ssrf.status.code(), Some(2), "expected block for {blocked}");
    }

    // 4. Plaintext loopback without opt-in flags is rejected.
    let blocked_local = run(
        dir.path(),
        &["probe", "http://127.0.0.1:8080", "--offline", "--dry-run"],
    )?;
    assert_eq!(blocked_local.status.code(), Some(2));

    // 5. Incompatible speedtest / SLA flags and >16 targets are rejected on probe.
    for bad_args in [
        vec![
            "probe",
            "--preset",
            "dev",
            "--min-down",
            "50",
            "--offline",
            "--dry-run",
        ],
        vec![
            "probe",
            "--preset",
            "dev",
            "--min-up",
            "10",
            "--offline",
            "--dry-run",
        ],
        vec![
            "probe",
            "--preset",
            "dev",
            "--max-loaded-delta",
            "40",
            "--offline",
            "--dry-run",
        ],
        vec![
            "probe",
            "--preset",
            "dev",
            "--route",
            "hil",
            "--offline",
            "--dry-run",
        ],
        vec![
            "probe",
            "--preset",
            "dev",
            "--loaded-latency",
            "--offline",
            "--dry-run",
        ],
    ] {
        let bad = run(dir.path(), &bad_args)?;
        assert_eq!(bad.status.code(), Some(2), "{bad_args:?}");
    }
    let mut too_many_targets: Vec<String> =
        vec!["probe".into(), "--offline".into(), "--dry-run".into()];
    for i in 0..17 {
        too_many_targets.push(format!("https://t{i}.example.com/"));
    }
    let too_many_refs: Vec<&str> = too_many_targets.iter().map(String::as_str).collect();
    assert_eq!(run(dir.path(), &too_many_refs)?.status.code(), Some(2));

    // ASCII fallback under --no-unicode produces strictly ASCII dry-run output.
    let ascii_dry = run(
        dir.path(),
        &[
            "probe",
            "--preset",
            "dev",
            "--offline",
            "--dry-run",
            "--no-unicode",
        ],
    )?;
    assert_eq!(ascii_dry.status.code(), Some(0));
    assert!(std::str::from_utf8(&ascii_dry.stdout)?.is_ascii());

    // 6. Custom probe_sets in config.json resolve offline without touching SQLite.
    let cfg = dir.path().join("probe-cfg.json");
    std::fs::write(
        &cfg,
        r#"{"probe_sets":{"edge":["api.anthropic.com","api.openai.com"]}}"#,
    )?;
    let set_dry = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().ok_or("cfg path")?,
            "probe",
            "--set",
            "edge",
            "--offline",
            "--dry-run",
            "--json",
        ],
    )?;
    assert_eq!(set_dry.status.code(), Some(0));
    assert_eq!(
        parse_json(&set_dry)?["targets"].as_array().map(Vec::len),
        Some(2)
    );
    assert!(!db_dir.exists());

    // 7. Loopback HTTP HEAD probe verifies 401 -> transport_ok=true, SLA pass/fail, CSV, and --privacy.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0_u8; 1024];
            let mut req_buf = Vec::new();
            loop {
                req_buf.clear();
                let mut eof = false;
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 4096 {
                    match sock.read(&mut buf) {
                        Ok(n) if n > 0 => req_buf.extend_from_slice(buf.get(..n).unwrap_or(&[])),
                        _ => {
                            eof = true;
                            break;
                        }
                    }
                }
                if eof || req_buf.is_empty() {
                    break;
                }
                let req = String::from_utf8_lossy(&req_buf);
                if !req.starts_with("HEAD ") || req.to_ascii_lowercase().contains("authorization:")
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
                let reply = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                if sock.write_all(reply).is_err() {
                    break;
                }
            }
        }
    });

    let target = format!("http://127.0.0.1:{port}");
    let live = run(
        dir.path(),
        &[
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "3",
            "--ipv4",
            "--max-ping",
            "5000",
            "--json",
        ],
    )?;
    assert_eq!(live.status.code(), Some(0));
    let live_json = parse_json(&live)?;
    assert_eq!(live_json["ok"], true);
    assert_eq!(live_json["scope"], "edge_transport_only");
    assert_eq!(live_json["measures_inference"], false);
    assert_eq!(live_json["results"][0]["transport_ok"], true);
    assert_eq!(live_json["results"][0]["http_status"], 401);
    assert_eq!(live_json["results"][0]["status_class"], "auth_required");
    assert_eq!(live_json["results"][0]["samples"], 3);
    assert_eq!(live_json["assertions"]["passed"], true);

    let priv_out = run(
        dir.path(),
        &[
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "2",
            "--ipv4",
            "--privacy",
            "--json",
        ],
    )?;
    assert_eq!(priv_out.status.code(), Some(0));
    let priv_json = parse_json(&priv_out)?;
    assert_eq!(priv_json["privacy_mode"], true);
    assert!(priv_json["results"][0]["resolved_ip"].is_null());

    let csv_out = run(
        dir.path(),
        &[
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "2",
            "--ipv4",
            "--csv",
        ],
    )?;
    assert_eq!(csv_out.status.code(), Some(0));
    let csv_text = String::from_utf8(csv_out.stdout)?;
    assert!(csv_text.starts_with("label,host,transport_ok,"));
    assert!(csv_text.contains(",true,401,auth_required,"));

    let fail_sla = run(
        dir.path(),
        &[
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "2",
            "--ipv4",
            "--max-ping",
            "0.5",
            "--json",
        ],
    )?;
    assert_eq!(fail_sla.status.code(), Some(1));
    assert_eq!(parse_json(&fail_sla)?["assertions"]["passed"], false);

    assert!(!db_dir.exists());
    let _ = server.join();
    Ok(())
}
