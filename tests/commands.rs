use serde_json::Value;
use std::error::Error;
use std::process::{Command, Output};
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run(home: &std::path::Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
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
    assert_eq!(dry_json["targets"].as_array().map(Vec::len), Some(7));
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
            const MAX_TEST_REQUESTS: usize = 32;
            const MAX_HEADER_CHUNKS: usize = 32;
            for _ in 0..MAX_TEST_REQUESTS {
                req_buf.clear();
                let mut eof = false;
                for _ in 0..MAX_HEADER_CHUNKS {
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") || req_buf.len() >= 4096 {
                        break;
                    }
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

#[test]
fn probe_targets_json_stdin_hops_offline_and_qos_loopback() -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Stdio;

    let home = tempfile::tempdir()?;

    // 1. --count 30 is accepted; --count 31 is rejected; --hops dry-run records hops=true.
    let count30 = run(
        home.path(),
        &[
            "probe",
            "--preset",
            "dev",
            "--count",
            "30",
            "--hops",
            "--offline",
            "--dry-run",
            "--json",
        ],
    )?;
    assert!(count30.status.success());
    let dry_val: Value = serde_json::from_slice(&count30.stdout)?;
    assert_eq!(dry_val["samples_per_target"], 30);
    assert_eq!(dry_val["hops"], true);

    let count31 = run(
        home.path(),
        &[
            "probe",
            "--preset",
            "dev",
            "--count",
            "31",
            "--offline",
            "--dry-run",
        ],
    )?;
    assert_eq!(count31.status.code(), Some(2));

    // 2. --hops and --harness under --offline without --dry-run are denied with exit 3.
    let offline_hops = run(
        home.path(),
        &["probe", "--preset", "dev", "--hops", "--offline", "--json"],
    )?;
    assert_eq!(offline_hops.status.code(), Some(3));
    let offline_harness = run(
        home.path(),
        &["probe", "--harness", "auto", "--offline", "--json"],
    )?;
    assert_eq!(offline_harness.status.code(), Some(3));
    let dry_harness = run(
        home.path(),
        &[
            "probe",
            "--harness",
            "auto",
            "--offline",
            "--dry-run",
            "--json",
        ],
    )?;
    assert_eq!(dry_harness.status.code(), Some(0));
    let dry_doc: Value = serde_json::from_slice(&dry_harness.stdout)?;
    assert_eq!(dry_doc["dry_run"], true);
    assert_eq!(dry_doc["harness"], "auto");
    assert_eq!(
        run(home.path(), &["history", "--harness", "auto", "--offline"])?
            .status
            .code(),
        Some(2)
    );

    // 3. --targets-json rejects unknown credential fields and incompatible commands immediately.
    assert_eq!(
        run(home.path(), &["--targets-json", "-", "--offline"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &["history", "--targets-json", "providers.json", "--offline"]
        )?
        .status
        .code(),
        Some(2)
    );
    let bad_feed = home.path().join("bad-feed.json");
    std::fs::write(
        &bad_feed,
        r#"[{"label":"OpenAI","url":"https://api.openai.com/","api_key":"sk-forbid"}]"#,
    )?;
    let bad_out = run(
        home.path(),
        &[
            "probe",
            "--targets-json",
            bad_feed.to_str().ok_or("bad feed path")?,
            "--offline",
            "--dry-run",
        ],
    )?;
    assert_eq!(bad_out.status.code(), Some(2));

    // 4. Stdin --targets-json - feeds credential-free provider metadata into loopback probe with QoS.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0_u8; 1024];
            for _ in 0..4 {
                if stream.read(&mut buf).unwrap_or(0) == 0 {
                    break;
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                );
            }
        }
    });

    let feed_json = format!(
        r#"{{"providers":[{{"label":"HarnessAPI","url":"http://127.0.0.1:{port}/","active":true,"models":["gpt-5","o4-mini"]}}]}}"#
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args([
            "probe",
            "--targets-json",
            "-",
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "4",
            "--ipv4",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(feed_json.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "stdin probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let r0 = &parsed["results"][0];
    assert_eq!(r0["label"], "HarnessAPI");
    assert_eq!(r0["transport_ok"], true);
    assert_eq!(r0["http_status"], 401);
    assert_eq!(r0["active"], true);
    assert_eq!(r0["models"], serde_json::json!(["gpt-5", "o4-mini"]));
    assert_eq!(r0["samples"], 4);
    assert_eq!(r0["samples_total"], 4);
    assert_eq!(r0["loss_pct"], 0.0);
    assert!(r0["p95_ms"].is_number());
    assert!(r0["p99_ms"].is_number());
    assert!(r0["qos"]["score"].as_u64().is_some_and(|s| s >= 80));
    assert_eq!(r0["qos"]["factors"]["scope"], "transport_only");

    let _ = server.join();
    Ok(())
}

#[test]
fn doctor_agent_env_dual_stack_and_loopback_port_parity() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;
    let missing_ca = home.path().join("missing-ca.pem");

    // 1. Offline doctor --agent-env --dual-stack detects proxy conflicts, missing NO_PROXY loopback, and bad CA.
    let bad = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("HTTPS_PROXY", "http://user:topsecret@198.51.100.1:8080")
        .env("https_proxy", "http://127.0.0.1:9999")
        .env("NO_PROXY", "localhost")
        .env("SSL_CERT_FILE", &missing_ca)
        .args(["doctor", "--offline", "--agent-env", "--dual-stack"])
        .output()?;
    assert_eq!(bad.status.code(), Some(1));
    let bad_stdout = String::from_utf8(bad.stdout)?;
    assert!(!bad_stdout.contains("topsecret"));
    assert!(!bad_stdout.contains("198.51.100.1"));
    let bad_json: Value = serde_json::from_str(&bad_stdout)?;
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["network"], "skipped");
    assert_eq!(bad_json["proxy_env_present"], true);
    assert_eq!(bad_json["agent_env"]["proxy_env_present"], true);
    assert_eq!(
        bad_json["agent_env"]["proxy_case_conflicts"][0]["upper_var"],
        "HTTPS_PROXY"
    );
    assert_eq!(
        bad_json["agent_env"]["no_proxy_missing_loopback"],
        serde_json::json!(["127.0.0.1", "::1"])
    );
    assert_eq!(
        bad_json["agent_env"]["ca_bundle_checks"][0]["status"],
        "missing"
    );
    assert!(bad_json["dual_stack"].is_object());

    // 2. Clean offline doctor --agent-env --dual-stack succeeds with exit 0.
    let clean = run(
        home.path(),
        &["doctor", "--offline", "--agent-env", "--dual-stack"],
    )?;
    assert!(clean.status.success());
    let clean_json: Value = serde_json::from_slice(&clean.stdout)?;
    assert_eq!(clean_json["ok"], true);
    assert_eq!(clean_json["proxy_env_present"], false);
    assert_eq!(clean_json["agent_env"]["issues"], serde_json::json!([]));

    // 3. --offline refuses --loopback-port with exit code 3.
    let denied = run(
        home.path(),
        &[
            "doctor",
            "--offline",
            "--dual-stack",
            "--loopback-port",
            "11434",
        ],
    )?;
    assert_eq!(denied.status.code(), Some(3));

    // 4. --dry-run skips external Cloudflare check while verifying local loopback IPv4 vs IPv6 parity.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let port_str = port.to_string();
    let parity = run(
        home.path(),
        &[
            "doctor",
            "--dry-run",
            "--dual-stack",
            "--loopback-port",
            &port_str,
        ],
    )?;
    assert!(parity.status.success());
    let parity_json: Value = serde_json::from_slice(&parity.stdout)?;
    assert_eq!(parity_json["network"], "skipped");
    assert_eq!(
        parity_json["dual_stack"]["loopback_checks"][0]["port"],
        port
    );
    assert_eq!(
        parity_json["dual_stack"]["loopback_checks"][0]["ipv4_reachable"],
        true
    );
    assert_eq!(
        parity_json["dual_stack"]["loopback_checks"][0]["ipv6_reachable"],
        false
    );
    assert_eq!(
        parity_json["dual_stack"]["loopback_checks"][0]["mismatch"],
        true
    );
    drop(listener);
    Ok(())
}

#[test]
fn proxy_flags_redact_credentials_validate_conflicts_and_stream_probe_http_steps()
-> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};

    let home = tempfile::tempdir()?;

    // 1. Proxy flag validation and conflict checks.
    assert_eq!(
        run(
            home.path(),
            &[
                "--offline",
                "--dry-run",
                "--proxy",
                "http://127.0.0.1:8080",
                "--use-env-proxy",
                "run",
            ],
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &["--offline", "--dry-run", "--agent-env", "run"]
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "--offline",
                "--dry-run",
                "--proxy",
                "socks5://127.0.0.1:1080",
                "run"
            ],
        )?
        .status
        .code(),
        Some(2)
    );
    // --proxy is rejected with --history and --man (NB7).
    assert_eq!(
        run(
            home.path(),
            &["--offline", "--history", "--proxy", "http://127.0.0.1:8080"],
        )?
        .status
        .code(),
        Some(2)
    );
    // --privacy --ca-cert <missing> never leaks filesystem paths in JSON error output (B4).
    let secret_ca = home.path().join("private-secret-ca-path.pem");
    let ca_err = run(
        home.path(),
        &[
            "probe",
            "https://127.0.0.1:9/",
            "--allow-local",
            "--privacy",
            "--json",
            "--ca-cert",
            secret_ca.to_str().ok_or("ca path")?,
        ],
    )?;
    assert_eq!(ca_err.status.code(), Some(1));
    let ca_err_text = String::from_utf8(ca_err.stdout)?;
    assert!(!ca_err_text.contains("private-secret-ca-path"));

    // 2. --proxy redacts credentials in dry-run and config show.
    let dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--proxy",
            "http://alice:supersecret@127.0.0.1:8080",
            "run",
        ],
    )?;
    assert!(dry.status.success());
    let dry_text = String::from_utf8(dry.stdout)?;
    assert!(!dry_text.contains("supersecret"));
    assert!(!dry_text.contains("alice"));
    let dry_json: Value = serde_json::from_str(&dry_text)?;
    assert_eq!(dry_json["proxied"], true);
    assert_eq!(dry_json["proxy"], "http://127.0.0.1:8080");

    let cfg = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "--privacy",
            "--proxy",
            "http://alice:supersecret@127.0.0.1:8080",
            "config",
            "show",
        ],
    )?;
    assert!(cfg.status.success());
    let cfg_text = String::from_utf8(cfg.stdout)?;
    assert!(!cfg_text.contains("supersecret"));
    assert!(!cfg_text.contains("127.0.0.1:8080"));

    // 3. probe --ndjson --stream emits http_step lines + final result with tcp_ms and http_header_ms.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0_u8; 1024];
            for _ in 0..3 {
                let Ok(n) = sock.read(&mut buf) else { break };
                if n == 0 {
                    break;
                }
                let reply =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                if sock.write_all(reply).is_err() {
                    break;
                }
            }
        }
    });

    let target = format!("http://127.0.0.1:{port}");
    let streamed = run(
        home.path(),
        &[
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "2",
            "--ipv4",
            "--ndjson",
            "--stream",
        ],
    )?;
    assert!(
        streamed.status.success(),
        "streamed probe failed: {}",
        String::from_utf8_lossy(&streamed.stderr)
    );
    let stdout = String::from_utf8(streamed.stdout)?;
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(
        lines.len() >= 3,
        "expected 2 http_step + 1 result lines, got {lines:?}"
    );
    let steps: Vec<&Value> = lines.iter().filter(|v| v["event"] == "http_step").collect();
    assert_eq!(steps.len(), 2);
    let final_res = lines.last().ok_or("missing final result line")?;
    assert_eq!(final_res["event"], "result");
    let run_id = final_res["run_id"].as_str().ok_or("missing run_id")?;
    assert!(steps.iter().all(|s| s["run_id"] == run_id
        && s["phase"] == "probe"
        && s["http_status"] == 200
        && s["proxied"] == false
        && s["ts_utc"].as_str().is_some_and(|t| t.ends_with('Z'))));
    assert!(final_res["results"][0]["tcp_ms"].is_number());
    assert!(final_res["results"][0]["http_header_ms"].is_number());
    assert!(
        final_res["started_at_utc"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z'))
    );
    assert!(
        final_res["finished_at_utc"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z'))
    );

    let _ = server.join();
    Ok(())
}

#[test]
fn ambient_ssl_cert_file_does_not_poison_probes_without_use_env_ca() -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let home = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let _: std::io::Result<()> =
                sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0_u8; 512];
            if sock.read(&mut buf).unwrap_or(0) > 0 {
                let _: std::io::Result<()> = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });

    let target = format!("http://127.0.0.1:{port}/");
    let ok_out = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("SSL_CERT_FILE", "/nonexistent/poison-ca.pem")
        .args([
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "1",
            "--ipv4",
            "--json",
        ])
        .output()?;
    assert!(
        ok_out.status.success(),
        "ambient SSL_CERT_FILE poisoned probe without --use-env-ca: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let _: std::thread::Result<()> = server.join();

    let err_out = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("SSL_CERT_FILE", "/nonexistent/poison-ca.pem")
        .args([
            "probe",
            &target,
            "--allow-local",
            "--allow-insecure-http",
            "--use-env-ca",
            "--count",
            "1",
            "--ipv4",
            "--json",
        ])
        .output()?;
    assert!(!err_out.status.success());
    Ok(())
}

#[test]
fn history_combined_filters_offset_and_csv_full_formula_escaping() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;
    assert!(run(home.path(), &["init", "--offline"])?.status.success());
    let db = home.path().join(".wirepulse/history.db");
    let conn = rusqlite::Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server) VALUES
         ('2026-12-01 10:00', 18.0, 1.5, 210.0, 40.0, 50, 15, 'hil-speed.hetzner.com / laxspeed.sharktech.net'),
         ('2026-12-10 12:00', 14.0, 1.1, 290.0, 65.0, 50, 15, 'hil-speed.hetzner.com / laxspeed.sharktech.net'),
         ('2026-12-12 13:00', 11.0, 0.9, 340.0, 82.0, 50, 20, 'speed.cloudflare.com'),
         ('2026-12-15 15:00', 12.0, 1.0, 315.0, 72.0, 50, 15, 'hil-speed.hetzner.com / laxspeed.sharktech.net'),
         ('2026-12-20 18:00', 13.0, 1.2, 305.0, 70.0, 50, 15, 'hil-speed.hetzner.com / laxspeed.sharktech.net');",
    )?;
    drop(conn);

    let combined = run(
        home.path(),
        &[
            "--offline",
            "history",
            "10",
            "--since",
            "2026-12-05",
            "--until",
            "2026-12-20",
            "--route",
            "hil",
            "--offset",
            "1",
            "--json",
        ],
    )?;
    assert!(
        combined.status.success(),
        "{}",
        String::from_utf8_lossy(&combined.stderr)
    );
    let data: Value = serde_json::from_slice(&combined.stdout)?;
    assert_eq!(data["total_runs"], 5);
    assert_eq!(data["matched_runs"], 3);
    assert_eq!(data["shown_runs"], 2);
    assert_eq!(data["offset"], 1);
    assert_eq!(data["runs"][0]["tested_at"], "2026-12-15 15:00");
    assert_eq!(data["runs"][1]["tested_at"], "2026-12-10 12:00");

    let conn = rusqlite::Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server) VALUES
         ('=CMD()', 10.0, 1.0, 100.0, 20.0, 25, 10, 'speed.cloudflare.com'),
         ('+SUM(1,2)', 10.0, 1.0, 100.0, 20.0, 25, 10, 'speed.cloudflare.com'),
         ('-2+3', 10.0, 1.0, 100.0, 20.0, 25, 10, 'speed.cloudflare.com'),
         ('@HYPERLINK()', 10.0, 1.0, 100.0, 20.0, 25, 10, 'speed.cloudflare.com'),
         ('\tTAB_CELL', 10.0, 1.0, 100.0, 20.0, 25, 10, 'speed.cloudflare.com');",
    )?;
    drop(conn);

    let csv = run(
        home.path(),
        &["--offline", "history", "20", "--csv", "--csv-full"],
    )?;
    assert!(csv.status.success());
    let text = String::from_utf8(csv.stdout)?;
    assert!(text.starts_with(
        "tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,route,download_ms,upload_ms,loaded_down_ms,loaded_up_ms,retry\n"
    ));
    for needle in [
        "\"'=CMD()\",",
        "\"'+SUM(1,2)\",",
        "\"'-2+3\",",
        "\"'@HYPERLINK()\",",
    ] {
        assert!(text.contains(needle), "missing {needle} in:\n{text}");
    }
    assert!(
        !text.contains('\t'),
        "control tab character must not reach CSV output:\n{text}"
    );
    Ok(())
}

#[test]
fn config_show_edge_cases_and_precedence() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;

    let syntax_cfg = home.path().join("broken.json");
    std::fs::write(&syntax_cfg, "{not valid json")?;
    let syntax_err = run(
        home.path(),
        &[
            "--offline",
            "--config",
            syntax_cfg.to_str().ok_or("path")?,
            "config",
            "show",
        ],
    )?;
    assert_eq!(syntax_err.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&syntax_err.stderr).contains("broken.json"));

    let unknown_cfg = home.path().join("unknown.json");
    std::fs::write(&unknown_cfg, r#"{"size":50,"unexpected_knob":1}"#)?;
    let unknown_err = run(
        home.path(),
        &[
            "--offline",
            "--config",
            unknown_cfg.to_str().ok_or("path")?,
            "config",
            "show",
        ],
    )?;
    assert_eq!(unknown_err.status.code(), Some(2));

    let missing_cfg = home.path().join("does-not-exist.json");
    let missing_err = run(
        home.path(),
        &[
            "--offline",
            "--config",
            missing_cfg.to_str().ok_or("path")?,
            "config",
            "show",
        ],
    )?;
    assert_eq!(missing_err.status.code(), Some(2));

    let env_cfg = home.path().join("env.json");
    std::fs::write(&env_cfg, r#"{"size":100,"theme":"dracula"}"#)?;
    let cli_cfg = home.path().join("cli.json");
    std::fs::write(&cli_cfg, r#"{"size":50,"theme":"nord"}"#)?;

    let env_wins = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("WIREPULSE_CONFIG", &env_cfg)
        .env("WIREPULSE_THEME", "gruvbox")
        .args([
            "--offline",
            "--config",
            cli_cfg.to_str().ok_or("path")?,
            "config",
            "show",
            "--json",
        ])
        .output()?;
    assert!(env_wins.status.success());
    let env_json: Value = serde_json::from_slice(&env_wins.stdout)?;
    assert_eq!(env_json["config_source"], "cli");
    assert_eq!(env_json["settings"]["size"]["value"], 50);
    assert_eq!(env_json["settings"]["size"]["source"], "config.json");
    assert_eq!(env_json["settings"]["theme"]["value"], "gruvbox");
    assert_eq!(env_json["settings"]["theme"]["source"], "env");

    let cli_wins = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .env("WIREPULSE_THEME", "gruvbox")
        .args([
            "--offline",
            "--config",
            cli_cfg.to_str().ok_or("path")?,
            "--theme",
            "catppuccin",
            "config",
            "show",
            "--json",
        ])
        .output()?;
    assert!(cli_wins.status.success());
    let cli_json: Value = serde_json::from_slice(&cli_wins.stdout)?;
    assert_eq!(cli_json["settings"]["theme"]["value"], "catppuccin");
    assert_eq!(cli_json["settings"]["theme"]["source"], "cli");
    assert!(!home.path().join(".wirepulse").exists());
    Ok(())
}

#[test]
fn support_summary_privacy_precedence_and_override() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;
    assert!(run(home.path(), &["init", "--offline"])?.status.success());
    let db = home.path().join(".wirepulse/history.db");
    let conn = rusqlite::Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,isp,ip,server) VALUES
         ('2026-12-20 11:15', 14.5, 1.3, 285.4, 71.2, 50, 15, 'PrivateFiber', '203.0.113.55', 'hil-speed.hetzner.com / laxspeed.sharktech.net');",
    )?;
    drop(conn);

    let cfg = home.path().join("privacy.json");
    std::fs::write(&cfg, r#"{"privacy":true}"#)?;
    let cfg_str = cfg.to_str().ok_or("path")?;

    let hidden = run(
        home.path(),
        &[
            "--offline",
            "--config",
            cfg_str,
            "support-summary",
            "--json",
        ],
    )?;
    assert!(hidden.status.success());
    let hidden_text = String::from_utf8(hidden.stdout)?;
    let hidden_json: Value = serde_json::from_str(&hidden_text)?;
    assert_eq!(hidden_json["redacted"], true);
    assert_eq!(hidden_json["latest"]["route_id"], "private");
    assert!(!hidden_text.contains("PrivateFiber") && !hidden_text.contains("203.0.113.55"));

    let shown = run(
        home.path(),
        &[
            "--offline",
            "--config",
            cfg_str,
            "--no-privacy",
            "support-summary",
            "--json",
        ],
    )?;
    assert!(shown.status.success());
    let shown_text = String::from_utf8(shown.stdout)?;
    let shown_json: Value = serde_json::from_str(&shown_text)?;
    assert_eq!(shown_json["redacted"], true);
    assert_eq!(shown_json["latest"]["route_id"], "hil");
    assert!(
        !shown_text.contains("PrivateFiber")
            && !shown_text.contains("203.0.113.55")
            && !shown_text.contains("hetzner.com")
            && !shown_text.contains("2026-12-20")
    );
    Ok(())
}

#[test]
fn history_prune_leap_day_no_save_and_zero_match_edge_cases() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;
    assert!(run(home.path(), &["init", "--offline"])?.status.success());
    let db = home.path().join(".wirepulse/history.db");
    let conn = rusqlite::Connection::open(&db)?;
    conn.execute_batch(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server) VALUES
         ('2024-02-28 23:59', 15.0, 1.2, 220.0, 50.0, 25, 10, 'speed.cloudflare.com'),
         ('2024-03-01 00:01', 12.0, 0.9, 310.0, 80.0, 25, 10, 'speed.cloudflare.com');",
    )?;
    drop(conn);

    let bad_leap = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "history",
            "prune",
            "--before",
            "2025-02-29",
        ],
    )?;
    assert_eq!(bad_leap.status.code(), Some(2));

    let refused = run(
        home.path(),
        &[
            "--offline",
            "--no-save",
            "history",
            "prune",
            "--before",
            "2024-02-29",
        ],
    )?;
    assert_eq!(refused.status.code(), Some(3));

    let preview = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "history",
            "prune",
            "--before",
            "2024-02-29",
        ],
    )?;
    assert!(preview.status.success());
    let preview_json: Value = serde_json::from_slice(&preview.stdout)?;
    assert_eq!(preview_json["would_delete"], 1);
    assert_eq!(preview_json["deleted"], 0);

    let noop = run(
        home.path(),
        &[
            "--offline",
            "--save",
            "--json",
            "history",
            "prune",
            "--before",
            "2020-01-01",
        ],
    )?;
    assert!(noop.status.success());
    let noop_json: Value = serde_json::from_slice(&noop.stdout)?;
    assert_eq!(noop_json["deleted"], 0);

    let deleted = run(
        home.path(),
        &[
            "--offline",
            "--save",
            "--json",
            "history",
            "prune",
            "--before",
            "2024-02-29",
        ],
    )?;
    assert!(deleted.status.success());
    let deleted_json: Value = serde_json::from_slice(&deleted.stdout)?;
    assert_eq!(deleted_json["deleted"], 1);

    let remaining = run(home.path(), &["--offline", "--history", "--json"])?;
    let rem_json: Value = serde_json::from_slice(&remaining.stdout)?;
    assert_eq!(rem_json["total_runs"], 1);
    assert_eq!(rem_json["runs"][0]["tested_at"], "2024-03-01 00:01");
    Ok(())
}

#[test]
fn models_list_refresh_and_verify_work_offline_and_on_loopback() -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let home = tempfile::tempdir()?;
    let cache_dir = home.path().join(".wirepulse");
    std::fs::create_dir_all(&cache_dir)?;
    let synthetic_catalog = serde_json::json!({
        "anthropic": {
            "models": {
                "claude-sonnet-4-5": {
                    "id": "claude-sonnet-4-5",
                    "name": "Claude Sonnet 4.5",
                    "family": "claude",
                    "release_date": "2026-10-15",
                    "reasoning": true,
                    "tool_call": true,
                    "structured_output": true,
                    "limit": { "context": 200000, "output": 64000 },
                    "cost": { "input": 3.0, "output": 15.0, "cache_read": 0.3 }
                }
            }
        },
        "openai": {
            "models": {
                "gpt-5-mini": {
                    "id": "gpt-5-mini",
                    "name": "GPT-5 Mini",
                    "family": "gpt-5",
                    "release_date": "2026-08-01",
                    "reasoning": false,
                    "tool_call": true,
                    "structured_output": true,
                    "limit": { "context": 128000, "output": 16384 },
                    "cost": { "input": 0.4, "output": 1.6 }
                }
            }
        }
    });
    std::fs::write(
        cache_dir.join("models-cache.json"),
        serde_json::to_vec(&synthetic_catalog)?,
    )?;

    let listed = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "models",
            "list",
            "--provider",
            "anthropic",
            "--reasoning",
            "--tools",
            "--min-context",
            "150000",
            "--max-input-cost",
            "5.0",
        ],
    )?;
    assert!(
        listed.status.success(),
        "models list failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let list_json: Value = serde_json::from_slice(&listed.stdout)?;
    assert_eq!(list_json["ok"], true);
    assert_eq!(list_json["scope"], "local_model_catalog");
    assert_eq!(list_json["network_requests"], 0);
    assert_eq!(list_json["cache_present"], true);
    assert_eq!(list_json["total_matching"], 1);
    assert_eq!(list_json["models"][0]["id"], "claude-sonnet-4-5");

    let dry_refresh = run(
        home.path(),
        &["--offline", "--dry-run", "--json", "models", "refresh"],
    )?;
    assert!(dry_refresh.status.success());
    let dry_json: Value = serde_json::from_slice(&dry_refresh.stdout)?;
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["url"], "https://models.dev/api.json");

    assert_eq!(
        run(home.path(), &["--offline", "--json", "models", "refresh"])?
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        run(home.path(), &["--no-save", "--json", "models", "refresh"])?
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        run(home.path(), &["--offline", "--json", "models", "verify"])?
            .status
            .code(),
        Some(3)
    );

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    let feed = home.path().join("loopback-feed.json");
    let target_url = format!("http://{addr}/v1/models");
    std::fs::write(
        &feed,
        serde_json::to_vec(&serde_json::json!({
            "providers": [{
                "label": "Loopback AI",
                "url": target_url,
                "active": true,
                "models": ["loop-pro"],
                "model_specs": [{
                    "id": "loop-pro",
                    "name": "Loopback Pro",
                    "context_window": 256000,
                    "max_output": 32768,
                    "reasoning": true,
                    "tool_call": true,
                    "cost": { "input": 1.5, "output": 6.0 }
                }]
            }]
        }))?,
    )?;
    let verified = run(
        home.path(),
        &[
            "--json",
            "--targets-json",
            &feed.display().to_string(),
            "--max-ping",
            "5000",
            "models",
            "verify",
            "--allow-local",
            "--allow-insecure-http",
            "--count",
            "2",
            "--reasoning",
        ],
    )?;
    drop(server);
    assert!(
        verified.status.success(),
        "models verify failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let v_json: Value = serde_json::from_slice(&verified.stdout)?;
    assert_eq!(v_json["ok"], true);
    assert_eq!(v_json["scope"], "edge_transport_and_catalog_metadata");
    assert_eq!(v_json["measures_inference"], false);
    assert_eq!(v_json["verified"][0]["provider"], "Loopback AI");
    assert_eq!(v_json["verified"][0]["transport_ok"], true);
    assert_eq!(
        v_json["verified"][0]["verified_models"][0]["id"],
        "loop-pro"
    );
    Ok(())
}

#[test]
fn mcp_stdio_server_enforces_offline_defaults_and_opt_in_probes() -> Result<(), Box<dyn Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::thread;

    let home = tempfile::tempdir()?;
    let cache_dir = home.path().join(".wirepulse");
    std::fs::create_dir_all(&cache_dir)?;
    std::fs::write(
        cache_dir.join("models-cache.json"),
        serde_json::to_vec(&serde_json::json!({
            "anthropic": {
                "models": {
                    "claude-opus-4": {
                        "id": "claude-opus-4",
                        "name": "Claude Opus 4",
                        "release_date": "2026-11-01",
                        "reasoning": true,
                        "tool_call": true,
                        "limit": { "context": 200000, "output": 32000 },
                        "cost": { "input": 15.0, "output": 75.0 }
                    }
                }
            }
        }))?,
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["--offline", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let requests = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"models_list","arguments":{"provider":"anthropic","reasoning":true}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"speed_routes","arguments":{"size_mb":50}}}),
            serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"endpoint_probe","arguments":{"preset":"ai"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"models_refresh","arguments":{"dry_run":true}}}),
            serde_json::json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"speed_stats","arguments":{}}}),
        ];
        for req in requests {
            writeln!(stdin, "{req}")?;
        }
    }
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(output.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "wirepulse");
    assert_eq!(
        lines[2]["result"]["tools"].as_array().map(Vec::len),
        Some(23)
    );
    assert!(
        lines[2]["result"]["tools"]
            .as_array()
            .is_some_and(|tools| tools.iter().any(|t| t["name"] == "sse_probe"))
    );
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(
        lines[3]["result"]["structuredContent"]["models"][0]["id"],
        "claude-opus-4"
    );
    assert_eq!(lines[4]["result"]["isError"], false);
    assert_eq!(lines[5]["result"]["isError"], true);
    assert_eq!(lines[6]["result"]["isError"], false);
    assert_eq!(lines[7]["result"]["isError"], false);
    assert_eq!(lines[7]["result"]["structuredContent"]["analyzed"], 0);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    let mut probe_child = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args([
            "mcp",
            "--allow-probes",
            "--allow-local",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = probe_child.stdin.take() {
        let target = format!("http://{addr}/v1/models");
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "models_verify",
                "arguments": { "targets": [target], "count": 2 }
            }
        });
        writeln!(stdin, "{req}")?;
    }
    let probe_out = probe_child.wait_with_output()?;
    drop(server);
    assert!(probe_out.status.success());
    let reply: Value = serde_json::from_slice(&probe_out.stdout)?;
    assert_eq!(reply["result"]["isError"], false);
    assert_eq!(reply["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        reply["result"]["structuredContent"]["verified"][0]["transport_ok"],
        true
    );
    Ok(())
}

#[test]
fn directional_watch_routes_probe_and_history_stats_contracts() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;

    // 1. Directional dry-run previews and SLA guardrails.
    let down_dry = run(
        home.path(),
        &["run", "--download-only", "--dry-run", "--offline", "--json"],
    )?;
    assert!(down_dry.status.success());
    let down_json: Value = serde_json::from_slice(&down_dry.stdout)?;
    assert_eq!(down_json["direction"], "download");
    assert_eq!(down_json["down_mb"], 25);
    assert_eq!(down_json["up_mb"], 0);
    assert_eq!(down_json["payload_mb"], 25);

    let up_dry = run(
        home.path(),
        &["run", "--upload-only", "--dry-run", "--offline", "--json"],
    )?;
    assert!(up_dry.status.success());
    let up_json: Value = serde_json::from_slice(&up_dry.stdout)?;
    assert_eq!(up_json["direction"], "upload");
    assert_eq!(up_json["down_mb"], 0);
    assert_eq!(up_json["up_mb"], 10);
    assert_eq!(up_json["payload_mb"], 10);

    assert_eq!(
        run(
            home.path(),
            &["run", "--download-only", "--min-up", "10", "--offline"]
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &["run", "--upload-only", "--min-down", "10", "--offline"]
        )?
        .status
        .code(),
        Some(2)
    );

    // 2. Bounded --watch and --iterations preview and guardrails.
    let watch_dry = run(
        home.path(),
        &[
            "run",
            "--watch",
            "30",
            "--iterations",
            "4",
            "--download-only",
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(watch_dry.status.success());
    let watch_json: Value = serde_json::from_slice(&watch_dry.stdout)?;
    assert_eq!(watch_json["watch"]["interval_secs"], 30);
    assert_eq!(watch_json["watch"]["iterations"], 4);
    assert_eq!(watch_json["watch"]["total_down_mb"], 100);
    assert_eq!(watch_json["watch"]["total_up_mb"], 0);
    assert_eq!(watch_json["watch"]["total_payload_mb"], 100);

    assert_eq!(
        run(home.path(), &["run", "--iterations", "5", "--offline"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(home.path(), &["run", "--watch", "30", "--offline"])?
            .status
            .code(),
        Some(3)
    );

    // 3. routes --probe dry-run (all 7 and single --route) and offline refusal.
    let routes_dry = run(
        home.path(),
        &["routes", "--probe", "--dry-run", "--offline", "--json"],
    )?;
    assert!(routes_dry.status.success());
    let routes_json: Value = serde_json::from_slice(&routes_dry.stdout)?;
    assert_eq!(routes_json["dry_run"], true);
    assert_eq!(routes_json["probed"], false);
    assert_eq!(routes_json["route_count"], 7);
    assert_eq!(routes_json["requests_per_route"], 4);
    assert_eq!(routes_json["total_requests"], 28);
    assert_eq!(routes_json["total_payload_bytes"], 24);

    let single_route_dry = run(
        home.path(),
        &[
            "routes",
            "--probe",
            "--route",
            "hil",
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(single_route_dry.status.success());
    let single_json: Value = serde_json::from_slice(&single_route_dry.stdout)?;
    assert_eq!(single_json["route_count"], 1);
    assert_eq!(single_json["total_requests"], 4);
    assert_eq!(single_json["total_payload_bytes"], 4);

    // --man combined with --dry-run --watch or history <N> prune fails with exit 2.
    assert_eq!(
        run(home.path(), &["--man", "--dry-run", "--watch", "30"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "--offline",
                "history",
                "5",
                "prune",
                "--before",
                "2026-01-01"
            ]
        )?
        .status
        .code(),
        Some(2)
    );

    assert_eq!(
        run(home.path(), &["routes", "--probe", "--offline", "--json"])?
            .status
            .code(),
        Some(3)
    );

    // 4. history stats, responsiveness/bufferbloat insights, and privacy redaction.
    assert!(run(home.path(), &["init", "--offline"])?.status.success());
    let db = home.path().join(".wirepulse/history.db");
    let conn = rusqlite::Connection::open(&db)?;
    let loaded_diag = serde_json::json!({
        "download_ms": 1200.0,
        "upload_ms": 1100.0,
        "echo_bytes": 2,
        "retry": false,
        "prior_download_bytes": 0,
        "prior_upload_bytes": 0,
        "loaded": {
            "download_ms": 35.0,
            "upload_ms": 48.0,
            "download_samples": 5,
            "upload_samples": 5
        }
    })
    .to_string();
    let down_only_diag = serde_json::json!({
        "download_ms": 950.0,
        "upload_ms": 0.0,
        "echo_bytes": 0,
        "retry": false,
        "prior_download_bytes": 0,
        "prior_upload_bytes": 0,
        "loaded": null
    })
    .to_string();
    conn.execute(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server,diagnostics) VALUES
         ('2026-12-20 09:00', 22.0, 2.0, 200.0, 40.0, 50, 15, 'hil-speed.hetzner.com / laxspeed.sharktech.net', NULL),
         ('2026-12-21 10:00', 18.0, 1.5, 260.0, 0.0, 25, 0, 'speed.cloudflare.com', ?1),
         ('2026-12-22 11:00', 20.0, 1.0, 320.0, 80.0, 25, 10, 'speed.cloudflare.com', ?2)",
        rusqlite::params![down_only_diag, loaded_diag],
    )?;
    drop(conn);

    // Check latest_insights.responsiveness & Bufferbloat grade in history JSON.
    let hist = run(home.path(), &["--offline", "history", "--json"])?;
    assert!(hist.status.success());
    let hist_json: Value = serde_json::from_slice(&hist.stdout)?;
    assert_eq!(
        hist_json["latest_insights"]["responsiveness"]["bufferbloat_grade"],
        "A"
    );
    assert_eq!(
        hist_json["latest_insights"]["responsiveness"]["rpm_idle"],
        3000
    );
    assert_eq!(
        hist_json["latest_insights"]["responsiveness"]["rpm_working"],
        1250
    );
    // Directional row preserved its diagnostics instead of dropping them.
    assert!(hist_json["runs"][1]["diagnostics"].is_object());
    assert_eq!(hist_json["runs"][1]["diagnostics"]["upload_ms"], 0.0);

    // history stats JSON, CSV, and --privacy.
    let stats = run(home.path(), &["--offline", "history", "stats", "--json"])?;
    assert!(stats.status.success());
    let stats_json: Value = serde_json::from_slice(&stats.stdout)?;
    assert_eq!(stats_json["analyzed_runs"], 3);
    assert_eq!(stats_json["stats"]["ping_ms"]["p50"], 20.0);
    assert_eq!(stats_json["stats"]["download_mbps"]["count"], 3);
    assert_eq!(stats_json["stats"]["upload_mbps"]["count"], 2);
    assert_eq!(
        stats_json["stats"]["by_route"].as_array().map(Vec::len),
        Some(2)
    );
    // Cloudflare per-route upload median ignores the skipped download-only row (80.0, not 40.0).
    let cf_route = stats_json["stats"]["by_route"]
        .as_array()
        .and_then(|arr| arr.iter().find(|r| r["route"] == "cloudflare"))
        .ok_or("missing cloudflare route stats")?;
    assert_eq!(cf_route["median_upload_mbps"], 80.0);

    // history stats --limit bounds analyzed rows.
    let limited_stats = run(
        home.path(),
        &["--offline", "history", "stats", "--limit", "2", "--json"],
    )?;
    assert!(limited_stats.status.success());
    let limited_json: Value = serde_json::from_slice(&limited_stats.stdout)?;
    assert_eq!(limited_json["analyzed_runs"], 2);

    // Operator --privacy is a floor in MCP speed_stats even if caller passes privacy:false.
    let mut priv_mcp = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["--offline", "--privacy", "mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = priv_mcp.stdin.take() {
        use std::io::Write;
        writeln!(
            stdin,
            "{}",
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"speed_stats","arguments":{"privacy":false}}})
        )?;
    }
    let priv_mcp_out = priv_mcp.wait_with_output()?;
    assert!(priv_mcp_out.status.success());
    let mcp_reply: Value = serde_json::from_slice(&priv_mcp_out.stdout)?;
    assert_eq!(mcp_reply["result"]["isError"], false);
    assert_eq!(
        mcp_reply["result"]["structuredContent"]["privacy_mode"],
        true
    );
    assert_eq!(
        mcp_reply["result"]["structuredContent"]["stats"]["by_route"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    let priv_stats = run(
        home.path(),
        &["--offline", "--privacy", "history", "stats", "--json"],
    )?;
    assert!(priv_stats.status.success());
    let priv_json: Value = serde_json::from_slice(&priv_stats.stdout)?;
    assert_eq!(
        priv_json["stats"]["by_route"].as_array().map(Vec::len),
        Some(0)
    );

    let csv_stats = run(home.path(), &["--offline", "history", "stats", "--csv"])?;
    assert!(csv_stats.status.success());
    let csv_text = String::from_utf8(csv_stats.stdout)?;
    assert!(csv_text.starts_with("metric,count,min,p50,p95,max,mean,stddev\n"));
    assert!(csv_text.contains("download_mbps,3,"));
    Ok(())
}

#[test]
fn multi_stream_trace_prometheus_sse_and_peer_cli_guardrails() -> Result<(), Box<dyn Error>> {
    let home = tempfile::tempdir()?;
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let trace_out = home.path().join("trace.json");

    // 1. --streams dry-run preserves total payload budget and validates 1..=8.
    let streams_dry = run(
        home.path(),
        &[
            "run",
            "--streams",
            "4",
            "--traceparent",
            tp,
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(streams_dry.status.success());
    let streams_json: Value = serde_json::from_slice(&streams_dry.stdout)?;
    assert_eq!(streams_json["streams"], 4);
    assert_eq!(streams_json["down_mb"], 25);
    assert_eq!(streams_json["up_mb"], 10);
    assert_eq!(streams_json["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");

    assert_eq!(
        run(home.path(), &["run", "--streams", "9", "--offline"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(home.path(), &["run", "--streams", "0", "--offline"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &["run", "--traceparent", "bad-header", "--offline"]
        )?
        .status
        .code(),
        Some(2)
    );

    // 2. --peer conflicts with --route and --fallback, rejects subpath, and enforces SSRF/HTTP gates.
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--peer",
                "http://127.0.0.1:9000",
                "--route",
                "hil",
                "--allow-local",
                "--allow-insecure-http",
                "--dry-run",
                "--offline"
            ]
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--peer",
                "http://127.0.0.1:9000",
                "--fallback",
                "--allow-local",
                "--allow-insecure-http",
                "--dry-run",
                "--offline"
            ]
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--peer",
                "http://127.0.0.1:9000/extra",
                "--allow-local",
                "--allow-insecure-http",
                "--dry-run",
                "--offline"
            ]
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--peer",
                "http://127.0.0.1:9000",
                "--dry-run",
                "--offline"
            ]
        )?
        .status
        .code(),
        Some(2)
    );
    let peer_dry = run(
        home.path(),
        &[
            "run",
            "--peer",
            "http://127.0.0.1:9000",
            "--allow-local",
            "--allow-insecure-http",
            "--streams",
            "2",
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(peer_dry.status.success());
    let peer_dry_json: Value = serde_json::from_slice(&peer_dry.stdout)?;
    assert_eq!(peer_dry_json["route"], "peer");
    assert_eq!(peer_dry_json["streams"], 2);
    assert_eq!(peer_dry_json["peer"], "http://127.0.0.1:9000/");

    // 3. --no-save refuses --trace-file (exit 3) without running network I/O.
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--no-save",
                "--trace-file",
                &trace_out.display().to_string(),
                "--peer",
                "http://127.0.0.1:9",
                "--allow-local",
                "--allow-insecure-http"
            ]
        )?
        .status
        .code(),
        Some(3)
    );
    assert!(!trace_out.exists());

    // 4. peer serve dry-run, LAN guard, and offline exit 3.
    assert_eq!(
        run(
            home.path(),
            &["peer", "serve", "--bind", "0.0.0.0:0", "--dry-run"]
        )?
        .status
        .code(),
        Some(2)
    );
    let peer_srv_dry = run(
        home.path(),
        &[
            "peer",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--ttl-secs",
            "60",
            "--max-requests",
            "20",
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(peer_srv_dry.status.success());
    let peer_srv_json: Value = serde_json::from_slice(&peer_srv_dry.stdout)?;
    assert_eq!(peer_srv_json["ttl_secs"], 60);
    assert_eq!(peer_srv_json["max_requests"], 20);
    assert_eq!(
        run(home.path(), &["peer", "serve", "--offline", "--json"])?
            .status
            .code(),
        Some(3)
    );

    // 5. sse dry-run and offline exit 3.
    let sse_dry = run(
        home.path(),
        &[
            "sse",
            "http://127.0.0.1:9000/__sse",
            "--allow-local",
            "--allow-insecure-http",
            "--max-events",
            "5",
            "--traceparent",
            tp,
            "--dry-run",
            "--offline",
            "--json",
        ],
    )?;
    assert!(sse_dry.status.success());
    let sse_dry_json: Value = serde_json::from_slice(&sse_dry.stdout)?;
    assert_eq!(sse_dry_json["scope"], "sse_transport_cadence_only");
    assert_eq!(sse_dry_json["measures_inference"], false);
    assert_eq!(sse_dry_json["max_events"], 5);
    assert_eq!(sse_dry_json["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(
        run(
            home.path(),
            &[
                "sse",
                "http://127.0.0.1:9000/__sse",
                "--allow-local",
                "--allow-insecure-http",
                "--offline",
                "--json"
            ]
        )?
        .status
        .code(),
        Some(3)
    );

    // 6. --prometheus works offline on history stats (with privacy redaction) and fails on incompatible commands.
    assert!(run(home.path(), &["init", "--offline"])?.status.success());
    let db = home.path().join(".wirepulse/history.db");
    let conn = rusqlite::Connection::open(&db)?;
    conn.execute(
        "INSERT INTO results(tested_at,ping_ms,jitter_ms,download_mbps,upload_mbps,down_mb,up_mb,server) VALUES
         ('2026-12-26 12:00', 14.0, 1.1, 240.0, 65.0, 25, 10, 'speed.cloudflare.com')",
        [],
    )?;
    drop(conn);

    let prom_stats = run(
        home.path(),
        &["--offline", "history", "stats", "--prometheus"],
    )?;
    assert!(prom_stats.status.success());
    let prom_text = String::from_utf8(prom_stats.stdout)?;
    assert!(prom_text.contains("# HELP wirepulse_history_runs_analyzed"));
    assert!(prom_text.contains("wirepulse_history_runs_analyzed 1"));
    assert!(prom_text.contains("route=\"cloudflare\""));

    let prom_priv = run(
        home.path(),
        &["--offline", "--privacy", "history", "stats", "--prometheus"],
    )?;
    assert!(prom_priv.status.success());
    let prom_priv_text = String::from_utf8(prom_priv.stdout)?;
    assert!(!prom_priv_text.contains("cloudflare"));

    assert_eq!(
        run(home.path(), &["--man", "--prometheus"])?.status.code(),
        Some(2)
    );
    assert_eq!(
        run(
            home.path(),
            &[
                "run",
                "--watch",
                "30",
                "--prometheus",
                "--dry-run",
                "--offline"
            ]
        )?
        .status
        .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn loopback_peer_serve_multi_stream_trace_prometheus_and_sse_end_to_end()
-> Result<(), Box<dyn Error>> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let home = tempfile::tempdir()?;
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let trace_path = home.path().join("trace-trace.json");

    // 7 (run 1) + 7 (run 2) + 1 (sse json) + 1 (sse prom) = 16 requests.
    let mut server_guard = ChildGuard(Some(
        Command::new(env!("CARGO_BIN_EXE_wirepulse"))
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .args([
                "peer",
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--ttl-secs",
                "30",
                "--max-requests",
                "16",
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    ));
    let stdout = server_guard
        .0
        .as_mut()
        .and_then(|c| c.stdout.take())
        .ok_or("missing peer stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line)?;
    let ready: Value = serde_json::from_str(&ready_line)?;
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["event"], "listening");
    let peer_url = ready["url"].as_str().ok_or("missing peer url")?.to_owned();

    // 1. Multi-stream download-only peer run with --traceparent, --trace-file, --save, and --json.
    let run1 = run(
        home.path(),
        &[
            "run",
            "--peer",
            &peer_url,
            "--allow-local",
            "--allow-insecure-http",
            "--streams",
            "2",
            "--download-only",
            "--traceparent",
            tp,
            "--trace-file",
            &trace_path.display().to_string(),
            "--save",
            "--json",
        ],
    )?;
    assert!(
        run1.status.success(),
        "peer run1 stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let run1_json: Value = serde_json::from_slice(&run1.stdout)?;
    assert_eq!(run1_json["ok"], true);
    assert_eq!(run1_json["down_mb"], 25.0);
    assert_eq!(run1_json["up_mb"], 0.0);
    assert_eq!(run1_json["profile"]["server"], "peer");
    assert_eq!(run1_json["diagnostics"]["streams"], 2);
    assert_eq!(
        run1_json["diagnostics"]["trace_id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(run1_json["saved"], true);

    // Verify 0600 trace-file contents and saved history read-back.
    let tf_json: Value = serde_json::from_str(&std::fs::read_to_string(&trace_path)?)?;
    assert_eq!(tf_json["traceparent"], tp);
    assert_eq!(tf_json["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(tf_json["command"], "run");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&trace_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let hist = run(home.path(), &["--offline", "history", "--json"])?;
    assert!(hist.status.success());
    let hist_json: Value = serde_json::from_slice(&hist.stdout)?;
    assert_eq!(hist_json["runs"][0]["profile"]["server"], "peer");
    assert_eq!(hist_json["runs"][0]["diagnostics"]["streams"], 2);
    assert_eq!(
        hist_json["runs"][0]["diagnostics"]["trace_id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );

    // 2. Peer run with --prometheus output.
    let run2 = run(
        home.path(),
        &[
            "run",
            "--peer",
            &peer_url,
            "--allow-local",
            "--allow-insecure-http",
            "--streams",
            "2",
            "--download-only",
            "--prometheus",
        ],
    )?;
    assert!(
        run2.status.success(),
        "peer run2 stderr: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let prom_run = String::from_utf8(run2.stdout)?;
    assert!(prom_run.contains("wirepulse_ping_ms{route=\"peer\"}"));
    assert!(prom_run.contains("wirepulse_download_mbps{route=\"peer\"}"));
    assert!(prom_run.contains("wirepulse_streams{route=\"peer\"} 2"));
    assert!(!prom_run.contains("_upload_mbps{"));

    // 3. SSE cadence probe against peer /__sse in JSON and Prometheus modes.
    let sse_url = format!("{peer_url}/__sse");
    let sse1 = run(
        home.path(),
        &[
            "sse",
            &sse_url,
            "--allow-local",
            "--allow-insecure-http",
            "--max-events",
            "4",
            "--traceparent",
            tp,
            "--json",
        ],
    )?;
    assert!(
        sse1.status.success(),
        "sse json stderr: {}",
        String::from_utf8_lossy(&sse1.stderr)
    );
    let sse1_json: Value = serde_json::from_slice(&sse1.stdout)?;
    assert_eq!(sse1_json["ok"], true);
    assert_eq!(sse1_json["events_received"], 4);
    assert_eq!(sse1_json["is_event_stream"], true);
    assert_eq!(sse1_json["unexpected_compression"], false);
    assert_eq!(sse1_json["buffering_suspected"], false);
    assert_eq!(sse1_json["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");

    let sse2 = run(
        home.path(),
        &[
            "sse",
            &sse_url,
            "--allow-local",
            "--allow-insecure-http",
            "--max-events",
            "4",
            "--prometheus",
        ],
    )?;
    assert!(sse2.status.success());
    let sse2_prom = String::from_utf8(sse2.stdout)?;
    assert!(sse2_prom.contains("wirepulse_sse_up{host=\"127.0.0.1\"} 1"));
    assert!(sse2_prom.contains("wirepulse_sse_events_received{host=\"127.0.0.1\"} 4"));
    assert!(sse2_prom.contains("wirepulse_sse_buffering_suspected{host=\"127.0.0.1\"} 0"));

    // 4. Peer server exits cleanly on max_requests == 16 with summary JSON line.
    let mut stop_line = String::new();
    reader.read_line(&mut stop_line)?;
    let stopped: Value = serde_json::from_str(&stop_line)?;
    assert_eq!(stopped["ok"], true);
    assert_eq!(stopped["event"], "stopped");
    assert_eq!(stopped["summary"]["requests_handled"], 16);
    assert_eq!(stopped["summary"]["stop_reason"], "max_requests");
    assert!(stopped["summary"]["bytes_sent"].as_u64().unwrap_or(0) >= 50_000_000);

    if let Some(mut child) = server_guard.0.take() {
        let status = child.wait()?;
        assert!(status.success());
    }
    Ok(())
}

#[test]
fn accounts_quota_routing_cli_prometheus_and_mcp_contracts() -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    use std::process::Stdio;
    let home = tempfile::tempdir()?;
    let gemini_dir = home.path().join(".gemini");
    std::fs::create_dir_all(&gemini_dir)?;
    let dom = "example.invalid";
    std::fs::write(
        gemini_dir.join("google_accounts.json"),
        serde_json::json!({
            "active": format!("ultra-a@{dom}"),
            "old": [format!("ultra-b@{dom}"), format!("ultra-c@{dom}")]
        })
        .to_string(),
    )?;

    // --no-save blocks adding an account to the 0600 registry (exit 3).
    let denied = run(
        home.path(),
        &[
            "--offline",
            "--no-save",
            "--json",
            "accounts",
            "add",
            "--provider",
            "anthropic",
            "--account",
            "claude-200x",
            "--tier",
            "200x",
        ],
    )?;
    assert_eq!(denied.status.code(), Some(3));

    // Register Anthropic 200x (active, 80% remaining) and OpenAI 500x (10% remaining).
    let add_a = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "accounts",
            "add",
            "--provider",
            "anthropic",
            "--account",
            "claude-200x",
            "--tier",
            "200x",
            "--active",
            "--remaining-pct",
            "80",
        ],
    )?;
    assert!(add_a.status.success());
    let add_o = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "accounts",
            "add",
            "--provider",
            "openai",
            "--account",
            "openai-500x",
            "--tier",
            "500x",
            "--active",
            "--remaining-pct",
            "10",
        ],
    )?;
    assert!(add_o.status.success());

    // Offline accounts list merges 3 Google Ultra slots + 2 registered slots = 5.
    let list_out = run(home.path(), &["--offline", "--json", "accounts", "list"])?;
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_json["count"], 5);

    // Privacy redacts account identifiers in Prometheus quota output.
    let prom_out = run(
        home.path(),
        &["--offline", "--privacy", "--prometheus", "quota", "status"],
    )?;
    assert!(prom_out.status.success());
    let prom_txt = String::from_utf8(prom_out.stdout)?;
    assert!(prom_txt.contains("wirepulse_provider_account_active"));
    assert!(prom_txt.contains("wirepulse_provider_quota_remaining_pct"));
    assert!(!prom_txt.contains("ultra-a"));
    assert!(!prom_txt.contains("claude-200x"));

    // route recommend excludes OpenAI 500x when --min-quota-pct 20 and ranks Anthropic 200x eligible.
    let rec_out = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "route",
            "recommend",
            "--min-quota-pct",
            "20",
        ],
    )?;
    assert!(rec_out.status.success());
    let rec_json: Value = serde_json::from_slice(&rec_out.stdout)?;
    let recs = rec_json["recommendations"]
        .as_array()
        .ok_or("missing recommendations array")?;
    assert_eq!(recs.len(), 5);
    assert_eq!(recs[0]["provider_id"], "anthropic");
    assert_eq!(recs[0]["eligible"], true);
    let openai_rec = recs
        .iter()
        .find(|r| r["provider_id"] == "openai")
        .ok_or("missing openai recommendation")?;
    assert_eq!(openai_rec["eligible"], false);

    // Remove registered account cleanly.
    let rm_out = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "accounts",
            "remove",
            "--provider",
            "openai",
            "--account",
            "openai-500x",
        ],
    )?;
    assert!(rm_out.status.success());
    let rm_json: Value = serde_json::from_slice(&rm_out.stdout)?;
    assert_eq!(rm_json["removed"], true);

    // MCP accounts_list / quota_status / routing_recommend honor operator --privacy floor.
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["--offline", "--privacy", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = mcp_child.stdin.take() {
        for req in [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"accounts_list","arguments":{"privacy":false}}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"quota_status","arguments":{"provider":"anthropic","privacy":false}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"routing_recommend","arguments":{"min_quota_pct":20,"privacy":false}}}),
        ] {
            writeln!(stdin, "{req}")?;
        }
    }
    let mcp_out = mcp_child.wait_with_output()?;
    assert!(mcp_out.status.success());
    let mcp_text = String::from_utf8(mcp_out.stdout)?;
    assert!(!mcp_text.contains("ultra-a"));
    assert!(!mcp_text.contains("claude-200x"));
    let mcp_lines: Vec<Value> = mcp_text
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(mcp_lines.len(), 3);
    assert_eq!(mcp_lines[0]["result"]["isError"], false);
    assert_eq!(mcp_lines[0]["result"]["structuredContent"]["count"], 4);
    assert_eq!(mcp_lines[1]["result"]["isError"], false);
    assert_eq!(mcp_lines[1]["result"]["structuredContent"]["count"], 1);
    assert_eq!(mcp_lines[2]["result"]["isError"], false);
    Ok(())
}

#[test]
fn diagnostics_statusline_card_diff_tls_proto_local_probe_and_mcp()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Stdio;

    let home = tempfile::tempdir()?;
    let db = home.path().join(".wirepulse").join("history.db");

    // 1. Offline statusline on empty DB emits compact idle pill.
    let sl_empty = run(home.path(), &["--offline", "--privacy", "statusline"])?;
    assert!(sl_empty.status.success());
    let sl_text = String::from_utf8(sl_empty.stdout)?;
    assert!(sl_text.trim().starts_with("WP idle"));

    // Seed two saved runs into SQLite directly (oldest baseline -> newer regression).
    let init = run(home.path(), &["--offline", "init"])?;
    assert!(init.status.success());
    let conn = rusqlite::Connection::open(&db)?;
    conn.execute(
        "INSERT INTO results (tested_at, ping_ms, download_mbps, upload_mbps, isp, location, ip, down_mb, up_mb, jitter_ms, server)
         VALUES ('2026-12-28 10:00', 12.0, 420.0, 180.0, 'SecretISP', 'SecretCity', '198.51.100.10', 25.0, 10.0, 1.2, 'speed.cloudflare.com')",
        [],
    )?;
    conn.execute(
        "INSERT INTO results (tested_at, ping_ms, download_mbps, upload_mbps, isp, location, ip, down_mb, up_mb, jitter_ms, server)
         VALUES ('2026-12-28 11:00', 54.0, 390.0, 175.0, 'SecretISP', 'SecretCity', '198.51.100.10', 25.0, 10.0, 2.4, 'speed.cloudflare.com')",
        [],
    )?;
    drop(conn);

    // 2. Populated statusline --json has zero PII.
    let sl_json_out = run(
        home.path(),
        &["--offline", "--privacy", "--json", "statusline"],
    )?;
    assert!(sl_json_out.status.success());
    let sl_raw = String::from_utf8(sl_json_out.stdout)?;
    assert!(!sl_raw.contains("SecretISP") && !sl_raw.contains("198.51.100.10"));
    let sl_doc: Value = serde_json::from_str(&sl_raw)?;
    assert_eq!(sl_doc["has_run"], true);

    // 3. Offline Pulse Card (Markdown + SVG + --no-save output refusal exit 3).
    let card_svg_path = home.path().join("proof-card.svg");
    let card_denied = run(
        home.path(),
        &[
            "--offline",
            "--privacy",
            "--no-save",
            "card",
            "--card-format",
            "svg",
            "--output",
            &card_svg_path.display().to_string(),
        ],
    )?;
    assert_eq!(card_denied.status.code(), Some(3));
    assert!(!card_svg_path.exists());

    // --dry-run card --output must never create a file on disk.
    let card_dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "card",
            "--card-format",
            "svg",
            "--output",
            &card_svg_path.display().to_string(),
        ],
    )?;
    assert!(card_dry.status.success());
    assert!(!card_svg_path.exists());

    let card_ok = run(
        home.path(),
        &[
            "--offline",
            "--privacy",
            "card",
            "--card-format",
            "svg",
            "--output",
            &card_svg_path.display().to_string(),
        ],
    )?;
    assert!(card_ok.status.success());
    let svg = std::fs::read_to_string(&card_svg_path)?;
    assert!(svg.starts_with("<svg ") && svg.contains("390.0 Mbps"));
    assert!(!svg.contains("SecretISP") && !svg.contains("198.51.100.10"));

    // 4. Offline A/B diff detects local_path_fault (+42ms ping jump).
    let diff_out = run(home.path(), &["--offline", "--privacy", "--json", "diff"])?;
    assert!(diff_out.status.success());
    let diff_doc: Value = serde_json::from_slice(&diff_out.stdout)?;
    assert_eq!(diff_doc["verdict"], "local_path_fault");
    assert_eq!(diff_doc["ping_delta_ms"], 42.0);

    // 5. `tls`, `proto`, and `local-probe` fail closed under --offline (exit 3) and preview with --dry-run.
    for cmd_args in [
        vec!["--offline", "tls", "https://api.openai.com"],
        vec!["--offline", "proto", "https://api.openai.com", "--quic-udp"],
        vec!["--offline", "local-probe"],
    ] {
        let out = run(home.path(), &cmd_args)?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for {cmd_args:?}"
        );
    }

    let tls_dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "tls",
            "https://api.openai.com",
            "--resumption",
        ],
    )?;
    assert!(tls_dry.status.success());
    let tls_doc: Value = serde_json::from_slice(&tls_dry.stdout)?;
    assert_eq!(tls_doc["dry_run"], true);
    assert_eq!(tls_doc["resumption"], true);

    let proto_dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "proto",
            "https://api.openai.com",
            "--quic-udp",
        ],
    )?;
    assert!(proto_dry.status.success());
    let proto_doc: Value = serde_json::from_slice(&proto_dry.stdout)?;
    assert_eq!(proto_doc["dry_run"], true);
    assert_eq!(proto_doc["quic_udp"], true);

    // 6. Live loopback mock Ollama server verifies local-probe JSON + Prometheus output.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let mock = std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/api/ps") {
                    r#"{"models":[{"name":"qwen3:32b","size":19000000000,"size_vram":18000000000,"details":{"family":"qwen3","quantization_level":"Q4_K_M"}}]}"#
                } else {
                    r#"{"models":[{"name":"qwen3:32b","size":19000000000}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        }
    });
    let host_url = format!("http://{addr}");
    let lp_json = run(home.path(), &["--json", "local-probe", "--host", &host_url])?;
    assert!(lp_json.status.success());
    let lp_doc: Value = serde_json::from_slice(&lp_json.stdout)?;
    assert_eq!(lp_doc["endpoints_reachable"], 1);
    assert_eq!(lp_doc["total_loaded_models"], 1);

    let lp_prom = run(
        home.path(),
        &["--prometheus", "local-probe", "--host", &host_url],
    )?;
    assert!(lp_prom.status.success());
    let prom_txt = String::from_utf8(lp_prom.stdout)?;
    assert!(prom_txt.contains("_local_inference_reachable"));
    assert!(prom_txt.contains("_local_inference_vram_bytes"));
    let _ = mock.join();

    // 7. MCP offline server serves speed_statusline, speed_card, speed_diff and denies tls_audit/proto_probe/local_probe.
    let mcp_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"speed_statusline\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"speed_card\",\"arguments\":{\"privacy\":true}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"speed_diff\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"tls_audit\",\"arguments\":{\"target\":\"https://api.openai.com\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"proto_probe\",\"arguments\":{\"target\":\"https://api.openai.com\",\"dry_run\":true}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"local_probe\",\"arguments\":{\"dry_run\":true}}}\n"
    );
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["--offline", "--privacy", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = mcp.stdin.take() {
        stdin.write_all(mcp_input.as_bytes())?;
    }
    let mcp_out = mcp.wait_with_output()?;
    assert!(mcp_out.status.success());
    let replies: Vec<Value> = String::from_utf8(mcp_out.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(replies.len(), 6);
    assert_eq!(replies[0]["result"]["isError"], false);
    assert_eq!(replies[0]["result"]["structuredContent"]["has_run"], true);
    assert_eq!(replies[1]["result"]["isError"], false);
    assert_eq!(replies[2]["result"]["isError"], false);
    assert_eq!(
        replies[2]["result"]["structuredContent"]["verdict"],
        "local_path_fault"
    );
    assert_eq!(replies[3]["result"]["isError"], true);
    assert_eq!(replies[4]["result"]["isError"], false);
    assert_eq!(replies[4]["result"]["structuredContent"]["dry_run"], true);
    assert_eq!(replies[5]["result"]["isError"], false);
    assert_eq!(replies[5]["result"]["structuredContent"]["dry_run"], true);
    Ok(())
}

#[test]
fn ws_and_path_loopback_probes() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::Stdio;

    let home = tempfile::tempdir()?;

    for cmd_args in [
        vec!["--offline", "ws", "wss://api.openai.com/v1/realtime"],
        vec!["--offline", "path", "https://api.openai.com"],
        vec![
            "--offline",
            "mcp-probe",
            "--url",
            "https://api.openai.com/mcp",
        ],
        vec![
            "--offline",
            "mcp-probe",
            "--stdio",
            env!("CARGO_BIN_EXE_wirepulse"),
        ],
    ] {
        let out = run(home.path(), &cmd_args)?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for {cmd_args:?}"
        );
    }

    let ws_dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "ws",
            "wss://api.openai.com/v1/realtime",
            "--pings",
            "4",
            "--payload-bytes",
            "64",
        ],
    )?;
    assert!(ws_dry.status.success());
    let ws_dry_doc: Value = serde_json::from_slice(&ws_dry.stdout)?;
    assert_eq!(ws_dry_doc["dry_run"], true);
    assert_eq!(ws_dry_doc["pings"], 4);

    let path_dry = run(
        home.path(),
        &[
            "--offline",
            "--dry-run",
            "--json",
            "path",
            "https://api.openai.com",
            "--doh",
        ],
    )?;
    assert!(path_dry.status.success());
    let path_dry_doc: Value = serde_json::from_slice(&path_dry.stdout)?;
    assert_eq!(path_dry_doc["doh_enabled"], true);

    let mut peer_child = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args([
            "peer",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--ttl-secs",
            "15",
            "--max-requests",
            "5",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let peer_stdout = peer_child.stdout.take().ok_or("missing peer stdout")?;
    let mut peer_reader = BufReader::new(peer_stdout);
    let mut banner_line = String::new();
    peer_reader.read_line(&mut banner_line)?;
    let banner: Value = serde_json::from_str(banner_line.trim())?;
    let peer_url = banner["url"].as_str().ok_or("missing peer url")?;
    let ws_url = format!("{}/__ws", peer_url.replacen("http://", "ws://", 1));

    let ws_live = run(
        home.path(),
        &[
            "--allow-local",
            "--allow-insecure-http",
            "--json",
            "ws",
            &ws_url,
            "--pings",
            "3",
            "--payload-bytes",
            "64",
        ],
    )?;
    let _ = peer_child.kill();
    let _ = peer_child.wait();
    assert!(
        ws_live.status.success(),
        "ws live failed: {}",
        String::from_utf8_lossy(&ws_live.stderr)
    );
    let ws_doc: Value = serde_json::from_slice(&ws_live.stdout)?;
    assert_eq!(ws_doc["ok"], true);
    assert_eq!(ws_doc["upgrade_status"], 101);
    assert_eq!(ws_doc["pongs_received"], 3);
    assert_eq!(ws_doc["loss_pct"], 0.0);

    let path_listener = TcpListener::bind("127.0.0.1:0")?;
    let path_addr = path_listener.local_addr()?;
    let path_srv = std::thread::spawn(move || {
        let _ = path_listener.accept();
    });
    let path_live = run(
        home.path(),
        &[
            "--allow-local",
            "--allow-insecure-http",
            "--json",
            "path",
            &format!("http://{path_addr}"),
        ],
    )?;
    let _ = path_srv.join();
    assert!(path_live.status.success());
    let path_doc: Value = serde_json::from_slice(&path_live.stdout)?;
    assert_eq!(path_doc["ok"], true);
    assert_eq!(path_doc["winner_family"], "ipv4");
    Ok(())
}

#[test]
fn mcp_probe_stdio_and_http_contracts() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let home = tempfile::tempdir()?;
    let mcp_self = run(
        home.path(),
        &[
            "--json",
            "mcp-probe",
            "--stdio",
            env!("CARGO_BIN_EXE_wirepulse"),
            "--arg",
            "--offline",
            "--arg",
            "mcp",
            "--allow-exec",
        ],
    )?;
    assert!(
        mcp_self.status.success(),
        "mcp-probe --stdio failed: {}",
        String::from_utf8_lossy(&mcp_self.stderr)
    );
    let mcp_self_doc: Value = serde_json::from_slice(&mcp_self.stdout)?;
    assert_eq!(mcp_self_doc["ok"], true);
    assert_eq!(mcp_self_doc["tool_count"], 23);
    assert_eq!(mcp_self_doc["dirty_stdout_bytes"], 0);
    assert!(mcp_self_doc["estimated_token_tax"].as_u64().unwrap_or(0) > 100);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let srv = std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("\"initialize\"") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"loopback-mcp"}}}"#
                } else if req.contains("notifications/initialized") {
                    ""
                } else if req.contains("\"ping\"") {
                    r#"{"jsonrpc":"2.0","id":2,"result":{}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"demo_tool","inputSchema":{"type":"object"}}]}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-loopback\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        }
    });
    let mcp_http_out = run(
        home.path(),
        &[
            "--allow-local",
            "--allow-insecure-http",
            "--json",
            "mcp-probe",
            "--url",
            &format!("http://{addr}/mcp"),
        ],
    )?;
    let _ = srv.join();
    assert!(mcp_http_out.status.success());
    let mcp_http_doc: Value = serde_json::from_slice(&mcp_http_out.stdout)?;
    assert_eq!(mcp_http_doc["ok"], true);
    assert_eq!(mcp_http_doc["session_id_present"], true);
    assert_eq!(mcp_http_doc["tool_count"], 1);
    Ok(())
}

#[test]
fn models_estimate_playbook_and_mcp_tools() -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::process::Stdio;

    let home = tempfile::tempdir()?;
    let cache_dir = home.path().join(".wirepulse");
    std::fs::create_dir_all(&cache_dir)?;
    let seeded_catalog = serde_json::json!({
        "anthropic": {
            "id": "anthropic",
            "models": {
                "claude-sonnet-4": {
                    "id": "claude-sonnet-4",
                    "name": "Claude Sonnet 4",
                    "tool_call": true,
                    "limit": { "context": 1_000_000, "output": 64_000 },
                    "cost": {
                        "input": 3.0,
                        "output": 15.0,
                        "cache_read": 0.3,
                        "tiers": [{ "inputTokensAbove": 200_000, "input": 6.0, "output": 22.5 }]
                    }
                }
            }
        },
        "openai": {
            "id": "openai",
            "models": {
                "gpt-4.1-mini": {
                    "id": "gpt-4.1-mini",
                    "name": "GPT-4.1 mini",
                    "tool_call": true,
                    "limit": { "context": 1_000_000, "output": 32_768 },
                    "cost": { "input": 0.4, "output": 1.6, "cache_read": 0.1 }
                }
            }
        }
    });
    std::fs::write(
        cache_dir.join("models-cache.json"),
        serde_json::to_vec(&seeded_catalog)?,
    )?;

    let est_out = run(
        home.path(),
        &[
            "--offline",
            "--json",
            "models",
            "estimate",
            "--model",
            "claude-sonnet-4",
            "--input-tokens",
            "250000",
            "--output-tokens",
            "10000",
            "--agents",
            "2",
            "--turns",
            "5",
        ],
    )?;
    assert!(est_out.status.success());
    let est_doc: Value = serde_json::from_slice(&est_out.stdout)?;
    assert_eq!(est_doc["network_requests"], 0);
    assert_eq!(est_doc["estimate"]["tiered_pricing_applied"], true);
    assert_eq!(
        est_doc["cheaper_alternatives"][0]["model_id"],
        "gpt-4.1-mini"
    );

    let pb_path = home.path().join(".wirepulse.toml");
    std::fs::write(
        &pb_path,
        "[playbook]\nname = \"offline-gate\"\n\n[[checks]]\nid = \"pill\"\nkind = \"statusline\"\n",
    )?;
    let junit_path = home.path().join("results.xml");
    let pb_denied = run(
        home.path(),
        &[
            "--offline",
            "--no-save",
            "playbook",
            "--file",
            &pb_path.display().to_string(),
            "--playbook-format",
            "junit",
            "--output",
            &junit_path.display().to_string(),
        ],
    )?;
    assert_eq!(pb_denied.status.code(), Some(3));
    assert!(!junit_path.exists());

    let pb_junit = run(
        home.path(),
        &[
            "--offline",
            "playbook",
            "--file",
            &pb_path.display().to_string(),
            "--playbook-format",
            "junit",
            "--output",
            &junit_path.display().to_string(),
        ],
    )?;
    assert!(pb_junit.status.success());
    assert!(
        std::fs::read_to_string(&junit_path)?
            .contains("<testsuites name=\"offline-gate\" tests=\"1\" failures=\"0\"")
    );

    let pb_sarif = run(
        home.path(),
        &[
            "--offline",
            "playbook",
            "--file",
            &pb_path.display().to_string(),
            "--playbook-format",
            "sarif",
        ],
    )?;
    assert!(pb_sarif.status.success());
    let sarif_doc: Value = serde_json::from_slice(&pb_sarif.stdout)?;
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert_eq!(
        sarif_doc["runs"][0]["results"][0]["ruleId"],
        "wirepulse/statusline"
    );

    let mcp_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"models_estimate\",\"arguments\":{\"model\":\"claude-sonnet-4\",\"input_tokens\":100000,\"output_tokens\":2000}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"playbook_validate\",\"arguments\":{\"content\":\"[playbook]\\nname = \\\"mcp-check\\\"\\n[[checks]]\\nid = \\\"c1\\\"\\nkind = \\\"statusline\\\"\\n\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"ws_probe\",\"arguments\":{\"target\":\"wss://api.openai.com/v1/realtime\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"path_probe\",\"arguments\":{\"target\":\"https://api.openai.com\",\"dry_run\":true}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"mcp_probe\",\"arguments\":{\"url\":\"https://api.openai.com/mcp\",\"dry_run\":true}}}\n"
    );
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_wirepulse"))
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("PATH", "/usr/bin:/bin")
        .args(["--offline", "--privacy", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = mcp.stdin.take() {
        stdin.write_all(mcp_input.as_bytes())?;
    }
    let mcp_out = mcp.wait_with_output()?;
    assert!(mcp_out.status.success());
    let replies: Vec<Value> = String::from_utf8(mcp_out.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[0]["result"]["isError"], false);
    assert_eq!(replies[1]["result"]["isError"], false);
    assert_eq!(replies[2]["result"]["isError"], true);
    assert_eq!(replies[3]["result"]["isError"], false);
    assert_eq!(replies[4]["result"]["isError"], false);
    Ok(())
}
