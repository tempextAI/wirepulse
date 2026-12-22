use serde_json::Value;
use std::error::Error;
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
