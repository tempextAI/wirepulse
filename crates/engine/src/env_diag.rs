//! Local agent-environment and dual-stack diagnostics for `doctor`.
//!
//! All default checks are strictly local (environment variables, PEM CA file
//! parsing, and OS interface enumeration) and emit zero outbound network traffic.
//! Optional loopback port parity probes connect only to `127.0.0.1` and `::1`.

use crate::profile::is_vpn_interface;
use crate::transport::{MAX_CA_CERT_BYTES, parse_pem_certificates};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;

pub const MAX_LOOPBACK_PORTS: usize = 8;
const LOOPBACK_PROBE_TIMEOUT: Duration = crate::time_limit(Duration::from_millis(250));

const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

const PROXY_CASE_PAIRS: [(&str, &str); 4] = [
    ("HTTP_PROXY", "http_proxy"),
    ("HTTPS_PROXY", "https_proxy"),
    ("ALL_PROXY", "all_proxy"),
    ("NO_PROXY", "no_proxy"),
];

const CA_ENV_VARS: [&str; 4] = [
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
];

/// Returns true when any standard ambient HTTP/HTTPS/ALL proxy variable is non-empty.
pub fn proxy_env_present() -> bool {
    PROXY_ENV_VARS
        .iter()
        .any(|name| env::var(name).is_ok_and(|v| !v.trim().is_empty()))
}

/// Pure helper checking an injected environment map for ambient proxy variables.
pub fn proxy_env_present_in(env_vars: &[(String, String)]) -> bool {
    env_vars
        .iter()
        .any(|(k, v)| PROXY_ENV_VARS.contains(&k.as_str()) && !v.trim().is_empty())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Warning,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnvIssue {
    pub severity: IssueSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyCaseConflict {
    pub upper_var: String,
    pub lower_var: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaBundleStatus {
    Ok,
    Missing,
    Unreadable,
    Oversized,
    EmptyOrInvalidPem,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaBundleCheck {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub status: CaBundleStatus,
    pub cert_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AgentEnvReport {
    pub proxy_env_present: bool,
    pub proxy_vars_set: Vec<String>,
    pub proxy_case_conflicts: Vec<ProxyCaseConflict>,
    pub no_proxy_missing_loopback: Vec<String>,
    pub ca_bundle_checks: Vec<CaBundleCheck>,
    pub issues: Vec<EnvIssue>,
}

impl AgentEnvReport {
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|issue| issue.severity == IssueSeverity::Error)
    }
}

/// Inspect ambient proxy, `NO_PROXY`, and CA bundle environment variables plus
/// any explicit `--ca-cert` paths without emitting network traffic.
pub fn inspect_agent_env(extra_ca_certs: &[PathBuf], privacy: bool) -> AgentEnvReport {
    let vars: Vec<(String, String)> = env::vars().collect();
    inspect_agent_env_from(&vars, extra_ca_certs, privacy)
}

/// Pure, testable variant of [`inspect_agent_env`] over an explicit env slice.
pub fn inspect_agent_env_from(
    env_vars: &[(String, String)],
    extra_ca_certs: &[PathBuf],
    privacy: bool,
) -> AgentEnvReport {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env_vars {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            map.insert(k.as_str(), trimmed);
        }
    }

    let mut proxy_vars_set = Vec::new();
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        if map.contains_key(var) {
            proxy_vars_set.push(var.to_owned());
        }
    }

    let active_proxy = proxy_env_present_in(env_vars);
    let mut issues = Vec::new();

    let mut proxy_case_conflicts = Vec::new();
    for (upper, lower) in PROXY_CASE_PAIRS {
        if let (Some(uval), Some(lval)) = (map.get(upper), map.get(lower))
            && uval != lval
        {
            proxy_case_conflicts.push(ProxyCaseConflict {
                upper_var: upper.to_owned(),
                lower_var: lower.to_owned(),
            });
            issues.push(EnvIssue {
                severity: IssueSeverity::Warning,
                code: "proxy_case_conflict".into(),
                message: format!(
                    "Both {upper} and {lower} are set with different values; tools disagree on case precedence"
                ),
            });
        }
    }

    let mut no_proxy_missing_loopback = Vec::new();
    if active_proxy {
        let mut combined_no_proxy = Vec::new();
        if let Some(v) = map.get("NO_PROXY") {
            combined_no_proxy.push(*v);
        }
        if let Some(v) = map.get("no_proxy") {
            combined_no_proxy.push(*v);
        }
        let tokens: Vec<String> = combined_no_proxy
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(|tok| tok.trim().to_ascii_lowercase())
            .filter(|tok| !tok.is_empty())
            .collect();

        let has_wildcard = tokens.iter().any(|t| t == "*");
        let has_localhost = has_wildcard
            || tokens
                .iter()
                .any(|t| matches!(t.as_str(), "localhost" | ".localhost"));
        let has_v4_loopback = has_wildcard
            || tokens
                .iter()
                .any(|t| matches!(t.as_str(), "127.0.0.1" | "127.0.0.0/8" | "127.0.0.1/32"));
        let has_v6_loopback = has_wildcard
            || tokens
                .iter()
                .any(|t| matches!(t.as_str(), "::1" | "[::1]" | "::1/128"));

        if !has_localhost {
            no_proxy_missing_loopback.push("localhost".into());
        }
        if !has_v4_loopback {
            no_proxy_missing_loopback.push("127.0.0.1".into());
        }
        if !has_v6_loopback {
            no_proxy_missing_loopback.push("::1".into());
        }
        if !no_proxy_missing_loopback.is_empty() {
            issues.push(EnvIssue {
                severity: IssueSeverity::Warning,
                code: "no_proxy_missing_loopback".into(),
                message: format!(
                    "Proxy variables are set, but NO_PROXY does not cover: {}",
                    no_proxy_missing_loopback.join(", ")
                ),
            });
        }
    }

    let mut ca_bundle_checks = Vec::with_capacity(CA_ENV_VARS.len() + extra_ca_certs.len());
    for var in CA_ENV_VARS {
        if let Some(raw_path) = map.get(var) {
            let check = check_ca_bundle(var, Path::new(raw_path), privacy);
            push_ca_issue(&check, &mut issues);
            ca_bundle_checks.push(check);
        }
    }
    for path in extra_ca_certs {
        let check = check_ca_bundle("--ca-cert", path, privacy);
        push_ca_issue(&check, &mut issues);
        ca_bundle_checks.push(check);
    }

    AgentEnvReport {
        proxy_env_present: active_proxy,
        proxy_vars_set,
        proxy_case_conflicts,
        no_proxy_missing_loopback,
        ca_bundle_checks,
        issues,
    }
}

fn check_ca_bundle(source: &str, path: &Path, privacy: bool) -> CaBundleCheck {
    let display_path = (!privacy).then(|| path.display().to_string());
    let file = match open_regular_ca_file(path) {
        Ok(f) => f,
        Err(CaOpenErr::Missing) => {
            return CaBundleCheck {
                source: source.to_owned(),
                path: display_path,
                status: CaBundleStatus::Missing,
                cert_count: 0,
            };
        }
        Err(CaOpenErr::Unreadable) => {
            return CaBundleCheck {
                source: source.to_owned(),
                path: display_path,
                status: CaBundleStatus::Unreadable,
                cert_count: 0,
            };
        }
    };
    let mut raw = Vec::new();
    let cap = u64::try_from(MAX_CA_CERT_BYTES + 1).unwrap_or(u64::MAX);
    if file.take(cap).read_to_end(&mut raw).is_err() {
        return CaBundleCheck {
            source: source.to_owned(),
            path: display_path,
            status: CaBundleStatus::Unreadable,
            cert_count: 0,
        };
    }
    if raw.len() > MAX_CA_CERT_BYTES {
        return CaBundleCheck {
            source: source.to_owned(),
            path: display_path,
            status: CaBundleStatus::Oversized,
            cert_count: 0,
        };
    }
    match parse_pem_certificates(&raw) {
        Ok(certs) if !certs.is_empty() => CaBundleCheck {
            source: source.to_owned(),
            path: display_path,
            status: CaBundleStatus::Ok,
            cert_count: certs.len(),
        },
        _ => CaBundleCheck {
            source: source.to_owned(),
            path: display_path,
            status: CaBundleStatus::EmptyOrInvalidPem,
            cert_count: 0,
        },
    }
}

enum CaOpenErr {
    Missing,
    Unreadable,
}

fn open_regular_ca_file(path: &Path) -> Result<File, CaOpenErr> {
    let meta = std::fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CaOpenErr::Missing
        } else {
            CaOpenErr::Unreadable
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(CaOpenErr::Unreadable);
    }
    let file = open_ca_regular_nonblock(path)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(CaOpenErr::Unreadable);
    }
    Ok(file)
}

fn open_ca_regular_nonblock(path: &Path) -> Result<File, CaOpenErr> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const NONBLOCK: i32 = 0x0004; // O_NONBLOCK
        #[cfg(target_os = "linux")]
        const NONBLOCK: i32 = 0o4000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        ))]
        opts.custom_flags(NONBLOCK);
    }
    opts.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CaOpenErr::Missing
        } else {
            CaOpenErr::Unreadable
        }
    })
}

fn push_ca_issue(check: &CaBundleCheck, issues: &mut Vec<EnvIssue>) {
    let detail = match check.status {
        CaBundleStatus::Ok => return,
        CaBundleStatus::Missing => "file does not exist",
        CaBundleStatus::Unreadable => "file is not readable",
        CaBundleStatus::Oversized => "file exceeds 4 MiB limit",
        CaBundleStatus::EmptyOrInvalidPem => "file contains no valid PEM certificates",
    };
    issues.push(EnvIssue {
        severity: IssueSeverity::Error,
        code: "ca_bundle_invalid".into(),
        message: format!("CA bundle from {} is unusable: {detail}", check.source),
    });
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LoopbackPortCheck {
    pub port: u16,
    pub ipv4_reachable: bool,
    pub ipv6_reachable: bool,
    pub mismatch: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DualStackReport {
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_global_ipv6: bool,
    pub has_ula_ipv6: bool,
    pub vpn_active: bool,
    pub vpn_interfaces: Vec<String>,
    pub asymmetry: Option<String>,
    pub loopback_checks: Vec<LoopbackPortCheck>,
    pub issues: Vec<EnvIssue>,
}

fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
}

fn is_link_local_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_usable_ipv6(ip: Ipv6Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !is_link_local_ipv6(ip)
}

/// Pure, testable local interface analyzer producing a dual-stack summary.
pub fn analyze_interfaces(
    interfaces: &[(String, IpAddr)],
    loopback_checks: Vec<LoopbackPortCheck>,
    privacy: bool,
) -> DualStackReport {
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    let mut has_global_ipv6 = false;
    let mut has_ula_ipv6 = false;
    let mut vpn_ipv4 = false;
    let mut vpn_ipv6 = false;
    let mut vpn_names: Vec<String> = Vec::new();

    for (name, ip) in interfaces {
        let vpn = is_vpn_interface(name);
        match *ip {
            IpAddr::V4(v4) if is_usable_ipv4(v4) => {
                has_ipv4 = true;
                if vpn {
                    vpn_ipv4 = true;
                    if !vpn_names.contains(name) {
                        vpn_names.push(name.clone());
                    }
                }
            }
            IpAddr::V6(v6) if is_usable_ipv6(v6) => {
                has_ipv6 = true;
                if is_ula_ipv6(v6) {
                    has_ula_ipv6 = true;
                } else {
                    has_global_ipv6 = true;
                }
                if vpn {
                    vpn_ipv6 = true;
                    if !vpn_names.contains(name) {
                        vpn_names.push(name.clone());
                    }
                }
            }
            _ => {}
        }
    }

    vpn_names.sort();
    let vpn_active = !vpn_names.is_empty();
    let asymmetry: Option<&'static str> = if vpn_active && vpn_ipv4 && !vpn_ipv6 && has_global_ipv6
    {
        Some("vpn_ipv4_only")
    } else if vpn_active && vpn_ipv6 && !vpn_ipv4 && has_ipv4 {
        Some("vpn_ipv6_only")
    } else if has_ipv4 && !has_ipv6 {
        Some("ipv4_only")
    } else if has_ipv6 && !has_ipv4 {
        Some("ipv6_only")
    } else if has_ipv4 && has_ula_ipv6 && !has_global_ipv6 {
        Some("ula_only_ipv6")
    } else {
        None
    };

    let mut issues = Vec::new();
    if let Some(kind) = asymmetry {
        let msg = match kind {
            "vpn_ipv4_only" => {
                "VPN tunnel has IPv4 only while host also has global IPv6; dual-stack requests may bypass or stall"
            }
            "vpn_ipv6_only" => {
                "VPN tunnel has IPv6 only while host also has IPv4; dual-stack requests may split across routes"
            }
            "ipv4_only" => "No non-link-local IPv6 interface address detected",
            "ipv6_only" => "No non-link-local IPv4 interface address detected",
            "ula_only_ipv6" => {
                "Only unique-local (fc00::/7) IPv6 addresses detected; global IPv6 routing is absent"
            }
            _ => "Dual-stack interface asymmetry detected",
        };
        issues.push(EnvIssue {
            severity: IssueSeverity::Warning,
            code: format!("dual_stack_{kind}"),
            message: msg.into(),
        });
    }

    for check in &loopback_checks {
        if check.mismatch {
            let side = if check.ipv4_reachable {
                "127.0.0.1 only (not ::1)"
            } else {
                "::1 only (not 127.0.0.1)"
            };
            issues.push(EnvIssue {
                severity: IssueSeverity::Warning,
                code: "loopback_dual_stack_mismatch".into(),
                message: format!(
                    "Loopback port {} listens on {side}; clients resolving localhost to the other family will fail",
                    check.port
                ),
            });
        }
    }

    DualStackReport {
        has_ipv4,
        has_ipv6,
        has_global_ipv6,
        has_ula_ipv6,
        vpn_active,
        vpn_interfaces: if privacy { Vec::new() } else { vpn_names },
        asymmetry: asymmetry.map(ToOwned::to_owned),
        loopback_checks,
        issues,
    }
}

/// Inspect local network interfaces (zero outbound packets) and optionally
/// check local loopback IPv4/IPv6 listener parity on caller-specified ports.
pub async fn inspect_dual_stack(loopback_ports: &[u16], privacy: bool) -> DualStackReport {
    let interfaces: Vec<(String, IpAddr)> = if_addrs::get_if_addrs()
        .map(|list| {
            list.into_iter()
                .map(|i| {
                    let ip = i.ip();
                    (i.name, ip)
                })
                .collect()
        })
        .unwrap_or_default();
    let checks = check_loopback_ports(loopback_ports).await;
    analyze_interfaces(&interfaces, checks, privacy)
}

async fn loopback_reachable(addr: SocketAddr) -> bool {
    tokio::time::timeout(LOOPBACK_PROBE_TIMEOUT, TcpStream::connect(addr))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Check local `127.0.0.1:<port>` vs `[::1]:<port>` reachability for up to
/// [`MAX_LOOPBACK_PORTS`] explicit ports. Never touches non-loopback addresses.
pub async fn check_loopback_ports(ports: &[u16]) -> Vec<LoopbackPortCheck> {
    let mut results = Vec::new();
    let mut seen = Vec::new();
    for &port in ports.iter().take(MAX_LOOPBACK_PORTS) {
        if port == 0 || seen.contains(&port) {
            continue;
        }
        seen.push(port);
        let v4 = loopback_reachable(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).await;
        let v6 = loopback_reachable(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)).await;
        results.push(LoopbackPortCheck {
            port,
            ipv4_reachable: v4,
            ipv6_reachable: v6,
            mismatch: v4 != v6,
        });
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn agent_env_detects_case_conflicts_missing_no_proxy_and_bad_ca()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("missing.pem");
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, b"not pem")?;

        // Direct negative-path witnesses for non-blocking regular-file CA openers.
        assert!(matches!(
            open_regular_ca_file(&missing),
            Err(CaOpenErr::Missing)
        ));
        assert!(matches!(
            open_ca_regular_nonblock(&missing),
            Err(CaOpenErr::Missing)
        ));
        assert!(matches!(
            open_regular_ca_file(dir.path()),
            Err(CaOpenErr::Unreadable)
        ));
        #[cfg(unix)]
        {
            assert!(matches!(
                open_regular_ca_file(Path::new("/dev/null")),
                Err(CaOpenErr::Unreadable)
            ));
        }

        let env = vec![
            (
                "HTTPS_PROXY".to_owned(),
                "http://user:secret@198.51.100.1:8080".to_owned(),
            ),
            ("https_proxy".to_owned(), "http://127.0.0.1:9000".to_owned()),
            ("NO_PROXY".to_owned(), "localhost".to_owned()),
            ("SSL_CERT_FILE".to_owned(), missing.display().to_string()),
            ("CURL_CA_BUNDLE".to_owned(), empty.display().to_string()),
        ];

        let report = inspect_agent_env_from(&env, &[], false);
        assert!(report.proxy_env_present);
        assert!(report.has_errors());
        assert_eq!(report.proxy_case_conflicts.len(), 1);
        assert_eq!(report.no_proxy_missing_loopback, vec!["127.0.0.1", "::1"]);
        assert_eq!(report.ca_bundle_checks.len(), 2);
        assert_eq!(
            report.ca_bundle_checks.first().map(|c| c.status),
            Some(CaBundleStatus::Missing)
        );
        assert_eq!(
            report.ca_bundle_checks.get(1).map(|c| c.status),
            Some(CaBundleStatus::EmptyOrInvalidPem)
        );
        // Never leak raw proxy credentials into serialized output.
        let json = serde_json::to_string(&report)?;
        assert!(!json.contains("secret"));
        assert!(!json.contains("198.51.100.1"));

        // Privacy mode hides CA filesystem paths.
        let redacted = inspect_agent_env_from(&env, &[], true);
        assert!(redacted.ca_bundle_checks.iter().all(|c| c.path.is_none()));
        Ok(())
    }

    #[test]
    fn agent_env_accepts_complete_no_proxy_loopback_coverage() {
        let env = vec![
            ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:8080".to_owned()),
            (
                "NO_PROXY".to_owned(),
                "localhost,127.0.0.0/8,[::1]".to_owned(),
            ),
        ];
        let report = inspect_agent_env_from(&env, &[], false);
        assert!(report.proxy_env_present);
        assert!(report.no_proxy_missing_loopback.is_empty());
        assert!(report.proxy_case_conflicts.is_empty());
        assert!(report.issues.is_empty());
    }

    #[test]
    fn dual_stack_analyzer_flags_vpn_ipv4_only_and_redacts_in_privacy_mode() {
        let ifaces = vec![
            ("en0".to_owned(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            (
                "en0".to_owned(),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
            (
                "utun4".to_owned(),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            ),
        ];
        let rep = analyze_interfaces(&ifaces, Vec::new(), false);
        assert!(rep.has_ipv4 && rep.has_ipv6 && rep.has_global_ipv6);
        assert!(rep.vpn_active);
        assert_eq!(rep.vpn_interfaces, vec!["utun4"]);
        assert_eq!(rep.asymmetry.as_deref(), Some("vpn_ipv4_only"));

        let priv_rep = analyze_interfaces(&ifaces, Vec::new(), true);
        assert!(priv_rep.vpn_active);
        assert!(priv_rep.vpn_interfaces.is_empty());
    }

    #[tokio::test]
    async fn loopback_port_parity_detects_ipv4_only_listener()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let checks = check_loopback_ports(&[port]).await;
        assert_eq!(checks.len(), 1);
        if let Some(first) = checks.first() {
            assert_eq!(first.port, port);
            assert!(first.ipv4_reachable);
            assert!(!first.ipv6_reachable);
            assert!(first.mismatch);
        }
        drop(listener);

        // Edge-bound witness for MAX_LOOPBACK_PORTS vs MAX_LOOPBACK_PORTS + 1.
        // Check only IPv4 ports this test owns. macOS gives out free ports in
        // order, so a fixed port can belong to a test that runs at the same time.
        let mut owned = Vec::new();
        let mut over_cap = Vec::new();
        for _ in 0..=MAX_LOOPBACK_PORTS {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            over_cap.push(listener.local_addr()?.port());
            owned.push(listener);
        }
        let at_cap: Vec<u16> = over_cap.iter().copied().take(MAX_LOOPBACK_PORTS).collect();
        assert_eq!(
            check_loopback_ports(&at_cap).await.len(),
            MAX_LOOPBACK_PORTS
        );
        assert_eq!(
            check_loopback_ports(&over_cap).await.len(),
            MAX_LOOPBACK_PORTS
        );
        drop(owned);

        // Exercise whitespace-only proxy env var, inspect_agent_env, and inspect_dual_stack.
        assert!(!proxy_env_present_in(&[(
            "HTTP_PROXY".into(),
            "   ".into()
        )]));
        assert!(proxy_env_present_in(&[(
            "HTTPS_PROXY".into(),
            "http://127.0.0.1:8080".into()
        )]));
        let _agent_rep = inspect_agent_env(&[], true);
        let ds_rep = inspect_dual_stack(&[], true).await;
        assert!(ds_rep.vpn_interfaces.is_empty());

        // Garbage DER inside valid PEM framing must report EmptyOrInvalidPem.
        let dir = tempfile::tempdir()?;
        let bad_der = dir.path().join("bad-der.pem");
        std::fs::write(
            &bad_der,
            b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        )?;
        let env = vec![("CURL_CA_BUNDLE".into(), bad_der.display().to_string())];
        let bad_rep = inspect_agent_env_from(&env, &[], false);
        assert!(bad_rep.has_errors());
        assert_eq!(
            bad_rep.ca_bundle_checks.first().map(|c| c.status),
            Some(CaBundleStatus::EmptyOrInvalidPem)
        );
        Ok(())
    }
}
