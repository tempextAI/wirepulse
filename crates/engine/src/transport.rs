//! Open-standard explicit proxy and additive PEM root CA transport configuration.
//!
//! Direct `.no_proxy()` remains the strict default. Ambient proxy or CA environment
//! variables are honored only when the caller opts in explicitly. Certificate
//! verification is never disabled.

use crate::Error;
use crate::env_diag::proxy_env_present;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Maximum number of explicit and environment CA bundle files accepted per invocation.
pub const MAX_CA_CERT_FILES: usize = 8;
/// Maximum size in bytes of any single PEM CA bundle read from disk (4 MiB).
pub const MAX_CA_CERT_BYTES: usize = 4 * 1024 * 1024;

/// How long loaded system certificates are reused.
const SYSTEM_ROOTS_REUSE: Duration = Duration::from_secs(60);

type Roots = Arc<Vec<CertificateDer<'static>>>;

/// Load root certificates directly from the platform trust store without
/// reading ambient `SSL_CERT_FILE` or `SSL_CERT_DIR` environment variables.
/// Ambient CA files are accepted only when the caller explicitly opts in via
/// `TransportConfig::use_env_ca`.
#[cfg(target_os = "macos")]
fn load_os_native_certs() -> Vec<CertificateDer<'static>> {
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
    use std::collections::HashMap;

    let mut by_der = HashMap::new();
    for domain in [Domain::User, Domain::Admin, Domain::System] {
        let trust = TrustSettings::new(domain);
        let Ok(iter) = trust.iter() else {
            continue;
        };
        for cert in iter {
            let der = cert.to_der();
            let Ok(setting) = trust.tls_trust_settings_for_certificate(&cert) else {
                continue;
            };
            let trusted = setting.unwrap_or(TrustSettingsForCertificate::TrustRoot);
            by_der.entry(der).or_insert(trusted);
        }
    }
    by_der
        .into_iter()
        .filter_map(|(der, trusted)| {
            matches!(
                trusted,
                TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot
            )
            .then(|| CertificateDer::from(der))
        })
        .collect()
}

/// Static platform CA bundle files consulted on non-macOS Unix systems without
/// inspecting ambient `SSL_CERT_FILE` or `SSL_CERT_DIR`.
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_SYSTEM_CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
    "/etc/openssl/certs/ca-certificates.crt",
    "/etc/certs/ca-certificates.crt",
    "/etc/ssl/cacert.pem",
];

#[cfg(all(unix, not(target_os = "macos")))]
fn load_os_native_certs() -> Vec<CertificateDer<'static>> {
    let mut certs = Vec::new();
    if let Some(file) = UNIX_SYSTEM_CERT_FILES
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
    {
        certs.extend(rustls_native_certs::load_certs_from_paths(Some(file), None).certs);
    }
    for dir in openssl_probe::candidate_cert_dirs() {
        certs.extend(rustls_native_certs::load_certs_from_paths(None, Some(dir)).certs);
    }
    certs.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    certs.dedup();
    certs
}

#[cfg(windows)]
fn load_os_native_certs() -> Vec<CertificateDer<'static>> {
    use schannel::cert_context::ValidUses;
    use schannel::cert_store::CertStore;

    const PKIX_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
    let Ok(store) = CertStore::open_current_user("ROOT") else {
        return Vec::new();
    };
    let mut certs = Vec::new();
    for cert in store.certs() {
        let Ok(uses) = cert.valid_uses() else {
            continue;
        };
        let usable = match uses {
            ValidUses::All => true,
            ValidUses::Oids(oids) => oids.iter().any(|oid| oid == PKIX_SERVER_AUTH),
        };
        if usable && cert.is_time_valid().unwrap_or(false) {
            certs.push(CertificateDer::from(cert.to_der().to_vec()));
        }
    }
    certs
}

#[cfg(not(any(target_os = "macos", unix, windows)))]
fn load_os_native_certs() -> Vec<CertificateDer<'static>> {
    Vec::new()
}

/// System root certificates that `rustls` accepts. Loading them takes about 100 ms
/// on macOS, and one check can build a client per provider. They are kept only
/// for a short time, so a change to the system store applies without a restart.
static SYSTEM_ROOTS: Mutex<Option<(Instant, Roots)>> = Mutex::new(None);

fn system_roots() -> Roots {
    load_system_roots_with(&SYSTEM_ROOTS, Instant::now(), || {
        // System stores can hold old certificates that `rustls` cannot read.
        let mut readable = rustls::RootCertStore::empty();
        load_os_native_certs()
            .into_iter()
            .filter(|cert| readable.add(cert.clone()).is_ok())
            .collect()
    })
}

/// Drop expired cached OS root certificates so idle sessions do not retain
/// stale trust-store snapshots.
pub fn trim_idle_caches() {
    trim_idle_roots_with(&SYSTEM_ROOTS, Instant::now());
}

fn trim_idle_roots_with(cache: &Mutex<Option<(Instant, Roots)>>, now: Instant) {
    let mut kept = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((at, _)) = kept.as_ref()
        && now.duration_since(*at) >= SYSTEM_ROOTS_REUSE
    {
        *kept = None;
    }
}

/// Return the kept certificates while they are recent, else drop the mutex guard
/// before loading them so concurrent threads never block on OS trust-store IPC.
/// An empty result is not kept, so the next client tries once more.
fn load_system_roots_with(
    cache: &Mutex<Option<(Instant, Roots)>>,
    now: Instant,
    load: impl FnOnce() -> Vec<CertificateDer<'static>>,
) -> Roots {
    {
        let kept = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, roots)) = kept.as_ref()
            && now.duration_since(*at) < SYSTEM_ROOTS_REUSE
        {
            return Arc::clone(roots);
        }
    }
    let loaded = load();
    let mut kept = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((at, roots)) = kept.as_ref()
        && now.duration_since(*at) < SYSTEM_ROOTS_REUSE
    {
        return Arc::clone(roots);
    }
    let roots = Arc::new(loaded);
    *kept = (!roots.is_empty()).then(|| (now, Arc::clone(&roots)));
    roots
}

/// Explicit proxy routing mode. Strict `.no_proxy()` is always the default.
#[derive(Clone, Default, Eq, PartialEq)]
pub enum ProxyMode {
    #[default]
    None,
    Explicit(String),
    Environment,
}

impl fmt::Debug for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ProxyMode::None"),
            Self::Environment => f.write_str("ProxyMode::Environment"),
            Self::Explicit(raw) => {
                let safe = redacted_proxy_url(raw).unwrap_or_else(|| "<redacted>".into());
                f.debug_tuple("ProxyMode::Explicit").field(&safe).finish()
            }
        }
    }
}

/// Caller-supplied transport options (proxy + additive root CAs).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TransportConfig {
    pub proxy: ProxyMode,
    pub ca_certs: Vec<PathBuf>,
    pub use_env_ca: bool,
}

impl TransportConfig {
    /// True when the caller configured an explicit proxy or opted into ambient
    /// proxy environment variables and at least one proxy variable is set.
    pub fn is_proxied(&self) -> bool {
        match &self.proxy {
            ProxyMode::None => false,
            ProxyMode::Explicit(_) => true,
            ProxyMode::Environment => proxy_env_present(),
        }
    }

    /// Validate proxy URLs and load/parse all PEM root certificates.
    pub fn validate(&self) -> Result<ValidatedTransport, Error> {
        let env_snapshot: Vec<(String, String)> = env::vars().collect();
        self.validate_with_env(&env_snapshot)
    }

    /// Testable variant of [`Self::validate`] accepting an explicit environment snapshot.
    pub(crate) fn validate_with_env(
        &self,
        env_vars: &[(String, String)],
    ) -> Result<ValidatedTransport, Error> {
        let proxy = match &self.proxy {
            ProxyMode::None => ValidatedProxy::None,
            ProxyMode::Explicit(raw) => {
                let normalized = validate_proxy_url(raw)?;
                ValidatedProxy::Explicit(normalized)
            }
            ProxyMode::Environment => {
                let mut map = BTreeMap::new();
                for (k, v) in env_vars {
                    if matches!(
                        k.as_str(),
                        "HTTP_PROXY"
                            | "http_proxy"
                            | "HTTPS_PROXY"
                            | "https_proxy"
                            | "ALL_PROXY"
                            | "all_proxy"
                            | "NO_PROXY"
                            | "no_proxy"
                    ) {
                        let trimmed = v.trim();
                        if !trimmed.is_empty() {
                            map.insert(k.clone(), trimmed.to_owned());
                        }
                    }
                }
                ValidatedProxy::Environment(map)
            }
        };

        let mut unique_paths = BTreeSet::new();
        let mut all_paths = Vec::new();
        for path in &self.ca_certs {
            if unique_paths.insert(path.clone()) {
                all_paths.push(path.clone());
            }
        }
        if self.use_env_ca {
            for var in ["SSL_CERT_FILE", "CURL_CA_BUNDLE"] {
                if let Some((_, raw)) = env_vars.iter().find(|(k, _)| k == var) {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        let candidate = PathBuf::from(trimmed);
                        if unique_paths.insert(candidate.clone()) {
                            all_paths.push(candidate);
                        }
                    }
                }
            }
        }
        if all_paths.len() > MAX_CA_CERT_FILES {
            return Err(Error::InvalidCaCert(format!(
                "At most {MAX_CA_CERT_FILES} CA bundle files are permitted"
            )));
        }

        let mut der_certs = Vec::with_capacity(all_paths.len());
        for path in &all_paths {
            let parsed = load_pem_bundle(path)?;
            der_certs.extend(parsed);
        }

        Ok(ValidatedTransport { proxy, der_certs })
    }
}

#[derive(Clone, Default)]
enum ValidatedProxy {
    #[default]
    None,
    Explicit(String),
    Environment(BTreeMap<String, String>),
}

impl fmt::Debug for ValidatedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ValidatedProxy::None"),
            Self::Explicit(raw) => {
                let safe = redacted_proxy_url(raw).unwrap_or_else(|| "<redacted>".into());
                f.debug_tuple("ValidatedProxy::Explicit")
                    .field(&safe)
                    .finish()
            }
            Self::Environment(map) => {
                let keys: Vec<&str> = map.keys().map(String::as_str).collect();
                f.debug_tuple("ValidatedProxy::Environment")
                    .field(&keys)
                    .finish()
            }
        }
    }
}

/// Validated, immutable transport state ready to configure `reqwest` and `rustls`.
#[derive(Clone, Debug, Default)]
pub struct ValidatedTransport {
    proxy: ValidatedProxy,
    der_certs: Vec<CertificateDer<'static>>,
}

impl ValidatedTransport {
    /// True if an explicit proxy or any ambient proxy variable is configured.
    pub fn is_proxied(&self) -> bool {
        match &self.proxy {
            ValidatedProxy::None => false,
            ValidatedProxy::Explicit(_) => true,
            ValidatedProxy::Environment(map) => [
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
            ]
            .iter()
            .any(|k| map.contains_key(*k)),
        }
    }

    /// Resolve the effective proxy URL for a specific destination URL, enforcing
    /// scheme selection and `NO_PROXY` bypass rules before dialing.
    pub(crate) fn proxy_for_url(&self, target_url: &str) -> Result<Option<String>, Error> {
        match &self.proxy {
            ValidatedProxy::None => Ok(None),
            ValidatedProxy::Explicit(url) => Ok(Some(url.clone())),
            ValidatedProxy::Environment(map) => resolve_env_proxy_for_url(target_url, map),
        }
    }

    /// Apply strict `.no_proxy()`, an optional already-resolved explicit proxy URL,
    /// and all validated additive PEM CA bundles to a `reqwest::ClientBuilder`.
    pub(crate) fn apply_to_reqwest_with_proxy(
        &self,
        builder: reqwest::ClientBuilder,
        effective_proxy: Option<&str>,
    ) -> Result<reqwest::ClientBuilder, Error> {
        self.apply_with_roots(builder, effective_proxy, &system_roots())
    }

    pub(crate) fn apply_with_roots(
        &self,
        mut builder: reqwest::ClientBuilder,
        effective_proxy: Option<&str>,
        system: &[CertificateDer<'static>],
    ) -> Result<reqwest::ClientBuilder, Error> {
        // Always disable ambient proxy discovery so direct targets can never
        // silently bypass SSRF checks or proxy accounting.
        builder = builder.no_proxy();
        if let Some(url) = effective_proxy {
            let Ok(proxy) = reqwest::Proxy::all(url) else {
                // Omit proxy URL details to avoid leaking proxy credentials.
                return Err(Error::InvalidProxy("Proxy URL is not supported".into()));
            };
            builder = builder.proxy(proxy);
        }
        // Always disable reqwest's built-in native-roots loader so ambient
        // SSL_CERT_FILE/SSL_CERT_DIR can never bypass opt-in `--use-env-ca`,
        // even when the platform trust store is empty.
        builder = builder.tls_built_in_root_certs(false);
        for cert in system {
            let Ok(cert) = reqwest::Certificate::from_der(cert) else {
                return Err(Error::Tls);
            };
            builder = builder.add_root_certificate(cert);
        }
        if !self.der_certs.is_empty() {
            let mut verifier = rustls::RootCertStore::empty();
            for der in &self.der_certs {
                if verifier.add(der.clone()).is_err() {
                    // Omit filesystem path to preserve `--privacy`.
                    return Err(Error::InvalidCaCert(
                        "Rejected invalid X.509 certificate in CA bundle".into(),
                    ));
                }
                let Ok(cert) = reqwest::Certificate::from_der(der) else {
                    return Err(Error::InvalidCaCert(
                        "Failed to register DER CA certificate with HTTP client".into(),
                    ));
                };
                builder = builder.add_root_certificate(cert);
            }
        }
        Ok(builder)
    }

    /// Build a `rustls::ClientConfig` combining OS trust-store root certificates
    /// with any validated additive PEM certificates.
    ///
    /// Ambient `SSL_CERT_FILE` and `SSL_CERT_DIR` variables are never consulted
    /// during OS root loading; `--ca-cert` and opt-in `--use-env-ca` bundles are
    /// added strictly on top of the OS store.
    pub(crate) fn build_rustls_config(&self) -> Result<Arc<rustls::ClientConfig>, Error> {
        self.rustls_config_with_roots(&system_roots())
    }

    /// Build a customizable `rustls::ClientConfig` for deep TLS/ALPN/resumption audits,
    /// using the same isolated OS + explicit CA trust store.
    pub(crate) fn build_rustls_config_with_options(
        &self,
        alpn_protocols: Vec<Vec<u8>>,
        classical_only: bool,
        enable_resumption: bool,
    ) -> Result<Arc<rustls::ClientConfig>, Error> {
        self.rustls_config_full(
            &system_roots(),
            alpn_protocols,
            classical_only,
            enable_resumption,
        )
    }

    pub(crate) fn rustls_config_with_roots(
        &self,
        system: &[CertificateDer<'static>],
    ) -> Result<Arc<rustls::ClientConfig>, Error> {
        self.rustls_config_full(system, vec![b"http/1.1".to_vec()], false, false)
    }

    fn rustls_config_full(
        &self,
        system: &[CertificateDer<'static>],
        alpn_protocols: Vec<Vec<u8>>,
        classical_only: bool,
        enable_resumption: bool,
    ) -> Result<Arc<rustls::ClientConfig>, Error> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in system {
            drop(roots.add(cert.clone()));
        }
        for cert in &self.der_certs {
            if roots.add(cert.clone()).is_err() {
                return Err(Error::InvalidCaCert(
                    "Rejected invalid X.509 certificate in CA bundle".into(),
                ));
            }
        }
        if roots.is_empty() {
            return Err(Error::InvalidCaCert(
                "No usable root certificates found in OS store or CA bundles".into(),
            ));
        }
        // Reuse the ring backend already locked by reqwest for cross-platform builds.
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        if classical_only {
            provider.kx_groups.retain(|g| {
                !format!("{:?}", g.name())
                    .to_ascii_uppercase()
                    .contains("MLKEM")
            });
        }
        let Ok(cfg_builder) = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
        else {
            return Err(Error::Tls);
        };
        let mut cfg = cfg_builder
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn_protocols;
        if enable_resumption {
            cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);
        }
        Ok(Arc::new(cfg))
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    let net_clean = net_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(net_str);
    let Ok(net_ip) = net_clean.parse::<IpAddr>() else {
        return false;
    };
    match (ip.to_canonical(), net_ip.to_canonical()) {
        (IpAddr::V4(addr), IpAddr::V4(net)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0_u32
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(addr), IpAddr::V6(net)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0_u128
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(addr) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn split_no_proxy_entry(raw: &str) -> (&str, Option<u16>) {
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }
    if raw.contains('/') {
        return (raw, None);
    }
    if raw.matches(':').count() == 1
        && let Some((host, port_str)) = raw.split_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }
    (raw, None)
}

fn matches_no_proxy(host: &str, port: u16, no_proxy_values: &[&str]) -> bool {
    let host_lower = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase();
    let parsed_ip = host_lower.parse::<IpAddr>().ok();

    for raw in no_proxy_values {
        for token in raw.split(',') {
            let entry = token.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" {
                return true;
            }
            let (pattern, entry_port) = split_no_proxy_entry(&entry);
            if let Some(expected_port) = entry_port
                && expected_port != port
            {
                continue;
            }
            if let Some(ip) = parsed_ip {
                if pattern.contains('/') && ip_matches_cidr(ip, pattern) {
                    return true;
                }
                if let Ok(pat_ip) = pattern.parse::<IpAddr>()
                    && ip.to_canonical() == pat_ip.to_canonical()
                {
                    return true;
                }
            }
            if host_lower == pattern {
                return true;
            }
            let suffix = pattern.strip_prefix('.').unwrap_or(pattern);
            if !suffix.is_empty()
                && host_lower.len() > suffix.len()
                && host_lower.ends_with(suffix)
                && host_lower
                    .as_bytes()
                    .get(host_lower.len() - suffix.len() - 1)
                    == Some(&b'.')
            {
                return true;
            }
        }
    }
    false
}

/// Resolve the effective proxy for `target_url` from a snapshot of standard proxy
/// environment variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`
/// and lowercase equivalents).
pub(crate) fn resolve_env_proxy_for_url(
    target_url: &str,
    env_map: &BTreeMap<String, String>,
) -> Result<Option<String>, Error> {
    let Ok(parsed) = reqwest::Url::parse(target_url) else {
        return Ok(None);
    };
    let Some(host) = parsed.host_str() else {
        return Ok(None);
    };
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

    let mut no_proxy = Vec::new();
    if let Some(v) = env_map.get("NO_PROXY") {
        no_proxy.push(v.as_str());
    }
    if let Some(v) = env_map.get("no_proxy") {
        no_proxy.push(v.as_str());
    }
    if matches_no_proxy(host, port, &no_proxy) {
        return Ok(None);
    }

    let keys: &[&str] = match parsed.scheme() {
        "https" => &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"],
        "http" => &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"],
        _ => return Ok(None),
    };
    for key in keys {
        if let Some(raw) = env_map.get(*key) {
            return Ok(Some(validate_proxy_url(raw)?));
        }
    }
    Ok(None)
}

/// Validate an explicit proxy URL (`http://` or `https://` only).
pub fn validate_proxy_url(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidProxy("Proxy URL cannot be empty".into()));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::InvalidProxy(
            "Proxy URL cannot contain whitespace or control characters".into(),
        ));
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        // Omit raw URL so embedded credentials cannot enter error text.
        return Err(Error::InvalidProxy("Invalid proxy URL syntax".into()));
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::InvalidProxy(
            "Only http:// and https:// proxy URLs are supported".into(),
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(Error::InvalidProxy(
            "Proxy URL must include a hostname or IP address".into(),
        ));
    }
    if parsed.port() == Some(0) {
        return Err(Error::InvalidProxy(
            "Proxy port must be between 1 and 65535".into(),
        ));
    }
    Ok(parsed.as_str().to_owned())
}

/// Redact credentials, paths, queries, and fragments from a proxy URL so
/// `scheme://host[:port]` can be shown safely without leaking userinfo.
pub fn redacted_proxy_url(raw: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?;
    match parsed.port() {
        Some(port) => Some(format!("{}://{host}:{port}", parsed.scheme())),
        None => Some(format!("{}://{host}", parsed.scheme())),
    }
}

/// Read and parse a PEM CA certificate bundle with a hard 4 MiB file cap.
/// Uses non-blocking open + `is_file()` verification so FIFOs/devices cannot
/// hang while legitimate symlinked distro CA bundles remain readable.
/// Error messages intentionally omit filesystem paths to preserve `--privacy`.
pub(crate) fn load_pem_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let meta = std::fs::metadata(path).map_err(|err| {
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => "file does not exist",
            std::io::ErrorKind::PermissionDenied => "permission denied",
            _ => "cannot open file",
        };
        Error::InvalidCaCert(format!("Cannot open CA bundle: {kind}"))
    })?;
    if !meta.file_type().is_file() {
        return Err(Error::InvalidCaCert(
            "CA bundle must be a regular file".into(),
        ));
    }
    let file = open_regular_file(path)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Error::InvalidCaCert(
            "CA bundle must be a regular file".into(),
        ));
    }
    let mut raw = Vec::new();
    let cap = u64::try_from(MAX_CA_CERT_BYTES + 1).unwrap_or(u64::MAX);
    file.take(cap)
        .read_to_end(&mut raw)
        .map_err(|err| Error::InvalidCaCert(format!("Cannot read CA bundle ({:?})", err.kind())))?;
    if raw.len() > MAX_CA_CERT_BYTES {
        return Err(Error::InvalidCaCert(
            "CA bundle exceeds the 4 MiB limit".into(),
        ));
    }
    let certs = parse_pem_certificates(&raw)?;
    if certs.is_empty() {
        return Err(Error::InvalidCaCert(
            "CA bundle contains no valid PEM certificates".into(),
        ));
    }
    Ok(certs)
}

fn open_regular_file(path: &Path) -> Result<File, Error> {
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
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => "file does not exist",
            std::io::ErrorKind::PermissionDenied => "permission denied",
            _ => "cannot open file",
        };
        Error::InvalidCaCert(format!("Cannot open CA bundle: {kind}"))
    })
}

/// Parse PEM certificate blocks and validate each DER payload against a
/// `rustls::RootCertStore` so malformed X.509 certificates always fail closed.
pub(crate) fn parse_pem_certificates(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>, Error> {
    let mut certs = Vec::with_capacity(4);
    let mut verifier = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(raw) {
        let Ok(cert) = item else {
            return Err(Error::InvalidCaCert(
                "CA bundle contains malformed PEM certificate data".into(),
            ));
        };
        if verifier.add(cert.clone()).is_err() {
            return Err(Error::InvalidCaCert(
                "CA bundle contains invalid X.509 certificate data".into(),
            ));
        }
        certs.push(cert);
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_validation_redacts_debug_and_credentials() -> Result<(), Error> {
        let valid = validate_proxy_url("http://user:secret@127.0.0.1:8080/path?x=1")?;
        assert!(valid.starts_with("http://"));
        assert_eq!(
            redacted_proxy_url(&valid).as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            redacted_proxy_url("https://proxy.example.com").as_deref(),
            Some("https://proxy.example.com")
        );
        let cfg = TransportConfig {
            proxy: ProxyMode::Explicit(valid),
            ca_certs: Vec::new(),
            use_env_ca: false,
        };
        assert!(cfg.is_proxied());
        let dbg_cfg = format!("{cfg:?}");
        assert!(!dbg_cfg.contains("secret") && !dbg_cfg.contains("user"));
        let validated = cfg.validate_with_env(&[])?;
        assert!(validated.is_proxied());
        let dbg_val = format!("{validated:?}");
        assert!(!dbg_val.contains("secret") && !dbg_val.contains("user"));
        assert!(!TransportConfig::default().is_proxied());
        assert!(!ValidatedTransport::default().is_proxied());

        for bad in [
            "",
            "   ",
            "socks5://127.0.0.1:1080",
            "http://127.0.0.1:0",
            "http://bad host:8080",
            "not-a-url",
        ] {
            assert!(
                validate_proxy_url(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn env_proxy_resolution_honors_scheme_and_no_proxy_rules() -> Result<(), Error> {
        let env = vec![
            ("HTTP_PROXY".into(), "http://127.0.0.1:8080".into()),
            ("HTTPS_PROXY".into(), "http://127.0.0.1:8443".into()),
            (
                "NO_PROXY".into(),
                "localhost,127.0.0.0/8,[::1],.internal.test,exact.test:9000".into(),
            ),
        ];
        let cfg = TransportConfig {
            proxy: ProxyMode::Environment,
            ca_certs: Vec::new(),
            use_env_ca: false,
        };
        let validated = cfg.validate_with_env(&env)?;
        assert!(validated.is_proxied());
        assert_eq!(
            validated.proxy_for_url("https://api.example.com/")?,
            Some("http://127.0.0.1:8443/".into())
        );
        assert_eq!(
            validated.proxy_for_url("http://api.example.com/")?,
            Some("http://127.0.0.1:8080/".into())
        );
        // NO_PROXY bypasses proxy for loopback, CIDR, domain suffix, and host:port match.
        for bypassed in [
            "https://localhost:8443/",
            "https://127.0.0.1:8443/",
            "https://127.10.20.30/",
            "https://[::1]:8443/",
            "https://svc.internal.test/",
            "https://exact.test:9000/",
        ] {
            assert_eq!(
                validated.proxy_for_url(bypassed)?,
                None,
                "expected NO_PROXY bypass for {bypassed}"
            );
        }
        // Non-matching port does not bypass.
        assert!(
            validated
                .proxy_for_url("https://exact.test:9001/")?
                .is_some()
        );

        // HTTP_PROXY alone must NOT proxy https:// targets.
        let http_only =
            cfg.validate_with_env(&[("HTTP_PROXY".into(), "http://127.0.0.1:8080".into())])?;
        assert_eq!(http_only.proxy_for_url("https://api.example.com/")?, None);
        assert!(
            http_only
                .proxy_for_url("http://api.example.com/")?
                .is_some()
        );

        // Unsupported env proxy scheme fails closed with InvalidProxy.
        let bad_env =
            cfg.validate_with_env(&[("HTTPS_PROXY".into(), "socks5://127.0.0.1:1080".into())])?;
        assert!(matches!(
            bad_env.proxy_for_url("https://api.example.com/"),
            Err(Error::InvalidProxy(_))
        ));
        Ok(())
    }

    #[test]
    fn invalid_empty_corrupt_der_and_over_cap_ca_bundles_fail_closed_without_path_leaks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("secret-dir-missing.pem");
        let empty = dir.path().join("empty.pem");
        let bogus = dir.path().join("bogus.pem");
        let bad_der_pem = dir.path().join("bad-der.pem");
        std::fs::write(&empty, b"")?;
        std::fs::write(&bogus, b"not a pem certificate")?;
        // Valid base64 PEM framing containing invalid X.509 DER bytes must fail closed.
        std::fs::write(
            &bad_der_pem,
            b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        )?;

        // Direct witnesses for open_regular_file, load_pem_bundle, and parse_pem_certificates.
        assert!(matches!(
            open_regular_file(&missing),
            Err(Error::InvalidCaCert(_))
        ));
        assert!(matches!(
            load_pem_bundle(dir.path()),
            Err(Error::InvalidCaCert(_))
        ));
        #[cfg(unix)]
        {
            assert!(matches!(
                load_pem_bundle(Path::new("/dev/null")),
                Err(Error::InvalidCaCert(_))
            ));
        }
        let missing_err = load_pem_bundle(&missing);
        assert!(matches!(missing_err, Err(Error::InvalidCaCert(_))));
        if let Err(err) = missing_err {
            assert!(!err.to_string().contains("secret-dir-missing"));
        }
        assert!(matches!(
            load_pem_bundle(&empty),
            Err(Error::InvalidCaCert(_))
        ));
        assert!(matches!(
            parse_pem_certificates(
                b"-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n"
            ),
            Err(Error::InvalidCaCert(_))
        ));
        assert!(matches!(
            parse_pem_certificates(
                b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n"
            ),
            Err(Error::InvalidCaCert(_))
        ));

        for path in [&missing, &empty, &bogus, &bad_der_pem] {
            let cfg = TransportConfig {
                proxy: ProxyMode::None,
                ca_certs: vec![path.clone()],
                use_env_ca: false,
            };
            assert!(
                matches!(cfg.validate_with_env(&[]), Err(Error::InvalidCaCert(_))),
                "expected InvalidCaCert for {}",
                path.display()
            );
        }

        // Combined explicit --ca-cert + env CA files cannot exceed MAX_CA_CERT_FILES.
        let combined_over_cap = TransportConfig {
            proxy: ProxyMode::None,
            ca_certs: (0..MAX_CA_CERT_FILES)
                .map(|i| dir.path().join(format!("c{i}.pem")))
                .collect(),
            use_env_ca: true,
        };
        let env_extra = vec![(
            "CURL_CA_BUNDLE".into(),
            dir.path().join("extra.pem").display().to_string(),
        )];
        assert!(matches!(
            combined_over_cap.validate_with_env(&env_extra),
            Err(Error::InvalidCaCert(_))
        ));

        // Direct negative witnesses for apply_to_reqwest_with_proxy and build_rustls_config.
        let bad_der_transport = ValidatedTransport {
            proxy: ValidatedProxy::None,
            der_certs: vec![CertificateDer::from(vec![1, 2, 3, 4])],
        };
        assert!(matches!(
            bad_der_transport.apply_to_reqwest_with_proxy(reqwest::Client::builder(), None),
            Err(Error::InvalidCaCert(_))
        ));
        assert!(matches!(
            bad_der_transport.build_rustls_config(),
            Err(Error::InvalidCaCert(_))
        ));
        Ok(())
    }

    #[test]
    fn system_certificates_reload_without_holding_lock_and_trim_when_expired() {
        let cert = |byte| vec![CertificateDer::from(vec![byte])];
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let cache: Mutex<Option<(Instant, Roots)>> = Mutex::new(None);
        let mut loads = 0;
        let mut ask = |now, found: Vec<CertificateDer<'static>>| {
            let roots = load_system_roots_with(&cache, now, || {
                // Verify the mutex is NOT held while loading OS certificates.
                assert!(cache.try_lock().is_ok());
                loads += 1;
                found
            });
            (roots.first().map(|cert| cert.to_vec()), loads)
        };
        // Nothing found: the next client asks the system again.
        assert_eq!(ask(at(0), Vec::new()), (None, 1));
        assert_eq!(ask(at(1), cert(1)), (Some(vec![1]), 2));
        // Kept for 60 seconds, then a changed system store is picked up.
        assert_eq!(ask(at(60), cert(2)), (Some(vec![1]), 2));
        assert_eq!(ask(at(61), cert(2)), (Some(vec![2]), 3));
        // Idle trim keeps fresh entries and drops expired ones.
        trim_idle_roots_with(&cache, at(100));
        assert!(
            cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        );
        trim_idle_roots_with(&cache, at(121));
        assert!(
            cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        );
    }

    #[test]
    fn ambient_ssl_cert_file_is_ignored_unless_use_env_ca_is_opted_in() -> Result<(), Error> {
        let env_bad = vec![(
            "SSL_CERT_FILE".into(),
            "/nonexistent/ambient-poison-ca.pem".into(),
        )];
        let default_cfg = TransportConfig::default();
        let validated = default_cfg.validate_with_env(&env_bad)?;
        assert!(validated.der_certs.is_empty());
        // Direct OS root loader never consults ambient SSL_CERT_FILE.
        assert!(!load_os_native_certs().is_empty());

        let opt_in = TransportConfig {
            use_env_ca: true,
            ..TransportConfig::default()
        };
        let err = opt_in.validate_with_env(&env_bad);
        assert!(matches!(err, Err(Error::InvalidCaCert(_))));
        Ok(())
    }
}
