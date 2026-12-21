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
use std::sync::Arc;

/// Maximum number of explicit and environment CA bundle files accepted per invocation.
pub const MAX_CA_CERT_FILES: usize = 8;
/// Maximum size in bytes of any single PEM CA bundle read from disk (4 MiB).
pub const MAX_CA_CERT_BYTES: usize = 4 * 1024 * 1024;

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

        let mut pem_bundles = Vec::with_capacity(all_paths.len());
        let mut der_certs = Vec::new();
        for path in &all_paths {
            let (raw, parsed) = load_pem_bundle(path)?;
            pem_bundles.push(raw);
            der_certs.extend(parsed);
        }

        Ok(ValidatedTransport {
            proxy,
            pem_bundles,
            der_certs,
        })
    }
}

#[derive(Clone)]
enum ValidatedProxy {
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
#[derive(Clone, Debug)]
pub struct ValidatedTransport {
    proxy: ValidatedProxy,
    pem_bundles: Vec<Vec<u8>>,
    der_certs: Vec<CertificateDer<'static>>,
}

impl Default for ValidatedTransport {
    fn default() -> Self {
        Self {
            proxy: ValidatedProxy::None,
            pem_bundles: Vec::new(),
            der_certs: Vec::new(),
        }
    }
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
        mut builder: reqwest::ClientBuilder,
        effective_proxy: Option<&str>,
    ) -> Result<reqwest::ClientBuilder, Error> {
        // Always disable ambient proxy discovery so direct targets can never
        // silently bypass SSRF checks or proxy accounting.
        builder = builder.no_proxy();
        if let Some(url) = effective_proxy {
            let proxy = reqwest::Proxy::all(url)
                .map_err(|_| Error::InvalidProxy("Proxy URL is not supported".into()))?;
            builder = builder.proxy(proxy);
        }
        for pem in &self.pem_bundles {
            let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|_| {
                Error::InvalidCaCert("Failed to register PEM CA bundle with HTTP client".into())
            })?;
            if certs.is_empty() {
                return Err(Error::InvalidCaCert(
                    "PEM CA bundle contains no valid certificates".into(),
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        Ok(builder)
    }

    /// Build a `rustls::ClientConfig` combining system root certificates with
    /// any validated additive PEM certificates.
    ///
    /// Note: `rustls-native-certs` follows OpenSSL convention when `SSL_CERT_FILE`
    /// or `SSL_CERT_DIR` is present in the environment; `--ca-cert` and
    /// `CURL_CA_BUNDLE` are always added on top of the loaded store.
    pub(crate) fn build_rustls_config(&self) -> Result<Arc<rustls::ClientConfig>, Error> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            drop(roots.add(cert));
        }
        for cert in &self.der_certs {
            roots.add(cert.clone()).map_err(|_| {
                Error::InvalidCaCert("Rejected invalid X.509 certificate in CA bundle".into())
            })?;
        }
        if roots.is_empty() {
            return Err(Error::InvalidCaCert(
                "No usable root certificates found in OS store or CA bundles".into(),
            ));
        }
        // Reuse the ring backend already locked by reqwest without adding aws-lc-rs.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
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
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| Error::InvalidProxy("Invalid proxy URL syntax".into()))?;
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
/// Error messages intentionally omit filesystem paths to preserve `--privacy`.
pub(crate) fn load_pem_bundle(
    path: &Path,
) -> Result<(Vec<u8>, Vec<CertificateDer<'static>>), Error> {
    let file = File::open(path).map_err(|err| {
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => "file does not exist",
            std::io::ErrorKind::PermissionDenied => "permission denied",
            _ => "cannot open file",
        };
        Error::InvalidCaCert(format!("Cannot open CA bundle: {kind}"))
    })?;
    let mut raw = Vec::new();
    let cap = u64::try_from(MAX_CA_CERT_BYTES + 1).unwrap_or(u64::MAX);
    file.take(cap)
        .read_to_end(&mut raw)
        .map_err(|_| Error::InvalidCaCert("Cannot read CA bundle".into()))?;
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
    Ok((raw, certs))
}

/// Parse PEM certificate blocks and validate each DER payload against a
/// `rustls::RootCertStore` so malformed X.509 certificates always fail closed.
pub(crate) fn parse_pem_certificates(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>, Error> {
    let mut certs = Vec::new();
    let mut verifier = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(raw) {
        let cert = item.map_err(|_| {
            Error::InvalidCaCert("CA bundle contains malformed PEM certificate data".into())
        })?;
        verifier.add(cert.clone()).map_err(|_| {
            Error::InvalidCaCert("CA bundle contains invalid X.509 certificate data".into())
        })?;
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

        // Direct witnesses for load_pem_bundle and parse_pem_certificates.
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
        let bad_pem_transport = ValidatedTransport {
            proxy: ValidatedProxy::None,
            pem_bundles: vec![b"not a pem".to_vec()],
            der_certs: Vec::new(),
        };
        assert!(matches!(
            bad_pem_transport.apply_to_reqwest_with_proxy(reqwest::Client::builder(), None),
            Err(Error::InvalidCaCert(_))
        ));
        let bad_der_transport = ValidatedTransport {
            proxy: ValidatedProxy::None,
            pem_bundles: Vec::new(),
            der_certs: vec![CertificateDer::from(vec![1, 2, 3, 4])],
        };
        assert!(matches!(
            bad_der_transport.build_rustls_config(),
            Err(Error::InvalidCaCert(_))
        ));
        Ok(())
    }
}
