//! Tier-2 atomic `0600` non-secret account and configured-quota registry.
//!
//! Stores strictly non-secret metadata (`#[serde(deny_unknown_fields)]` rejects
//! `api_key`, `token`, `access_token`, `refresh_token`, `secret`, `password`).
//! Refuses symlinks, non-regular files, and oversized payloads (`512 KiB` cap).

use super::model::{
    AuthMode, MAX_ACCOUNTS, PlanTier, ProviderAccount, QuotaHealth, QuotaProvenance, QuotaSnapshot,
    QuotaWindow, WindowKind, canonical_provider_id, sanitize_slug,
};
use crate::now_utc_rfc3339_ms;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Maximum serialized registry JSON size (`512 KiB`).
pub const MAX_REGISTRY_BYTES: usize = 512 * 1024;
const REGISTRY_SCHEMA: &str = "wirepulse.accounts/v1";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredQuota {
    pub kind: WindowKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_utc: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    pub provider_id: String,
    pub account_id: String,
    pub display_label: String,
    pub auth_mode: AuthMode,
    pub plan_tier: PlanTier,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_expires_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configured_windows: Vec<ConfiguredQuota>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Input parameters for registering or updating one non-secret account slot.
#[derive(Clone, Debug)]
pub struct RegistryAccountInput {
    pub provider_id: String,
    pub account_id: String,
    pub display_label: Option<String>,
    pub auth_mode: AuthMode,
    pub plan_tier: PlanTier,
    pub active: bool,
    pub remaining_pct: Option<f64>,
    pub note: Option<String>,
}

/// On-disk `0600` non-secret multi-account registry.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistry {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default)]
    pub accounts: Vec<RegistryEntry>,
}

fn default_schema() -> String {
    REGISTRY_SCHEMA.to_owned()
}

impl AccountRegistry {
    pub fn upsert(&mut self, input: RegistryAccountInput) -> Result<(String, String), String> {
        let provider_id = canonical_provider_id(&input.provider_id);
        let account_id = sanitize_slug(&input.account_id);
        if provider_id.is_empty() || account_id.is_empty() {
            return Err("provider_id and account_id must be non-empty".into());
        }
        let label = input
            .display_label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| account_id.clone());
        let mut windows = Vec::new();
        if let Some(pct) = input.remaining_pct {
            if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                return Err("remaining_pct must be between 0 and 100".into());
            }
            windows.push(ConfiguredQuota {
                kind: WindowKind::Rolling5h,
                limit: Some(100.0),
                used: Some(((100.0 - pct) * 10.0).round() / 10.0),
                remaining_pct: Some((pct * 10.0).round() / 10.0),
                resets_at_utc: None,
            });
        }
        if input.active {
            for existing in &mut self.accounts {
                if existing.provider_id == provider_id {
                    existing.active = false;
                }
            }
        }
        let key = (provider_id.clone(), account_id.clone());
        let entry = RegistryEntry {
            provider_id: provider_id.clone(),
            account_id: account_id.clone(),
            display_label: label,
            auth_mode: input.auth_mode,
            plan_tier: input.plan_tier,
            active: input.active,
            oauth_expires_at_utc: None,
            configured_windows: windows,
            note: input.note,
        };
        if let Some(slot) = self
            .accounts
            .iter_mut()
            .find(|a| a.provider_id == provider_id && a.account_id == account_id)
        {
            *slot = entry;
            return Ok(key);
        }
        if self.accounts.len() >= MAX_ACCOUNTS {
            return Err(format!("Account registry cap ({MAX_ACCOUNTS}) reached"));
        }
        self.accounts.push(entry);
        Ok(key)
    }

    pub fn remove(&mut self, provider_id: &str, account_id: &str) -> bool {
        let prov = canonical_provider_id(provider_id);
        let acct = sanitize_slug(account_id);
        let before = self.accounts.len();
        self.accounts
            .retain(|a| !(a.provider_id == prov && a.account_id == acct));
        self.accounts.len() < before
    }

    pub fn to_accounts_and_quotas(&self) -> (Vec<ProviderAccount>, Vec<QuotaSnapshot>) {
        let mut accounts = Vec::with_capacity(self.accounts.len());
        let mut quotas = Vec::with_capacity(self.accounts.len());
        let now = now_utc_rfc3339_ms();
        for entry in &self.accounts {
            let acct = ProviderAccount {
                provider_id: entry.provider_id.clone(),
                account_id: entry.account_id.clone(),
                display_label: entry.display_label.clone(),
                auth_mode: entry.auth_mode,
                harness_source: "registry".into(),
                plan_tier: entry.plan_tier.clone(),
                active: entry.active,
                oauth_expires_at_utc: entry.oauth_expires_at_utc.clone(),
                oauth_ttl_secs: entry
                    .oauth_expires_at_utc
                    .as_deref()
                    .and_then(|s| s.parse::<Timestamp>().ok())
                    .map(|ts| ts.as_second().saturating_sub(Timestamp::now().as_second())),
                credentials_present: entry.auth_mode != AuthMode::None,
            }
            .normalize();
            let windows: Vec<QuotaWindow> = entry
                .configured_windows
                .iter()
                .map(|w| QuotaWindow {
                    kind: w.kind,
                    used: w.used,
                    limit: w.limit,
                    remaining_pct: w.remaining_pct,
                    resets_at_utc: w.resets_at_utc.clone(),
                    reset_secs: None,
                })
                .collect();
            let provenance = if windows.is_empty() {
                QuotaProvenance::Unavailable
            } else {
                QuotaProvenance::ConfiguredEstimate
            };
            let mut snap = QuotaSnapshot {
                provider_id: acct.provider_id.clone(),
                account_id: acct.account_id.clone(),
                plan_tier: acct.plan_tier.clone(),
                active: acct.active,
                observed_at_utc: now.clone(),
                provenance,
                health: if windows.is_empty() {
                    QuotaHealth::Unknown
                } else {
                    QuotaHealth::Healthy
                },
                oauth_ttl_secs: acct.oauth_ttl_secs,
                windows,
                note: entry.note.clone(),
            };
            snap.derive_health();
            accounts.push(acct);
            quotas.push(snap);
        }
        (accounts, quotas)
    }
}

/// Default non-secret account registry path (`~/.wirepulse/accounts.json`).
pub fn default_registry_path() -> Option<PathBuf> {
    let home = env::home_dir().filter(|p| p.is_absolute())?;
    Some(home.join(".wirepulse").join("accounts.json"))
}

pub(crate) fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let sym = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
    if !sym.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular or symlink file {}",
            path.display()
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_nonblock_flags());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular file {}", path.display()));
    }
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > cap {
        return Err(format!(
            "File {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max_bytes));
    let mut limited = file.take(cap.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    Ok(buf)
}

#[cfg(unix)]
const fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100 | 0x0004 // O_NOFOLLOW | O_NONBLOCK on BSD/macOS
    }
    #[cfg(target_os = "linux")]
    {
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        {
            0o100000 | 0o4000
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
        {
            0o400000 | 0o4000
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        0
    }
}

/// Load the default account registry (returns an empty registry if missing).
pub fn load_registry() -> Result<AccountRegistry, String> {
    let Some(path) = default_registry_path() else {
        return Ok(AccountRegistry::default());
    };
    load_registry_from(&path)
}

/// Load an account registry from an explicit path (returns empty if missing).
pub fn load_registry_from(path: &Path) -> Result<AccountRegistry, String> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(AccountRegistry::default());
    }
    let bytes = read_regular_bounded(path, MAX_REGISTRY_BYTES)?;
    let mut reg: AccountRegistry = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid account registry {}: {e}", path.display()))?;
    if reg.accounts.len() > MAX_ACCOUNTS {
        return Err(format!(
            "Account registry exceeds maximum {MAX_ACCOUNTS} entries"
        ));
    }
    if reg.schema.is_empty() {
        reg.schema = REGISTRY_SCHEMA.to_owned();
    }
    Ok(reg)
}

/// Atomically save the default account registry with `0600` permissions.
pub fn save_registry(registry: &AccountRegistry) -> Result<PathBuf, String> {
    let path = default_registry_path().ok_or_else(|| "No home directory".to_owned())?;
    save_registry_to(&path, registry)?;
    Ok(path)
}

/// Atomically save an account registry to an explicit path with `0600`
/// permissions and symlink refusal.
pub fn save_registry_to(path: &Path, registry: &AccountRegistry) -> Result<(), String> {
    let payload = serde_json::to_vec_pretty(registry)
        .map_err(|e| format!("Failed serializing account registry: {e}"))?;
    if payload.len() > MAX_REGISTRY_BYTES {
        return Err(format!(
            "Account registry exceeds {MAX_REGISTRY_BYTES} byte cap"
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid account registry path".to_owned())?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if !meta.file_type().is_dir() {
            return Err("Registry directory cannot be a symbolic link or non-directory".into());
        }
    } else {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .map_err(|e| format!("Cannot create registry directory: {e}"))?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err("Account registry target cannot be a symbolic link".into());
    }
    let tmp_name = format!(
        ".accounts.{}.{}.tmp",
        std::process::id(),
        Timestamp::now().as_nanosecond()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file: File = opts
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create temporary registry file: {e}"))?;
    if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        let _removed: std::io::Result<()> = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing account registry: {err}"));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _removed: std::io::Result<()> = fs::remove_file(&tmp_path);
        return Err(format!("Failed installing account registry: {err}"));
    }
    Ok(())
}
