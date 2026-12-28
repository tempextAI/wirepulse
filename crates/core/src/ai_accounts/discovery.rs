//! Tier-1 and Tier-2 multi-account and active-quota discovery coordinator.
//!
//! Combines the `0600` non-secret account registry with read-only delegated
//! subprocess checks (`claude auth status --json`, `opencode auth list`,
//! `gh auth status`), non-secret `~/.gemini/google_accounts.json`, and optional
//! loopback-only Ollama `/api/ps`. Never reads OAuth tokens or API keys.

use super::{
    model::{
        MAX_ACCOUNTS, ProviderAccount, QuotaHealth, QuotaProvenance, QuotaSnapshot,
        canonical_provider_id,
    },
    parsers::{
        parse_claude_auth_status_json, parse_gemini_google_accounts_json, parse_gh_auth_status,
        parse_ollama_ps_json, parse_opencode_auth_list,
    },
    registry::{load_registry_from, read_regular_bounded},
};
use crate::now_utc_rfc3339_ms;
use crate::proc_contain::{find_on_path, run_bounded_readonly};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    time::Duration,
};

const CMD_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_CMD_BYTES: usize = 256 * 1024;
const MAX_GEMINI_ACCOUNTS_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, Default)]
pub struct DiscoveryOptions {
    /// When true, skip subprocess checks and read only the local `0600` registry
    /// and non-secret `~/.gemini/google_accounts.json`.
    pub offline: bool,
    /// When true, mask all account IDs and display labels.
    pub privacy: bool,
    /// Optional provider filter (e.g. `google`, `anthropic`, `openai`).
    pub provider_filter: Option<String>,
    /// Override registry path (for isolated tests).
    pub registry_path: Option<PathBuf>,
    /// Override home directory (for isolated tests).
    pub home_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiscoveryReport {
    pub observed_at_utc: String,
    pub offline: bool,
    pub privacy: bool,
    pub sources_checked: Vec<String>,
    pub accounts: Vec<ProviderAccount>,
    pub quotas: Vec<QuotaSnapshot>,
}

fn upsert_account(map: &mut BTreeMap<(String, String), ProviderAccount>, acct: ProviderAccount) {
    if map.len() >= MAX_ACCOUNTS
        && !map.contains_key(&(acct.provider_id.clone(), acct.account_id.clone()))
    {
        return;
    }
    let key = (acct.provider_id.clone(), acct.account_id.clone());
    match map.get_mut(&key) {
        Some(existing) => {
            if existing.harness_source == "registry" {
                // Keep operator-curated tier/label from registry, enrich live TTL/active.
                if existing.oauth_ttl_secs.is_none() {
                    existing.oauth_ttl_secs = acct.oauth_ttl_secs;
                }
                if existing.oauth_expires_at_utc.is_none() {
                    existing.oauth_expires_at_utc = acct.oauth_expires_at_utc;
                }
                existing.credentials_present |= acct.credentials_present;
            } else {
                *existing = acct;
            }
        }
        None => {
            map.insert(key, acct);
        }
    }
}

fn upsert_quota(map: &mut BTreeMap<(String, String), QuotaSnapshot>, snap: QuotaSnapshot) {
    let key = (snap.provider_id.clone(), snap.account_id.clone());
    match map.get_mut(&key) {
        Some(existing) => {
            if !snap.windows.is_empty() {
                existing.windows.extend(snap.windows);
                if matches!(
                    existing.provenance,
                    QuotaProvenance::Unavailable | QuotaProvenance::ConfiguredEstimate
                ) {
                    existing.provenance = snap.provenance;
                }
            }
            if existing.oauth_ttl_secs.is_none() {
                existing.oauth_ttl_secs = snap.oauth_ttl_secs;
            }
            existing.derive_health();
        }
        None => {
            map.insert(key, snap);
        }
    }
}

fn read_gemini_accounts_in_home(home: &Path) -> Vec<ProviderAccount> {
    let dir = home.join(".gemini");
    let Ok(dir_meta) = std::fs::symlink_metadata(&dir) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Vec::new();
    }
    let path = dir.join("google_accounts.json");
    let Ok(bytes) = read_regular_bounded(&path, MAX_GEMINI_ACCOUNTS_BYTES) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    parse_gemini_google_accounts_json(text).unwrap_or_default()
}

async fn run_tier1_subprocesses(
    sources: &mut Vec<String>,
    accounts: &mut BTreeMap<(String, String), ProviderAccount>,
    quotas: &mut BTreeMap<(String, String), QuotaSnapshot>,
) {
    if let Some(claude) = find_on_path("claude") {
        sources.push("claude-cli".into());
        if let Ok((_ok, out)) = run_bounded_readonly(
            &claude,
            &["auth", "status", "--json"],
            CMD_TIMEOUT,
            MAX_CMD_BYTES,
            true,
        )
        .await
            && let Some((acct, snap)) = parse_claude_auth_status_json(&out)
        {
            upsert_account(accounts, acct);
            upsert_quota(quotas, snap);
        }
    }
    if let Some(oc) = find_on_path("opencode") {
        sources.push("opencode".into());
        if let Ok((_ok, out)) =
            run_bounded_readonly(&oc, &["auth", "list"], CMD_TIMEOUT, MAX_CMD_BYTES, true).await
        {
            for acct in parse_opencode_auth_list(&out) {
                upsert_account(accounts, acct);
            }
        }
    }
    if let Some(gh) = find_on_path("gh") {
        sources.push("gh-cli".into());
        if let Ok((_ok, out)) =
            run_bounded_readonly(&gh, &["auth", "status"], CMD_TIMEOUT, MAX_CMD_BYTES, true).await
        {
            for acct in parse_gh_auth_status(&out) {
                upsert_account(accounts, acct);
            }
        }
    }
    if let Some(ollama) = find_on_path("ollama") {
        sources.push("ollama-cli".into());
        if let Ok((ok, out)) =
            run_bounded_readonly(&ollama, &["ps"], CMD_TIMEOUT, MAX_CMD_BYTES, true).await
            && ok
            && out.lines().count() > 1
            && let Some((acct, snap)) = parse_ollama_ps_json("{\"models\":[]}")
        {
            let loaded = out.lines().count().saturating_sub(1);
            let mut a = acct;
            a.display_label = format!("Ollama local ({loaded} loaded)");
            let mut q = snap;
            q.note = Some(format!("{loaded} model(s) resident on local Ollama"));
            upsert_account(accounts, a);
            upsert_quota(quotas, q);
        }
    }
}

/// Discover multi-account slots and active quota snapshots from Tier-2 registry
/// and optional Tier-1 delegated local harnesses.
pub async fn discover_accounts_and_quotas(
    options: &DiscoveryOptions,
) -> Result<DiscoveryReport, String> {
    let mut sources = Vec::with_capacity(8);
    let mut accounts: BTreeMap<(String, String), ProviderAccount> = BTreeMap::new();
    let mut quotas: BTreeMap<(String, String), QuotaSnapshot> = BTreeMap::new();

    let home = options
        .home_dir
        .clone()
        .or_else(|| env::home_dir().filter(|p| p.is_absolute()));
    let reg_path = options.registry_path.clone().or_else(|| {
        home.as_ref()
            .map(|h| h.join(".wirepulse").join("accounts.json"))
    });

    if let Some(path) = reg_path.as_deref() {
        sources.push("registry".into());
        let reg = load_registry_from(path)?;
        let (reg_accts, reg_quotas) = reg.to_accounts_and_quotas();
        for a in reg_accts {
            upsert_account(&mut accounts, a);
        }
        for q in reg_quotas {
            upsert_quota(&mut quotas, q);
        }
    }

    if let Some(h) = home.as_deref() {
        let gemini_accts = read_gemini_accounts_in_home(h);
        if !gemini_accts.is_empty() {
            sources.push("gemini-accounts-json".into());
            for a in gemini_accts {
                upsert_account(&mut accounts, a);
            }
        }
    }

    if !options.offline {
        run_tier1_subprocesses(&mut sources, &mut accounts, &mut quotas).await;
    }

    let now = now_utc_rfc3339_ms();
    // Ensure every account has a corresponding quota entry.
    for (key, acct) in &accounts {
        if !quotas.contains_key(key) {
            let mut snap = QuotaSnapshot {
                provider_id: acct.provider_id.clone(),
                account_id: acct.account_id.clone(),
                plan_tier: acct.plan_tier.clone(),
                active: acct.active,
                observed_at_utc: now.clone(),
                provenance: QuotaProvenance::Unavailable,
                health: if acct.credentials_present {
                    QuotaHealth::Unknown
                } else {
                    QuotaHealth::ExpiredAuth
                },
                oauth_ttl_secs: acct.oauth_ttl_secs,
                windows: Vec::new(),
                note: Some(format!("Discovered via {}", acct.harness_source)),
            };
            snap.derive_health();
            quotas.insert(key.clone(), snap);
        }
    }

    let filter = options
        .provider_filter
        .as_deref()
        .map(canonical_provider_id);

    let mut out_accounts: Vec<ProviderAccount> = accounts
        .into_values()
        .filter(|a| filter.as_deref().is_none_or(|f| a.provider_id == f))
        .collect();
    let mut out_quotas: Vec<QuotaSnapshot> = quotas
        .into_values()
        .filter(|q| filter.as_deref().is_none_or(|f| q.provider_id == f))
        .collect();

    if options.privacy {
        for a in &mut out_accounts {
            a.redact();
        }
        for q in &mut out_quotas {
            q.redact();
        }
    }

    Ok(DiscoveryReport {
        observed_at_utc: now,
        offline: options.offline,
        privacy: options.privacy,
        sources_checked: sources,
        accounts: out_accounts,
        quotas: out_quotas,
    })
}
