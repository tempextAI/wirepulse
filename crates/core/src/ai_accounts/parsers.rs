//! Pure Tier-1 and Tier-3 parsers for local CLI auth/usage outputs, ACP
//! `auth/status` replies, non-secret account indexes, and rate-limit headers.

use super::model::{
    AuthMode, PlanTier, ProviderAccount, QuotaHealth, QuotaProvenance, QuotaSnapshot, QuotaWindow,
    WindowKind, canonical_provider_id, sanitize_slug,
};
use crate::now_utc_rfc3339_ms;
use jiff::Timestamp;
use serde_json::Value;

fn parse_ttl_from_rfc3339(expires_at: Option<&str>) -> Option<i64> {
    let ts: Timestamp = expires_at?.trim().parse().ok()?;
    let now = Timestamp::now();
    Some(ts.as_second().saturating_sub(now.as_second()))
}

fn parse_duration_hint_secs(text: &str) -> Option<i64> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("expired") {
        return Some(0);
    }
    let mut total: i64 = 0;
    let mut found = false;
    for token in lower.split(|c: char| !(c.is_ascii_alphanumeric())) {
        if token.len() < 2 {
            continue;
        }
        let (num_part, unit) = token.split_at(token.len() - 1);
        let Ok(n) = num_part.parse::<i64>() else {
            continue;
        };
        let mult = match unit {
            "d" => 86_400,
            "h" => 3_600,
            "m" => 60,
            "s" => 1,
            _ => continue,
        };
        total = total.saturating_add(n.saturating_mul(mult));
        found = true;
    }
    found.then_some(total)
}

/// Parse `claude auth status --json` output including `planTier` (`max_20x`,
/// `max_5x`, `pro`, `free`) and `loginExpiresAt`.
pub fn parse_claude_auth_status_json(raw: &str) -> Option<(ProviderAccount, QuotaSnapshot)> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let logged_in = val.get("loggedIn").and_then(Value::as_bool)?;
    let plan_raw = val
        .get("planTier")
        .and_then(Value::as_str)
        .or_else(|| val.get("subscriptionType").and_then(Value::as_str))
        .unwrap_or("unknown");
    let tier = PlanTier::parse_str(plan_raw);
    let expires_at = val
        .get("loginExpiresAt")
        .or_else(|| val.get("expiresAt"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let ttl_secs = parse_ttl_from_rfc3339(expires_at.as_deref());
    let acct_id = val
        .get("accountUuid")
        .or_else(|| val.get("email"))
        .and_then(Value::as_str)
        .map(sanitize_slug)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("claude-{}", tier.label()));
    let account = ProviderAccount {
        provider_id: "anthropic".into(),
        account_id: acct_id.clone(),
        display_label: format!("Claude ({})", tier.label()),
        auth_mode: if logged_in {
            AuthMode::OAuth
        } else {
            AuthMode::None
        },
        harness_source: "claude-cli".into(),
        plan_tier: tier.clone(),
        active: logged_in,
        oauth_expires_at_utc: expires_at,
        oauth_ttl_secs: ttl_secs,
        credentials_present: logged_in,
    }
    .normalize();
    let mut quota = QuotaSnapshot {
        provider_id: account.provider_id.clone(),
        account_id: account.account_id.clone(),
        plan_tier: tier,
        active: logged_in,
        observed_at_utc: now_utc_rfc3339_ms(),
        provenance: QuotaProvenance::VerifiedCli,
        health: if logged_in {
            QuotaHealth::Healthy
        } else {
            QuotaHealth::ExpiredAuth
        },
        oauth_ttl_secs: ttl_secs,
        windows: Vec::new(),
        note: Some("Derived from claude auth status --json".into()),
    };
    quota.derive_health();
    Some((account, quota))
}

/// Parse `~/.gemini/google_accounts.json` (`{"active": "...", "old": [...]}`)
/// without reading any OAuth token files. Supports multi-email Google Ultra slots.
pub fn parse_gemini_google_accounts_json(raw: &str) -> Result<Vec<ProviderAccount>, String> {
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid JSON: {e}"))?;
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Some(active) = val.get("active").and_then(Value::as_str) {
        let slug = sanitize_slug(active);
        if !slug.is_empty() && seen.insert(slug.clone()) {
            out.push(
                ProviderAccount {
                    provider_id: "google".into(),
                    account_id: slug.clone(),
                    display_label: slug,
                    auth_mode: AuthMode::OAuth,
                    harness_source: "gemini-cli".into(),
                    plan_tier: PlanTier::Ultra,
                    active: true,
                    oauth_expires_at_utc: None,
                    oauth_ttl_secs: None,
                    credentials_present: true,
                }
                .normalize(),
            );
        }
    }
    if let Some(old_arr) = val.get("old").and_then(Value::as_array) {
        for item in old_arr.iter().take(64) {
            let Some(raw_id) = item.as_str() else {
                continue;
            };
            let slug = sanitize_slug(raw_id);
            if slug.is_empty() || !seen.insert(slug.clone()) {
                continue;
            }
            out.push(
                ProviderAccount {
                    provider_id: "google".into(),
                    account_id: slug.clone(),
                    display_label: slug,
                    auth_mode: AuthMode::OAuth,
                    harness_source: "gemini-cli".into(),
                    plan_tier: PlanTier::Ultra,
                    active: false,
                    oauth_expires_at_utc: None,
                    oauth_ttl_secs: None,
                    credentials_present: true,
                }
                .normalize(),
            );
        }
    }
    Ok(out)
}

/// Parse `gh auth status` text output into multiple GitHub account slots.
pub fn parse_gh_auth_status(raw: &str) -> Vec<ProviderAccount> {
    let mut out = Vec::new();
    let mut current_user: Option<String> = None;
    let mut current_active = false;
    let flush = |user: &mut Option<String>, active: &mut bool, dest: &mut Vec<ProviderAccount>| {
        if let Some(u) = user.take() {
            dest.push(
                ProviderAccount {
                    provider_id: "github".into(),
                    account_id: u.clone(),
                    display_label: u,
                    auth_mode: AuthMode::OAuth,
                    harness_source: "gh-cli".into(),
                    plan_tier: PlanTier::CodingPlan,
                    active: *active,
                    oauth_expires_at_utc: None,
                    oauth_ttl_secs: None,
                    credentials_present: true,
                }
                .normalize(),
            );
        }
        *active = false;
    };
    for line in raw.lines().take(512) {
        let trimmed = line.trim();
        if let Some(idx) = trimmed.find("account ") {
            flush(&mut current_user, &mut current_active, &mut out);
            let after = &trimmed[idx + "account ".len()..];
            if let Some(name) = after.split_whitespace().next() {
                let cleaned = name.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ':'));
                if !cleaned.is_empty() {
                    current_user = Some(cleaned.to_owned());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("- Active account:") {
            current_active = rest.trim().eq_ignore_ascii_case("true");
        }
    }
    flush(&mut current_user, &mut current_active, &mut out);
    out
}

/// Parse `opencode auth list` output supporting multiple entries per provider.
pub fn parse_opencode_auth_list(raw: &str) -> Vec<ProviderAccount> {
    let mut out = Vec::new();
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for line in raw.lines().take(256) {
        let cleaned = line
            .trim()
            .trim_start_matches(['●', '•', '-', '*', '✓', ' ']);
        if cleaned.is_empty() || cleaned.starts_with("Credentials") || cleaned.starts_with("Auth") {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        let auth_mode = if lower.contains("oauth") {
            AuthMode::OAuth
        } else if lower.contains("api") {
            AuthMode::ApiKeyRef
        } else {
            continue;
        };
        let Some(first) = cleaned.split_whitespace().next() else {
            continue;
        };
        let prov = canonical_provider_id(first);
        if prov.is_empty() {
            continue;
        }
        let n = counts.entry(prov.clone()).or_insert(0);
        *n += 1;
        out.push(
            ProviderAccount {
                provider_id: prov.clone(),
                account_id: format!("opencode-{prov}-{n}"),
                display_label: format!("{first} ({}, slot {n})", auth_mode.as_str()),
                auth_mode,
                harness_source: "opencode".into(),
                plan_tier: PlanTier::Unknown,
                active: true,
                oauth_expires_at_utc: None,
                oauth_ttl_secs: None,
                credentials_present: true,
            }
            .normalize(),
        );
    }
    out
}

/// Parse multi-account `accounts[]` and optional `quota` fields from an ACP
/// `auth/status` JSON reply.
pub fn parse_acp_accounts(
    harness_id: &str,
    provider_hint: &str,
    reply: &Value,
) -> (Vec<ProviderAccount>, Vec<QuotaSnapshot>) {
    let Some(arr) = reply.get("accounts").and_then(Value::as_array) else {
        return (Vec::new(), Vec::new());
    };
    let cap = arr.len().min(32);
    let mut accounts = Vec::with_capacity(cap);
    let mut quotas = Vec::with_capacity(cap);
    let now = now_utc_rfc3339_ms();
    let prov = canonical_provider_id(provider_hint);
    for (idx, item) in arr.iter().take(32).enumerate() {
        let active = item
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(idx == 0);
        let tier = item
            .get("planTier")
            .or_else(|| item.get("plan"))
            .or_else(|| item.get("label"))
            .and_then(Value::as_str)
            .map(PlanTier::parse_str)
            .unwrap_or(PlanTier::Unknown);
        let acct_id = item
            .get("id")
            .or_else(|| item.get("accountId"))
            .and_then(Value::as_str)
            .map(sanitize_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{harness_id}-slot-{}", idx + 1));
        let expires = item
            .get("expiresAt")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let ttl = parse_ttl_from_rfc3339(expires.as_deref());
        let account = ProviderAccount {
            provider_id: prov.clone(),
            account_id: acct_id,
            display_label: format!("{harness_id} ({})", tier.label()),
            auth_mode: AuthMode::AcpSession,
            harness_source: format!("acp:{harness_id}"),
            plan_tier: tier.clone(),
            active,
            oauth_expires_at_utc: expires,
            oauth_ttl_secs: ttl,
            credentials_present: true,
        }
        .normalize();
        if let Some(q) = item.get("quota") {
            let rem_pct = q.get("remaining_pct").and_then(Value::as_f64);
            let reset_secs = q.get("reset_secs").and_then(Value::as_u64);
            let mut snap = QuotaSnapshot {
                provider_id: account.provider_id.clone(),
                account_id: account.account_id.clone(),
                plan_tier: tier,
                active,
                observed_at_utc: now.clone(),
                provenance: QuotaProvenance::VerifiedCli,
                health: QuotaHealth::Healthy,
                oauth_ttl_secs: ttl,
                windows: vec![QuotaWindow {
                    kind: WindowKind::Rolling5h,
                    used: q.get("used").and_then(Value::as_f64),
                    limit: q.get("limit").and_then(Value::as_f64),
                    remaining_pct: rem_pct,
                    resets_at_utc: q
                        .get("resets_at_utc")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    reset_secs,
                }],
                note: Some(format!("ACP quota extension ({harness_id})")),
            };
            snap.derive_health();
            quotas.push(snap);
        }
        accounts.push(account);
    }
    (accounts, quotas)
}

/// Parse local loopback Ollama `/api/ps` JSON into a local account and VRAM quota snapshot.
pub fn parse_ollama_ps_json(raw: &str) -> Option<(ProviderAccount, QuotaSnapshot)> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let models = val.get("models").and_then(Value::as_array)?;
    let mut vram_bytes: u64 = 0;
    for m in models.iter().take(64) {
        vram_bytes = vram_bytes.saturating_add(
            m.get("size_vram")
                .or_else(|| m.get("size"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    }
    let vram_gib = ((vram_bytes as f64) / (1024.0 * 1024.0 * 1024.0) * 100.0).round() / 100.0;
    let account = ProviderAccount {
        provider_id: "ollama".into(),
        account_id: "local-loopback".into(),
        display_label: format!("Ollama local ({} loaded)", models.len()),
        auth_mode: AuthMode::LocalDaemon,
        harness_source: "ollama-loopback".into(),
        plan_tier: PlanTier::Local,
        active: true,
        oauth_expires_at_utc: None,
        oauth_ttl_secs: None,
        credentials_present: true,
    };
    let quota = QuotaSnapshot {
        provider_id: "ollama".into(),
        account_id: "local-loopback".into(),
        plan_tier: PlanTier::Local,
        active: true,
        observed_at_utc: now_utc_rfc3339_ms(),
        provenance: QuotaProvenance::VerifiedCli,
        health: QuotaHealth::Healthy,
        oauth_ttl_secs: None,
        windows: vec![QuotaWindow {
            kind: WindowKind::LocalVram,
            used: Some(vram_gib),
            limit: None,
            remaining_pct: Some(100.0),
            resets_at_utc: None,
            reset_secs: None,
        }],
        note: Some(format!(
            "{} model(s) resident ({vram_gib} GiB VRAM)",
            models.len()
        )),
    };
    Some((account, quota))
}

/// Tier-3 pure parser for `anthropic-ratelimit-*` and `x-ratelimit-*` HTTP
/// response headers (RPM & TPM windows). Never logs or inspects auth headers.
pub fn parse_rate_limit_headers(
    provider_id: &str,
    account_id: &str,
    plan_tier: PlanTier,
    headers: &[(String, String)],
) -> Option<QuotaSnapshot> {
    let find_f64 = |names: &[&str]| -> Option<f64> {
        headers.iter().find_map(|(k, v)| {
            names
                .iter()
                .any(|n| k.eq_ignore_ascii_case(n))
                .then(|| v.trim().parse::<f64>().ok())
                .flatten()
                .filter(|x| x.is_finite() && *x >= 0.0)
        })
    };
    let find_str = |names: &[&str]| -> Option<String> {
        headers.iter().find_map(|(k, v)| {
            names
                .iter()
                .any(|n| k.eq_ignore_ascii_case(n))
                .then(|| v.trim().to_owned())
        })
    };

    let mut windows = Vec::new();
    let req_limit = find_f64(&[
        "anthropic-ratelimit-requests-limit",
        "x-ratelimit-limit-requests",
        "x-ratelimit-limit",
    ]);
    let req_rem = find_f64(&[
        "anthropic-ratelimit-requests-remaining",
        "x-ratelimit-remaining-requests",
        "x-ratelimit-remaining",
    ]);
    let req_reset = find_str(&[
        "anthropic-ratelimit-requests-reset",
        "x-ratelimit-reset-requests",
        "x-ratelimit-reset",
    ]);
    if let (Some(limit), Some(rem)) = (req_limit, req_rem)
        && limit > 0.0
    {
        let pct = ((rem / limit) * 100.0).clamp(0.0, 100.0);
        windows.push(QuotaWindow {
            kind: WindowKind::Rpm,
            used: Some((limit - rem).max(0.0)),
            limit: Some(limit),
            remaining_pct: Some((pct * 10.0).round() / 10.0),
            resets_at_utc: req_reset.clone(),
            reset_secs: req_reset
                .as_deref()
                .and_then(parse_duration_hint_secs)
                .and_then(|v| u64::try_from(v).ok()),
        });
    }

    let tok_limit = find_f64(&[
        "anthropic-ratelimit-tokens-limit",
        "x-ratelimit-limit-tokens",
    ]);
    let tok_rem = find_f64(&[
        "anthropic-ratelimit-tokens-remaining",
        "x-ratelimit-remaining-tokens",
    ]);
    let tok_reset = find_str(&[
        "anthropic-ratelimit-tokens-reset",
        "x-ratelimit-reset-tokens",
    ]);
    if let (Some(limit), Some(rem)) = (tok_limit, tok_rem)
        && limit > 0.0
    {
        let pct = ((rem / limit) * 100.0).clamp(0.0, 100.0);
        windows.push(QuotaWindow {
            kind: WindowKind::Tpm,
            used: Some((limit - rem).max(0.0)),
            limit: Some(limit),
            remaining_pct: Some((pct * 10.0).round() / 10.0),
            resets_at_utc: tok_reset.clone(),
            reset_secs: tok_reset
                .as_deref()
                .and_then(parse_duration_hint_secs)
                .and_then(|v| u64::try_from(v).ok()),
        });
    }

    if windows.is_empty() {
        return None;
    }
    let mut snap = QuotaSnapshot {
        provider_id: canonical_provider_id(provider_id),
        account_id: sanitize_slug(account_id),
        plan_tier,
        active: true,
        observed_at_utc: now_utc_rfc3339_ms(),
        provenance: QuotaProvenance::VerifiedHeader,
        health: QuotaHealth::Healthy,
        oauth_ttl_secs: None,
        windows,
        note: Some("Verified from provider rate-limit response headers".into()),
    };
    snap.derive_health();
    Some(snap)
}
