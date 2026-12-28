//! CLI handlers for `accounts`, `quota`, and `route recommend` backed by
//! `wirepulse_core::ai_accounts` (Tier-1 delegated discovery + Tier-2 `0600` non-secret
//! account registry + composite route recommendation).

use crate::{
    Result,
    options::{
        AccountsAction, AccountsCommand, Format, Options, QuotaAction, QuotaCommand, RouteAction,
        RouteCommand, Settings,
    },
    prometheus, report,
};
use serde_json::json;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use wirepulse_core::ai_accounts::{
    AuthMode, DiscoveryOptions, PlanTier, RegistryAccountInput, RouteCandidate, RoutingPolicy,
    discover_accounts_and_quotas, load_registry, save_registry, score_routes,
};

pub async fn run_accounts(
    args: &Options,
    settings: &Settings,
    cmd: &AccountsCommand,
) -> Result<ExitCode> {
    match &cmd.action {
        None | Some(AccountsAction::List { provider: None }) => {
            list_accounts(args, settings, None).await
        }
        Some(AccountsAction::List { provider }) => {
            list_accounts(args, settings, provider.as_deref()).await
        }
        Some(AccountsAction::Add(add)) => {
            if args.no_save {
                return crate::denied(args, "--no-save forbids writing the account registry");
            }
            let mode = AuthMode::parse_str(&add.auth_mode)?;
            let plan = PlanTier::parse_str(&add.tier);
            let mut reg = load_registry()?;
            let (saved_provider, saved_account) = reg.upsert(RegistryAccountInput {
                provider_id: add.provider.clone(),
                account_id: add.account.clone(),
                display_label: add.label.clone(),
                auth_mode: mode,
                plan_tier: plan.clone(),
                active: add.active,
                remaining_pct: add.remaining_pct,
                note: add.note.clone(),
            })?;
            let path = save_registry(&reg)?;
            if args.output.structured() {
                report::json_line(&json!({
                    "ok": true,
                    "saved": true,
                    "provider_id": saved_provider,
                    "account_id": if settings.private { "redacted" } else { saved_account.as_str() },
                    "plan_tier": plan.label(),
                    "active": add.active,
                    "total_registered": reg.accounts.len(),
                }))?;
            } else {
                let mut out = io::stdout().lock();
                let path_text = path.display().to_string();
                writeln!(
                    out,
                    "Saved account {}/{} (tier={}, active={}) -> {}",
                    saved_provider,
                    if settings.private {
                        "redacted"
                    } else {
                        saved_account.as_str()
                    },
                    plan.label(),
                    add.active,
                    if settings.private {
                        "redacted"
                    } else {
                        path_text.as_str()
                    },
                )?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(AccountsAction::Remove { provider, account }) => {
            if args.no_save {
                return crate::denied(args, "--no-save forbids modifying the account registry");
            }
            let mut reg = load_registry()?;
            let removed = reg.remove(provider, account);
            if removed {
                let _path = save_registry(&reg)?;
            }
            if args.output.structured() {
                report::json_line(&json!({
                    "ok": true,
                    "removed": removed,
                    "total_registered": reg.accounts.len(),
                }))?;
            } else {
                let mut out = io::stdout().lock();
                writeln!(
                    out,
                    "{}",
                    if removed {
                        "Removed account from local registry"
                    } else {
                        "Account not found in local registry"
                    }
                )?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn list_accounts(
    args: &Options,
    settings: &Settings,
    provider: Option<&str>,
) -> Result<ExitCode> {
    let report_out = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: args.offline || args.dry_run,
        privacy: settings.private,
        provider_filter: provider.map(str::to_owned),
        ..DiscoveryOptions::default()
    })
    .await?;

    if args.output.structured() {
        report::json_line(&json!({
            "ok": true,
            "observed_at_utc": report_out.observed_at_utc,
            "offline": report_out.offline,
            "privacy": report_out.privacy,
            "sources_checked": report_out.sources_checked,
            "count": report_out.accounts.len(),
            "accounts": report_out.accounts,
        }))?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut out = io::stdout().lock();
    if report_out.accounts.is_empty() {
        writeln!(out, "No provider accounts discovered or registered.")?;
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        out,
        "{:<12} {:<24} {:<12} {:<12} {:<8} Source",
        "Provider", "Account", "Tier", "Auth", "Active"
    )?;
    for acct in &report_out.accounts {
        writeln!(
            out,
            "{:<12} {:<24} {:<12} {:<12} {:<8} {}",
            acct.provider_id,
            acct.account_id,
            acct.plan_tier.label(),
            acct.auth_mode.as_str(),
            if acct.active { "yes" } else { "no" },
            acct.harness_source,
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_quota(
    args: &Options,
    settings: &Settings,
    cmd: &QuotaCommand,
) -> Result<ExitCode> {
    let provider = match &cmd.action {
        None => None,
        Some(QuotaAction::Status { provider }) => provider.as_deref(),
    };
    let report_out = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: args.offline || args.dry_run,
        privacy: settings.private,
        provider_filter: provider.map(str::to_owned),
        ..DiscoveryOptions::default()
    })
    .await?;

    let format = args.output.chosen().unwrap_or_default();
    if format == Format::Prometheus {
        let mut out = io::stdout().lock();
        prometheus::write_quotas(&mut out, &report_out.quotas, settings.private)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.output.structured() {
        report::json_line(&json!({
            "ok": true,
            "observed_at_utc": report_out.observed_at_utc,
            "offline": report_out.offline,
            "privacy": report_out.privacy,
            "sources_checked": report_out.sources_checked,
            "count": report_out.quotas.len(),
            "quotas": report_out.quotas,
        }))?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut out = io::stdout().lock();
    if report_out.quotas.is_empty() {
        writeln!(out, "No active provider quota snapshots found.")?;
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        out,
        "{:<12} {:<22} {:<10} {:<12} {:<10} Provenance",
        "Provider", "Account", "Tier", "Health", "Remaining"
    )?;
    for q in &report_out.quotas {
        let rem = q
            .min_remaining_pct()
            .map_or_else(|| "--".to_owned(), |v| format!("{v:.1}%"));
        writeln!(
            out,
            "{:<12} {:<22} {:<10} {:<12} {:<10} {}",
            q.provider_id,
            q.account_id,
            q.plan_tier.label(),
            q.health.as_str(),
            rem,
            q.provenance.as_str(),
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_route(
    args: &Options,
    settings: &Settings,
    cmd: &RouteCommand,
) -> Result<ExitCode> {
    let RouteAction::Recommend {
        provider,
        model,
        min_quota_pct,
        min_oauth_ttl_secs,
        max_ttfb_ms,
    } = &cmd.action;

    let report_out = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: args.offline || args.dry_run,
        privacy: settings.private,
        provider_filter: provider.clone(),
        ..DiscoveryOptions::default()
    })
    .await?;

    let candidates: Vec<RouteCandidate> = report_out
        .quotas
        .iter()
        .map(|q| RouteCandidate {
            provider_id: q.provider_id.clone(),
            account_id: q.account_id.clone(),
            model_id: model.clone(),
            plan_tier: q.plan_tier.clone(),
            active: q.active,
            health: q.health,
            remaining_pct: q.min_remaining_pct(),
            oauth_ttl_secs: q.oauth_ttl_secs,
            warm_median_ms: None,
            transport_qos: None,
            sse_buffering_ratio: None,
            input_cost_per_million: None,
        })
        .collect();
    let policy = RoutingPolicy {
        provider_filter: provider.clone(),
        model_filter: model.clone(),
        min_quota_pct: *min_quota_pct,
        min_oauth_ttl_secs: *min_oauth_ttl_secs,
        max_ttfb_ms: *max_ttfb_ms,
        max_buffering_ratio: None,
    };
    let ranked = score_routes(&candidates, &policy);
    let any_eligible = ranked.iter().any(|r| r.eligible);

    if args.output.structured() {
        report::json_line(&json!({
            "ok": any_eligible || ranked.is_empty(),
            "offline": report_out.offline,
            "privacy": report_out.privacy,
            "recommendations": ranked,
        }))?;
        return Ok(if any_eligible || ranked.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let mut out = io::stdout().lock();
    if ranked.is_empty() {
        writeln!(
            out,
            "No candidate provider accounts available for recommendation."
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        out,
        "{:<5} {:<12} {:<22} {:<10} {:<8} {:<9} Factors",
        "Rank", "Provider", "Account", "Tier", "Score", "Eligible"
    )?;
    for rec in &ranked {
        let note = if rec.eligible {
            rec.factors.join(", ")
        } else {
            format!("excluded: {}", rec.exclusions.join(", "))
        };
        writeln!(
            out,
            "{:<5} {:<12} {:<22} {:<10} {:<8.1} {:<9} {}",
            rec.rank,
            rec.provider_id,
            rec.account_id,
            rec.plan_tier.label(),
            rec.score,
            if rec.eligible { "yes" } else { "no" },
            note,
        )?;
    }
    Ok(if any_eligible {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
