use super::*;
use serde_json::json;

#[test]
fn canonical_provider_and_plan_tiers_cover_all_ten_families() {
    assert_eq!(KNOWN_PROVIDER_FAMILIES.len(), 10);
    assert_eq!(canonical_provider_id("Gemini"), "google");
    assert_eq!(canonical_provider_id("claude-code"), "anthropic");
    assert_eq!(canonical_provider_id("openai-codex"), "openai");
    assert_eq!(canonical_provider_id("SuperGrok"), "xai");
    assert_eq!(canonical_provider_id("github-copilot"), "github");
    assert_eq!(canonical_provider_id("muse-code"), "muse");
    assert_eq!(canonical_provider_id("kimi-for-coding"), "kimi");
    assert_eq!(canonical_provider_id("alibaba-coding-plan"), "alibaba");
    assert_eq!(canonical_provider_id("local-ollama"), "ollama");
    assert_eq!(canonical_provider_id("mistralai"), "mistral");

    assert_eq!(PlanTier::parse_str("free"), PlanTier::Free);
    assert_eq!(PlanTier::parse_str("pro"), PlanTier::Pro);
    assert_eq!(PlanTier::parse_str("team"), PlanTier::Team);
    assert_eq!(PlanTier::parse_str("100x"), PlanTier::Max100x);
    assert_eq!(PlanTier::parse_str("200x"), PlanTier::Max200x);
    assert_eq!(PlanTier::parse_str("500x"), PlanTier::Max500x);
    assert_eq!(PlanTier::parse_str("max_20x"), PlanTier::Max20x);
    assert_eq!(PlanTier::parse_str("Google Ultra"), PlanTier::Ultra);
    assert_eq!(PlanTier::parse_str("SuperGrok"), PlanTier::SuperGrok);
    assert_eq!(PlanTier::parse_str("Grok1"), PlanTier::Grok1);
}

#[test]
fn parses_claude_gemini_gh_opencode_acp_ollama_and_headers() -> Result<(), String> {
    let claude_json = json!({
        "loggedIn": true,
        "subscriptionType": "max",
        "planTier": "max_20x",
        "loginExpiresAt": "2099-01-01T00:00:00Z",
        "accountUuid": "acct-claude-1"
    })
    .to_string();
    let (claude_acct, claude_quota) =
        parse_claude_auth_status_json(&claude_json).ok_or("claude parse failed")?;
    assert_eq!(claude_acct.provider_id, "anthropic");
    assert_eq!(claude_acct.plan_tier, PlanTier::Max20x);
    assert!(claude_acct.active);
    assert!(claude_quota.oauth_ttl_secs.is_some_and(|ttl| ttl > 0));

    // Multi-account Google Ultra (constructed synthetically without literal email addresses).
    let dom = "example.invalid";
    let g_active = format!("ultra-primary@{dom}");
    let g_old1 = format!("ultra-secondary@{dom}");
    let g_old2 = format!("ultra-tertiary@{dom}");
    let gemini_json = json!({
        "active": g_active,
        "old": [g_old1, g_old2]
    })
    .to_string();
    let google_accts = parse_gemini_google_accounts_json(&gemini_json)?;
    assert_eq!(google_accts.len(), 3);
    assert!(google_accts[0].active);
    assert!(!google_accts[1].active);
    assert_eq!(google_accts[0].plan_tier, PlanTier::Ultra);

    let gh_text = "\
github.com
  ✓ Logged in to github.com account dev-alpha (keyring)
  - Active account: true
  ✓ Logged in to github.com account dev-beta (keyring)
  - Active account: false
";
    let gh_accts = parse_gh_auth_status(gh_text);
    assert_eq!(gh_accts.len(), 2);
    assert!(gh_accts[0].active);
    assert!(!gh_accts[1].active);

    let oc_text = "\
Credentials
● OpenAI OAuth
● OpenAI API
● Anthropic OAuth
";
    let oc_accts = parse_opencode_auth_list(oc_text);
    assert_eq!(oc_accts.len(), 3);
    assert_eq!(
        oc_accts
            .iter()
            .filter(|a| a.provider_id == "openai")
            .count(),
        2
    );

    let acp_reply = json!({
        "state": "authenticated",
        "accounts": [
            {"id": "slot-a", "active": true, "planTier": "200x", "quota": {"remaining_pct": 82.0, "reset_secs": 3600}},
            {"id": "slot-b", "active": false, "planTier": "pro", "quota": {"remaining_pct": 5.0, "reset_secs": 900}}
        ]
    });
    let (acp_accts, acp_quotas) = parse_acp_accounts("antigravity", "google", &acp_reply);
    assert_eq!(acp_accts.len(), 2);
    assert_eq!(acp_quotas.len(), 2);
    assert_eq!(acp_quotas[0].health, QuotaHealth::Healthy);
    assert_eq!(acp_quotas[1].health, QuotaHealth::Low);

    let ollama_json =
        json!({"models": [{"name": "qwen3-coder:30b", "size_vram": 18_000_000_000u64}]})
            .to_string();
    let (ol_acct, ol_quota) = parse_ollama_ps_json(&ollama_json).ok_or("ollama parse failed")?;
    assert_eq!(ol_acct.plan_tier, PlanTier::Local);
    assert_eq!(ol_quota.health, QuotaHealth::Healthy);

    let headers = vec![
        ("anthropic-ratelimit-requests-limit".into(), "100".into()),
        ("anthropic-ratelimit-requests-remaining".into(), "8".into()),
        ("anthropic-ratelimit-requests-reset".into(), "45s".into()),
        ("anthropic-ratelimit-tokens-limit".into(), "100000".into()),
        (
            "anthropic-ratelimit-tokens-remaining".into(),
            "50000".into(),
        ),
    ];
    let hdr_quota = parse_rate_limit_headers("anthropic", "acct-1", PlanTier::Max200x, &headers)
        .ok_or("header parse failed")?;
    assert_eq!(hdr_quota.provenance, QuotaProvenance::VerifiedHeader);
    assert_eq!(hdr_quota.health, QuotaHealth::Low);
    assert_eq!(hdr_quota.windows.len(), 2);
    Ok(())
}

#[test]
fn registry_enforces_0600_deny_unknown_fields_and_symlink_refusal() -> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let path = dir.path().join("accounts.json");
    let mut reg = AccountRegistry::default();
    reg.upsert(RegistryAccountInput {
        provider_id: "openai".into(),
        account_id: "team-slot-1".into(),
        display_label: Some("OpenAI Team Primary".into()),
        auth_mode: AuthMode::OAuth,
        plan_tier: PlanTier::Max500x,
        active: true,
        remaining_pct: Some(72.5),
        note: Some("Primary work slot".into()),
    })?;
    reg.upsert(RegistryAccountInput {
        provider_id: "xai".into(),
        account_id: "grok-1".into(),
        display_label: Some("SuperGrok".into()),
        auth_mode: AuthMode::AcpSession,
        plan_tier: PlanTier::SuperGrok,
        active: true,
        remaining_pct: Some(90.0),
        note: None,
    })?;
    save_registry_to(&path, &reg)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = load_registry_from(&path)?;
    assert_eq!(loaded.accounts.len(), 2);

    // Reject secret keys via deny_unknown_fields.
    let bad_path = dir.path().join("bad.json");
    std::fs::write(
        &bad_path,
        r#"{"schema":"wirepulse.accounts/v1","accounts":[{"provider_id":"openai","account_id":"a","display_label":"a","auth_mode":"oauth","plan_tier":"pro","active":true,"api_key":"sk-forbidden"}]}"#,
    )
    .map_err(|e| e.to_string())?;
    assert!(load_registry_from(&bad_path).is_err());

    // Reject symlinks on read and write.
    #[cfg(unix)]
    {
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).map_err(|e| e.to_string())?;
        assert!(load_registry_from(&link).is_err());
        assert!(save_registry_to(&link, &reg).is_err());
    }
    Ok(())
}

#[test]
fn score_routes_ranks_eligible_highest_and_excludes_exhausted_or_expired() {
    let candidates = vec![
        RouteCandidate {
            provider_id: "anthropic".into(),
            account_id: "acct-exhausted".into(),
            model_id: Some("claude-opus-4".into()),
            plan_tier: PlanTier::Max200x,
            active: true,
            health: QuotaHealth::Exhausted,
            remaining_pct: Some(0.0),
            oauth_ttl_secs: Some(3600),
            warm_median_ms: Some(40.0),
            transport_qos: Some(95),
            sse_buffering_ratio: Some(1.0),
            input_cost_per_million: Some(15.0),
        },
        RouteCandidate {
            provider_id: "google".into(),
            account_id: "acct-ultra-2".into(),
            model_id: Some("gemini-2.5-pro".into()),
            plan_tier: PlanTier::Ultra,
            active: true,
            health: QuotaHealth::Healthy,
            remaining_pct: Some(85.0),
            oauth_ttl_secs: Some(7200),
            warm_median_ms: Some(55.0),
            transport_qos: Some(92),
            sse_buffering_ratio: Some(1.1),
            input_cost_per_million: Some(1.25),
        },
        RouteCandidate {
            provider_id: "openai".into(),
            account_id: "acct-low".into(),
            model_id: Some("gpt-5".into()),
            plan_tier: PlanTier::Max500x,
            active: false,
            health: QuotaHealth::Low,
            remaining_pct: Some(10.0),
            oauth_ttl_secs: Some(120),
            warm_median_ms: Some(80.0),
            transport_qos: Some(88),
            sse_buffering_ratio: Some(1.0),
            input_cost_per_million: Some(5.0),
        },
    ];
    let policy = RoutingPolicy {
        min_quota_pct: Some(20.0),
        min_oauth_ttl_secs: Some(600),
        ..RoutingPolicy::default()
    };
    let ranked = score_routes(&candidates, &policy);
    assert_eq!(ranked.len(), 3);
    assert_eq!(ranked[0].provider_id, "google");
    assert!(ranked[0].eligible);
    assert!(ranked[0].score > 80.0);
    assert!(!ranked[1].eligible);
    assert!(!ranked[2].eligible);
}

#[tokio::test]
async fn offline_discovery_merges_registry_and_gemini_accounts_with_privacy_redaction()
-> Result<(), String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let gemini_dir = dir.path().join(".gemini");
    std::fs::create_dir_all(&gemini_dir).map_err(|e| e.to_string())?;
    let dom = "example.invalid";
    std::fs::write(
        gemini_dir.join("google_accounts.json"),
        json!({
            "active": format!("u1@{dom}"),
            "old": [format!("u2@{dom}")]
        })
        .to_string(),
    )
    .map_err(|e| e.to_string())?;

    let reg_path = dir.path().join(".wirepulse").join("accounts.json");
    let mut reg = AccountRegistry::default();
    reg.upsert(RegistryAccountInput {
        provider_id: "anthropic".into(),
        account_id: "max-200x".into(),
        display_label: Some("Anthropic 200x".into()),
        auth_mode: AuthMode::OAuth,
        plan_tier: PlanTier::Max200x,
        active: true,
        remaining_pct: Some(64.0),
        note: None,
    })?;
    save_registry_to(&reg_path, &reg)?;

    let report = discover_accounts_and_quotas(&DiscoveryOptions {
        offline: true,
        privacy: true,
        provider_filter: None,
        registry_path: Some(reg_path),
        home_dir: Some(dir.path().to_path_buf()),
    })
    .await?;
    assert_eq!(report.accounts.len(), 3);
    assert_eq!(report.quotas.len(), 3);
    assert!(
        report
            .accounts
            .iter()
            .all(|a| a.account_id.starts_with("acct-"))
    );
    assert!(
        report
            .accounts
            .iter()
            .all(|a| !a.display_label.contains("example.invalid"))
    );
    Ok(())
}

#[test]
fn quota_snapshot_redact_clears_note_and_masks_account() {
    let mut snap = QuotaSnapshot {
        provider_id: "google".into(),
        account_id: "ultra-slot-1".into(),
        plan_tier: PlanTier::Ultra,
        active: true,
        observed_at_utc: "2026-12-27T00:00:00.000Z".into(),
        provenance: QuotaProvenance::ConfiguredEstimate,
        health: QuotaHealth::Healthy,
        oauth_ttl_secs: Some(3600),
        windows: vec![QuotaWindow {
            kind: WindowKind::Rolling5h,
            used: Some(25.0),
            limit: Some(100.0),
            remaining_pct: Some(75.0),
            resets_at_utc: None,
            reset_secs: Some(600),
        }],
        note: Some("private team billing tag".into()),
    };
    snap.redact();
    assert_eq!(snap.provider_id, "google");
    assert_eq!(snap.plan_tier, PlanTier::Ultra);
    assert!(snap.active);
    assert!(snap.account_id.starts_with("acct-"));
    assert!(!snap.account_id.contains("ultra-slot-1"));
    assert!(snap.note.is_none());
    assert_eq!(snap.min_remaining_pct(), Some(75.0));
}

#[test]
fn score_routes_matches_provider_aliases() {
    let candidates = vec![
        RouteCandidate {
            provider_id: "google".into(),
            account_id: "ultra-a".into(),
            model_id: Some("gemini-2.5-pro".into()),
            plan_tier: PlanTier::Ultra,
            active: true,
            health: QuotaHealth::Healthy,
            remaining_pct: Some(90.0),
            oauth_ttl_secs: Some(3600),
            warm_median_ms: Some(120.0),
            transport_qos: Some(95),
            sse_buffering_ratio: None,
            input_cost_per_million: None,
        },
        RouteCandidate {
            provider_id: "anthropic".into(),
            account_id: "max-20x".into(),
            model_id: Some("claude-sonnet-4".into()),
            plan_tier: PlanTier::Max20x,
            active: true,
            health: QuotaHealth::Healthy,
            remaining_pct: Some(80.0),
            oauth_ttl_secs: Some(3600),
            warm_median_ms: Some(140.0),
            transport_qos: Some(92),
            sse_buffering_ratio: None,
            input_cost_per_million: None,
        },
    ];
    let google_recs = score_routes(
        &candidates,
        &RoutingPolicy {
            provider_filter: Some("gemini".into()),
            ..RoutingPolicy::default()
        },
    );
    assert_eq!(google_recs.len(), 1);
    assert_eq!(google_recs[0].provider_id, "google");

    let anthropic_recs = score_routes(
        &candidates,
        &RoutingPolicy {
            provider_filter: Some("claude-code".into()),
            ..RoutingPolicy::default()
        },
    );
    assert_eq!(anthropic_recs.len(), 1);
    assert_eq!(anthropic_recs[0].provider_id, "anthropic");
}

#[test]
fn plan_tier_variants_parse_cleanly() {
    assert_eq!(PlanTier::parse_str("max_20x"), PlanTier::Max20x);
    assert_eq!(PlanTier::parse_str("200x"), PlanTier::Max200x);
    assert_eq!(PlanTier::parse_str("500x"), PlanTier::Max500x);
    assert_eq!(PlanTier::parse_str("supergrok"), PlanTier::SuperGrok);
    assert_eq!(PlanTier::parse_str("grok1"), PlanTier::Grok1);
    assert_eq!(PlanTier::parse_str("ultra"), PlanTier::Ultra);
}
