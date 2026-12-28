//! Pure-math composite route recommender combining active account quota, OAuth
//! TTL, edge transport latency, SSE proxy-buffering ratio, and model cost.

use super::model::{PlanTier, QuotaHealth};
use serde::{Deserialize, Serialize};

/// Input candidate representing one `(provider_id, account_id, model_id)` tuple.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteCandidate {
    pub provider_id: String,
    pub account_id: String,
    pub model_id: Option<String>,
    pub plan_tier: PlanTier,
    pub active: bool,
    pub health: QuotaHealth,
    pub remaining_pct: Option<f64>,
    pub oauth_ttl_secs: Option<i64>,
    pub warm_median_ms: Option<f64>,
    pub transport_qos: Option<u8>,
    pub sse_buffering_ratio: Option<f64>,
    pub input_cost_per_million: Option<f64>,
}

/// Hard filter thresholds and ranking weights for route selection.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RoutingPolicy {
    pub provider_filter: Option<String>,
    pub model_filter: Option<String>,
    pub min_quota_pct: Option<f64>,
    pub min_oauth_ttl_secs: Option<i64>,
    pub max_ttfb_ms: Option<f64>,
    pub max_buffering_ratio: Option<f64>,
}

/// Ranked recommendation entry with transparent factor breakdown.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteRecommendation {
    pub rank: usize,
    pub provider_id: String,
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    pub plan_tier: PlanTier,
    pub active: bool,
    pub health: QuotaHealth,
    pub score: f64,
    pub eligible: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<String>,
    pub factors: Vec<String>,
}

fn evaluate_exclusions(c: &RouteCandidate, policy: &RoutingPolicy) -> Vec<String> {
    let mut exclusions = Vec::new();
    if matches!(
        c.health,
        QuotaHealth::Exhausted | QuotaHealth::ExpiredAuth | QuotaHealth::RateLimited
    ) {
        exclusions.push(format!("health={}", c.health.as_str()));
    }
    if let Some(min_q) = policy.min_quota_pct
        && let Some(rem) = c.remaining_pct
        && rem < min_q
    {
        exclusions.push(format!("remaining_pct={rem:.1} < {min_q:.1}"));
    }
    if let Some(min_ttl) = policy.min_oauth_ttl_secs
        && let Some(ttl) = c.oauth_ttl_secs
        && ttl < min_ttl
    {
        exclusions.push(format!("oauth_ttl_secs={ttl} < {min_ttl}"));
    }
    if let Some(max_ms) = policy.max_ttfb_ms
        && let Some(ms) = c.warm_median_ms
        && ms > max_ms
    {
        exclusions.push(format!("warm_median_ms={ms:.1} > {max_ms:.1}"));
    }
    if let Some(max_buf) = policy.max_buffering_ratio
        && let Some(ratio) = c.sse_buffering_ratio
        && ratio > max_buf
    {
        exclusions.push(format!("sse_buffering_ratio={ratio:.2} > {max_buf:.2}"));
    }
    exclusions
}

fn compute_score(c: &RouteCandidate) -> (f64, Vec<String>) {
    let mut score = 50.0;
    let mut factors = Vec::with_capacity(6);

    if c.active {
        score += 10.0;
        factors.push("active_slot(+10)".into());
    }
    match c.remaining_pct {
        Some(pct) if pct.is_finite() => {
            let bonus = (pct.clamp(0.0, 100.0) / 100.0) * 25.0;
            score += bonus;
            factors.push(format!("quota={pct:.0}%(+{bonus:.1})"));
        }
        _ => {
            if c.health == QuotaHealth::Healthy {
                score += 12.0;
                factors.push("health=healthy(+12)".into());
            }
        }
    }
    if let Some(qos) = c.transport_qos {
        let bonus = (f64::from(qos) / 100.0) * 15.0;
        score += bonus;
        factors.push(format!("qos={qos}(+{bonus:.1})"));
    } else if let Some(ms) = c.warm_median_ms.filter(|v| v.is_finite() && *v >= 0.0) {
        let bonus = (15.0 - (ms / 50.0)).clamp(0.0, 15.0);
        score += bonus;
        factors.push(format!("rtt={ms:.0}ms(+{bonus:.1})"));
    }
    if let Some(ratio) = c.sse_buffering_ratio.filter(|v| v.is_finite() && *v > 1.5) {
        let penalty = ((ratio - 1.5) * 8.0).clamp(0.0, 20.0);
        score -= penalty;
        factors.push(format!("sse_buf={ratio:.1}x(-{penalty:.1})"));
    }
    if let Some(cost) = c
        .input_cost_per_million
        .filter(|v| v.is_finite() && *v >= 0.0)
    {
        let penalty = (cost / 5.0).clamp(0.0, 10.0);
        score -= penalty;
        factors.push(format!("cost=${cost:.2}/1M(-{penalty:.1})"));
    }
    if matches!(c.plan_tier, PlanTier::Local) {
        score += 5.0;
        factors.push("local_unlimited(+5)".into());
    }
    let rounded = (score.clamp(0.0, 100.0) * 10.0).round() / 10.0;
    (rounded, factors)
}

/// Filter, score, and rank route candidates deterministically (eligible first,
/// highest composite score first, then stable `(provider_id, account_id)` order).
pub fn score_routes(
    candidates: &[RouteCandidate],
    policy: &RoutingPolicy,
) -> Vec<RouteRecommendation> {
    let canonical_pf = policy
        .provider_filter
        .as_deref()
        .map(super::model::canonical_provider_id);
    let mut recs = Vec::with_capacity(candidates.len());
    for c in candidates {
        if let Some(pf) = canonical_pf.as_deref()
            && !super::model::canonical_provider_id(&c.provider_id).eq_ignore_ascii_case(pf)
        {
            continue;
        }
        if let Some(mf) = &policy.model_filter
            && !c
                .model_id
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains(&mf.to_ascii_lowercase()))
        {
            continue;
        }
        let exclusions = evaluate_exclusions(c, policy);
        let eligible = exclusions.is_empty();
        let (raw_score, factors) = compute_score(c);
        let score = if eligible { raw_score } else { 0.0 };
        recs.push(RouteRecommendation {
            rank: 0,
            provider_id: c.provider_id.clone(),
            account_id: c.account_id.clone(),
            model_id: c.model_id.clone(),
            plan_tier: c.plan_tier.clone(),
            active: c.active,
            health: c.health,
            score,
            eligible,
            exclusions,
            factors,
        });
    }
    recs.sort_by(|a, b| {
        b.eligible
            .cmp(&a.eligible)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.provider_id.cmp(&b.provider_id))
            .then_with(|| a.account_id.cmp(&b.account_id))
    });
    for (idx, rec) in recs.iter_mut().enumerate() {
        rec.rank = idx + 1;
    }
    recs
}
