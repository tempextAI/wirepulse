//! 100% offline Swarm & Model Cost Estimator (`wirepulse models estimate`).
//!
//! Computes exact base and high-context tiered USD pricing across multi-agent,
//! multi-turn workloads using only the local non-secret model catalogue (zero
//! network packets) and ranks cheaper capability-matching alternatives.

use crate::{
    Result,
    catalog::ModelCatalog,
    options::{Format, ModelsEstimateArgs, Options, Settings},
    report,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    process::ExitCode,
};
use wirepulse_core::{ModelCatalogEntry, ModelSpec};

#[derive(Clone, Debug)]
pub(crate) struct EstimateRequest {
    pub model: String,
    pub provider: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub agents: u32,
    pub turns: u32,
    pub alternatives: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct CostBreakdown {
    pub provider: String,
    pub model_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    pub tiered_pricing_applied: bool,
    pub per_turn_usd: f64,
    pub per_agent_usd: f64,
    pub total_usd: f64,
    pub input_usd: f64,
    pub output_usd: f64,
    pub cache_read_usd: f64,
    pub cache_write_usd: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub savings_vs_target_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

pub(crate) fn compute_entry_cost(
    entry: &ModelCatalogEntry,
    req: &EstimateRequest,
) -> Option<CostBreakdown> {
    let cost = entry.spec.cost.as_ref()?;
    let base_in = cost.input?;
    let base_out = cost.output.unwrap_or(base_in);

    let total_prompt_tokens = req.input_tokens.saturating_add(req.cache_read_tokens);
    let tiered = cost
        .tier_threshold_tokens
        .is_some_and(|thr| total_prompt_tokens > thr)
        && (cost.tier_input.is_some() || cost.tier_output.is_some());
    let in_rate = if tiered {
        cost.tier_input.unwrap_or(base_in)
    } else {
        base_in
    };
    let out_rate = if tiered {
        cost.tier_output.unwrap_or(base_out)
    } else {
        base_out
    };
    let cache_read_rate = cost.cache_read.unwrap_or(in_rate);
    let cache_write_rate = cost.cache_write.unwrap_or(in_rate);

    let in_per_turn = (req.input_tokens as f64 / 1_000_000.0) * in_rate;
    let out_per_turn = (req.output_tokens as f64 / 1_000_000.0) * out_rate;
    let cr_per_turn = (req.cache_read_tokens as f64 / 1_000_000.0) * cache_read_rate;
    let cw_per_turn = (req.cache_write_tokens as f64 / 1_000_000.0) * cache_write_rate;

    let per_turn = in_per_turn + out_per_turn + cr_per_turn + cw_per_turn;
    let turns_f = f64::from(req.turns.max(1));
    let agents_f = f64::from(req.agents.max(1));
    let mult = turns_f * agents_f;

    Some(CostBreakdown {
        provider: entry.provider.clone(),
        model_id: entry.spec.id.clone(),
        model_name: entry.spec.name.clone(),
        tiered_pricing_applied: tiered,
        per_turn_usd: round6(per_turn),
        per_agent_usd: round6(per_turn * turns_f),
        total_usd: round6(per_turn * mult),
        input_usd: round6(in_per_turn * mult),
        output_usd: round6(out_per_turn * mult),
        cache_read_usd: round6(cr_per_turn * mult),
        cache_write_usd: round6(cw_per_turn * mult),
        savings_vs_target_usd: None,
        context_window: entry.spec.context_window,
        source: entry.spec.source.clone(),
    })
}

fn find_target_entry<'a>(
    entries: &'a [ModelCatalogEntry],
    model_query: &str,
    provider: Option<&str>,
) -> Option<&'a ModelCatalogEntry> {
    let q = model_query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return None;
    }
    let prov = provider.map(|p| p.trim().to_ascii_lowercase());
    let prov_ok = |e: &ModelCatalogEntry| {
        prov.as_deref()
            .is_none_or(|p| e.provider.to_ascii_lowercase().contains(p))
    };
    if let Some(exact) = entries
        .iter()
        .find(|e| prov_ok(e) && e.spec.id.eq_ignore_ascii_case(&q))
    {
        return Some(exact);
    }
    entries.iter().find(|e| {
        prov_ok(e)
            && (e.spec.id.to_ascii_lowercase().contains(&q)
                || e.spec
                    .name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&q)))
    })
}

fn meets_capabilities(candidate: &ModelSpec, target: &ModelSpec, needed_ctx: u64) -> bool {
    if target.tool_call == Some(true) && candidate.tool_call != Some(true) {
        return false;
    }
    if target.reasoning == Some(true) && candidate.reasoning != Some(true) {
        return false;
    }
    if target.structured_output == Some(true) && candidate.structured_output != Some(true) {
        return false;
    }
    if needed_ctx > 0
        && !candidate
            .context_window
            .is_some_and(|ctx| ctx >= needed_ctx)
    {
        return false;
    }
    true
}

pub(crate) fn build_estimate_payload(req: &EstimateRequest) -> Result<Value> {
    let catalog = ModelCatalog::load_local();
    let all_entries = catalog.all_entries();
    build_estimate_from_entries(&all_entries, req)
}

pub(crate) fn build_estimate_from_entries(
    entries: &[ModelCatalogEntry],
    req: &EstimateRequest,
) -> Result<Value> {
    let target = find_target_entry(entries, &req.model, req.provider.as_deref())
        .ok_or_else(|| format!("Model `{}` not found in local catalogue", req.model))?;
    let estimate = compute_entry_cost(target, req).ok_or_else(|| {
        format!(
            "Model `{}` has no per-token pricing metadata in local catalogue",
            target.spec.id
        )
    })?;
    let needed_ctx = req.input_tokens.saturating_add(req.cache_read_tokens);
    let mut alts: Vec<CostBreakdown> = entries
        .iter()
        .filter(|e| {
            !(e.provider == target.provider && e.spec.id == target.spec.id)
                && meets_capabilities(&e.spec, &target.spec, needed_ctx)
        })
        .filter_map(|e| compute_entry_cost(e, req))
        .filter(|c| c.total_usd < estimate.total_usd)
        .map(|mut c| {
            c.savings_vs_target_usd = Some(round6(estimate.total_usd - c.total_usd));
            c
        })
        .collect();
    alts.sort_by(|a, b| a.total_usd.total_cmp(&b.total_usd));
    alts.truncate(req.alternatives);

    Ok(json!({
        "ok": true,
        "scope": "offline_model_cost_estimate",
        "network_requests": 0,
        "workload": {
            "input_tokens": req.input_tokens,
            "output_tokens": req.output_tokens,
            "cache_read_tokens": req.cache_read_tokens,
            "cache_write_tokens": req.cache_write_tokens,
            "agents": req.agents.max(1),
            "turns": req.turns.max(1),
        },
        "estimate": estimate,
        "cheaper_alternatives": alts,
    }))
}

pub fn run(args: &Options, _settings: &Settings, cmd: &ModelsEstimateArgs) -> Result<ExitCode> {
    let req = EstimateRequest {
        model: cmd.model.clone(),
        provider: cmd.provider.clone(),
        input_tokens: cmd.input_tokens,
        output_tokens: cmd.output_tokens,
        cache_read_tokens: cmd.cache_read_tokens,
        cache_write_tokens: cmd.cache_write_tokens,
        agents: cmd.agents,
        turns: cmd.turns,
        alternatives: usize::from(cmd.alternatives),
    };
    let payload = build_estimate_payload(&req)?;
    let fmt = args.output.chosen().unwrap_or_default();
    if matches!(fmt, Format::Json | Format::Ndjson) {
        report::json_line(&payload)?;
        return Ok(ExitCode::SUCCESS);
    }
    let est: CostBreakdown = serde_json::from_value(payload["estimate"].clone())?;
    let alts: Vec<CostBreakdown> = serde_json::from_value(payload["cheaper_alternatives"].clone())?;
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Offline Cost Estimate: {}/{} ({} agent(s) x {} turn(s), tiered={})",
        est.provider,
        est.model_id,
        req.agents.max(1),
        req.turns.max(1),
        est.tiered_pricing_applied
    )?;
    writeln!(
        out,
        "  Total: ${:.4}  (per-agent: ${:.4}, per-turn: ${:.4})",
        est.total_usd, est.per_agent_usd, est.per_turn_usd
    )?;
    writeln!(
        out,
        "  Split: input=${:.4}  output=${:.4}  cache_read=${:.4}  cache_write=${:.4}",
        est.input_usd, est.output_usd, est.cache_read_usd, est.cache_write_usd
    )?;
    if !alts.is_empty() {
        writeln!(out, "  Cheaper capability-matching alternatives:")?;
        for alt in alts {
            writeln!(
                out,
                "    - {}/{}: ${:.4} (saves ${:.4})",
                alt.provider,
                alt.model_id,
                alt.total_usd,
                alt.savings_vs_target_usd.unwrap_or(0.0)
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirepulse_core::ModelCost;

    #[test]
    fn estimate_applies_high_context_tier_and_ranks_cheaper_alternatives()
    -> std::result::Result<(), String> {
        let entries = vec![
            ModelCatalogEntry {
                provider: "anthropic".into(),
                spec: ModelSpec {
                    id: "claude-pro-test".into(),
                    context_window: Some(1_000_000),
                    tool_call: Some(true),
                    cost: Some(ModelCost {
                        input: Some(3.0),
                        output: Some(15.0),
                        cache_read: Some(0.3),
                        cache_write: Some(3.75),
                        tier_threshold_tokens: Some(200_000),
                        tier_input: Some(6.0),
                        tier_output: Some(22.5),
                    }),
                    ..ModelSpec::default()
                },
            },
            ModelCatalogEntry {
                provider: "openai".into(),
                spec: ModelSpec {
                    id: "gpt-mini-test".into(),
                    context_window: Some(400_000),
                    tool_call: Some(true),
                    cost: Some(ModelCost {
                        input: Some(0.5),
                        output: Some(2.0),
                        cache_read: Some(0.1),
                        ..ModelCost::default()
                    }),
                    ..ModelSpec::default()
                },
            },
        ];
        let req = EstimateRequest {
            model: "claude-pro-test".into(),
            provider: None,
            input_tokens: 250_000,
            output_tokens: 10_000,
            cache_read_tokens: 50_000,
            cache_write_tokens: 0,
            agents: 2,
            turns: 5,
            alternatives: 3,
        };
        let payload = build_estimate_from_entries(&entries, &req).map_err(|e| e.to_string())?;
        assert_eq!(payload["estimate"]["tiered_pricing_applied"], json!(true));
        // Per turn: 0.25 * 6.0 + 0.01 * 22.5 + 0.05 * 0.3 = 1.5 + 0.225 + 0.015 = 1.74 USD.
        // 2 agents x 5 turns = 17.40 USD.
        assert_eq!(payload["estimate"]["total_usd"], json!(17.4));
        let alts = payload["cheaper_alternatives"]
            .as_array()
            .ok_or("missing alternatives")?;
        assert_eq!(alts.len(), 1);
        assert_eq!(alts[0]["model_id"], json!("gpt-mini-test"));
        Ok(())
    }
}
