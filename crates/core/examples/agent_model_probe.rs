//! Construct single-use agent model-verification and catalogue-refresh grants
//! and score a synthetic endpoint sample without sending network traffic.
//!
//! Run with:
//! `cargo run --example agent_model_probe -p wirepulse-core --no-default-features`

use std::time::Duration;

use wirepulse_core::{
    CatalogRefreshGrant, IpFamily, MODEL_CATALOG_URL, ModelCost, ModelFilter, ModelSpec,
    ProbeGrant, ProbePolicy, ProbePreset, ProbeTarget, QosInput, compute_transport_qos,
};

fn main() -> Result<(), String> {
    let policy = ProbePolicy::default();
    let targets: Vec<ProbeTarget> = ProbePreset::Ai
        .targets()
        .iter()
        .map(|(label, url)| ProbeTarget::parse(url, Some(label), policy))
        .collect::<Result<Vec<_>, _>>()?;

    println!("AI preset targets ({} HTTPS endpoints):", targets.len());
    for target in &targets {
        println!("  {:<15} {}", target.label, target.url);
    }

    // Both grants validate limits and deadlines up front; only `.run()` touches the network.
    let probe_grant = ProbeGrant::new(targets, 5, IpFamily::Auto, policy, Duration::from_secs(30))?;
    let refresh_grant =
        CatalogRefreshGrant::new(Duration::from_secs(15))?.with_ip_family(IpFamily::Auto);
    println!();
    println!(
        "Prepared ProbeGrant ({} targets) and CatalogRefreshGrant ({MODEL_CATALOG_URL}).",
        probe_grant.targets().len()
    );
    drop(probe_grant);
    drop(refresh_grant);

    // Filter a candidate model specification offline before routing an agent call.
    let candidate = ModelSpec {
        id: "example-reasoning-2".into(),
        name: Some("Example Reasoning 2".into()),
        context_window: Some(256_000),
        max_output: Some(32_768),
        cost: Some(ModelCost {
            input: Some(2.5),
            output: Some(10.0),
            cache_read: Some(0.25),
            ..ModelCost::default()
        }),
        reasoning: Some(true),
        tool_call: Some(true),
        structured_output: Some(true),
        ..ModelSpec::default()
    };
    let filter = ModelFilter {
        min_context: Some(128_000),
        max_input_cost: Some(5.0),
        reasoning: true,
        tool_call: true,
        structured_output: true,
        ..ModelFilter::default()
    };
    let qos = compute_transport_qos(&QosInput {
        transport_ok: true,
        rtt_ms: Some(28.4),
        p95_ms: Some(41.2),
        jitter_ms: Some(3.1),
        handshake_ms: Some(52.0),
        loss_pct: 0.0,
        reconnects: 0,
    });
    println!(
        "Candidate `{}` matches filter: {} | Synthetic endpoint QoS: {}/100 ({})",
        candidate.id,
        filter.matches(&candidate),
        qos.score,
        qos.band.as_str()
    );
    Ok(())
}
