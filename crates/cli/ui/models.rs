//! Formatting of provider model specifications into display-ready TUI drill-down rows.

use wirepulse_core::{MAX_TARGET_MODELS, ModelCost, ModelSpec, QosBand};
use wirepulse_dashboard::ModelRow;

const WRAP_WIDTH: usize = 54;

pub(super) struct ProviderContext<'a> {
    pub label: &'a str,
    pub status: &'a str,
    pub qos: Option<(u8, QosBand)>,
    pub warm_ms: Option<f64>,
    pub auth_note: Option<&'a str>,
}

/// Build display-ready `ModelRow` entries merging `models` and `model_specs`
/// without dropping bare model IDs when only a subset has enriched specs.
pub(super) fn build_model_rows(
    ctx: &ProviderContext<'_>,
    models: &[String],
    specs: &[ModelSpec],
) -> Vec<ModelRow> {
    let mut rows = Vec::with_capacity(models.len().max(specs.len()).min(MAX_TARGET_MODELS));
    let mut seen: Vec<&str> = Vec::new();

    for id in models {
        if rows.len() >= MAX_TARGET_MODELS {
            break;
        }
        if seen.contains(&id.as_str()) {
            continue;
        }
        seen.push(id.as_str());
        if let Some(spec) = specs.iter().find(|s| &s.id == id) {
            rows.push(format_model_row(ctx, spec));
        } else {
            let bare = ModelSpec {
                id: id.clone(),
                ..ModelSpec::default()
            };
            rows.push(format_model_row(ctx, &bare));
        }
    }

    for spec in specs {
        if rows.len() >= MAX_TARGET_MODELS {
            break;
        }
        if seen.contains(&spec.id.as_str()) {
            continue;
        }
        seen.push(spec.id.as_str());
        rows.push(format_model_row(ctx, spec));
    }
    rows
}

fn format_model_row(ctx: &ProviderContext<'_>, spec: &ModelSpec) -> ModelRow {
    let context_label = spec
        .context_window
        .map_or_else(|| "--".into(), format_tokens_compact);
    let output_label = spec
        .max_output
        .map_or_else(|| "--".into(), format_tokens_compact);
    let cost_label = spec
        .cost
        .as_ref()
        .map_or_else(|| "--".into(), format_cost_compact);
    let caps_label = format_caps(spec);
    let params_summary = format_params_summary(spec);
    let detail_lines = build_detail_lines(ctx, spec);

    ModelRow {
        id: spec.id.clone(),
        name: spec.name.clone().unwrap_or_else(|| spec.id.clone()),
        context_label,
        output_label,
        cost_label,
        caps_label,
        params_summary,
        detail_lines,
    }
}

pub(super) fn format_tokens_compact(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        if tokens == 1_048_576 || tokens == 1_000_000 {
            return "1M".into();
        }
        let millions = tokens as f64 / 1_000_000.0;
        if (millions - millions.round()).abs() < 0.005 {
            format!("{:.0}M", millions)
        } else {
            let s = format!("{millions:.2}");
            format!("{}M", trim_trailing_zeros(&s))
        }
    } else if tokens >= 1_000 {
        if tokens.is_multiple_of(1_000) {
            format!("{}K", tokens / 1_000)
        } else if tokens.is_multiple_of(1024) && tokens >= 16_384 {
            format!("{}K", tokens / 1024)
        } else {
            format!("{}K", (tokens + 500) / 1_000)
        }
    } else {
        tokens.to_string()
    }
}

fn format_tokens_full(tokens: u64) -> String {
    let raw = tokens.to_string();
    let mut with_commas = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, ch) in raw.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            with_commas.push(',');
        }
        with_commas.push(ch);
    }
    let grouped: String = with_commas.chars().rev().collect();
    if tokens >= 1_000 {
        format!("{grouped} tokens ({})", format_tokens_compact(tokens))
    } else {
        format!("{grouped} tokens")
    }
}

fn trim_trailing_zeros(s: &str) -> &str {
    if !s.contains('.') {
        return s;
    }
    let trimmed = s.trim_end_matches('0');
    trimmed.strip_suffix('.').unwrap_or(trimmed)
}

pub(super) fn format_usd(rate: f64) -> String {
    if !rate.is_finite() || rate < 0.0 {
        return "--".into();
    }
    if rate == 0.0 {
        return "$0".into();
    }
    if rate >= 1.0 && (rate - rate.round()).abs() < 0.001 {
        return format!("${:.0}", rate);
    }
    let formatted = if rate < 1.0 {
        format!("{rate:.3}")
    } else {
        format!("{rate:.2}")
    };
    let trimmed = trim_trailing_zeros(&formatted);
    if trimmed == "0" {
        "<$0.001".into()
    } else {
        format!("${trimmed}")
    }
}

fn format_cost_compact(cost: &ModelCost) -> String {
    match (cost.input, cost.output) {
        (Some(0.0), Some(0.0)) => "free".into(),
        (Some(i), Some(o)) => format!("{}/{}", format_usd(i), format_usd(o)),
        (Some(i), None) => format!("{} in", format_usd(i)),
        (None, Some(o)) => format!("{} out", format_usd(o)),
        (None, None) => "--".into(),
    }
}

fn format_caps(spec: &ModelSpec) -> String {
    let mut tags = Vec::new();
    if spec.reasoning == Some(true) || !spec.effort_levels.is_empty() {
        tags.push("R");
    }
    if spec.tool_call == Some(true) {
        tags.push("T");
    }
    if spec
        .input_modalities
        .iter()
        .any(|m| matches!(m.as_str(), "image" | "video" | "audio" | "pdf"))
    {
        tags.push("V");
    }
    if spec.structured_output == Some(true) {
        tags.push("S");
    }
    if tags.is_empty() {
        "--".into()
    } else {
        tags.join(" ")
    }
}

fn format_params_summary(spec: &ModelSpec) -> String {
    let mut parts = Vec::new();
    if !spec.effort_levels.is_empty() {
        parts.push(format!("Effort: {}", spec.effort_levels.join("/")));
    } else if spec.reasoning == Some(true) {
        parts.push("Reasoning".into());
    }
    match spec.temperature {
        Some(true) => parts.push("Temp: settable".into()),
        Some(false) => parts.push("Temp: fixed".into()),
        None => {}
    }
    if spec.tool_call == Some(true) {
        parts.push("Tools".into());
    }
    if spec.structured_output == Some(true) {
        parts.push("JSON".into());
    }
    if !spec.input_modalities.is_empty() {
        parts.push(format!("In: {}", spec.input_modalities.join(",")));
    }
    parts.join(" · ")
}

fn build_detail_lines(ctx: &ProviderContext<'_>, spec: &ModelSpec) -> Vec<(String, String)> {
    let mut lines: Vec<(String, String)> = Vec::new();
    push_identity_lines(&mut lines, ctx, spec);
    push_pricing_lines(&mut lines, spec);
    push_parameter_lines(&mut lines, spec);
    push_footer_lines(&mut lines, spec);
    lines
}

fn push_identity_lines(
    lines: &mut Vec<(String, String)>,
    ctx: &ProviderContext<'_>,
    spec: &ModelSpec,
) {
    lines.push(("Model ID".into(), spec.id.clone()));
    if let Some(name) = &spec.name
        && name != &spec.id
    {
        lines.push(("Name".into(), name.clone()));
    }
    let finite_warm = ctx.warm_ms.filter(|ms| ms.is_finite() && *ms >= 0.0);
    let provider_val = match (ctx.qos, finite_warm) {
        (Some((score, band)), Some(ms)) => format!(
            "{} · {} · QoS {score} {} ({ms:.1} ms)",
            ctx.label,
            ctx.status,
            qos_short(band)
        ),
        (Some((score, band)), None) => {
            format!(
                "{} · {} · QoS {score} {}",
                ctx.label,
                ctx.status,
                qos_short(band)
            )
        }
        _ => format!("{} · {}", ctx.label, ctx.status),
    };
    lines.push(("Provider".into(), provider_val));
    if let Some(auth) = ctx.auth_note {
        lines.push(("Auth".into(), auth.to_owned()));
    }
    match (&spec.api, &spec.family) {
        (Some(api), Some(fam)) => lines.push(("API / Family".into(), format!("{api} · {fam}"))),
        (Some(api), None) => lines.push(("API".into(), api.clone())),
        (None, Some(fam)) => lines.push(("Family".into(), fam.clone())),
        (None, None) => {}
    }
    lines.push((
        "Context".into(),
        spec.context_window
            .map_or_else(|| "Not in local catalog".into(), format_tokens_full),
    ));
    lines.push((
        "Max output".into(),
        spec.max_output
            .map_or_else(|| "Not in local catalog".into(), format_tokens_full),
    ));
}

fn push_pricing_lines(lines: &mut Vec<(String, String)>, spec: &ModelSpec) {
    let Some(cost) = &spec.cost else {
        lines.push(("Input / Output".into(), "Not in local catalog".into()));
        return;
    };
    let io_price = match (cost.input, cost.output) {
        (Some(0.0), Some(0.0)) => "Free ($0 / $0 per 1M tokens)".into(),
        (Some(i), Some(o)) => {
            format!("{} in / {} out per 1M tokens", format_usd(i), format_usd(o))
        }
        (Some(i), None) => format!("{} in per 1M tokens", format_usd(i)),
        (None, Some(o)) => format!("{} out per 1M tokens", format_usd(o)),
        (None, None) => "Not listed".into(),
    };
    lines.push(("Input / Output".into(), io_price));

    let mut cache_parts = Vec::new();
    if let Some(cr) = cost.cache_read {
        cache_parts.push(format!("read {}", format_usd(cr)));
    }
    if let Some(cw) = cost.cache_write {
        cache_parts.push(format!("write {}", format_usd(cw)));
    }
    if !cache_parts.is_empty() {
        lines.push((
            "Prompt cache".into(),
            format!("{} per 1M tokens", cache_parts.join(" · ")),
        ));
    }

    if cost.tier_input.is_some() || cost.tier_output.is_some() {
        let threshold = cost.tier_threshold_tokens.map_or_else(
            || "high-context".into(),
            |t| format!(">{}", format_tokens_compact(t)),
        );
        let t_in = cost.tier_input.map_or_else(|| "--".into(), format_usd);
        let t_out = cost.tier_output.map_or_else(|| "--".into(), format_usd);
        lines.push((
            "Long-context".into(),
            format!("{threshold}: {t_in} in / {t_out} out per 1M"),
        ));
    }
}

fn push_parameter_lines(lines: &mut Vec<(String, String)>, spec: &ModelSpec) {
    let reasoning_text = match (
        spec.reasoning,
        spec.reasoning_toggle,
        !spec.effort_levels.is_empty(),
    ) {
        (Some(true), Some(true), true) => "Supported (toggle + effort levels)",
        (Some(true), Some(true), false) => "Supported (toggle on/off)",
        (Some(true), _, true) => "Supported (settable effort levels)",
        (Some(true), _, false) => "Supported",
        (Some(false), _, _) => "No",
        (None, _, true) => "Supported (settable effort levels)",
        (None, _, false) => "Unknown",
    };
    lines.push(("Reasoning".into(), reasoning_text.into()));
    if !spec.effort_levels.is_empty() {
        lines.push(("Effort levels".into(), spec.effort_levels.join(", ")));
    }
    if let Some(temp) = spec.temperature {
        lines.push((
            "Temperature".into(),
            if temp {
                "Settable".into()
            } else {
                "Fixed (not settable)".into()
            },
        ));
    }
    let mut features = Vec::new();
    if let Some(tc) = spec.tool_call {
        features.push(if tc { "Tool calling" } else { "No tools" });
    }
    if let Some(so) = spec.structured_output {
        features.push(if so {
            "Structured JSON"
        } else {
            "No structured JSON"
        });
    }
    if let Some(att) = spec.attachment {
        features.push(if att { "Attachments" } else { "No attachments" });
    }
    if !features.is_empty() {
        lines.push(("Tools / JSON".into(), features.join(" · ")));
    }
    if !spec.input_modalities.is_empty() || !spec.output_modalities.is_empty() {
        let inp = if spec.input_modalities.is_empty() {
            "text".into()
        } else {
            spec.input_modalities.join(", ")
        };
        let outp = if spec.output_modalities.is_empty() {
            "text".into()
        } else {
            spec.output_modalities.join(", ")
        };
        lines.push(("Modalities".into(), format!("In: {inp} -> Out: {outp}")));
    }
    if let Some(ow) = spec.open_weights {
        lines.push((
            "Open weights".into(),
            if ow { "Yes" } else { "Proprietary" }.into(),
        ));
    }
    if !spec.compat_flags.is_empty() {
        lines.push(("Compat".into(), spec.compat_flags.join(", ")));
    }
}

fn push_footer_lines(lines: &mut Vec<(String, String)>, spec: &ModelSpec) {
    match (&spec.knowledge_cutoff, &spec.release_date) {
        (Some(k), Some(r)) => lines.push(("Knowledge".into(), format!("{k} · released {r}"))),
        (Some(k), None) => lines.push(("Knowledge".into(), k.clone())),
        (None, Some(r)) => lines.push(("Released".into(), r.clone())),
        (None, None) => {}
    }
    if let Some(desc) = &spec.description {
        for (i, chunk) in wrap_words(desc, WRAP_WIDTH).into_iter().take(4).enumerate() {
            lines.push((
                if i == 0 {
                    "Description".into()
                } else {
                    String::new()
                },
                chunk,
            ));
        }
    }
    lines.push((
        "Metadata".into(),
        spec.source
            .clone()
            .unwrap_or_else(|| "Model ID only (not in local catalog)".into()),
    ));
}

fn qos_short(band: QosBand) -> &'static str {
    match band {
        QosBand::Excellent => "EXC",
        QosBand::Good => "GOOD",
        QosBand::Fair => "FAIR",
        QosBand::Poor => "POOR",
    }
}

fn wrap_words(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        let cur_len = current.chars().count();
        if current.is_empty() {
            current.push_str(word);
        } else if cur_len + 1 + word_len <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_owned();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tokens_usd_caps_and_full_model_spec_rows() -> crate::Result<()> {
        assert_eq!(format_tokens_compact(1_048_576), "1M");
        assert_eq!(format_tokens_compact(1_050_000), "1.05M");
        assert_eq!(format_tokens_compact(272_000), "272K");
        assert_eq!(format_tokens_compact(65_536), "64K");
        assert_eq!(format_usd(0.0), "$0");
        assert_eq!(format_usd(2.0), "$2");
        assert_eq!(format_usd(0.75), "$0.75");
        assert_eq!(format_usd(0.075), "$0.075");

        let spec = ModelSpec {
            id: "gpt-5".into(),
            name: Some("GPT-5".into()),
            family: Some("gpt".into()),
            api: Some("openai-responses".into()),
            description: Some("Complex coding and agentic work at lower cost.".into()),
            context_window: Some(1_050_000),
            max_output: Some(128_000),
            cost: Some(ModelCost {
                input: Some(2.0),
                output: Some(10.0),
                cache_read: Some(0.1),
                cache_write: Some(2.5),
                tier_threshold_tokens: Some(272_000),
                tier_input: Some(4.0),
                tier_output: Some(15.0),
            }),
            reasoning: Some(true),
            effort_levels: vec!["low".into(), "medium".into(), "high".into(), "max".into()],
            reasoning_toggle: Some(false),
            temperature: Some(false),
            tool_call: Some(true),
            structured_output: Some(true),
            attachment: Some(true),
            open_weights: Some(false),
            input_modalities: vec!["text".into(), "image".into()],
            output_modalities: vec!["text".into()],
            knowledge_cutoff: Some("2026-04-30".into()),
            release_date: Some("2026-09-21".into()),
            compat_flags: vec!["mid-convo effort".into(), "strict tools".into()],
            source: Some("models.dev cache".into()),
        };

        let ctx = ProviderContext {
            label: "OpenAI",
            status: "Active · Auth 401",
            qos: Some((92, QosBand::Excellent)),
            warm_ms: Some(18.4),
            auth_note: Some("opencode · valid (35m remaining)"),
        };
        let rows = build_model_rows(&ctx, &[], &[spec]);
        let row = rows.first().ok_or("missing formatted row")?;
        assert_eq!(row.context_label, "1.05M");
        assert_eq!(row.output_label, "128K");
        assert_eq!(row.cost_label, "$2/$10");
        assert_eq!(row.caps_label, "R T V S");
        assert!(row.params_summary.contains("Effort: low/medium/high/max"));
        assert!(row.params_summary.contains("Temp: fixed"));
        assert!(
            row.detail_lines
                .iter()
                .any(|(k, v)| k == "Context" && v == "1,050,000 tokens (1.05M)")
        );
        assert!(
            row.detail_lines
                .iter()
                .any(|(k, v)| k == "Input / Output" && v == "$2 in / $10 out per 1M tokens")
        );
        assert!(row.detail_lines.iter().any(|(k, v)| k == "Prompt cache"
            && v.contains("read $0.1")
            && v.contains("write $2.5")));
        assert!(
            row.detail_lines
                .iter()
                .any(|(k, v)| k == "Long-context" && v.contains(">272K"))
        );
        assert!(
            row.detail_lines
                .iter()
                .any(|(k, v)| k == "Temperature" && v == "Fixed (not settable)")
        );

        let bare = build_model_rows(&ctx, &["custom-model".into()], &[]);
        let bare_row = bare.first().ok_or("missing bare row")?;
        assert_eq!(bare_row.context_label, "--");
        assert_eq!(bare_row.cost_label, "--");
        assert!(
            bare_row
                .detail_lines
                .iter()
                .any(|(k, v)| k == "Metadata" && v.contains("not in local catalog"))
        );
        let partial = build_model_rows(
            &ctx,
            &["gpt-5".into(), "bare-a".into(), "bare-b".into()],
            &[ModelSpec {
                id: "gpt-5".into(),
                context_window: Some(1_050_000),
                ..ModelSpec::default()
            }],
        );
        assert_eq!(partial.len(), 3);
        assert_eq!(
            partial.first().map(|r| r.context_label.as_str()),
            Some("1.05M")
        );
        assert_eq!(partial.get(1).map(|r| r.id.as_str()), Some("bare-a"));
        assert_eq!(partial.get(2).map(|r| r.id.as_str()), Some("bare-b"));
        assert_eq!(format_usd(0.125), "$0.125");
        assert_eq!(format_usd(0.0001), "<$0.001");
        Ok(())
    }
}
