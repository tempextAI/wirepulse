//! Offline A/B environment and vantage comparison (`wirepulse diff`)
//! isolating `local_path_fault`, `proxy_or_tls_fault`, `upstream_edge_degraded`,
//! `throughput_regression`, `improved`, or `stable`.

use crate::{
    Result, card,
    history::{self, Run},
    options::{DiffCommand, Format, Options, Settings},
    report,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

#[derive(Clone, Debug, Serialize)]
pub struct DiffReport {
    pub ok: bool,
    pub verdict: String,
    pub summary: String,
    pub left_label: String,
    pub right_label: String,
    pub download_delta_mbps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_delta_pct: Option<f64>,
    pub upload_delta_mbps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_delta_pct: Option<f64>,
    pub ping_delta_ms: f64,
    pub jitter_delta_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loaded_delta_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm_delta: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_grade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub right_grade: Option<String>,
    pub left_proxied: bool,
    pub right_proxied: bool,
    pub privacy: bool,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn pct_change(before: f64, after: f64) -> Option<f64> {
    if !before.is_finite() || !after.is_finite() || before <= 0.0 {
        return None;
    }
    Some(round1(((after - before) / before) * 100.0))
}

fn loaded_peak_delta(run: &Run) -> Option<f64> {
    let loaded = run.data.diagnostics.as_ref()?.loaded.as_ref()?;
    let peak = match (loaded.download_ms, loaded.upload_ms) {
        (Some(d), Some(u)) => d.max(u),
        (Some(d), None) => d,
        (None, Some(u)) => u,
        (None, None) => return None,
    };
    Some((peak - run.data.ping_ms).max(0.0))
}

/// Compare two runs (`left` baseline -> `right` candidate) offline and classify
/// the dominant change cause.
#[must_use]
pub fn compute_diff(
    left: &Run,
    right: &Run,
    left_label: String,
    right_label: String,
    privacy: bool,
) -> DiffReport {
    let dl_delta = round1(right.data.download_mbps - left.data.download_mbps);
    let ul_delta = round1(right.data.upload_mbps - left.data.upload_mbps);
    let dl_pct = pct_change(left.data.download_mbps, right.data.download_mbps);
    let ul_pct = pct_change(left.data.upload_mbps, right.data.upload_mbps);
    let ping_delta = round1(right.data.ping_ms - left.data.ping_ms);
    let jitter_delta = round1(right.data.jitter_ms - left.data.jitter_ms);

    let left_loaded = loaded_peak_delta(left);
    let right_loaded = loaded_peak_delta(right);
    let loaded_delta = match (left_loaded, right_loaded) {
        (Some(l), Some(r)) => Some(round1(r - l)),
        _ => None,
    };

    let left_resp = card::responsiveness_for(&left.data);
    let right_resp = card::responsiveness_for(&right.data);
    let left_grade = left_resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map(|g| g.as_str().to_owned());
    let right_grade = right_resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map(|g| g.as_str().to_owned());
    let rpm_delta = match (
        left_resp.as_ref().and_then(|r| r.rpm_working),
        right_resp.as_ref().and_then(|r| r.rpm_working),
    ) {
        (Some(l), Some(r)) => Some(i64::from(r) - i64::from(l)),
        _ => None,
    };

    let left_proxied = left.data.diagnostics.as_ref().is_some_and(|d| d.proxied);
    let right_proxied = right.data.diagnostics.as_ref().is_some_and(|d| d.proxied);
    let route_changed = !left.data.profile.server.is_empty()
        && !right.data.profile.server.is_empty()
        && left.data.profile.server != right.data.profile.server;

    let (verdict, summary) = if left_proxied != right_proxied
        && (dl_pct.is_some_and(|p| p <= -20.0) || ping_delta >= 25.0)
    {
        (
            "proxy_or_tls_fault",
            "Proxy state changed alongside a steep throughput drop or latency spike.",
        )
    } else if ping_delta >= 20.0 || jitter_delta >= 10.0 || loaded_delta.is_some_and(|d| d >= 50.0)
    {
        (
            "local_path_fault",
            "Idle latency, jitter, or loaded bufferbloat rose sharply on the local path.",
        )
    } else if route_changed && dl_pct.is_some_and(|p| p <= -20.0) && ping_delta.abs() < 15.0 {
        (
            "upstream_edge_degraded",
            "Throughput dropped after switching route while local idle latency stayed steady.",
        )
    } else if dl_pct.is_some_and(|p| p <= -15.0) || ul_pct.is_some_and(|p| p <= -15.0) {
        (
            "throughput_regression",
            "Sustained download or upload throughput decreased by at least 15%.",
        )
    } else if (dl_pct.is_some_and(|p| p >= 15.0) || ping_delta <= -15.0)
        && !ul_pct.is_some_and(|p| p <= -15.0)
    {
        (
            "improved",
            "Throughput increased or latency improved without a regression.",
        )
    } else {
        (
            "stable",
            "Both runs fall within normal variance across throughput and latency.",
        )
    };

    DiffReport {
        ok: true,
        verdict: verdict.into(),
        summary: summary.into(),
        left_label,
        right_label,
        download_delta_mbps: dl_delta,
        download_delta_pct: dl_pct,
        upload_delta_mbps: ul_delta,
        upload_delta_pct: ul_pct,
        ping_delta_ms: ping_delta,
        jitter_delta_ms: jitter_delta,
        loaded_delta_ms: loaded_delta,
        rpm_delta,
        left_grade,
        right_grade,
        left_proxied,
        right_proxied,
        privacy,
    }
}

fn load_side(spec: &str, settings: &Settings, privacy: bool) -> Result<(Run, String)> {
    let eff_privacy = settings.private || privacy;
    if let Ok(id) = spec.trim().parse::<i64>() {
        let (_, rows) = history::read(&settings.path, 500, eff_privacy)?;
        let found = rows
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("Saved run ID {id} not found in local history"))?;
        let lbl = if eff_privacy {
            format!("run#{id}")
        } else {
            format!("run#{id} ({})", found.tested_at)
        };
        return Ok((found, lbl));
    }
    let path = Path::new(spec);
    let run = card::load_run_from_input(path, eff_privacy)?;
    let lbl = if eff_privacy {
        "file-input".to_owned()
    } else {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file-input")
            .to_owned()
    };
    Ok((run, lbl))
}

pub(crate) fn load_pair(
    settings: &Settings,
    left: Option<&str>,
    right: Option<&str>,
    privacy: bool,
) -> Result<DiffReport> {
    let eff_privacy = settings.private || privacy;
    match (left, right) {
        (Some(l), Some(r)) => {
            let (l_run, l_lbl) = load_side(l, settings, eff_privacy)?;
            let (r_run, r_lbl) = load_side(r, settings, eff_privacy)?;
            Ok(compute_diff(&l_run, &r_run, l_lbl, r_lbl, eff_privacy))
        }
        (None, None) => {
            let (_, rows) = history::read(&settings.path, 2, eff_privacy)?;
            if rows.len() < 2 {
                return Err(
                    "Need at least two saved runs for `diff` (or pass --left and --right)".into(),
                );
            }
            // history::read returns newest first: rows[1] is baseline (left), rows[0] is latest (right).
            let l_lbl = format!("run#{}", rows[1].id);
            let r_lbl = format!("run#{}", rows[0].id);
            Ok(compute_diff(&rows[1], &rows[0], l_lbl, r_lbl, eff_privacy))
        }
        _ => Err(
            "Specify both --left and --right, or omit both to diff the latest two saved runs"
                .into(),
        ),
    }
}

pub fn run(args: &Options, settings: &Settings, cmd: &DiffCommand) -> Result<ExitCode> {
    let diff = load_pair(
        settings,
        cmd.left.as_deref(),
        cmd.right.as_deref(),
        settings.private,
    )?;
    if matches!(args.output.chosen(), Some(Format::Json | Format::Ndjson)) {
        report::response(&serde_json::to_value(&diff)?, 0)?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "Diff: {} -> {}", diff.left_label, diff.right_label)?;
    writeln!(out, "Verdict: {} — {}", diff.verdict, diff.summary)?;
    writeln!(
        out,
        "  Download: {:+.1} Mbps ({})  Upload: {:+.1} Mbps ({})",
        diff.download_delta_mbps,
        diff.download_delta_pct
            .map_or_else(|| "n/a".into(), |p| format!("{p:+.1}%")),
        diff.upload_delta_mbps,
        diff.upload_delta_pct
            .map_or_else(|| "n/a".into(), |p| format!("{p:+.1}%")),
    )?;
    writeln!(
        out,
        "  Idle Ping: {:+.1} ms  Jitter: {:+.1} ms",
        diff.ping_delta_ms, diff.jitter_delta_ms
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirepulse_core::{Diagnostics, Measurement, Profile};

    fn run_with(down: f64, up: f64, ping: f64, proxied: bool, server: &str) -> Run {
        Run::now(Measurement {
            ping_ms: ping,
            jitter_ms: 1.5,
            download_mbps: down,
            upload_mbps: up,
            down_mb: 25.0,
            up_mb: 10.0,
            profile: Profile {
                server: server.into(),
                ..Profile::default()
            },
            diagnostics: Some(Diagnostics {
                proxied,
                ..Diagnostics::default()
            }),
        })
    }

    #[test]
    fn diff_classifies_proxy_local_upstream_improved_and_stable() {
        let base = run_with(400.0, 200.0, 12.0, false, "speed.cloudflare.com");
        let proxied_slow = run_with(240.0, 150.0, 48.0, true, "speed.cloudflare.com");
        assert_eq!(
            compute_diff(&base, &proxied_slow, "a".into(), "b".into(), true).verdict,
            "proxy_or_tls_fault"
        );

        let local_spike = run_with(380.0, 190.0, 52.0, false, "speed.cloudflare.com");
        assert_eq!(
            compute_diff(&base, &local_spike, "a".into(), "b".into(), true).verdict,
            "local_path_fault"
        );

        let edge_drop = run_with(250.0, 180.0, 14.0, false, "nbg1-speed.hetzner.com");
        assert_eq!(
            compute_diff(&base, &edge_drop, "a".into(), "b".into(), true).verdict,
            "upstream_edge_degraded"
        );

        let faster = run_with(520.0, 240.0, 10.0, false, "speed.cloudflare.com");
        assert_eq!(
            compute_diff(&base, &faster, "a".into(), "b".into(), true).verdict,
            "improved"
        );

        let steady = run_with(410.0, 198.0, 13.0, false, "speed.cloudflare.com");
        assert_eq!(
            compute_diff(&base, &steady, "a".into(), "b".into(), true).verdict,
            "stable"
        );
    }
}
