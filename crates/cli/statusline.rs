//! Sub-5 ms zero-packet statusline micro-pill for Starship, tmux, Zellij, and
//! terminal prompts (`wirepulse statusline`).
//!
//! Strictly offline, read-only, zero subprocess spawns, zero disk writes, and
//! privacy-safe by default (never prints IPs, hostnames, emails, or account IDs).

use crate::{
    Result, history,
    options::{Format, Options, Settings, StatuslineCommand, StatuslineStyle},
    report,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use wirepulse_core::ai_accounts::load_registry;
use wirepulse_core::compute_responsiveness;

/// Compact offline status summary suitable for shell prompts and MCP agents.
#[derive(Clone, Debug, Serialize)]
pub struct StatuslineSummary {
    pub ok: bool,
    pub has_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tested_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bufferbloat_grade: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpm_working: Option<u32>,
    pub registered_accounts: usize,
    pub pill: String,
}

fn format_rate_compact(mbps: f64) -> String {
    if !mbps.is_finite() || mbps <= 0.0 {
        return "-".into();
    }
    if mbps >= 1000.0 {
        format!("{:.1}G", mbps / 1000.0)
    } else if mbps >= 100.0 {
        format!("{:.0}M", mbps)
    } else {
        format!("{:.1}M", mbps)
    }
}

/// Build an offline, zero-PII statusline summary from local SQLite and the
/// local non-secret account registry without spawning subprocesses or network I/O.
pub fn build_statusline(settings: &Settings) -> Result<StatuslineSummary> {
    let (_, rows) = history::read(&settings.path, 1, true)?;
    let registered_accounts = load_registry().map_or(0, |r| r.accounts.len());

    let Some(latest) = rows.first() else {
        let pill = if registered_accounts > 0 {
            format!("WP idle | {registered_accounts} accts")
        } else {
            "WP idle".into()
        };
        return Ok(StatuslineSummary {
            ok: true,
            has_run: false,
            tested_at: None,
            download_mbps: None,
            upload_mbps: None,
            ping_ms: None,
            bufferbloat_grade: None,
            rpm_working: None,
            registered_accounts,
            pill,
        });
    };

    let d = &latest.data;
    let loaded = d.diagnostics.as_ref().and_then(|diag| diag.loaded.as_ref());
    let resp = compute_responsiveness(
        d.ping_ms,
        loaded.and_then(|l| l.download_ms),
        loaded.and_then(|l| l.upload_ms),
    );
    let grade = resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map(|g| g.as_str().to_owned());
    let rpm_working = resp.as_ref().and_then(|r| r.rpm_working);

    let down = format_rate_compact(d.download_mbps);
    let up = format_rate_compact(d.upload_mbps);
    let mut pill = format!("WP {down}/{up} {:.0}ms", d.ping_ms.max(0.0));
    if let Some(g) = &grade {
        pill.push(' ');
        pill.push_str(g);
    }
    if registered_accounts > 0 {
        use std::fmt::Write as _;
        if write!(pill, " | {registered_accounts} accts").is_err() {
            // Writing to String is infallible.
        }
    }

    Ok(StatuslineSummary {
        ok: true,
        has_run: true,
        tested_at: (!settings.private).then(|| latest.tested_at.clone()),
        download_mbps: Some((d.download_mbps * 10.0).round() / 10.0),
        upload_mbps: Some((d.upload_mbps * 10.0).round() / 10.0),
        ping_ms: Some((d.ping_ms * 10.0).round() / 10.0),
        bufferbloat_grade: grade,
        rpm_working,
        registered_accounts,
        pill,
    })
}

fn format_ansi_pill(summary: &StatuslineSummary, color: bool) -> String {
    if !color {
        return summary.pill.clone();
    }
    let accent = match summary.bufferbloat_grade.as_deref() {
        Some("A+" | "A") => "\x1b[32m",
        Some("B" | "C") => "\x1b[33m",
        Some("D" | "F") => "\x1b[31m",
        _ => "\x1b[36m",
    };
    format!("{accent}{}\x1b[0m", summary.pill)
}

pub fn run(args: &Options, settings: &Settings, cmd: &StatuslineCommand) -> Result<ExitCode> {
    let summary = build_statusline(settings)?;
    if matches!(args.output.chosen(), Some(Format::Json | Format::Ndjson))
        || cmd.style == StatuslineStyle::Json
    {
        report::response(&serde_json::to_value(&summary)?, 0)?;
        return Ok(ExitCode::SUCCESS);
    }
    let line = match cmd.style {
        StatuslineStyle::Ansi => format_ansi_pill(&summary, !settings.no_color),
        StatuslineStyle::Text | StatuslineStyle::Json => summary.pill,
    };
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{History, Run};
    use wirepulse_core::{Diagnostics, LoadedLatency, Measurement, Profile};

    #[test]
    fn statusline_builds_idle_and_populated_privacy_safe_pills() -> std::result::Result<(), String>
    {
        use clap::Parser;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let db = dir.path().join("speed.db");
        let db_str = db.to_string_lossy().into_owned();
        let args =
            Options::try_parse_from(["wirepulse", "--privacy", "--db", &db_str, "statusline"])
                .map_err(|e| e.to_string())?;
        let settings = Settings::load_without_prefs(&args).map_err(|e| e.to_string())?;

        let idle = build_statusline(&settings).map_err(|e| e.to_string())?;
        assert!(!idle.has_run);
        assert!(idle.pill.starts_with("WP idle"));

        let hist = History::open(&db).map_err(|e| e.to_string())?;
        let m = Measurement {
            ping_ms: 14.2,
            jitter_ms: 1.4,
            download_mbps: 420.6,
            upload_mbps: 185.3,
            down_mb: 25.0,
            up_mb: 10.0,
            profile: Profile {
                ip: "198.51.100.42".into(),
                isp: "Secret ISP".into(),
                location: "Private City".into(),
                ..Profile::default()
            },
            diagnostics: Some(Diagnostics {
                download_ms: 480.0,
                upload_ms: 440.0,
                loaded: Some(LoadedLatency {
                    download_ms: Some(18.0),
                    download_samples: 5,
                    upload_ms: Some(18.0),
                    upload_samples: 5,
                }),
                ..Diagnostics::default()
            }),
        };
        hist.save(&Run::now(m)).map_err(|e| e.to_string())?;

        let pop = build_statusline(&settings).map_err(|e| e.to_string())?;
        assert!(pop.has_run);
        assert!(pop.tested_at.is_none());
        assert!(pop.pill.contains("421M/185M 14ms A+"));
        assert!(!pop.pill.contains("198.51.100.42"));
        assert!(!pop.pill.contains("Secret ISP"));

        let ansi = format_ansi_pill(&pop, true);
        assert!(ansi.contains("\x1b[32m"));
        assert_eq!(format_ansi_pill(&pop, false), pop.pill);
        Ok(())
    }
}
