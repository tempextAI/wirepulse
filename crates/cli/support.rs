use crate::{
    Result, history,
    options::{Format, Settings, Source},
    quality, report,
};
use serde_json::{Value, json};
use wirepulse_core::Route;

/// Redacted offline diagnostic summary suitable for sharing in issue reports.
/// Omits IPs, ISP, location, edge, interface, VPN, exact timestamps, time zone,
/// raw server hostnames, and filesystem paths.
pub struct SupportSummary {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub sqlite: &'static str,
    pub proxy_env_present: bool,
    pub saved_runs: usize,
    pub latest: Option<LatestSummary>,
}

pub struct LatestSummary {
    pub route_id: &'static str,
    pub down_mb: Option<f64>,
    pub up_mb: Option<f64>,
    pub ping_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub download_ms: Option<f64>,
    pub upload_ms: Option<f64>,
    pub retry: Option<bool>,
    pub proxied: Option<bool>,
    pub echo_bytes: Option<u64>,
    pub loaded_down_ms: Option<f64>,
    pub loaded_down_samples: Option<u32>,
    pub loaded_up_ms: Option<f64>,
    pub loaded_up_samples: Option<u32>,
}

fn finite(v: f64) -> Option<f64> {
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn positive(v: f64) -> Option<f64> {
    (v.is_finite() && v > 0.0).then_some(v)
}

fn public_route_id(run: &history::Run, privacy: bool) -> &'static str {
    if privacy || run.data.profile.server.is_empty() {
        return "private";
    }
    if let Some((down, up)) = quality::hosts(&run.data)
        && let Some(route) = Route::ALL
            .into_iter()
            .find(|r| r.download_host() == down && r.upload_host() == up)
    {
        return route.id();
    }
    "unknown"
}

pub fn build(settings: &Settings) -> SupportSummary {
    let sqlite = history::check(&settings.path).unwrap_or("corrupt");
    let effective_privacy = if sqlite == "ok" && settings.sources.privacy == Source::Default {
        history::History::preferences(&settings.path)
            .ok()
            .flatten()
            .and_then(|db| db.pref("privacy").ok().flatten())
            .is_some_and(|saved| matches!(saved.as_str(), "true" | "1"))
    } else {
        settings.private
    };
    let (saved_runs, latest) = if sqlite == "ok" {
        match history::read(&settings.path, 1, false) {
            Ok((total, rows)) => {
                let latest = rows.first().map(|run| {
                    let m = &run.data;
                    let diag = m.diagnostics.as_ref();
                    let loaded = diag.and_then(|d| d.loaded.as_ref());
                    LatestSummary {
                        route_id: public_route_id(run, effective_privacy),
                        down_mb: positive(m.down_mb),
                        up_mb: positive(m.up_mb),
                        ping_ms: finite(m.ping_ms),
                        jitter_ms: run.jitter_recorded.then(|| finite(m.jitter_ms)).flatten(),
                        download_mbps: finite(m.download_mbps),
                        upload_mbps: finite(m.upload_mbps),
                        download_ms: diag.and_then(|d| finite(d.download_ms)),
                        upload_ms: diag.and_then(|d| finite(d.upload_ms)),
                        retry: diag.map(|d| d.retry),
                        proxied: diag.map(|d| d.proxied),
                        echo_bytes: diag.map(|d| d.echo_bytes),
                        loaded_down_ms: loaded.and_then(|l| l.download_ms.and_then(finite)),
                        loaded_down_samples: loaded.map(|l| l.download_samples),
                        loaded_up_ms: loaded.and_then(|l| l.upload_ms.and_then(finite)),
                        loaded_up_samples: loaded.map(|l| l.upload_samples),
                    }
                });
                (total, latest)
            }
            Err(_) => (0, None),
        }
    } else {
        (0, None)
    };
    SupportSummary {
        version: wirepulse_core::VERSION,
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        sqlite,
        proxy_env_present: wirepulse_core::proxy_env_present(),
        saved_runs,
        latest,
    }
}

impl SupportSummary {
    pub fn to_json(&self) -> Value {
        let latest = self.latest.as_ref().map(|r| {
            json!({
                "route_id": r.route_id,
                "down_mb": r.down_mb,
                "up_mb": r.up_mb,
                "ping_ms": r.ping_ms,
                "jitter_ms": r.jitter_ms,
                "download_mbps": r.download_mbps,
                "upload_mbps": r.upload_mbps,
                "download_ms": r.download_ms,
                "upload_ms": r.upload_ms,
                "retry": r.retry,
                "proxied": r.proxied,
                "echo_bytes": r.echo_bytes,
                "loaded_down_ms": r.loaded_down_ms,
                "loaded_down_samples": r.loaded_down_samples,
                "loaded_up_ms": r.loaded_up_ms,
                "loaded_up_samples": r.loaded_up_samples,
            })
        });
        json!({
            "ok": true,
            "redacted": true,
            "app_version": self.version,
            "os": self.os,
            "arch": self.arch,
            "sqlite": self.sqlite,
            "proxy_env_present": self.proxy_env_present,
            "saved_runs": self.saved_runs,
            "latest": latest,
        })
    }

    pub fn format_text(&self, ascii: bool) -> String {
        use std::fmt::Write;
        let sep = if ascii { " | " } else { " · " };
        let mut out = String::new();
        let _: std::fmt::Result = writeln!(
            out,
            "WirePulse v{} ({}/{}){sep}redacted support summary",
            self.version, self.os, self.arch
        );
        let _: std::fmt::Result = writeln!(
            out,
            "Storage: {}{sep}Saved runs: {}",
            self.sqlite, self.saved_runs
        );
        let Some(r) = &self.latest else {
            let _: std::fmt::Result = writeln!(out, "Latest run: none");
            return out;
        };
        let payload = match (r.down_mb, r.up_mb) {
            (Some(d), Some(u)) => format!("{d:.0}/{u:.0} MB"),
            _ => "unrecorded".into(),
        };
        let _: std::fmt::Result = writeln!(out, "Route: {}{sep}Payload: {payload}", r.route_id);
        let opt = |v: Option<f64>, d: usize| v.map_or_else(|| "--".into(), |n| format!("{n:.d$}"));
        let _: std::fmt::Result = writeln!(
            out,
            "Rates: {} down / {} up Mbps{sep}Ping: {} ms{sep}Jitter: {} ms",
            opt(r.download_mbps, 2),
            opt(r.upload_mbps, 2),
            opt(r.ping_ms, 1),
            opt(r.jitter_ms, 1)
        );
        if r.download_ms.is_some() || r.upload_ms.is_some() {
            let _: std::fmt::Result = writeln!(
                out,
                "Timing: {} ms down / {} ms up{sep}Retry: {}{sep}Echo: {} B",
                opt(r.download_ms, 0),
                opt(r.upload_ms, 0),
                if r.retry == Some(true) { "yes" } else { "no" },
                r.echo_bytes.unwrap_or(0)
            );
        }
        if r.loaded_down_samples.is_some() || r.loaded_up_samples.is_some() {
            let _: std::fmt::Result = writeln!(
                out,
                "Loaded RTT: down {} ms (n={}){sep}up {} ms (n={})",
                opt(r.loaded_down_ms, 1),
                r.loaded_down_samples.unwrap_or(0),
                opt(r.loaded_up_ms, 1),
                r.loaded_up_samples.unwrap_or(0)
            );
        }
        out
    }
}

pub fn print(settings: &Settings, format: Format) -> Result<()> {
    let summary = build(settings);
    if matches!(format, Format::Json | Format::Ndjson) {
        return report::json_line(&summary.to_json());
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    out.write_all(summary.format_text(settings.ascii).as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::{History, Run},
        options::Options,
    };
    use clap::Parser;
    use wirepulse_core::{Diagnostics, LoadedLatency, Measurement, Profile};

    #[test]
    fn support_summary_redacts_all_identifying_fields_and_timestamps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("secret-dir-name.db");
        let db = History::open(&path)?;
        let mut run = Run::now(Measurement {
            ping_ms: 12.5,
            jitter_ms: 1.4,
            download_mbps: 310.25,
            upload_mbps: 95.5,
            down_mb: 50.0,
            up_mb: 15.0,
            profile: Profile {
                isp: "Secret ISP Corp".into(),
                location: "Portland, OR".into(),
                ip: "198.51.100.42".into(),
                lan_ip: "203.0.113.99".into(),
                iface: "en0".into(),
                vpn: "utun4".into(),
                edge: "PDX".into(),
                server: "hil-speed.hetzner.com / laxspeed.sharktech.net".into(),
                protocol: "HTTP/2 IPv4".into(),
            },
            diagnostics: Some(Diagnostics {
                download_ms: 1300.0,
                upload_ms: 1250.0,
                echo_bytes: 0,
                retry: false,
                prior_download_bytes: 0,
                prior_upload_bytes: 0,
                loaded: Some(LoadedLatency {
                    download_ms: Some(25.0),
                    upload_ms: Some(40.0),
                    download_samples: 5,
                    upload_samples: 4,
                }),
                ..Diagnostics::default()
            }),
        });
        run.tested_at = "2026-12-18 19:42".into();
        db.save(&run)?;

        let args = Options::try_parse_from([
            "speed",
            "--offline",
            "--no-privacy",
            "--db",
            path.to_str().ok_or("path")?,
            "support-summary",
        ])?;
        let settings = Settings::load_without_prefs(&args)?;
        let summary = build(&settings);
        let text = summary.format_text(true);
        let serialized = summary.to_json().to_string();
        for combined in [&text, &serialized] {
            assert!(combined.contains("hil"));
            assert!(combined.contains("310.25"));
            for secret in [
                "Secret ISP",
                "Portland",
                "198.51.100.42",
                "203.0.113.99",
                "en0",
                "utun4",
                "PDX",
                "hetzner.com",
                "sharktech.net",
                "2026-12-18",
                "19:42",
                "secret-dir-name",
            ] {
                assert!(
                    !combined.contains(secret),
                    "leaked {secret:?} in {combined}"
                );
            }
        }
        // Privacy mode hides even the public route ID.
        let priv_args = Options::try_parse_from([
            "speed",
            "--offline",
            "--privacy",
            "--db",
            path.to_str().ok_or("path")?,
            "support-summary",
        ])?;
        let priv_settings = Settings::load_without_prefs(&priv_args)?;
        assert!(
            build(&priv_settings)
                .format_text(false)
                .contains("Route: private")
        );
        // Saved SQLite privacy=true hides the public route ID when CLI did not override it.
        db.set_pref("privacy", "true")?;
        let saved_priv_args = Options::try_parse_from([
            "speed",
            "--offline",
            "--db",
            path.to_str().ok_or("path")?,
            "support-summary",
        ])?;
        assert!(
            build(&Settings::load_without_prefs(&saved_priv_args)?)
                .format_text(false)
                .contains("Route: private")
        );
        Ok(())
    }

    #[test]
    fn support_summary_handles_corrupt_and_missing_storage() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let corrupt = dir.path().join("corrupt.db");
        std::fs::write(&corrupt, b"not-sqlite")?;
        let args = Options::try_parse_from([
            "speed",
            "--offline",
            "--db",
            corrupt.to_str().ok_or("path")?,
            "support-summary",
        ])?;
        let summary = build(&Settings::load_without_prefs(&args)?);
        assert_eq!(summary.sqlite, "corrupt");
        assert!(summary.latest.is_none());
        print(&Settings::load_without_prefs(&args)?, Format::Json)?;
        print(&Settings::load_without_prefs(&args)?, Format::Pretty)?;
        Ok(())
    }
}
