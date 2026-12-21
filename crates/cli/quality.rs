//! Compare completed runs only. A route hint or today's settings are not evidence
//! of which hosts handled an older measurement.
use crate::history::Run;
use serde::Serialize;
use wirepulse_core::{Measurement, Route};

const MIN_MATCHES: usize = 3;
const MAX_MATCHES: usize = 20;
const SHORT_MS: f64 = 1000.0;

#[derive(Serialize)]
pub struct Range {
    best: f64,
    median: f64,
    worst: f64,
}

fn range(values: impl Iterator<Item = f64>, lower_better: bool) -> Option<Range> {
    let mut sorted: Vec<_> = values.filter(|v| v.is_finite() && *v >= 0.0).collect();
    sorted.sort_by(f64::total_cmp);
    let lo = *sorted.first()?;
    let hi = *sorted.last()?;
    let mid = sorted.len() / 2;
    let median = sorted
        .get(mid)?
        .midpoint(*sorted.get((sorted.len() - 1) / 2)?);
    let (best, worst) = if lower_better { (lo, hi) } else { (hi, lo) };
    Some(Range {
        best,
        median,
        worst,
    })
}

#[derive(Serialize)]
pub struct Ranges {
    download_mbps: Option<Range>,
    upload_mbps: Option<Range>,
    ping_ms: Option<Range>,
    jitter_ms: Option<Range>,
}

impl Ranges {
    pub fn history(rows: &[Run]) -> Self {
        Self {
            download_mbps: range(rows.iter().map(|r| r.data.download_mbps), false),
            upload_mbps: range(rows.iter().map(|r| r.data.upload_mbps), false),
            ping_ms: range(rows.iter().map(|r| r.data.ping_ms), true),
            jitter_ms: range(
                rows.iter()
                    .filter(|r| r.jitter_recorded)
                    .map(|r| r.data.jitter_ms),
                true,
            ),
        }
    }

    pub fn lines(&self) -> Vec<(String, String)> {
        let mut lines = vec![("History".into(), "Best / median / worst".into())];
        for (name, metric) in [
            ("Down Mbps", &self.download_mbps),
            ("Up Mbps", &self.upload_mbps),
            ("Ping ms", &self.ping_ms),
            ("Jitter ms", &self.jitter_ms),
        ] {
            if let Some(v) = metric {
                lines.push((
                    name.into(),
                    format!("{:.1} / {:.1} / {:.1}", v.best, v.median, v.worst),
                ));
            }
        }
        lines
    }
}

pub fn hosts(m: &Measurement) -> Option<(&'static str, &'static str)> {
    let server = m.profile.server.as_str();
    let pair = server.split_once(" / ").unwrap_or((server, server));
    Route::ALL
        .into_iter()
        .map(|r| (r.download_host(), r.upload_host()))
        .find(|&v| v == pair)
}

#[derive(Serialize)]
pub struct Baseline {
    pub count: usize,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub ping_ms: f64,
}

/// `older` starts directly after the selection, newest first. Never use a
/// newer sample, the selection itself, proxied measurements, or rows with
/// missing endpoint data.
pub fn baseline(m: &Measurement, older: &[Run]) -> Option<Baseline> {
    if m.diagnostics.as_ref().is_some_and(|d| d.proxied) {
        return None;
    }
    let pair = hosts(m)?;
    if ![m.down_mb, m.up_mb]
        .iter()
        .all(|v| v.is_finite() && *v > 0.0)
    {
        return None;
    }
    let matches: Vec<_> = older
        .iter()
        .map(|r| &r.data)
        .filter(|r| {
            !r.diagnostics.as_ref().is_some_and(|d| d.proxied)
                && (r.down_mb, r.up_mb) == (m.down_mb, m.up_mb)
                && hosts(r) == Some(pair)
                && [r.download_mbps, r.upload_mbps, r.ping_ms]
                    .iter()
                    .all(|v| v.is_finite() && *v >= 0.0)
        })
        .take(MAX_MATCHES)
        .collect();
    if matches.len() < MIN_MATCHES {
        return None;
    }
    Some(Baseline {
        count: matches.len(),
        download_mbps: range(matches.iter().map(|r| r.download_mbps), false)?.median,
        upload_mbps: range(matches.iter().map(|r| r.upload_mbps), false)?.median,
        ping_ms: range(matches.iter().map(|r| r.ping_ms), true)?.median,
    })
}

#[derive(Serialize)]
pub struct Insights {
    download_host: Option<&'static str>,
    upload_host: Option<&'static str>,
    pub baseline: Option<Baseline>,
    payload_mb: Option<f64>,
    accounted_mb: Option<f64>,
    download_added_ms: Option<f64>,
    upload_added_ms: Option<f64>,
    largest_delay_increase: Option<&'static str>,
    short_download: Option<bool>,
    short_upload: Option<bool>,
}

impl Insights {
    pub fn new(m: &Measurement, older: &[Run], private: bool) -> Self {
        let pair = if private { None } else { hosts(m) };
        let d = m.diagnostics.as_ref();
        let loaded = d.and_then(|v| v.loaded.as_ref());
        let payload_mb =
            (m.down_mb.is_finite() && m.up_mb.is_finite() && m.down_mb > 0.0 && m.up_mb > 0.0)
                .then_some(m.down_mb + m.up_mb);
        let accounted_mb = payload_mb.zip(d).map(|(payload, v)| {
            payload
                + (v.echo_bytes as f64
                    + v.prior_download_bytes as f64
                    + v.prior_upload_bytes as f64)
                    / 1_000_000.0
        });
        let delta = |ms: Option<f64>| {
            ms.filter(|v| v.is_finite() && m.ping_ms.is_finite())
                .map(|v| v - m.ping_ms)
        };
        let download_added_ms = delta(loaded.and_then(|v| v.download_ms));
        let upload_added_ms = delta(loaded.and_then(|v| v.upload_ms));
        // Compare only complete finite observations, never grade a line or infer packet loss.
        let largest_delay_increase =
            download_added_ms
                .zip(upload_added_ms)
                .and_then(|(down, up)| {
                    if !down.is_finite() || !up.is_finite() {
                        return None;
                    }
                    Some(if down.max(up) <= 0.0 {
                        "Neither"
                    } else if (down - up).abs() < 1.0 {
                        "Both"
                    } else if down > up {
                        "Download"
                    } else {
                        "Upload"
                    })
                });
        Self {
            download_host: pair.map(|p| p.0),
            upload_host: pair.map(|p| p.1),
            baseline: pair.and_then(|_| baseline(m, older)),
            payload_mb,
            accounted_mb,
            download_added_ms,
            upload_added_ms,
            largest_delay_increase,
            short_download: d.map(|v| {
                v.download_ms.is_finite() && v.download_ms > 0.0 && v.download_ms < SHORT_MS
            }),
            short_upload: d
                .map(|v| v.upload_ms.is_finite() && v.upload_ms > 0.0 && v.upload_ms < SHORT_MS),
        }
    }

    pub fn lines(&self, m: &Measurement) -> Vec<(String, String)> {
        // Reserve space for the full report and the five dashboard history rows.
        let mut rows = Vec::with_capacity(20);
        if let (Some(down), Some(up)) = (self.download_host, self.upload_host) {
            rows.push(("Down host".into(), down.into()));
            rows.push(("Up host".into(), up.into()));
        }
        if let Some(b) = &self.baseline {
            rows.push((
                "Baseline".into(),
                format!("{} prior route + size matches", b.count),
            ));
            rows.push((
                "Median".into(),
                format!("{:.1} down / {:.1} up Mbps", b.download_mbps, b.upload_mbps),
            ));
            rows.push(("Typical RTT".into(), format!("{:.1} ms", b.ping_ms)));
        } else {
            rows.push(("Baseline".into(), "No comparable history".into()));
        }
        if let Some(payload) = self.payload_mb {
            rows.push((
                "Payload".into(),
                format!("{payload:.1} MB ({:.1} down, {:.1} up)", m.down_mb, m.up_mb),
            ));
        }
        let Some(d) = &m.diagnostics else {
            rows.push(("Timing".into(), "Not recorded".into()));
            return rows;
        };
        for (label, ms) in [("Download", d.download_ms), ("Upload", d.upload_ms)] {
            let note = if ms.is_finite() && ms > 0.0 && ms < SHORT_MS {
                " · short sample"
            } else {
                ""
            };
            rows.push((label.into(), format!("{:.3} s{note}", ms / 1000.0)));
        }
        if d.retry {
            rows.push((
                "Prior down".into(),
                format!("{} B read", d.prior_download_bytes),
            ));
            rows.push((
                "Prior up".into(),
                format!("{} B generated", d.prior_upload_bytes),
            ));
        }
        if d.echo_bytes > 0 {
            rows.push(("Reply".into(), format!("{} bytes", d.echo_bytes)));
        }
        if let Some(total) = self.accounted_mb {
            rows.push(("Accounted".into(), format!("{total:.3} MB excl. overhead")));
        }
        if let Some(load) = &d.loaded {
            rows.push(("Idle RTT".into(), format!("{:.1} ms", m.ping_ms)));
            for (label, ms, delta, n) in [
                (
                    "Down RTT",
                    load.download_ms,
                    self.download_added_ms,
                    load.download_samples,
                ),
                (
                    "Up RTT",
                    load.upload_ms,
                    self.upload_added_ms,
                    load.upload_samples,
                ),
            ] {
                let reading = match (ms, delta) {
                    (Some(value), Some(extra)) => format!("{value:.1} ms ({extra:+.1} ms, n={n})"),
                    _ => format!("Insufficient samples (n={n})"),
                };
                rows.push((label.into(), reading));
            }
            if let Some(direction) = self.largest_delay_increase {
                rows.push(("Most added".into(), format!("{direction} (vs idle RTT)")));
            }
        } else {
            rows.push(("Loaded RTT".into(), "Not measured".into()));
        }
        rows
    }
}

#[cfg(test)]
mod tests;
