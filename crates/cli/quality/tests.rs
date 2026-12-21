use super::*;
use wirepulse_core::{Diagnostics, LoadedLatency};

fn run(rate: f64) -> Run {
    let mut m = Measurement {
        down_mb: 50.0,
        up_mb: 15.0,
        download_mbps: rate,
        upload_mbps: rate / 2.0,
        ping_ms: 10.0,
        ..Measurement::default()
    };
    m.profile.server = "hil-speed.hetzner.com / laxspeed.sharktech.net".into();
    Run::now(m)
}

#[test]
fn prior_median_excludes_other_hosts_budgets_and_invalid_data() -> crate::Result<()> {
    let current = run(500.0);
    let mut other = run(800.0);
    other.data.profile.server = "ash-speed.hetzner.com / chispeed.sharktech.net".into();
    let mut budget = run(700.0);
    budget.data.up_mb = 10.0;
    let mut older = vec![run(10.0), other, budget, run(f64::NAN), run(20.0)];
    assert!(baseline(&current.data, &older).is_none());
    older.extend([run(40.0), run(200.0)]);
    let b = baseline(&current.data, &older).ok_or("missing prior matches")?;
    assert_eq!((b.count, b.download_mbps, b.upload_mbps), (4, 30.0, 15.0));
    let mut capped: Vec<_> = (0..MAX_MATCHES).map(|i| run(i as f64)).collect();
    assert_eq!(
        baseline(&current.data, &capped).map(|b| b.download_mbps),
        Some(9.5)
    );
    capped.push(run(999.0));
    assert_eq!(capped.len(), MAX_MATCHES + 1);
    let at_limit = baseline(&current.data, &capped).ok_or("missing capped comparison")?;
    assert_eq!((at_limit.count, at_limit.download_mbps), (MAX_MATCHES, 9.5));
    let hidden = Insights::new(&current.data, &older, true);
    assert!(
        hidden.download_host.is_none() && hidden.upload_host.is_none() && hidden.baseline.is_none()
    );
    let mut unknown = current;
    unknown.redact();
    assert!(baseline(&unknown.data, &older).is_none());
    Ok(())
}

#[test]
fn report_counts_retry_and_echo_without_inventing_latency() {
    let mut row = run(100.0);
    row.data.diagnostics = Some(Diagnostics {
        download_ms: 420.0,
        upload_ms: 1200.0,
        retry: true,
        prior_download_bytes: 50_000_000,
        prior_upload_bytes: 1_000_000,
        echo_bytes: 12_000_000,
        ..Diagnostics::default()
    });
    let report = Insights::new(&row.data, &[], false);
    assert_eq!(report.accounted_mb, Some(128.0));
    assert_eq!(report.short_download, Some(true));
    assert_eq!(report.short_upload, Some(false));
    assert!(report.download_added_ms.is_none());
    row.data.diagnostics = Some(Diagnostics {
        loaded: Some(LoadedLatency {
            download_ms: Some(27.0),
            download_samples: 4,
            upload_samples: 1,
            ..LoadedLatency::default()
        }),
        ..Diagnostics::default()
    });
    let report = Insights::new(&row.data, &[], true);
    assert_eq!(report.download_added_ms, Some(17.0));
    assert!(report.upload_added_ms.is_none());
    assert!(report.largest_delay_increase.is_none());
    let lines = report.lines(&row.data);
    assert!(lines.iter().any(|(_, s)| s.contains("+17.0 ms")));
    assert!(
        lines
            .iter()
            .any(|(_, s)| s.contains("Insufficient samples"))
    );
}

#[test]
fn bufferbloat_comparison_needs_both_medians_and_uses_the_idle_reference() {
    let mut row = run(100.0);
    row.data.diagnostics = Some(Diagnostics {
        loaded: Some(LoadedLatency {
            download_ms: Some(8.0),
            upload_ms: Some(59.0),
            download_samples: 5,
            upload_samples: 7,
        }),
        ..Diagnostics::default()
    });
    let report = Insights::new(&row.data, &[], true);
    assert_eq!(
        (report.download_added_ms, report.upload_added_ms),
        (Some(-2.0), Some(49.0))
    );
    assert_eq!(report.largest_delay_increase, Some("Upload"));
}

#[test]
fn smaller_latency_and_larger_throughput_are_better() -> crate::Result<()> {
    let low = range([14.0, 6.0, 7.0].into_iter(), true).ok_or("latency")?;
    assert_eq!((low.best, low.median, low.worst), (6.0, 7.0, 14.0));
    let high = range([14.0, 6.0].into_iter(), false).ok_or("speed")?;
    assert_eq!((high.best, high.median, high.worst), (14.0, 10.0, 6.0));
    assert!(range(std::iter::empty(), true).is_none());
    Ok(())
}

#[test]
fn nan_loaded_rtt_and_zero_durations_do_not_fabricate_directions_or_short_samples() {
    let mut row = run(100.0);
    row.data.ping_ms = f64::NAN;
    row.data.diagnostics = Some(Diagnostics {
        download_ms: 0.0,
        upload_ms: 0.0,
        loaded: Some(LoadedLatency {
            download_ms: Some(15.0),
            upload_ms: Some(20.0),
            download_samples: 4,
            upload_samples: 4,
        }),
        ..Diagnostics::default()
    });
    let report = Insights::new(&row.data, &[], true);
    assert!(report.largest_delay_increase.is_none());
    assert_eq!(report.short_download, Some(false));
    assert_eq!(report.short_upload, Some(false));
    row.data.ping_ms = 10.0;
    if let Some(d) = row.data.diagnostics.as_mut() {
        d.loaded = Some(LoadedLatency {
            download_ms: Some(15.2),
            upload_ms: Some(15.5),
            download_samples: 4,
            upload_samples: 4,
        });
    }
    let tied = Insights::new(&row.data, &[], true);
    assert_eq!(tied.largest_delay_increase, Some("Both"));
}

#[test]
fn proxied_runs_are_excluded_from_direct_baselines() {
    let direct_1 = run(100.0);
    let direct_2 = run(110.0);
    let direct_3 = run(120.0);
    let mut proxied = run(5.0);
    proxied.data.diagnostics = Some(Diagnostics {
        download_ms: 500.0,
        upload_ms: 500.0,
        proxied: true,
        ..Diagnostics::default()
    });

    // A proxied run never receives a direct baseline.
    let direct_history = vec![direct_1.clone(), direct_2.clone(), direct_3.clone()];
    assert!(baseline(&proxied.data, &direct_history).is_none());

    // Proxied rows in history are excluded when computing a direct run's baseline.
    let mixed = vec![proxied.clone(), direct_1, direct_2, direct_3];
    let current = run(105.0);
    let base = baseline(&current.data, &mixed);
    assert!(base.is_some());
    if let Some(b) = base {
        assert_eq!(b.count, 3);
        assert_eq!(b.download_mbps, 110.0);
    }

    // Two direct rows plus one proxied row do not meet MIN_MATCHES (3).
    let insufficient = vec![proxied, run(100.0), run(110.0)];
    assert!(baseline(&current.data, &insufficient).is_none());
}
