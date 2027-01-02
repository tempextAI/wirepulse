use super::*;
use crate::{Phase, Row};
use opentui_term_sys::HeadlessBuffer;

fn sample() -> View {
    View {
        phase: Phase::Download,
        status: "Receiving data".into(),
        progress: 0.425,
        down_mb: 50,
        up_mb: 20,
        ping_ms: Some(9.7),
        download_mbps: Some(123.45),
        down_samples: vec![6.0, 72.0, 20.0, 40.0, 10.0, 135.0, 90.0, 100.0],
        profile: [
            "Provider",
            "Location",
            "Interface",
            "VPN",
            "Edge",
            "Server",
            "Protocol",
            "Public IP",
        ]
        .into_iter()
        .map(|label| (label.into(), "Redacted".into()))
        .collect(),
        history: (0..25)
            .map(|i| Row {
                tested_at: format!("2026-01-02 09:{i:02}"),
                ping_ms: 12.0 + f64::from(i),
                download_mbps: 237.89 + f64::from(i),
                upload_mbps: 45.67 - f64::from(i),
                jitter_ms: 1.5 + f64::from(i),
                details: vec![("Provider".into(), format!("Record {i}"))],
                ..Row::default()
            })
            .collect(),
        selected: 13,
        ..View::default()
    }
}

fn picture(view: &View, width: u32, height: u32) -> String {
    match HeadlessBuffer::new(width, height) {
        Ok(mut buffer) => {
            paint(&mut buffer, view);
            buffer.plain_text().unwrap_or_default()
        }
        Err(_) => String::new(),
    }
}

#[test]
fn narrow_insights_preserve_counts_and_directional_delay() {
    let view = View {
        insights: Some(crate::Insights {
            lines: vec![
                ("Down RTT".into(), "28.9 ms (+12.0 ms, n=5)".into()),
                ("Up RTT".into(), "87.9 ms (+71.0 ms, n=8)".into()),
                ("Baseline".into(), "11 prior route + size matches".into()),
            ],
            offset: 0,
        }),
        ..sample()
    };
    for width in [40, 50, 80] {
        let frame = picture(&view, width, 12);
        let has_down = frame.contains("+12.0 ms, n=5)");
        let has_up = frame.contains("+71.0 ms, n=8)");
        assert!(has_down);
        assert!(has_up);
        assert!(frame.contains("11 prior route + size matches"));
    }
}

#[test]
fn interruption_has_recovery_instead_of_an_empty_profile() {
    let view = View {
        phase: Phase::Error,
        status: "Cloudflare download failed. Request interrupted. Try again later".into(),
        ..View::default()
    };
    for (w, h) in [(40, 12), (60, 40), (84, 44)] {
        let frame = picture(&view, w, h);
        assert!(frame.contains("Cloudflare download failed"));
        assert!(frame.contains("Request interrupted. Try again later"));
        if w == 40 {
            assert!(
                frame.contains("R Run") && frame.contains("E Route") && frame.contains("N Prov")
            );
        }
        if h >= 40 {
            assert!(frame.contains("R  Retry"));
            assert!(frame.contains("E  Routes"));
            assert!(!frame.contains("No connection details available"));
        }
    }
}

#[test]
fn refusal_keeps_the_failed_step_and_recovery_visible() {
    let view = View {
        phase: Phase::Error,
        status: "HTTP 403: Cloudflare download. Wait or restart with --fallback".into(),
        ..sample()
    };
    let small = picture(&view, 40, 12);
    assert!(small.contains("HTTP 403: Cloudflare download"));
    assert!(small.contains("press E to change routes"));
    assert!(picture(&view, 80, 24).contains("press E to change routes"));
    let echo = View {
        status: "HTTP 403: LibreSpeed upload. Try later".into(),
        ..view
    };
    let small = picture(&echo, 40, 12);
    assert!(small.contains("HTTP 403: LibreSpeed upload"));
    assert!(small.contains("another route or wait"));
}

#[test]
fn live_and_compact_keep_actions_metrics_and_selection_visible() {
    let view = sample();
    for (w, h) in [(40, 12), (64, 18), (80, 24), (112, 30), (144, 40)] {
        let frame = picture(&view, w, h);
        println!("{w}x{h}\n{frame}");
        for needle in [
            "9.7 ms",
            "123.45 Mbps",
            "50 MB",
            "20 MB",
            "42%",
            "09:13",
            "Cancel",
            "Help",
            "Quit",
        ] {
            assert!(frame.contains(needle), "missing {needle} at {w}x{h}");
        }
        assert!(!frame.contains("Record 13"));
        assert_eq!(frame.lines().count(), idx(h));
    }
}

#[test]
fn portrait_dashboard_pairs_route_with_profile_and_compares_saved_runs() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.history.truncate(2);
    view.typical = Some([10.0, 125.0, 50.0]);
    view.selected = 0;
    view.profile = vec![
        ("Provider".into(), "Example Network".into()),
        ("Protocol".into(), "HTTP/2".into()),
    ];
    let frame = picture(&view, 84, 44);
    for expected in [
        "Speed Test",
        "Connection",
        "Edge & route",
        "HTTP/2",
        "Example Network",
        "vs med",
        "Speed trends",
        "Peak",
        "09:00",
        "09:01",
        "Size",
        "Del",
        "Privacy",
        "Theme",
    ] {
        assert!(frame.contains(expected), "missing {expected}\n{frame}");
    }
    let has_braille = frame
        .chars()
        .any(|ch| ('\u{2801}'..='\u{28ff}').contains(&ch));
    assert!(has_braille);
    view.privacy = true;
    let private = picture(&view, 84, 44);
    assert!(!private.contains("Example Network"));
    assert!(!private.contains("HTTP/2"));
    assert!(private.contains("PRIVATE"));
}

#[test]
fn long_ipv6_addresses_wrap_instead_of_spilling_into_the_frame() {
    let mut view = sample();
    view.profile = vec![(
        "Public IP".into(),
        "2001:0db8:ffff:abcd:0123:4567:8901:cafe".into(),
    )];
    let frame = picture(&view, 84, 44);
    assert!(frame.contains("2001:0db8:ffff:") && frame.contains("8901:cafe"));
    view.privacy = true;
    let private = picture(&view, 84, 44);
    assert!(!private.contains("2001:0db8") && !private.contains("cafe"));
    view.privacy = false;
    view.profile.extend([
        ("Edge".into(), "Test".into()),
        ("Server".into(), "Example".into()),
        ("Protocol".into(), "HTTP/2".into()),
    ]);
    let compact = picture(&view, 80, 24);
    assert!(compact.contains('…') && !compact.contains("cafe"));
    view.history[view.selected].details = view.profile.clone();
    view.details = true;
    assert!(picture(&view, 80, 24).contains("2001:0db8:ffff:abcd:0123:4567:8901:cafe"));
}

#[test]
fn overlays_only_display_selected_details_and_do_not_confirm_with_y() {
    let mut view = sample();
    view.details = true;
    let details = picture(&view, 100, 28);
    assert!(details.contains("Run details"));
    assert!(details.contains("Record 13"));
    assert!(!details.contains("Record 12"));
    view.help = true;
    let help = picture(&view, 40, 12);
    assert!(help.contains("Ctrl-C"));
    assert!(!help.contains("Record 13"));
    view.confirm_delete = true;
    let dialog = picture(&view, 100, 28);
    assert!(dialog.contains("Enter  Delete     Esc  Cancel"));
    assert!(!dialog.contains("Ctrl-C"));
    view.selected = usize::MAX;
    let stale = picture(&view, 100, 28);
    assert!(stale.contains("No run selected"));
    assert!(!stale.contains("Enter  Delete"));
}

#[test]
fn latency_chart_uses_recorded_jitter_and_live_data_wins_during_a_run() {
    let mut view = sample();
    view.latency_trends = true;
    let live = picture(&view, 124, 30);
    assert!(live.contains("Live speed"));
    assert!(live.contains("135.0 Mbps"));
    assert!(!live.contains("14.5 ms"));
    view.phase = Phase::Done;
    let saved = picture(&view, 124, 30);
    assert!(saved.contains("Latency trends"));
    assert!(saved.contains("14.5 ms"));
    assert!(!saved.contains("135.0 Mbps"));
    view.latency_trends = false;
    assert!(picture(&view, 124, 30).contains("Speed trends"));
}

#[test]
fn missing_jitter_does_not_lower_the_average_or_show_as_a_zero() {
    let view = View {
        phase: Phase::Idle,
        latency_trends: true,
        history: vec![
            Row {
                jitter_ms: f64::NAN,
                ..Row::default()
            },
            Row {
                jitter_ms: 10.0,
                ..Row::default()
            },
        ],
        selected: 0,
        ..sample()
    };
    let tall = picture(&view, 84, 44);
    assert!(tall.contains("Avg 10.0"));
    assert!(!tall.contains("Avg 5.0"));
    let compact = picture(&view, 80, 24);
    assert!(
        compact
            .lines()
            .any(|line| line.contains("Jitter") && line.contains("-- ms"))
    );
}

#[test]
fn controls_fit_at_layout_boundaries_and_trends_track_the_selection() {
    let mut view = sample();
    view.phase = Phase::Idle;
    for ascii in [false, true] {
        view.ascii = ascii;
        for w in [40, 55, 56, 71, 72, 80, 84, 108, 132] {
            for h in [12, 19, 20, 24, 30, 31, 32, 35, 39, 40, 41, 48] {
                let frame = picture(&view, w, h);
                for text in ["Help", "Quit", "09:13"] {
                    assert!(frame.contains(text), "{text} at {w}x{h}\n{frame}");
                }
                if ascii {
                    assert!(frame.is_ascii());
                }
            }
        }
    }
    view.ascii = false;
    view.latency_trends = true;
    let frame = picture(&view, 84, 44);
    assert!(frame.contains("Latency trends") && frame.contains("Jitter"));
    assert!(!frame.contains("Speed trends"));
}

#[test]
fn manual_save_discloses_profile_scope_at_minimum_size() {
    let mut view = View {
        phase: Phase::Done,
        read_only: true,
        manual_save: true,
        pending_save: Some("2026-12-18 11:15".into()),
        ..sample()
    };
    assert!(picture(&view, 40, 12).contains("W Save"));
    view.confirm_save = true;
    let frame = picture(&view, 40, 12);
    assert!(frame.contains("Save last test?"));
    assert!(frame.contains("2026-12-18 11:15"));
    assert!(frame.contains("Download: 123.45 Mbps"));
    assert!(frame.contains("Up -- Mbps  Ping 9.7 ms"));
    assert!(frame.contains("Includes connection profile"));
    assert!(frame.contains("Esc  Cancel"));
    view.privacy = true;
    assert!(picture(&view, 40, 12).contains("No connection profile"));
}

#[test]
fn clear_warns_about_unsaved_results_even_at_minimum_size() {
    let view = View {
        phase: Phase::Done,
        read_only: true,
        pending_save: Some("2026-12-18 11:15".into()),
        confirm_clear: Some(2),
        ..sample()
    };
    let frame = picture(&view, 40, 12);
    assert!(frame.contains("Saved history stays on disk."));
    assert!(frame.contains("The unsaved result will be lost."));
    assert!(frame.contains("Esc  Cancel"));
}

#[test]
fn empty_snapshot_never_fabricates_results() {
    let frame = picture(&View::default(), 80, 24);
    assert!(frame.contains("No saved runs yet"));
    assert!(frame.contains("-- Mbps"));
    assert!(!frame.contains("0.00 Mbps"));
    assert!(!frame.contains("2026-"));
    let offline = View {
        offline: true,
        phase: Phase::Idle,
        ..Default::default()
    };
    let frame = picture(&offline, 84, 44);
    assert!(frame.contains("OFFLINE"));
    assert!(!frame.contains("for this run") && !frame.contains("R to run"));
    for total in ["35 MB total", "70 MB total", "125 MB total"] {
        assert!(frame.contains(total), "{frame}");
    }
    let regional = View {
        regional: true,
        down_mb: 50,
        up_mb: 15,
        ..offline
    };
    let frame = picture(&regional, 84, 44);
    assert!(frame.contains("65 MB total") && frame.contains("115 MB total"));
    assert!(!frame.contains("20 MB up") && !frame.contains("25 MB up"));
}

#[test]
fn compact_history_uses_the_available_range_and_compares_the_selected_run() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.history.truncate(3);
    view.typical = Some([10.0, 100.0, 50.0]);
    view.selected = 0;
    for (row, rate) in view.history.iter_mut().zip([110.0, 100.0, 90.0]) {
        row.download_mbps = rate;
    }
    let frame = picture(&view, 80, 24);
    assert!(
        frame.lines().any(|line| line.contains("Download")
            && line.contains("▁")
            && line.contains("█")
            && line.contains("+10.0% vs med")),
        "{frame}"
    );
    view.selected = 2;
    assert!(picture(&view, 80, 24).contains("-10.0% vs med"));
    view.privacy = true;
    assert!(!picture(&view, 80, 24).contains("vs med"));
    view.privacy = false;
    view.typical = None;
    assert!(!picture(&view, 80, 24).contains("vs med"));
}

#[test]
fn ascii_is_end_to_end_and_fields_are_single_line() {
    let mut view = sample();
    view.status = "A\nB\rC\x1b\tD — 東京 · ok".into();
    view.ascii = true;
    view.privacy = true;
    view.no_color = true;
    let frame = picture(&view, 110, 28);
    assert!(frame.is_ascii());
    assert!(frame.contains("A B C  D - ?? | ok"));
    assert!(frame.contains("PRIVATE"));
    assert!(frame.contains("##########"));
    assert!(!frame.contains('\x1b'));
    view.ascii = false;
    assert!(!picture(&view, 110, 28).is_ascii());
}

#[test]
fn all_palettes_are_distinct_and_invalid_numbers_cannot_break_the_layout() {
    let mut view = sample();
    view.progress = f64::NAN;
    view.download_mbps = Some(f64::INFINITY);
    view.upload_mbps = Some(-1.0);
    view.selected = usize::MAX;
    let mut bases = Vec::new();
    for index in 0..THEMES.len() {
        view.theme = index;
        let buffer_res = HeadlessBuffer::new(124, 29);
        assert!(buffer_res.is_ok());
        let Ok(mut buffer) = buffer_res else {
            return;
        };
        paint(&mut buffer, &view);
        let base = buffer.cell_bg(0, 0);
        assert!(!bases.contains(&base));
        bases.push(base);
        let text = buffer.plain_text().unwrap_or_default();
        assert!(!text.contains("NaN") && !text.contains("inf"));
        assert_eq!(text.matches("-- Mbps").count(), 2);
    }
    view.theme = usize::MAX;
    assert!(picture(&view, 38, 10).contains("Resize"));
    assert!(picture(&view, 124, 29).contains("default"));
}

#[test]
fn header_keeps_route_and_theme_and_wide_history_shows_route_and_size() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.route_label = "Hillsboro, OR".into();
    view.regional = true;
    view.loaded_latency = true;
    view.history[0].route = "hil".into();
    view.history[0].size = "50/15".into();
    view.selected = 0;
    let tall = picture(&view, 84, 44);
    assert!(tall.contains("Hillsboro, OR"));
    assert!(tall.contains("default · Load ON"));
    let wide = picture(&view, 116, 40);
    assert!(wide.contains("Route") && wide.contains("Size"));
    assert!(wide.contains("hil") && wide.contains("50/15"));
    view.privacy = true;
    let private = picture(&view, 116, 40);
    assert!(private.lines().any(|line| line.contains("Tested at")
        && !line.contains("Route")
        && line.contains("Size")));
    assert!(!private.contains(" hil "));
    assert!(picture(&view, 84, 41).contains("╰"));
}

#[test]
fn unsaved_details_and_scrolling_render_without_saved_history() {
    let details: Vec<_> = (1..=8)
        .map(|i| (format!("Field {i}"), format!("Value {i}")))
        .collect();
    let mut view = View {
        phase: Phase::Done,
        details: true,
        current: Some(Row {
            tested_at: "2026-12-18 12:10".into(),
            ping_ms: 8.5,
            download_mbps: 250.0,
            upload_mbps: 90.0,
            jitter_ms: 1.2,
            details,
            ..Row::default()
        }),
        ..View::default()
    };
    let top = picture(&view, 48, 12);
    assert!(top.contains("Unsaved") && top.contains("Value 1") && top.contains("PgUp/PgDn"));
    view.details_offset = 4;
    let scrolled = picture(&view, 48, 12);
    assert!(scrolled.contains("Value 8"));
    let mut ipv6 = sample();
    ipv6.profile = vec![(
        "Public IP".into(),
        "2001:0db8:ffff:abcd:0123:4567:8901:cafe".into(),
    )];
    let narrow = picture(&ipv6, 48, 24);
    assert!(narrow.contains("2001:0db8:"));
    assert!(!narrow.contains("Public2001"));
    let mut sized = sample();
    sized.phase = Phase::Idle;
    sized.selected = 0;
    sized.upload_mbps = Some(45.67);
    sized.down_mb = 25;
    sized.up_mb = 10;
    sized.typical = None;
    if let Some(first) = sized.history.first_mut() {
        first.size = "50/15".into();
    }
    let browsed = picture(&sized, 116, 38);
    assert!(browsed.contains("50 MB") && browsed.contains("15 MB"));
}

#[test]
fn compact_and_ascii_headers_show_active_budget_and_validate_row_size() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.selected = 0;
    if let Some(first) = view.history.first_mut() {
        first.size = "25/10".into();
    }
    for (down, up, needle) in [
        (25, 10, "↓25 ↑10 MB"),
        (50, 20, "↓50 ↑20 MB"),
        (100, 25, "↓100 ↑25 MB"),
    ] {
        view.down_mb = down;
        view.up_mb = up;
        let compact = picture(&view, 80, 24);
        assert!(
            compact.contains(needle),
            "missing {needle} at 80x24\n{compact}"
        );
        let tiny = picture(&view, 40, 12);
        assert!(tiny.contains(needle), "missing {needle} at 40x12\n{tiny}");
    }
    view.ascii = true;
    view.down_mb = 100;
    view.up_mb = 25;
    let ascii = picture(&view, 84, 44);
    assert!(ascii.is_ascii());
    assert!(
        ascii.contains("v100 ^25 MB"),
        "missing ASCII budget\n{ascii}"
    );
    view.ascii = false;
    view.down_mb = 50;
    view.up_mb = 20;
    for malformed in ["/", "50/", "/15", "abc/20"] {
        if let Some(first) = view.history.first_mut() {
            first.size = malformed.into();
        }
        let frame = picture(&view, 116, 38);
        assert!(
            frame.contains("50 MB") && frame.contains("20 MB"),
            "malformed size {malformed:?} leaked into cards\n{frame}"
        );
    }
}

#[test]
fn privacy_run_details_keeps_duration_and_profile_notice_without_identifiers() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.selected = 0;
    view.privacy = true;
    view.details = true;
    if let Some(first) = view.history.first_mut() {
        first.details = vec![
            ("Payload".into(), "25.0 MB down / 10.0 MB up".into()),
            ("Profile".into(), "Hidden by privacy mode".into()),
            ("Provider".into(), "Secret ISP".into()),
            ("Public IP".into(), "192.0.2.9".into()),
            ("Duration".into(), "1.25 s down / 0.90 s up".into()),
        ];
    }
    let frame = picture(&view, 84, 30);
    assert!(frame.contains("25.0 MB down / 10.0 MB up"), "{frame}");
    assert!(frame.contains("Hidden by privacy mode"), "{frame}");
    assert!(frame.contains("1.25 s down / 0.90 s up"), "{frame}");
    assert!(!frame.contains("Secret ISP"), "{frame}");
    assert!(!frame.contains("192.0.2.9"), "{frame}");
}

#[test]
fn all_themes_meet_wcag_aa_contrast_on_base_panel_and_selection() {
    fn channel(v: f32) -> f64 {
        let v = f64::from(v);
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }
    fn luminance(c: Rgba) -> f64 {
        0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
    }
    fn ratio(a: Rgba, b: Rgba) -> f64 {
        let (hi, lo) = if luminance(a) >= luminance(b) {
            (luminance(a), luminance(b))
        } else {
            (luminance(b), luminance(a))
        };
        (hi + 0.05) / (lo + 0.05)
    }
    for (idx, name) in THEMES.iter().enumerate() {
        let p = Palette::for_theme(idx);
        for (fg_name, fg) in [
            ("text", p.text),
            ("muted", p.muted),
            ("accent", p.accent),
            ("ping", p.ping),
            ("down", p.down),
            ("up", p.up),
            ("alert", p.alert),
        ] {
            for (bg_name, bg) in [
                ("base", p.base),
                ("panel", p.panel),
                ("selected", p.selected),
            ] {
                let effective = if bg_name == "selected" {
                    p.selected_ink(fg)
                } else {
                    fg
                };
                let cr = ratio(effective, bg);
                assert!(
                    cr >= 4.5,
                    "theme {name}: {fg_name}/{bg_name} contrast {cr:.2} < 4.5"
                );
            }
        }
        assert!(
            ratio(p.line, p.panel) >= 2.3,
            "theme {name}: border contrast too low"
        );
        let tint = p.panel.lerp(p.accent, 0.03);
        assert!(
            ratio(p.accent, tint) >= 4.5 && ratio(p.text, tint) >= 4.5,
            "theme {name}: history divider tint contrast too low"
        );
        for (metric_name, color) in [("ping", p.ping), ("down", p.down), ("up", p.up)] {
            let idle_bg = p.card_bg(color, false);
            let active_bg = p.card_bg(color, true);
            for (fg_name, fg) in [("text", p.text), ("muted", p.muted), (metric_name, color)] {
                let cr = ratio(fg, idle_bg);
                assert!(cr >= 4.5, "theme {name}: idle card {fg_name} {cr:.2} < 4.5");
            }
            for (fg_name, fg) in [("text", p.text), (metric_name, color)] {
                let cr = ratio(fg, active_bg);
                assert!(
                    cr >= 4.5,
                    "theme {name}: active card {fg_name} {cr:.2} < 4.5"
                );
            }
        }
    }
}

#[test]
fn narrow_40x12_renders_within_bounds_for_all_themes() {
    let mut view = sample();
    view.phase = Phase::Idle;
    view.selected = 0;
    for theme in 0..THEMES.len() {
        view.theme = theme;
        let frame = picture(&view, 40, 12);
        assert_eq!(frame.lines().count(), 12, "theme {theme} height overflow");
        assert!(frame.contains("WirePulse"), "theme {theme} missing title");
        assert!(frame.contains("R Run"), "theme {theme} missing footer");
    }
}

#[test]
fn endpoints_overlay_renders_qos_hops_and_models_across_sizes_and_ascii() {
    let mut view = sample();
    view.endpoints = Some(crate::EndpointsOverlay {
        set_name: "ai".into(),
        running: false,
        hops_enabled: true,
        status: "Done · 2/2 reachable · 3 samples/target".into(),
        cursor: 0,
        rows: vec![
            crate::EndpointProbeRow {
                label: "OpenAI".into(),
                host: "api.openai.com".into(),
                qos_score: Some(92),
                qos_band: "EXC".into(),
                dns_ms: Some(3.0),
                tcp_ms: Some(9.0),
                tls_ms: Some(18.0),
                ttfb_ms: Some(14.0),
                warm_ms: Some(14.2),
                p95_ms: Some(18.5),
                jitter_ms: Some(1.3),
                loss_pct: Some(0.0),
                hops: Some(7),
                status: "Active · Auth 401".into(),
                detail: "DNS 3.0 · TCP 9.0 · TLS 18.0 · HDR 14.0 ms · loss 0% · hops:7".into(),
                models: "Models (2): gpt-5, o4-mini".into(),
                active: Some(true),
                model_rows: vec![
                    crate::ModelRow {
                        id: "gpt-5".into(),
                        name: "GPT-5".into(),
                        context_label: "1.05M".into(),
                        output_label: "128K".into(),
                        cost_label: "$2/$10".into(),
                        caps_label: "R T V S".into(),
                        params_summary: "Effort: low/medium/high/max · Temp: fixed".into(),
                        detail_lines: vec![
                            ("Model ID".into(), "gpt-5".into()),
                            ("Context".into(), "1,050,000 tokens (1.05M)".into()),
                            ("Max output".into(), "128,000 tokens (128K)".into()),
                            ("Input / Output".into(), "$2 / $10 per 1M tokens".into()),
                            ("Effort levels".into(), "low, medium, high, max".into()),
                            ("Temperature".into(), "Fixed (not settable)".into()),
                        ],
                    },
                    crate::ModelRow {
                        id: "o4-mini".into(),
                        name: "o4-mini".into(),
                        context_label: "200K".into(),
                        output_label: "100K".into(),
                        cost_label: "$1.10/$4.40".into(),
                        caps_label: "R T".into(),
                        params_summary: "Reasoning · Tools".into(),
                        detail_lines: vec![("Model ID".into(), "o4-mini".into())],
                    },
                ],
            },
            crate::EndpointProbeRow {
                label: "Anthropic".into(),
                host: "api.anthropic.com".into(),
                qos_score: Some(78),
                qos_band: "GOOD".into(),
                dns_ms: Some(4.0),
                tcp_ms: Some(12.0),
                tls_ms: Some(24.0),
                ttfb_ms: Some(20.0),
                warm_ms: Some(32.0),
                p95_ms: Some(41.0),
                jitter_ms: Some(3.1),
                loss_pct: Some(0.0),
                hops: Some(9),
                status: "Edge 405".into(),
                detail: "DNS 4.0 · TCP 12.0 · TLS 24.0 · HDR 20.0 ms · loss 0% · hops:9".into(),
                models: String::new(),
                active: None,
                model_rows: Vec::new(),
            },
        ],
        drill: crate::EndpointsDrill::Providers,
        model_cursor: 0,
        model_detail_offset: 0,
    });

    let idle = View {
        phase: Phase::Idle,
        ..sample()
    };
    let base_80 = picture(&idle, 80, 24);
    assert!(
        base_80.contains("N Prov"),
        "missing N Prov at 80x24\n{base_80}"
    );
    let offline_save_84 = View {
        phase: Phase::Idle,
        offline: true,
        read_only: false,
        ..sample()
    };
    let base_84 = picture(&offline_save_84, 84, 44);
    assert!(
        base_84.contains("N Prov")
            && base_84.contains("L Load")
            && base_84.contains("D Del")
            && base_84.contains("X Clear"),
        "missing required footer controls at 84x44\n{base_84}"
    );
    let base_114 = picture(&idle, 114, 36);
    assert!(
        base_114.contains("N Providers"),
        "missing N Providers at 114x36\n{base_114}"
    );

    let wide = picture(&view, 114, 36);
    assert!(wide.contains("Providers"), "{wide}");
    assert!(wide.contains("OpenAI"), "{wide}");
    assert!(wide.contains("92 EXC"), "{wide}");
    assert!(wide.contains("Active"), "{wide}");
    assert!(wide.contains("Enter/M models"), "{wide}");
    assert!(wide.contains("A harness"), "{wide}");
    assert!(wide.contains("Models (2): gpt-5, o4-mini"), "{wide}");

    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::Models;
    }
    let models_wide = picture(&view, 114, 36);
    assert!(models_wide.contains("Models · OpenAI"), "{models_wide}");
    assert!(models_wide.contains("gpt-5"), "{models_wide}");
    assert!(models_wide.contains("1.05M"), "{models_wide}");
    assert!(models_wide.contains("$2/$10"), "{models_wide}");
    assert!(models_wide.contains("R T V S"), "{models_wide}");

    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::ModelDetail;
    }
    let detail_wide = picture(&view, 114, 36);
    assert!(detail_wide.contains("GPT-5"), "{detail_wide}");
    assert!(detail_wide.contains("1,050,000 tokens"), "{detail_wide}");
    assert!(
        detail_wide.contains("$2 / $10 per 1M tokens"),
        "{detail_wide}"
    );
    assert!(
        detail_wide.contains("low, medium, high, max"),
        "{detail_wide}"
    );
    assert!(
        detail_wide.contains("Fixed (not settable)"),
        "{detail_wide}"
    );

    view.ascii = true;
    let detail_ascii = picture(&view, 80, 24);
    assert!(
        detail_ascii.is_ascii(),
        "non-ASCII in model detail overlay\n{detail_ascii}"
    );
    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::Models;
    }
    let models_ascii = picture(&view, 80, 24);
    assert!(
        models_ascii.is_ascii(),
        "non-ASCII in models list overlay\n{models_ascii}"
    );
    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::Providers;
    }
    view.ascii = false;

    let compact = picture(&view, 40, 12);
    assert!(compact.contains("Providers"), "{compact}");
    assert!(compact.contains("OpenAI"), "{compact}");

    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::Models;
    }
    let compact_models = picture(&view, 40, 12);
    assert!(compact_models.contains("Models"), "{compact_models}");
    assert!(compact_models.contains("gpt-5"), "{compact_models}");

    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::ModelDetail;
    }
    let compact_detail = picture(&view, 40, 12);
    assert!(compact_detail.contains("GPT-5"), "{compact_detail}");
    assert!(compact_detail.contains("1,050,000"), "{compact_detail}");

    if let Some(ep) = &mut view.endpoints {
        ep.drill = crate::EndpointsDrill::Providers;
    }

    view.ascii = true;
    view.offline = true;
    let ascii = picture(&view, 80, 24);
    assert!(ascii.is_ascii(), "non-ASCII in endpoints overlay\n{ascii}");
    assert!(ascii.contains("offline"), "{ascii}");
}

#[test]
fn bounded_float_quantization_handles_edges_without_lossy_casts() {
    assert_eq!(floor_u32(f64::NAN, 10), 0);
    assert_eq!(floor_u32(-1.5, 10), 0);
    assert_eq!(floor_u32(0.0, 10), 0);
    assert_eq!(floor_u32(3.99, 10), 3);
    assert_eq!(floor_u32(4.0, 10), 4);
    assert_eq!(floor_u32(99.0, 10), 10);
    assert_eq!(floor_u32(f64::INFINITY, 10), 0);
    assert_eq!(floor_u32(f64::NEG_INFINITY, 10), 0);
    assert_eq!(round_usize(3.49, 7), 3);
    assert_eq!(round_usize(3.5, 7), 4);
    assert_eq!(round_usize(7.8, 7), 7);
    assert_eq!(round_usize(f64::NAN, 7), 0);
    assert_eq!(Phase::from_engine("ping"), Phase::Ping);
    assert_eq!(Phase::from_engine("download"), Phase::Download);
    assert_eq!(Phase::from_engine("upload"), Phase::Upload);
    assert_eq!(Phase::from_engine("done"), Phase::Done);
    assert_eq!(Phase::from_engine("error"), Phase::Error);
    assert_eq!(Phase::from_engine("unknown"), Phase::Idle);
    assert!(Phase::Ping.is_active() && !Phase::Done.is_active());
}
