//! Phase-waterfall (`[DNS][TCP][TLS][TTFB]`) and SSE cadence burst strip overlay (`F` key).
//!
//! Renders strictly offline from already-measured endpoint or run data with full
//! ASCII, `--no-color`, and `--privacy` parity (never carries meaning by color alone).

use super::{Canvas, Line, Rect, Style, View, col, floor_u32, idx, strong};
use crate::{SseBurstStrip, WaterfallOverlay, WaterfallRow};

/// Maximum inter-event SSE gap samples rendered in the burst strip.
pub const MAX_SSE_GAPS: usize = 64;

/// Allocate proportional stacked segment widths for `[DNS, TCP, TLS, TTFB]`
/// inside `bar_width` cells so every positive phase gets at least 1 cell when
/// width allows and total allocated cells never exceed `bar_width`.
#[must_use]
pub fn allocate_phase_segments(
    dns_ms: Option<f64>,
    tcp_ms: Option<f64>,
    tls_ms: Option<f64>,
    ttfb_ms: Option<f64>,
    bar_width: usize,
) -> [usize; 4] {
    if bar_width == 0 {
        return [0; 4];
    }
    let sanitize = |v: Option<f64>| match v {
        Some(x) if x.is_finite() && x > 0.0 => x,
        _ => 0.0,
    };
    let vals = [
        sanitize(dns_ms),
        sanitize(tcp_ms),
        sanitize(tls_ms),
        sanitize(ttfb_ms),
    ];
    let total: f64 = vals.iter().sum();
    if !total.is_finite() || total <= 0.0 {
        return [0; 4];
    }

    let mut segs = [0usize; 4];
    let mut used = 0usize;
    let width_f = f64::from(col(bar_width));
    for (slot, &val) in segs.iter_mut().zip(&vals) {
        if val > 0.0 {
            let scaled = floor_u32((val / total) * width_f + 0.5, col(bar_width));
            let w = idx(scaled).max(1);
            *slot = w;
            used = used.saturating_add(w);
        }
    }

    // Clamp excess cells from the widest segments first while keeping non-zero
    // phases visible whenever bar_width >= number of positive phases.
    while used > bar_width {
        let mut best_idx = None;
        let mut best_len = 0usize;
        for (i, &w) in segs.iter().enumerate() {
            if w > best_len {
                best_len = w;
                best_idx = Some(i);
            }
        }
        let Some(i) = best_idx else {
            break;
        };
        if segs[i] == 0 {
            break;
        }
        segs[i] -= 1;
        used -= 1;
    }
    segs
}

/// Render an SSE inter-event gap cadence burst strip capped at `MAX_SSE_GAPS`
/// and `width` cells. Uses distinct glyphs (`▁..█` or `._-=+*#@`) so buffering
/// spikes are legible without color.
#[must_use]
pub fn render_sse_burst_bar(gaps_ms: &[f64], width: usize, ascii: bool) -> String {
    if gaps_ms.is_empty() || width == 0 {
        return String::new();
    }
    let levels: &[char] = if ascii {
        &['.', '_', '-', '=', '+', '*', '#', '@']
    } else {
        &['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
    };
    let take_n = width.min(MAX_SSE_GAPS);
    let clean: Vec<f64> = gaps_ms
        .iter()
        .copied()
        .filter(|g| g.is_finite() && *g >= 0.0)
        .take(take_n)
        .collect();
    if clean.is_empty() {
        return String::new();
    }
    let peak = clean.iter().copied().fold(0.0_f64, f64::max);
    let max_idx = col(levels.len().saturating_sub(1));
    let mut out = String::with_capacity(clean.len() * 3);
    for gap in clean {
        let bucket = if peak <= 0.0 {
            0
        } else {
            idx(floor_u32((gap / peak) * f64::from(max_idx) + 0.5, max_idx))
        };
        if let Some(&ch) = levels.get(bucket) {
            out.push(ch);
        }
    }
    out
}

fn fmt_ms(value: Option<f64>) -> String {
    match value {
        Some(v) if v.is_finite() && v >= 0.0 => format!("{v:.1}ms"),
        _ => "--".into(),
    }
}

fn row_total_ms(row: &WaterfallRow) -> Option<f64> {
    if let Some(t) = row.total_ms
        && t.is_finite()
        && t >= 0.0
    {
        return Some(t);
    }
    let sum: f64 = [row.dns_ms, row.tcp_ms, row.tls_ms, row.ttfb_ms]
        .into_iter()
        .flatten()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .sum();
    (sum > 0.0).then_some(sum)
}

impl Canvas<'_> {
    pub(super) fn waterfall(&mut self, wf: &WaterfallOverlay, view: &View, w: u32, h: u32) {
        let width = w.saturating_sub(2).min(96);
        let height = h.min(26);
        if width < 28 || height < 10 {
            return;
        }
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        self.fill(
            Rect::new(area.x.saturating_sub(1), area.y, (width + 2).min(w), height),
            self.c.base,
        );
        let title = if wf.title.is_empty() {
            "Phase waterfall & SSE strip"
        } else {
            &wf.title
        };
        let first = self.panel(area, title, "F / Esc", self.c.accent);
        let status = if wf.status.is_empty() {
            "Offline view · stacked [DNS][TCP][TLS][TTFB] timing"
        } else {
            &wf.status
        };
        self.left(first, status, Style::fg(self.c.muted));

        // Legend carries the exact bar glyph for each phase so --no-color and --ascii stay unambiguous.
        let legend = if view.ascii {
            "Legend: [D] DNS  [C] TCP  [T] TLS  [B] TTFB"
        } else {
            "Legend: [▓] DNS · [▒] TCP · [░] TLS · [█] TTFB"
        };
        self.left(first.below(1), legend, Style::fg(self.c.text));

        let compact = height < 17;
        let sse_rows: u32 = if compact { 2 } else { 4 };
        let detail_rows: u32 = if compact { 1 } else { 2 };
        let list_start = first.below(if compact { 2 } else { 3 });
        let footer_y = area.y + height.saturating_sub(2);
        let sse_y = footer_y.saturating_sub(sse_rows);
        let detail_y = sse_y.saturating_sub(detail_rows);
        let list_cap = idx(detail_y.saturating_sub(list_start.y));

        if wf.rows.is_empty() {
            self.left(
                list_start,
                "No phase timings yet. Press N then R to probe, or run `sse <URL>`.",
                Style::fg(self.c.muted),
            );
        } else if list_cap > 0 {
            let max_total = wf
                .rows
                .iter()
                .filter_map(row_total_ms)
                .fold(0.0_f64, f64::max);
            let cursor = wf.cursor.min(wf.rows.len().saturating_sub(1));
            let offset = cursor.saturating_sub(list_cap.saturating_sub(1));
            for (slot, row) in wf.rows.iter().skip(offset).take(list_cap).enumerate() {
                let row_idx = offset + slot;
                let selected = row_idx == cursor;
                let line = list_start.below(col(slot));
                self.waterfall_row(line, row, max_total, selected, view);
            }
            if let Some(sel) = wf.rows.get(cursor) {
                self.waterfall_detail(
                    Line {
                        x: first.x,
                        y: detail_y,
                        w: first.w,
                    },
                    sel,
                    view.privacy,
                    compact,
                );
            }
        }

        self.sse_strip(
            Line {
                x: first.x,
                y: sse_y,
                w: first.w,
            },
            wf.sse.as_ref(),
            view,
            compact,
        );

        let footer = Line {
            x: first.x,
            y: footer_y,
            w: first.w,
        };
        let footer_text = if view.ascii || width < 58 {
            "Arrows Select  N Prov  P Priv  F/Esc Close"
        } else {
            "↑/↓ Select  ·  N Providers  ·  P Privacy  ·  F / Esc Close"
        };
        self.left(footer, footer_text, strong(self.c.accent));
    }

    fn waterfall_row(
        &mut self,
        line: Line,
        row: &WaterfallRow,
        max_total: f64,
        selected: bool,
        view: &View,
    ) {
        if selected && !self.mono {
            self.fill(line.area(1), self.c.selected);
        }
        let label_w: u32 = 16.min(line.w / 3);
        let total_w: u32 = 10.min(line.w / 3);
        let gap: u32 = 1;
        let bar_w = line.w.saturating_sub(label_w + total_w + gap * 2);

        let marker = if selected { ">" } else { " " };
        let label_text = format!("{marker} {}", row.label);
        let label_style = if selected {
            if self.mono {
                self.badge(self.c.accent)
            } else {
                strong(self.c.accent)
            }
        } else {
            Style::fg(self.c.text)
        };
        self.left(line.first(label_w), &label_text, label_style);

        let total = row_total_ms(row);
        let scaled_bar_w = match total {
            Some(t) if max_total > 0.0 && bar_w > 0 => {
                idx(floor_u32((t / max_total) * f64::from(bar_w) + 0.5, bar_w)).max(1)
            }
            _ => 0,
        };
        let segs = allocate_phase_segments(
            row.dns_ms,
            row.tcp_ms,
            row.tls_ms,
            row.ttfb_ms,
            scaled_bar_w,
        );
        let glyphs = if view.ascii {
            ['D', 'C', 'T', 'B']
        } else {
            ['▓', '▒', '░', '█']
        };
        let colors = [self.c.ping, self.c.down, self.c.up, self.c.accent];
        let mut cursor_x = line.x + label_w + gap;
        for i in 0..4 {
            let seg_len = segs[i];
            if seg_len > 0 {
                let text: String = std::iter::repeat_n(glyphs[i], seg_len).collect();
                let seg_line = Line {
                    x: cursor_x,
                    y: line.y,
                    w: col(seg_len),
                };
                self.left(seg_line, &text, Style::fg(colors[i]));
                cursor_x = cursor_x.saturating_add(col(seg_len));
            }
        }
        if segs == [0; 4] && bar_w >= 4 {
            let bar_line = Line {
                x: line.x + label_w + gap,
                y: line.y,
                w: bar_w,
            };
            self.left(bar_line, "--", Style::fg(self.c.muted));
        }

        let total_line = Line {
            x: line.x + line.w.saturating_sub(total_w),
            y: line.y,
            w: total_w,
        };
        let total_txt = fmt_ms(total);
        self.right(total_line, &total_txt, Style::fg(self.c.text));
    }

    fn waterfall_detail(&mut self, line: Line, row: &WaterfallRow, privacy: bool, compact: bool) {
        let breakdown = format!(
            "DNS {}  TCP {}  TLS {}  TTFB {}  Total {}",
            fmt_ms(row.dns_ms),
            fmt_ms(row.tcp_ms),
            fmt_ms(row.tls_ms),
            fmt_ms(row.ttfb_ms),
            fmt_ms(row_total_ms(row)),
        );
        if compact {
            self.left(line, &breakdown, Style::fg(self.c.muted));
            return;
        }
        let host = if privacy || row.host.is_empty() {
            "redacted"
        } else {
            &row.host
        };
        let head = if row.qos_band.is_empty() {
            format!("Selected: {} ({host}) · {}", row.label, row.status)
        } else {
            format!(
                "Selected: {} ({host}) [{}] · {}",
                row.label, row.qos_band, row.status
            )
        };
        self.left(line, &head, strong(self.c.text));
        self.left(line.below(1), &breakdown, Style::fg(self.c.muted));
    }

    fn sse_strip(&mut self, line: Line, sse: Option<&SseBurstStrip>, view: &View, compact: bool) {
        let Some(strip) = sse else {
            self.left(line, "SSE Burst Strip", strong(self.c.accent));
            self.left(
                line.below(1),
                "No SSE capture yet · run `sse <URL>` for proxy-buffering detection",
                Style::fg(self.c.muted),
            );
            return;
        };
        let verdict = if strip.proxy_buffered {
            "BUFFERED"
        } else {
            "SMOOTH"
        };
        let target = if view.privacy || strip.target_label.is_empty() {
            "redacted"
        } else {
            &strip.target_label
        };
        let ratio = strip
            .buffering_ratio
            .filter(|v| v.is_finite())
            .map_or_else(|| "--".into(), |r| format!("{r:.2}x"));
        let meta = if line.w < 56 {
            format!("SSE {verdict} · {ratio} · {target}")
        } else {
            format!(
                "SSE {verdict} · {target} · TTFE {} · p95/p50 {ratio}",
                fmt_ms(strip.ttfe_ms)
            )
        };
        let verdict_style = if strip.proxy_buffered {
            strong(self.c.alert)
        } else {
            Style::fg(self.c.down)
        };
        let bar_w = idx(line.w).min(MAX_SSE_GAPS);
        let spark = render_sse_burst_bar(&strip.inter_event_gaps_ms, bar_w, view.ascii);
        if compact {
            self.left(line, &meta, verdict_style);
            let spark_text = if spark.is_empty() {
                "No event gaps recorded"
            } else {
                &spark
            };
            self.left(line.below(1), spark_text, Style::fg(self.c.up));
            return;
        }
        self.left(line, "SSE Burst Strip", strong(self.c.accent));
        self.left(line.below(1), &meta, verdict_style);
        if spark.is_empty() {
            self.left(
                line.below(2),
                "No event gaps recorded",
                Style::fg(self.c.muted),
            );
        } else {
            self.left(line.below(2), &spark, Style::fg(self.c.up));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::paint;
    use opentui_term_sys::HeadlessBuffer;

    fn render_plain(w: u32, h: u32, view: &View) -> String {
        match HeadlessBuffer::new(w, h) {
            Ok(mut buf) => {
                paint(&mut buf, view);
                buf.plain_text().unwrap_or_default()
            }
            Err(_) => String::new(),
        }
    }

    #[test]
    fn phase_segment_allocation_preserves_nonzero_visibility_and_never_exceeds_width() {
        assert_eq!(
            allocate_phase_segments(Some(10.0), Some(20.0), Some(30.0), Some(40.0), 0),
            [0, 0, 0, 0]
        );
        assert_eq!(
            allocate_phase_segments(None, Some(f64::NAN), Some(-5.0), Some(0.0), 20),
            [0, 0, 0, 0]
        );

        let segs = allocate_phase_segments(Some(5.0), Some(15.0), Some(30.0), Some(50.0), 20);
        assert!(segs.iter().all(|&s| s >= 1));
        assert_eq!(segs.iter().sum::<usize>(), 20);
        assert!(segs[3] > segs[0]);

        // Narrow 3-cell width clamps cleanly to <= 3 without underflow or overflow.
        let narrow = allocate_phase_segments(Some(10.0), Some(10.0), Some(10.0), Some(10.0), 3);
        assert_eq!(narrow.iter().sum::<usize>(), 3);
    }

    #[test]
    fn sse_burst_bar_enforces_max_sse_gaps_bounds_and_ascii_mode() {
        assert_eq!(render_sse_burst_bar(&[], 20, false), "");
        assert_eq!(render_sse_burst_bar(&[10.0, 20.0], 0, false), "");
        assert_eq!(render_sse_burst_bar(&[f64::NAN, -1.0], 10, true), "");

        let below: Vec<f64> = (1..=(MAX_SSE_GAPS - 1))
            .map(|i| f64::from(col(i)))
            .collect();
        let exact: Vec<f64> = (1..=MAX_SSE_GAPS).map(|i| f64::from(col(i))).collect();
        let over: Vec<f64> = (1..=(MAX_SSE_GAPS + 1))
            .map(|i| f64::from(col(i)))
            .collect();

        let s_below = render_sse_burst_bar(&below, MAX_SSE_GAPS + 10, true);
        let s_exact = render_sse_burst_bar(&exact, MAX_SSE_GAPS + 10, true);
        let s_over = render_sse_burst_bar(&over, MAX_SSE_GAPS + 10, true);
        assert_eq!(s_below.chars().count(), MAX_SSE_GAPS - 1);
        assert_eq!(s_exact.chars().count(), MAX_SSE_GAPS);
        assert_eq!(s_over.chars().count(), MAX_SSE_GAPS);
        assert!(s_exact.is_ascii());

        // Leading invalid samples must be skipped before enforcing the cap.
        let mut leading_bad = vec![f64::NAN, -3.0];
        leading_bad.extend_from_slice(&exact);
        assert_eq!(
            render_sse_burst_bar(&leading_bad, MAX_SSE_GAPS, true)
                .chars()
                .count(),
            MAX_SSE_GAPS
        );

        let unicode = render_sse_burst_bar(&[5.0, 5.0, 250.0, 6.0], 10, false);
        assert_eq!(unicode.chars().count(), 4);
        assert!(unicode.contains('█'));
    }

    #[test]
    fn waterfall_overlay_renders_stacked_phases_sse_strip_privacy_and_compact_bounds() {
        let overlay = WaterfallOverlay {
            title: "Phase waterfall & SSE strip".into(),
            status: "Measured 2 endpoints".into(),
            cursor: 0,
            rows: vec![
                WaterfallRow {
                    label: "OpenAI".into(),
                    host: "api.openai.com".into(),
                    dns_ms: Some(12.0),
                    tcp_ms: Some(24.0),
                    tls_ms: Some(36.0),
                    ttfb_ms: Some(48.0),
                    total_ms: Some(120.0),
                    qos_band: "EXC".into(),
                    status: "200 OK".into(),
                },
                WaterfallRow {
                    label: "Anthropic".into(),
                    host: "api.anthropic.com".into(),
                    dns_ms: None,
                    tcp_ms: None,
                    tls_ms: None,
                    ttfb_ms: None,
                    total_ms: Some(85.0),
                    qos_band: "GOOD".into(),
                    status: "warm only".into(),
                },
            ],
            sse: Some(SseBurstStrip {
                target_label: "https://api.openai.com/v1/stream".into(),
                ttfe_ms: Some(142.5),
                buffering_ratio: Some(3.85),
                proxy_buffered: true,
                inter_event_gaps_ms: vec![4.0, 5.0, 180.0, 4.0, 210.0],
            }),
        };

        // Positive control: privacy=false shows endpoint host and Unicode legend glyphs match bars.
        let unredacted = render_plain(
            100,
            28,
            &View {
                waterfall: Some(overlay.clone()),
                privacy: false,
                ascii: false,
                no_color: true,
                ..View::default()
            },
        );
        assert!(unredacted.contains("api.openai.com"));
        assert!(unredacted.contains("[▓] DNS"));
        assert!(unredacted.contains("[█] TTFB"));
        assert!(unredacted.contains("BUFFERED"));

        // Negative control: privacy=true redacts both endpoint host and SSE target host.
        let redacted = render_plain(
            100,
            28,
            &View {
                waterfall: Some(overlay.clone()),
                privacy: true,
                ascii: true,
                ..View::default()
            },
        );
        assert!(redacted.contains("Phase waterfall"));
        assert!(redacted.contains("[D] DNS"));
        assert!(redacted.contains("DNS 12.0ms"));
        assert!(redacted.contains("TTFB 48.0ms"));
        assert!(redacted.contains("BUFFERED"));
        assert!(
            !redacted.contains("api.openai.com"),
            "privacy=true must redact endpoint and SSE target hosts"
        );

        // Minimum supported dashboard size (40x12) must render the modal and row visibly.
        let min_size = render_plain(
            40,
            12,
            &View {
                waterfall: Some(overlay.clone()),
                privacy: true,
                ascii: true,
                ..View::default()
            },
        );
        assert!(min_size.contains("OpenAI"));
        assert!(min_size.contains("BUFFERED"));

        // Empty rows and tiny degenerate dimensions never panic.
        let empty = render_plain(
            80,
            20,
            &View {
                waterfall: Some(WaterfallOverlay::default()),
                ..View::default()
            },
        );
        assert!(empty.contains("No phase timings yet"));
        assert!(empty.contains("No SSE capture yet"));

        let _tiny = render_plain(
            20,
            8,
            &View {
                waterfall: Some(overlay),
                ..View::default()
            },
        );
    }
}
