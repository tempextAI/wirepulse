use super::{
    Canvas, Line, OT_ATTR_BOLD, OT_ATTR_UNDERLINE, Rgba, Style, View, col, idx, metrics::value,
    round_usize, strong,
};

/// Preserve context on both sides of the selection, including at the ends.
pub(super) fn window(len: usize, selected: usize, capacity: usize) -> usize {
    selected
        .saturating_sub(capacity / 2)
        .min(len.saturating_sub(capacity))
}

struct Series {
    name: &'static str,
    color: Rgba,
    data: Vec<f64>,
}

impl Canvas<'_> {
    pub(super) fn trends(&mut self, line: Line, framed: bool, view: &View, live: bool) {
        let c = self.c;
        let latency = !live && view.latency_trends;
        let title = if live {
            "Live speed"
        } else if latency {
            "Latency trends"
        } else {
            "Speed trends"
        };
        let top = if framed {
            self.panel(
                line.area(6),
                title,
                if live { "peak" } else { "T" },
                c.accent,
            )
        } else {
            line
        };
        if !live && view.history.is_empty() {
            self.center(
                top.below(u32::from(framed)),
                "No trend data yet",
                Style::fg(c.muted),
            );
            return;
        }
        let chart_width = if framed { top.w } else { top.w - 26 };
        let count = idx(chart_width);
        let start = window(view.history.len(), view.selected, count);
        let runs = view.history.iter().skip(start).take(count).rev();
        let selected = if live {
            None
        } else {
            view.selected
                .checked_sub(start)
                .filter(|&index| index < runs.len())
        };
        let samples = |data: &[f64]| {
            data.iter()
                .skip(data.len().saturating_sub(count))
                .copied()
                .collect()
        };
        let series = if latency {
            [
                Series {
                    name: "Ping",
                    color: c.ping,
                    data: runs.clone().map(|r| r.ping_ms).collect(),
                },
                Series {
                    name: "Jitter",
                    color: c.accent,
                    data: runs.map(|r| r.jitter_ms).collect(),
                },
            ]
        } else {
            [
                Series {
                    name: "Download",
                    color: c.down,
                    data: if live {
                        samples(&view.down_samples)
                    } else {
                        runs.clone().map(|r| r.download_mbps).collect()
                    },
                },
                Series {
                    name: "Upload",
                    color: c.up,
                    data: if live {
                        samples(&view.up_samples)
                    } else {
                        runs.map(|r| r.upload_mbps).collect()
                    },
                },
            ]
        };
        for (i, series) in series.iter().enumerate() {
            let label = top.below(col(i) * if framed { 2 } else { 1 });
            let spark = if framed {
                label.below(1)
            } else {
                label.skip(9).first(chart_width)
            };
            let peak = series
                .data
                .iter()
                .copied()
                .filter(|x| x.is_finite() && *x >= 0.0)
                .reduce(f64::max);
            let readout = if live {
                peak
            } else {
                selected
                    .and_then(|i| series.data.iter().rev().nth(i))
                    .copied()
            };
            let units = if latency { "ms" } else { "Mbps" };
            let prefix = if !framed && live { "max " } else { "" };
            self.left(label, series.name, strong(series.color));
            if let Some(number) = readout {
                let delta = if !latency && !live && !framed && line.w >= 60 {
                    super::metrics::comparison_styled(view, i + 1, number, c)
                } else {
                    None
                };
                let (text, ink) = delta.unwrap_or_else(|| {
                    (
                        format!("{prefix}{} {units}", value(Some(number), 1)),
                        c.text,
                    )
                });
                self.right(label.last(16), &text, Style::fg(ink));
            }
            if let Some(peak) = peak {
                self.spark(spark, series, peak, selected);
            } else if framed || spark.w >= 10 {
                self.center(spark, "Waiting", Style::fg(c.muted));
            }
        }
    }

    fn spark(&mut self, line: Line, series: &Series, peak: f64, selected: Option<usize>) {
        let levels = if self.ascii {
            ".:-=+*#@"
        } else {
            "▁▂▃▄▅▆▇█"
        };
        // Use the same minimum range as the tall plots. Keep one bar per sample.
        let low = series
            .data
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .fold(peak, f64::min);
        let (floor, span) = super::charts::scale(low, peak);
        let stride = (line.w / col(series.data.len().max(1))).clamp(1, 4);
        for (i, &v) in series.data.iter().rev().enumerate() {
            if !v.is_finite() || v < 0.0 {
                continue;
            }
            let level = round_usize(((v - floor) / span * 7.0).clamp(0.0, 7.0), 7);
            let style = if selected == Some(i) {
                // Inverse video erases a selected full-height bar.
                Style::fg(self.c.text).with_attributes(OT_ATTR_UNDERLINE | OT_ATTR_BOLD)
            } else {
                Style::fg(series.color)
            };
            if let Some(ch) = levels.chars().nth(level) {
                let width = (stride - 1).max(1);
                let bar = line.last(col(i) * stride + width).first(width);
                let mut buf = [0u8; 4];
                let glyph = ch.encode_utf8(&mut buf);
                for x in 0..width {
                    self.left(bar.skip(x), glyph, style);
                }
            }
        }
    }

    pub(super) fn history(&mut self, line: Line, height: u32, view: &View) {
        let c = self.c;
        let total = view.history.len();
        let count = if total == 0 {
            String::new()
        } else if view.selected < total {
            format!("{} / {total} runs", view.selected + 1)
        } else {
            format!("{total} runs")
        };
        let framed = height >= 5;
        let heading = if framed {
            self.panel(line.area(height), "History", &count, c.text)
        } else {
            self.fill(line.area(height), c.panel);
            self.left(line.skip(1), "History", strong(c.text));
            self.right(line.first(line.w - 1), &count, Style::fg(c.muted));
            line.below(1).skip(1).first(line.w - 2)
        };
        let capacity = height.saturating_sub(if framed { 3 } else { 2 });
        if total == 0 {
            self.center(
                heading.below(capacity / 2),
                if view.manual_save {
                    "No results in view. W saves a run."
                } else if view.read_only {
                    "No results in view. Saving is off."
                } else {
                    "No saved runs yet"
                },
                Style::fg(c.muted),
            );
            return;
        }
        let wide = heading.w >= 96;
        let full = heading.w >= 90;
        let jitter = heading.w >= 54;
        let headers = if heading.w >= 74 {
            ["Latency ms", "Jitter ms", "Download Mbps", "Upload Mbps"]
        } else {
            ["Ping ms", "Jit ms", "Down Mbps", "Up Mbps"]
        };
        let n = if jitter { 4 } else { 3 };
        let route_w = if wide && !view.privacy { 11 } else { 0 };
        let size_w = if wide { 7 } else { 0 };
        let date = if wide {
            20
        } else if full {
            (heading.w / 3).clamp(21, 28)
        } else {
            18.min(heading.w - 7 * n)
        };
        let numbers = heading.skip(date + route_w + size_w);
        let column = |i: u32| {
            let left = numbers.w * i / n;
            let right = numbers.w * (i + 1) / n;
            numbers.skip(left).first(right - left)
        };
        self.left(heading.skip(2), "Tested at", Style::fg(c.muted));
        if route_w > 0 {
            self.left(
                heading.skip(date).first(route_w - 1),
                "Route",
                Style::fg(c.muted),
            );
        }
        if size_w > 0 {
            self.right(
                heading.skip(date + route_w).first(size_w - 1),
                "Size",
                Style::fg(c.muted),
            );
        }
        for (i, &label) in headers.iter().enumerate() {
            if !jitter && i == 1 {
                continue;
            }
            let pos = column(if !jitter && i > 1 { col(i) - 1 } else { col(i) });
            let label = if pos.w < 10 && i == 2 {
                "D Mbps"
            } else if pos.w < 8 && i == 3 {
                "U Mbps"
            } else {
                label
            };
            self.right(pos, label, Style::fg(c.muted));
        }
        let start = window(total, view.selected, idx(capacity));
        for (i, row) in view
            .history
            .iter()
            .skip(start)
            .take(idx(capacity))
            .enumerate()
        {
            let offset = col(i) + 1;
            let row_line = heading.below(offset);
            let selected = start + i == view.selected;
            if selected {
                self.fill(row_line.area(1), c.selected);
                self.left(
                    row_line,
                    if self.ascii { ">" } else { "›" },
                    strong(c.accent),
                );
            }
            let ink = |color| {
                if selected {
                    strong(color)
                } else {
                    Style::fg(color)
                }
            };
            // Preserve minutes when a full YYYY-MM-DD HH:MM won't fit.
            let timestamp = match row.tested_at.split_once('-') {
                Some((year, rest)) if date < 18 && year.len() == 4 => rest,
                _ => &row.tested_at,
            };
            self.left(row_line.skip(2).first(date - 2), timestamp, ink(c.text));
            if route_w > 0 {
                let tag = if row.route.is_empty() {
                    "--"
                } else {
                    &row.route
                };
                self.left(
                    row_line.skip(date).first(route_w - 1),
                    tag,
                    ink(if selected {
                        c.selected_ink(c.muted)
                    } else {
                        c.muted
                    }),
                );
            }
            if size_w > 0 {
                let sz = if row.size.is_empty() { "--" } else { &row.size };
                self.right(
                    row_line.skip(date + route_w).first(size_w - 1),
                    sz,
                    ink(if selected {
                        c.selected_ink(c.muted)
                    } else {
                        c.muted
                    }),
                );
            }
            self.right(
                column(0).below(offset),
                &value(Some(row.ping_ms), 1),
                ink(c.ping),
            );
            if jitter {
                self.right(
                    column(1).below(offset),
                    &value(Some(row.jitter_ms), 1),
                    ink(c.accent),
                );
            }
            self.right(
                column(n - 2).below(offset),
                &value(Some(row.download_mbps), 2),
                ink(c.down),
            );
            self.right(
                column(n - 1).below(offset),
                &value(Some(row.upload_mbps), 2),
                ink(c.up),
            );
        }
    }
}
