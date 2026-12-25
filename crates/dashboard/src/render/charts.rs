//! Two horizontal dots and four vertical dots per terminal cell. Each sample
//! occupies a distinct column. Connect adjacent samples, never missing values.
use super::{
    Canvas, Line, Rgba, Style, View, col, history::window, idx, metrics::value, round_usize, strong,
};
use crate::Phase;

pub(super) fn scale(low: f64, high: f64) -> (f64, f64) {
    let span = (high - low).max(high * 0.12).max(0.01);
    ((low - (span - (high - low)) * 0.5).max(0.0), span)
}

struct Trace<'a> {
    name: &'a str,
    units: &'a str,
    ink: Rgba,
    values: Vec<f64>,
    selected: Option<usize>,
}

impl Canvas<'_> {
    pub(super) fn plots(&mut self, line: Line, h: u32, view: &View, active: bool) {
        let session = active
            || (view.phase == Phase::Done && !view.latency_trends && !view.down_samples.is_empty());
        if !session && view.history.is_empty() {
            self.presets(line, h, view);
            return;
        }
        let latency = !session && view.latency_trends;
        let title = if active {
            "Live speed"
        } else if session {
            "Transfer samples"
        } else if latency {
            "Latency trends"
        } else {
            "Speed trends"
        };
        let width = (line.w - 1) / 2;
        let count = idx(width - 4);
        let start = window(view.history.len(), view.selected, count);
        let runs = view.history.iter().skip(start).take(count).rev();
        let selected = if session {
            None
        } else {
            view.selected
                .checked_sub(start)
                .filter(|&i| i < runs.len())
                .map(|i| runs.len() - 1 - i)
        };
        let units = if latency { "ms" } else { "Mbps" };
        let samples = |data: &[f64]| {
            data.get(data.len().saturating_sub(count)..)
                .unwrap_or(data)
                .to_vec()
        };
        let (left, right) = if latency {
            (
                Trace {
                    name: "Ping",
                    units,
                    ink: self.c.ping,
                    values: runs.clone().map(|r| r.ping_ms).collect(),
                    selected,
                },
                Trace {
                    name: "Jitter",
                    units,
                    ink: self.c.accent,
                    values: runs.map(|r| r.jitter_ms).collect(),
                    selected,
                },
            )
        } else {
            (
                Trace {
                    name: "Download",
                    units,
                    ink: self.c.down,
                    values: if session {
                        samples(&view.down_samples)
                    } else {
                        runs.clone().map(|r| r.download_mbps).collect()
                    },
                    selected,
                },
                Trace {
                    name: "Upload",
                    units,
                    ink: self.c.up,
                    values: if session {
                        samples(&view.up_samples)
                    } else {
                        runs.map(|r| r.upload_mbps).collect()
                    },
                    selected,
                },
            )
        };
        self.trace(line.first(width), h, &left, title);
        let caption = if session {
            "Latest samples"
        } else {
            "Oldest to newest"
        };
        self.trace(line.skip(width + 1), h, &right, caption);
    }

    fn presets(&mut self, line: Line, h: u32, view: &View) {
        let c = self.c;
        let inner = self.panel(line.area(h), "Test size", "S  Change", c.accent);
        let row = inner.below((h - 6) / 2);
        for (i, (down, up)) in [(25, 10), (50, 20), (100, 25)].into_iter().enumerate() {
            let up = if view.regional { up.min(15) } else { up };
            let cell = row.skip(col(i) * (row.w / 3)).first(row.w / 3);
            let active = down == view.down_mb;
            let label = format!(" {down} MB down ");
            self.center(
                cell,
                &label,
                if active {
                    self.badge(c.down)
                } else {
                    Style::fg(c.text)
                },
            );
            self.center(
                cell.below(1),
                &format!("{up} MB up"),
                Style::fg(if active { c.up } else { c.muted }),
            );
            let track = cell.skip(2).first(cell.w - 4).below(2);
            let down_w = track.w * down / 125;
            let total_w = track.w * (down + up) / 125;
            let bar = if self.ascii { "=" } else { "━" };
            self.left(track, &bar.repeat(idx(track.w)), Style::fg(c.line));
            self.left(track, &bar.repeat(idx(down_w)), Style::fg(c.down));
            self.left(
                track.skip(down_w),
                &bar.repeat(idx(total_w - down_w)),
                Style::fg(c.up),
            );
            self.center(
                cell.below(3),
                &format!("{} MB total", down + up),
                if active {
                    strong(c.text)
                } else {
                    Style::fg(c.muted)
                },
            );
        }
    }

    fn trace(&mut self, line: Line, h: u32, trace: &Trace<'_>, tail: &str) {
        let first = self.panel(line.area(h), trace.name, tail, trace.ink);
        let mut valid = trace
            .values
            .iter()
            .copied()
            .filter(|n| n.is_finite() && *n >= 0.0);
        let Some(init) = valid.next() else {
            self.center(
                first.below((h - 3) / 2),
                "Waiting for samples",
                Style::fg(self.c.muted),
            );
            return;
        };
        let (low, high, sum, n) = valid.fold((init, init, init, 1), |(lo, hi, sum, n), x| {
            (lo.min(x), hi.max(x), sum + x, n + 1)
        });
        let stats = first.below(h - 3);
        let min = value(Some(low), 1);
        let avg = value(Some(sum / f64::from(n)), 1);
        let peak = value(Some(high), 1);
        let right_text = format!("Peak {peak} {}", trace.units);
        let left_wide = format!("Min {min}  Avg {avg}");
        let left_snug = format!("Min {min} Avg {avg}");
        let left_short = format!("Avg {avg}");
        let left_text = if stats.w >= 38 && left_wide.len() + 2 + right_text.len() <= idx(stats.w) {
            &left_wide
        } else if left_snug.len() + 1 + right_text.len() <= idx(stats.w) {
            &left_snug
        } else {
            &left_short
        };
        let right_w = col(right_text.len()).min(stats.w / 2 + 2);
        let left_w = stats.w.saturating_sub(right_w + 1);
        self.left(stats.first(left_w), left_text, Style::fg(self.c.muted));
        self.right(stats.last(right_w), &right_text, strong(trace.ink));
        let rows = h - 4;
        if trace.values.len() == 1 {
            self.center(first.below(rows / 2), "One sample", Style::fg(self.c.muted));
            return;
        }
        let (floor, span) = scale(low, high);
        let cols = idx(first.w);
        let cells = cols * idx(rows);
        self.scratch.braille_dots.clear();
        self.scratch.braille_dots.resize(cells, 0);
        let x_at = |i| i * (cols * 2 - 1) / (trace.values.len() - 1);
        let mut prev = None;
        let mut marker = None;
        for (i, &v) in trace.values.iter().enumerate() {
            if !v.is_finite() || v < 0.0 {
                prev = None;
                continue;
            }
            let x = x_at(i);
            let max_y = 4 * rows - 3;
            let y = 1 + round_usize(
                (1.0 - (v - floor) / span).clamp(0.0, 1.0) * f64::from(max_y),
                idx(max_y),
            );
            if trace.selected == Some(i) {
                marker = Some((x / 2, y / 4));
            }
            let (px, py) = prev.unwrap_or((x, y));
            let steps = (x - px).max(y.abs_diff(py)).max(1);
            for step in 0..=steps {
                let col = px + ((x - px) * step + steps / 2) / steps;
                let row = (py * (steps - step) + y * step + steps / 2) / steps;
                if let Some(&bit) = [[1u8, 2, 4, 64], [8, 16, 32, 128]]
                    .get(col % 2)
                    .and_then(|column| column.get(row % 4))
                    && let Some(cell) = self.scratch.braille_dots.get_mut(row / 4 * cols + col / 2)
                {
                    *cell |= bit;
                }
            }
            prev = Some((x, y));
        }
        let cursor = marker.map(|(x, _)| x);
        let dots = std::mem::take(&mut self.scratch.braille_dots);
        for (y, row) in dots.chunks(cols).enumerate() {
            for (x, &mask) in row.iter().enumerate() {
                let selected = Some(x) == cursor;
                let (ch, ink) = if marker == Some((x, y)) {
                    (if self.ascii { '*' } else { '●' }, self.c.text)
                } else if mask != 0 {
                    (
                        if self.ascii {
                            '+'
                        } else {
                            char::from_u32(0x2800 + u32::from(mask)).unwrap_or(' ')
                        },
                        trace.ink,
                    )
                } else if selected {
                    (if self.ascii { '|' } else { '┊' }, self.c.line)
                } else if y % 2 == 0 && x % 3 == 0 {
                    (
                        if self.ascii { '.' } else { '·' },
                        self.c.panel.lerp(self.c.line, 0.55),
                    )
                } else {
                    continue;
                };
                let mut buf = [0u8; 4];
                self.left(
                    first.below(col(y)).skip(col(x)),
                    ch.encode_utf8(&mut buf),
                    Style::fg(ink),
                );
            }
        }
        self.scratch.braille_dots = dots;
    }
}
