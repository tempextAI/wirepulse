use super::{Canvas, Line, Rgba, Style, View, col, floor_u32, idx, strong};
use crate::{Phase, theme::Palette};

pub(super) fn value(number: Option<f64>, decimals: usize) -> String {
    match number {
        Some(n) if n.is_finite() && n >= 0.0 => format!("{n:.decimals$}"),
        _ => "--".into(),
    }
}

struct Metric {
    label: &'static str,
    unit: &'static str,
    number: Option<f64>,
    note: String,
    icon: [&'static str; 3],
    color: Rgba,
    active: bool,
}

pub(super) fn comparison_styled(
    view: &View,
    index: usize,
    n: f64,
    c: Palette,
) -> Option<(String, Rgba)> {
    let median = *view.typical.as_ref()?.get(index)?;
    if view.privacy || !median.is_finite() || median <= 0.0 || n < 0.0 {
        return None;
    }
    let delta = 100.0 * (n / median - 1.0);
    if !delta.is_finite() {
        return None;
    }
    let better = if index == 0 {
        delta < -3.0
    } else {
        delta > 3.0
    };
    let worse = if index == 0 {
        delta > 3.0
    } else {
        delta < -3.0
    };
    let color = if better {
        c.down
    } else if worse {
        c.alert
    } else {
        c.muted
    };
    Some((format!("{delta:+.1}% vs med"), color))
}

// Three rows of half-blocks keep a six-digit readout inside an 80-column layout.
const FIGURES: [[&str; 3]; 10] = [
    ["█▀█", "█ █", "█▄█"],
    ["▄█ ", " █ ", "▄█▄"],
    ["▀▀█", "█▀▀", "█▄▄"],
    ["▀▀█", " ▀█", "▄▄█"],
    ["█ █", "▀▀█", "  █"],
    ["█▀▀", "▀▀█", "▄▄█"],
    ["█▀▀", "█▀█", "█▄█"],
    ["▀▀█", "  █", "  █"],
    ["█▀█", "█▀█", "█▄█"],
    ["█▀█", "▀▀█", "▄▄█"],
];

fn figures(number: &str, row: usize) -> String {
    number
        .bytes()
        .map(|b| match b {
            b'0'..=b'9' => FIGURES
                .get(usize::from(b - b'0'))
                .and_then(|digit| digit.get(row))
                .copied()
                .unwrap_or("   "),
            _ if row == 2 => "▄",
            _ => " ",
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn selected_payload(view: &View) -> Option<(&str, &str)> {
    if !matches!(view.phase, Phase::Idle | Phase::Done) {
        return None;
    }
    let row = if view.phase == Phase::Done {
        view.current
            .as_ref()
            .or_else(|| view.history.get(view.selected))
    } else {
        view.history.get(view.selected)
    }?;
    let (down, up) = row.size.split_once('/')?;
    let valid = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (valid(down) && valid(up)).then_some((down, up))
}

impl Canvas<'_> {
    pub(super) fn cards(&mut self, line: Line, height: u32, view: &View) {
        let c = self.c;
        let shown = selected_payload(view);
        let down_note = shown.map_or_else(
            || format!("{} MB", view.down_mb),
            |(d, _)| format!("{d} MB"),
        );
        let up_note =
            shown.map_or_else(|| format!("{} MB", view.up_mb), |(_, u)| format!("{u} MB"));
        let metrics = [
            Metric {
                label: "Latency",
                unit: "ms",
                number: view.ping_ms,
                note: "Round trip".into(),
                icon: ["  ▟█▀ ", " ▝███▘", " ▄█▛  "],
                color: c.ping,
                active: view.phase == Phase::Ping,
            },
            Metric {
                label: "Download",
                unit: "Mbps",
                number: view.download_mbps,
                note: down_note,
                icon: ["  ██  ", "▀████▀", "  ▀▀  "],
                color: c.down,
                active: view.phase == Phase::Download,
            },
            Metric {
                label: "Upload",
                unit: "Mbps",
                number: view.upload_mbps,
                note: up_note,
                icon: ["  ▄▄  ", "▄████▄", "  ██  "],
                color: c.up,
                active: view.phase == Phase::Upload,
            },
        ];
        let gap = if line.w >= 92 { 2 } else { 1 };
        for (i, metric) in metrics.iter().enumerate() {
            let i = col(i);
            let number = value(metric.number, if i == 0 { 1 } else { 2 });
            let text = format!("{number} {}", metric.unit);
            if line.w < 54 {
                let row = line.below(i);
                self.fill(row.area(1), c.panel);
                self.left(row.skip(1), metric.label, strong(metric.color));
                self.right(row.skip(10).first(row.w - 22), &text, strong(c.text));
                self.right(
                    row.first(row.w - 1).last(10),
                    &metric.note,
                    Style::fg(c.muted),
                );
                continue;
            }
            let start = (line.w + gap) * i / 3;
            let end = (line.w + gap) * (i + 1) / 3 - gap;
            let card = line.skip(start).first(end - start);
            let bg = c.card_bg(metric.color, metric.active);
            let note_ink = if metric.active { c.text } else { c.muted };
            self.fill(card.area(height), bg);
            if height >= 4 {
                let stripe = if self.ascii {
                    "|"
                } else if metric.active {
                    "┃"
                } else {
                    "▎"
                };
                let bar_color = if metric.active {
                    metric.color
                } else {
                    c.panel.lerp(metric.color, 0.55)
                };
                for y in 0..height {
                    self.left(card.below(y).first(1), stripe, Style::fg(bar_color));
                }
            }
            let title = if metric.active {
                self.badge(metric.color)
            } else {
                strong(metric.color)
            };
            let label_text = if metric.active && card.w >= 20 {
                format!(" {} ", metric.label)
            } else {
                metric.label.to_owned()
            };
            let big =
                height == 7 && !self.ascii && number != "--" && number.len() * 4 <= idx(card.w) + 2;
            if big {
                let heading = card.skip(2).first(card.w - 4);
                self.left(heading, &label_text, title);
                self.right(heading, metric.unit, Style::fg(note_ink));
                let body = card.skip(1);
                for row in 0..3 {
                    let ink = metric.color.lerp(c.text, (2 - row) as f32 * 0.11);
                    self.center(
                        body.below(2 + row),
                        &figures(&number, idx(row)),
                        Style::fg(ink),
                    );
                }
                let (caption, cap_color) = if matches!(view.phase, Phase::Idle | Phase::Done)
                    && let Some(styled) = metric
                        .number
                        .and_then(|n| comparison_styled(view, idx(i), n, c))
                {
                    styled
                } else if i == 0
                    && let Some(jit) = view.jitter_ms.filter(|v| v.is_finite() && *v >= 0.0)
                    && text.len() + 11 <= idx(body.w)
                {
                    (format!("{text} · jit {jit:.1}"), note_ink)
                } else if i > 0 && text.len() + metric.note.len() + 3 <= idx(body.w) {
                    (format!("{text} · {}", metric.note), note_ink)
                } else {
                    (text, c.text)
                };
                self.center(body.below(6), &caption, Style::fg(cap_color));
            } else if height == 7 && number == "--" && !self.ascii {
                let body = card.skip(1);
                for (row, glyph) in metric.icon.iter().enumerate() {
                    self.center(body.below(col(row) + 2), glyph, Style::fg(metric.color));
                }
                let heading = card.skip(2).first(card.w - 4);
                self.left(heading, &label_text, title);
                self.right(heading, metric.unit, Style::fg(note_ink));
                self.center(
                    body.below(6),
                    &format!("-- {}  ·  {}", metric.unit, metric.note),
                    Style::fg(note_ink),
                );
            } else {
                let content = card.below((height - 3) / 2);
                if height >= 5 && !self.ascii && content.w >= 25 && text.len() <= 14 {
                    let body = content.skip(1);
                    let inset = (body.w - 22) / 2;
                    for (y, glyph) in metric.icon.iter().enumerate() {
                        self.left(
                            body.skip(inset).below(col(y)),
                            glyph,
                            Style::fg(metric.color),
                        );
                    }
                    let labels = body.skip(inset + 8);
                    self.left(labels, metric.label, title);
                    self.left(labels.below(1), &text, strong(c.text));
                    self.left(labels.below(2), &metric.note, Style::fg(note_ink));
                } else {
                    let body = if height >= 4 {
                        card.skip(1).below((height - 3) / 2)
                    } else {
                        content
                    };
                    self.center(body, metric.label, title);
                    self.center(body.below(1), &text, strong(metric.color));
                    self.center(body.below(2), &metric.note, Style::fg(note_ink));
                }
            }
        }
    }

    pub(super) fn progress(&mut self, line: Line, view: &View, active: bool) {
        let c = self.c;
        let (phase, color) = match view.phase {
            Phase::Ping => ("PING", c.ping),
            Phase::Download => ("DOWNLOAD", c.down),
            Phase::Upload => ("UPLOAD", c.up),
            Phase::Done => ("DONE", c.down),
            Phase::Error => ("ERROR", c.alert),
            Phase::Idle if view.offline => ("OFFLINE", c.ping),
            Phase::Idle => ("READY", c.accent),
        };
        let progress = if view.progress.is_finite() {
            view.progress.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (tail, tail_color) = if active || view.phase == Phase::Done {
            (format!("{:>3.0}%", progress * 100.0), color)
        } else if view.phase == Phase::Idle
            && line.w >= 66
            && view.manual_save
            && view.pending_save.is_some()
        {
            ("Unsaved  W to save".into(), c.ping)
        } else if view.phase == Phase::Idle
            && line.w >= 66
            && let Some(row) = view.history.get(view.selected)
        {
            (format!("Saved  {}", row.tested_at), color)
        } else {
            (String::new(), color)
        };
        self.left(line, &format!(" {phase} "), self.badge(color));
        // A failed transfer has no progress bar. Use its row for recovery advice
        // so the provider and failed step remain readable even at 40 columns.
        if view.phase == Phase::Error
            && let Some((reason, advice)) = view.status.split_once(". ")
        {
            self.left(line.skip(8), reason, strong(c.text));
            let hint = if reason.starts_with("HTTP 403: Cloudflare ") {
                "Wait or press E to change routes"
            } else if reason == "HTTP 403: LibreSpeed upload" {
                "Press E for another route or wait"
            } else {
                advice
            };
            self.left(line.below(1), hint, Style::fg(c.text));
            return;
        }
        let tail_width = col(tail.chars().count()).min(line.w / 2);
        self.right(line.last(tail_width), &tail, strong(tail_color));
        let offset = col(phase.len()) + 4;
        let status = if view.status.is_empty() && phase == "READY" {
            "Press R to run a speed test"
        } else {
            &view.status
        };
        self.left(
            line.skip(offset).first(line.w - offset - tail_width - 1),
            status,
            Style::fg(c.text),
        );
        let bar = line.below(1);
        let track = if self.ascii { "-" } else { "─" };
        self.left(bar, &track.repeat(idx(bar.w)), Style::fg(c.line));
        let filled = floor_u32(progress * f64::from(bar.w) * 8.0, bar.w.saturating_mul(8));
        for i in 0..filled.div_ceil(8) {
            let fraction = (filled - i * 8).min(8);
            let glyph = if self.ascii {
                '#'
            } else {
                " ▏▎▍▌▋▊▉█".chars().nth(idx(fraction)).unwrap_or('█')
            };
            let ink = match 100 * i / bar.w {
                0..20 => c.ping,
                20..60 => c.down,
                _ => c.up,
            };
            let mut buf = [0u8; 4];
            self.left(bar.skip(i), glyph.encode_utf8(&mut buf), Style::fg(ink));
        }
    }

    pub(super) fn pair(&mut self, line: Line, label_width: u32, (label, data): &(String, String)) {
        self.left(line.first(label_width), label, Style::fg(self.c.muted));
        self.left(line.skip(label_width + 1), data, Style::fg(self.c.text));
    }

    pub(super) fn profile(&mut self, line: Line, height: u32, view: &View) {
        let c = self.c;
        if view.privacy || view.profile.is_empty() {
            let (title, msg) = if view.privacy {
                ("Private", "Network identifiers are hidden")
            } else if view.offline && view.history.is_empty() {
                ("Connection", "No saved profiles. Network tests are off.")
            } else if view.offline {
                ("Connection", "No profile saved for this run")
            } else if view.phase == Phase::Error {
                ("Test stopped", "R  Retry     E  Routes")
            } else if view.regional && view.phase == Phase::Idle {
                ("Route", "Hetzner download / LibreSpeed upload")
            } else if view.phase == Phase::Idle && view.history.is_empty() {
                (
                    "Connection",
                    "A test requests network details from Cloudflare",
                )
            } else {
                ("Connection", "No connection details available")
            };
            let first = self.panel(line.area(height), title, "", c.accent);
            self.center(first.below((height - 3) / 2), msg, Style::fg(c.muted));
            return;
        }
        let width = (line.w - 1) / 2;
        let columns = [
            (
                line.first(width),
                "Connection",
                ["Provider", "Location", "Interface", "VPN", "LAN IP"],
            ),
            (
                line.skip(width + 1),
                "Edge & route",
                ["Edge", "Server", "Protocol", "Public IP", ""],
            ),
        ];
        for (column, title, labels) in columns {
            let (first, capacity) = if height >= 6 {
                (
                    self.panel(column.area(height), title, "", c.accent),
                    height - 2,
                )
            } else {
                self.fill(column.area(height), c.panel);
                (column.skip(1).first(column.w - 2), height)
            };
            let mut pairs = labels
                .iter()
                .filter_map(|name| view.profile.iter().find(|(key, _)| key == name))
                .peekable();
            if pairs.peek().is_none() {
                self.center(first.below(1), "Not available", Style::fg(c.muted));
            }
            for (i, pair) in pairs.take(idx(capacity)).enumerate() {
                let label_width = 9.min(first.w / 3);
                let row = first.below(col(i));
                let data = row.skip(label_width + 1);
                // The public address is last. Split IPv6 only on a group boundary.
                if pair.0 == "Public IP"
                    && i + 1 < idx(capacity)
                    && pair.1.len() > idx(data.w)
                    && pair.1.parse::<std::net::Ipv6Addr>().is_ok()
                    && let Some(pos) = pair
                        .1
                        .get(..idx(data.w))
                        .and_then(|prefix| prefix.rfind(':'))
                {
                    let (a, b) = pair.1.split_at(pos + 1);
                    self.left(row.first(label_width), &pair.0, Style::fg(c.muted));
                    self.left(data, a, Style::fg(c.text));
                    self.left(data.below(1), b, Style::fg(c.text));
                } else {
                    self.pair(row, label_width, pair);
                }
            }
        }
    }
}
