use super::{Canvas, Line, Rect, Style, View, col, idx, metrics::value, strong};
use crate::Phase;

fn privacy_allows(label: &str) -> bool {
    matches!(label, "Payload" | "Duration" | "Profile")
}

impl Canvas<'_> {
    pub(super) fn overlay(&mut self, view: &View) {
        let (w, h) = self.surface.size();
        if let Some(report) = &view.insights {
            self.insights(report, w, h);
            return;
        }
        if let Some(menu) = &view.routes {
            self.routes(menu, w, h);
            return;
        }
        if view.confirm_save {
            let width = (w - 2).min(50);
            let area = Rect::new((w - width) / 2, (h - 10) / 2, width, 10);
            self.fill(Rect::new(area.x - 1, area.y, width + 2, 10), self.c.base);
            let first = self.panel(area, "Save last test?", "", self.c.accent);
            if let Some(time) = &view.pending_save {
                self.center(first, time, strong(self.c.text));
            }
            let download = value(view.download_mbps, 2);
            let upload = value(view.upload_mbps, 2);
            let ping = value(view.ping_ms, 1);
            self.center(
                first.below(1),
                &format!("Download: {download} Mbps"),
                strong(self.c.down),
            );
            self.center(
                first.below(2),
                &format!("Up {upload} Mbps  Ping {ping} ms"),
                Style::fg(self.c.up),
            );
            let scope = if view.privacy || view.profile.is_empty() {
                "No connection profile"
            } else {
                "Includes connection profile"
            };
            self.center(first.below(4), scope, strong(self.c.text));
            self.center(
                first.below(5),
                "Only this result will be saved.",
                Style::fg(self.c.text),
            );
            self.center(
                first.below(7),
                "Enter  Save     Esc  Cancel",
                strong(self.c.accent),
            );
            return;
        }
        if let Some(up) = view.confirm_load {
            let width = (w - 2).min(50);
            let area = Rect::new((w - width) / 2, (h - 10) / 2, width, 10);
            let c = self.c;
            self.fill(Rect::new(area.x - 1, area.y, width + 2, 10), c.base);
            let first = self.panel(area, "Switch to Cloudflare?", "", c.accent);
            self.center(first, "Loaded latency needs one host.", Style::fg(c.text));
            self.center(
                first.below(1),
                "Cloudflare only, no fallback",
                strong(c.text),
            );
            self.center(
                first.below(2),
                &format!("{} MB down / {up} MB up", view.down_mb),
                Style::fg(c.text),
            );
            self.center(first.below(3), "Up to 20 extra probes", Style::fg(c.text));
            let hint = if view.offline {
                "Offline: restart without --offline"
            } else {
                "Press R separately to start"
            };
            self.center(first.below(5), hint, Style::fg(c.ping));
            self.center(
                first.below(7),
                "Enter  Switch     Esc  Cancel",
                strong(c.accent),
            );
            return;
        }
        if let Some(count) = view.confirm_clear {
            let width = (w - 2).min(50);
            let area = Rect::new((w - width) / 2, (h - 9) / 2, width, 9);
            self.fill(Rect::new(area.x - 1, area.y, width + 2, 9), self.c.base);
            let (title, scope, note) = if view.read_only {
                (
                    "Clear this view?",
                    "visible",
                    "Saved history stays on disk.",
                )
            } else {
                ("Clear all results?", "saved", "This cannot be undone.")
            };
            let first = self.panel(area, title, "", self.c.alert);
            let noun = if count == 1 { "result" } else { "results" };
            self.center(
                first.below(1),
                &format!("{count} {scope} {noun}"),
                strong(self.c.text),
            );
            self.center(first.below(3), note, Style::fg(self.c.text));
            if view.pending_save.is_some() {
                self.center(
                    first.below(4),
                    "The unsaved result will be lost.",
                    strong(self.c.alert),
                );
            }
            self.center(
                first.below(6),
                "Enter  Clear     Esc  Cancel",
                strong(self.c.alert),
            );
            return;
        }
        let showing_unsaved = !view.confirm_delete
            && !view.help
            && view.phase == Phase::Done
            && view.current.is_some();
        let row = if showing_unsaved {
            view.current.as_ref()
        } else {
            view.history.get(view.selected)
        };
        let (title, tail, width, height, color) = if view.confirm_delete {
            ("Delete run?", "", 50, 9, self.c.alert)
        } else if view.help {
            ("Keyboard shortcuts", "", 58, 20, self.c.accent)
        } else {
            let count = row.map_or(0, |r| {
                col(r
                    .details
                    .iter()
                    .filter(|(label, _)| !view.privacy || privacy_allows(label))
                    .count()
                    .min(idx(h)))
            });
            (
                "Run details",
                if showing_unsaved { "Unsaved" } else { "" },
                70,
                11 + count,
                self.c.accent,
            )
        };
        let width = width.min(w - 2);
        let height = height.min(h);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        // Opaque margins separate the dialog from any underlying box edges.
        self.fill(
            Rect::new(area.x - 1, area.y, width + 2, height),
            self.c.base,
        );
        let first = self.panel(area, title, tail, color);
        let last = first.below(height - 3);
        let c = self.c;
        if view.help && !view.confirm_delete {
            self.help(first, height - 2, view);
        } else if let Some(row) = row {
            if view.confirm_delete {
                self.center(first.below(1), &row.tested_at, strong(c.text));
                self.center(first.below(3), "This cannot be undone.", Style::fg(c.text));
                self.center(last, "Enter  Delete     Esc  Cancel", strong(c.alert));
            } else {
                self.center(first, &row.tested_at, strong(c.text));
                let pad = u32::from(height >= 17);
                let measures = first.below(1 + pad);
                let left = measures.first(measures.w / 2 - 1);
                let right = measures.skip(measures.w / 2 + 1);
                for (line, label, data, color) in [
                    (
                        left,
                        "Ping",
                        format!("{} ms", value(Some(row.ping_ms), 1)),
                        c.ping,
                    ),
                    (
                        right,
                        "Jitter",
                        format!("{} ms", value(Some(row.jitter_ms), 1)),
                        c.accent,
                    ),
                    (
                        left.below(1),
                        "Down",
                        format!("{} Mbps", value(Some(row.download_mbps), 2)),
                        c.down,
                    ),
                    (
                        right.below(1),
                        "Up",
                        format!("{} Mbps", value(Some(row.upload_mbps), 2)),
                        c.up,
                    ),
                ] {
                    self.left(line, label, Style::fg(c.muted));
                    self.right(line.skip(col(label.len()) + 1), &data, strong(color));
                }
                let fields = measures.below(3);
                let details: Vec<_> = row
                    .details
                    .iter()
                    .filter(|(label, _)| !view.privacy || privacy_allows(label))
                    .collect();
                let capacity = idx(last.y - fields.y);
                let clipped = details.len() > capacity;
                let visible = capacity.saturating_sub(usize::from(clipped));
                let start = view
                    .details_offset
                    .min(details.len().saturating_sub(visible));
                let label_width = details
                    .iter()
                    .skip(start)
                    .take(visible)
                    .map(|(k, _)| col(k.chars().count()))
                    .max()
                    .map_or(0, |n| n.min(fields.w / 3));
                for (i, pair) in details.iter().skip(start).take(visible).enumerate() {
                    self.pair(fields.below(col(i)), label_width, pair);
                }
                if clipped {
                    let end = (start + visible).min(details.len());
                    self.center(
                        fields.below(col(capacity) - 1),
                        &format!("Fields {}-{end}/{} · PgUp/PgDn", start + 1, details.len()),
                        Style::fg(c.muted),
                    );
                }
                let hint = if view.history.is_empty() {
                    "Esc  Close"
                } else {
                    "Arrows  Browse     Esc  Close"
                };
                self.center(last, hint, strong(c.accent));
            }
        } else {
            self.center(first.below(2), "No run selected", Style::fg(c.muted));
            self.center(last, "Esc  Close", strong(c.accent));
        }
    }

    fn insights(&mut self, report: &crate::Insights, w: u32, h: u32) {
        let width = (w - 2).min(68);
        // At narrow widths a second row preserves the value, including the
        // sample count at the end of a loaded-latency reading.
        let stride = if width < 52 { 2 } else { 1 };
        let height = h.min(col(report.lines.len()) * stride + 4);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        let c = self.c;
        self.fill(Rect::new(area.x - 1, area.y, width + 2, height), c.base);
        let first = self.panel(area, "Run insights", "Local only", c.accent);
        let count = idx((height - 4) / stride);
        let start = super::history::window(report.lines.len(), report.offset, count);
        for (i, (label, text)) in report.lines.iter().skip(start).take(count).enumerate() {
            let line = first.below(col(i) * stride);
            let ink = match label.as_str() {
                "Down host" | "Download" | "Down RTT" | "Down Mbps" => c.down,
                "Up host" | "Upload" | "Up RTT" | "Up Mbps" => c.up,
                "Baseline" | "History" => c.accent,
                _ => c.muted,
            };
            if report.lines.len() > count && start + i == report.offset {
                self.fill(line.area(stride), c.selected);
            } else if label == "History" {
                self.fill(line.area(stride), c.panel.lerp(c.accent, 0.03));
            }
            self.left(line.first(11), label, strong(ink));
            let value = if stride == 2 {
                line.below(1)
            } else {
                line.skip(12)
            };
            self.left(value, text, Style::fg(c.text));
        }
        let hint = if report.lines.len() > count {
            format!(
                "Arrows scroll  {}/{}  Esc close",
                report.offset + 1,
                report.lines.len()
            )
        } else {
            "Esc close".into()
        };
        self.center(first.below(height - 3), &hint, strong(c.accent));
    }

    fn routes(&mut self, menu: &crate::RouteMenu, w: u32, h: u32) {
        let width = (w - 2).min(66);
        let height = h.min(16);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        let c = self.c;
        self.fill(Rect::new(area.x - 1, area.y, width + 2, height), c.base);
        let first = self.panel(area, "Test routes", "Preview only", c.accent);
        self.left(first, &menu.basis, Style::fg(c.muted));
        let list = first.below(if height >= 16 { 2 } else { 1 });
        for (i, choice) in menu.choices.iter().take(7).enumerate() {
            let row = list.below(col(i));
            let selected = menu.cursor == i;
            let ink = if selected {
                self.badge(c.accent)
            } else {
                Style::fg(c.text)
            };
            if selected {
                if self.mono {
                    self.left(row, &" ".repeat(idx(row.w)), ink);
                } else {
                    self.fill(row.area(1), c.accent);
                }
            }
            self.left(row, if selected { ">" } else { " " }, ink);
            self.left(row.skip(2), choice.label, ink);
            if row.w >= 48 {
                self.left(row.skip(24), choice.id, ink);
            }
            let tag = if choice.id == menu.current {
                "Current"
            } else if choice.suggested {
                "Suggested"
            } else {
                ""
            };
            self.right(row, tag, if selected { ink } else { strong(c.down) });
        }
        if let Some(choice) = menu.choices.get(menu.cursor) {
            let detail = first.below(height - 4);
            if height >= 16 {
                self.left(
                    first.below(height - 6),
                    &format!("Down {}", choice.download),
                    strong(c.down),
                );
                self.left(
                    first.below(height - 5),
                    &format!("Up   {}  {} MB", choice.upload, choice.up_mb),
                    strong(c.up),
                );
            } else if height >= 15 {
                self.left(
                    detail,
                    &format!("Up   {}  {} MB", choice.upload, choice.up_mb),
                    strong(c.up),
                );
                self.left(
                    first.below(height - 5),
                    &format!("Down {}", choice.download),
                    strong(c.down),
                );
            } else {
                let pair = if choice.id == "cloudflare" {
                    "Cloudflare"
                } else {
                    "Hetzner / LibreSpeed"
                };
                self.left(
                    detail,
                    &format!("{pair}  {} MB up", choice.up_mb),
                    strong(c.up),
                );
            }
        }
        self.center(
            first.below(height - 3),
            "Arrows  Enter select  Esc cancel",
            strong(c.accent),
        );
    }

    fn help(&mut self, first: Line, height: u32, view: &View) {
        let bindings = [
            (
                "R",
                if view.offline {
                    "Restart without --offline"
                } else {
                    "Run test"
                },
                if view.offline { "Offline" } else { "Run test" },
            ),
            ("S", "Payload size", "Size"),
            ("E", "Choose test route", "Routes"),
            ("I", "Run insights and history ranges", "Insights"),
            ("L", "Toggle loaded latency (extra probes)", "Load RTT"),
            ("Arrows", "Browse (j/k, g/G, PgUp/PgDn)", "Browse"),
            ("Enter", "Run details", "Details"),
            if view.manual_save {
                ("W", "Save the last test only", "Save")
            } else if view.read_only {
                ("W", "Saving disabled (--no-save)", "Disabled")
            } else {
                ("D", "Delete run", "Delete")
            },
            (
                "X",
                if view.read_only {
                    "Clear this view only"
                } else {
                    "Clear all saved results"
                },
                "Clear",
            ),
            ("Esc", "Cancel / close", "Cancel"),
            ("T", "Speed or latency trends", "Trends"),
            ("C", "Change theme", "Theme"),
            ("P", "Toggle privacy", "Privacy"),
            ("?  H", "Keyboard shortcuts", "Help"),
            ("Q", "Quit", "Quit"),
            ("Ctrl-C", "Interrupt", "Interrupt"),
        ];
        let short = height < 17;
        let first = first.below(u32::from(height >= 18));
        for (i, &(key, full, compact)) in bindings.iter().enumerate() {
            let row = col(i);
            let line = if short {
                let col_w = first.w / 2;
                first.skip(row / 8 * col_w).first(col_w - 1).below(row % 8)
            } else {
                first.below(row)
            };
            let key_w = if short { 7 } else { 11 };
            let action = if short { compact } else { full };
            self.left(line, key, strong(self.c.accent));
            self.left(line.skip(key_w), action, Style::fg(self.c.text));
        }
        let end = first.below(height - 1 - u32::from(height >= 18));
        self.center(end, "Esc  Close", strong(self.c.accent));
    }
}
