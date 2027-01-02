use super::{Canvas, Line, Rect, Style, View, col, idx, metrics::value, strong};
use crate::Phase;

fn privacy_allows(label: &str) -> bool {
    matches!(label, "Payload" | "Duration" | "Profile")
}

impl Canvas<'_> {
    pub(super) fn overlay(&mut self, view: &View) {
        let (w, h) = self.surface.size();
        if let Some(ep) = &view.endpoints {
            self.endpoints(ep, view, w, h);
            return;
        }
        if let Some(wf) = &view.waterfall {
            self.waterfall(wf, view, w, h);
            return;
        }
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
            ("Keyboard shortcuts", "", 58, 21, self.c.accent)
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
            let selected = report.lines.len() > count && start + i == report.offset;
            let label_ink = if selected { c.selected_ink(ink) } else { ink };
            if selected {
                if !self.mono {
                    self.fill(line.area(stride), c.selected);
                }
            } else if label == "History" {
                self.fill(line.area(stride), c.panel.lerp(c.accent, 0.03));
            }
            if selected && self.mono {
                self.left(
                    line.first(1),
                    if self.ascii { ">" } else { "›" },
                    strong(label_ink),
                );
                self.left(line.skip(1).first(10), label, strong(label_ink));
            } else {
                self.left(line.first(11), label, strong(label_ink));
            }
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

    fn endpoints(&mut self, ep: &crate::EndpointsOverlay, view: &View, w: u32, h: u32) {
        match ep.drill {
            crate::EndpointsDrill::Providers => self.endpoints_providers(ep, view, w, h),
            crate::EndpointsDrill::Models => self.endpoints_models(ep, w, h),
            crate::EndpointsDrill::ModelDetail => self.endpoints_model_detail(ep, w, h),
        }
    }

    fn endpoints_providers(&mut self, ep: &crate::EndpointsOverlay, view: &View, w: u32, h: u32) {
        let width = (w - 2).min(82);
        let height = h.min(20);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        let c = self.c;
        self.fill(Rect::new(area.x - 1, area.y, width + 2, height), c.base);
        let tail = if ep.running {
            format!("{} · probing", ep.set_name)
        } else {
            format!(
                "{} · hops {}",
                ep.set_name,
                if ep.hops_enabled { "on" } else { "off" }
            )
        };
        let first = self.panel(area, "Providers", &tail, c.accent);
        let last = first.below(height - 3);

        self.left(first, &ep.status, Style::fg(c.muted));

        let wide = first.w >= 62;
        let header = first.below(1);
        if wide {
            self.left(header.first(14), "Provider", Style::fg(c.muted));
            self.right(header.skip(15).first(8), "QoS", Style::fg(c.muted));
            self.right(header.skip(24).first(7), "Warm", Style::fg(c.muted));
            self.right(header.skip(32).first(7), "p95", Style::fg(c.muted));
            self.right(header.skip(40).first(6), "Jit", Style::fg(c.muted));
            self.right(header.skip(47).first(4), "Hop", Style::fg(c.muted));
            self.left(header.skip(53), "Status", Style::fg(c.muted));
        } else {
            self.left(header.first(13), "Provider", Style::fg(c.muted));
            self.right(header.skip(14).first(7), "QoS", Style::fg(c.muted));
            self.right(header.skip(22).first(6), "RTT", Style::fg(c.muted));
            self.left(header.skip(29), "Status", Style::fg(c.muted));
        }

        let detail_rows: u32 = if height >= 16 {
            2
        } else if height >= 14 {
            1
        } else {
            0
        };
        let list_top = header.below(1);
        let list_capacity = idx(last.y.saturating_sub(list_top.y + detail_rows));
        let start = super::history::window(ep.rows.len(), ep.cursor, list_capacity.max(1));

        for (i, item) in ep.rows.iter().skip(start).take(list_capacity).enumerate() {
            let row = list_top.below(col(i));
            let selected = start + i == ep.cursor;
            let row_ink = if selected {
                self.badge(c.accent)
            } else {
                Style::fg(c.text)
            };
            if selected {
                if self.mono {
                    self.left(row, &" ".repeat(idx(row.w)), row_ink);
                } else {
                    self.fill(row.area(1), c.accent);
                }
            }
            let qos_text = match item.qos_score {
                Some(score) => format!("{score:>3} {}", item.qos_band),
                None => "--".into(),
            };
            let qos_ink = self.qos_style(item.qos_score, selected, row_ink);
            let status_ink = self.provider_status_style(&item.status, selected, row_ink);
            let fmt_ms = |v: Option<f64>| value(v, 1);
            let hop_text = item.hops.map_or_else(|| "--".into(), |h| h.to_string());

            self.left(row.first(1), if selected { ">" } else { " " }, row_ink);
            if wide {
                self.left(row.skip(1).first(13), &item.label, row_ink);
                self.right(row.skip(15).first(8), &qos_text, qos_ink);
                self.right(row.skip(24).first(7), &fmt_ms(item.warm_ms), row_ink);
                self.right(row.skip(32).first(7), &fmt_ms(item.p95_ms), row_ink);
                self.right(row.skip(40).first(6), &fmt_ms(item.jitter_ms), row_ink);
                self.right(row.skip(47).first(4), &hop_text, row_ink);
                self.left(row.skip(53), &item.status, status_ink);
            } else {
                self.left(row.skip(1).first(12), &item.label, row_ink);
                self.right(row.skip(14).first(7), &qos_text, qos_ink);
                self.right(row.skip(22).first(6), &fmt_ms(item.warm_ms), row_ink);
                self.left(row.skip(29), &item.status, status_ink);
            }
        }

        if detail_rows >= 1
            && let Some(item) = ep.rows.get(ep.cursor)
        {
            let d1 = last.below(0);
            let detail_top = Line {
                y: last.y.saturating_sub(detail_rows),
                ..d1
            };
            let line1 = if item.detail.is_empty() {
                item.host.as_str()
            } else {
                item.detail.as_str()
            };
            self.left(detail_top, line1, Style::fg(c.muted));
            if detail_rows >= 2 {
                let line2 = if !item.models.is_empty() {
                    item.models.as_str()
                } else {
                    item.host.as_str()
                };
                self.left(detail_top.below(1), line2, Style::fg(c.text));
            }
        }

        let hint = endpoints_providers_hint(ep, view, first.w);
        self.center(last, hint, strong(c.accent));
    }

    fn qos_style(&self, score: Option<u8>, selected: bool, row_ink: Style) -> Style {
        if selected {
            return row_ink;
        }
        match score {
            Some(85..=100) => strong(self.c.down),
            Some(65..=84) => strong(self.c.accent),
            Some(40..=64) => strong(self.c.ping),
            Some(_) => strong(self.c.alert),
            None => Style::fg(self.c.muted),
        }
    }

    fn provider_status_style(&self, status: &str, selected: bool, row_ink: Style) -> Style {
        if selected {
            return row_ink;
        }
        if status.starts_with("err:") || status.contains("Srv ") {
            strong(self.c.alert)
        } else if status.starts_with("Expired")
            || status.starts_with("Inactive")
            || status.starts_with("expired")
            || status.starts_with("inactive")
        {
            strong(self.c.ping)
        } else if status.starts_with("Active")
            || status.starts_with("active")
            || status.starts_with("OK ")
        {
            strong(self.c.down)
        } else if status.starts_with("Auth ") || status.starts_with("Redir ") {
            strong(self.c.accent)
        } else if status.starts_with("Edge ") {
            Style::fg(self.c.text)
        } else {
            Style::fg(self.c.muted)
        }
    }

    fn endpoints_models(&mut self, ep: &crate::EndpointsOverlay, w: u32, h: u32) {
        let Some(provider) = ep.rows.get(ep.cursor) else {
            return;
        };
        let width = (w - 2).min(86);
        let height = h.min(22);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        let c = self.c;
        self.fill(Rect::new(area.x - 1, area.y, width + 2, height), c.base);
        let title = format!("Models · {}", provider.label);
        let tail = format!("{} models", provider.model_rows.len());
        let first = self.panel(area, &title, &tail, c.accent);
        let last = first.below(height - 3);

        let subheader = match (
            provider.qos_score,
            provider.warm_ms.filter(|ms| ms.is_finite() && *ms >= 0.0),
        ) {
            (Some(score), Some(ms)) => format!(
                "{} · QoS {score} {} · Warm {ms:.1} ms",
                provider.status, provider.qos_band
            ),
            (Some(score), None) => {
                format!("{} · QoS {score} {}", provider.status, provider.qos_band)
            }
            _ => format!("{} · {}", provider.status, provider.host),
        };
        self.left(first, &subheader, Style::fg(c.muted));

        let wide = first.w >= 66;
        let header = first.below(1);
        if wide {
            let id_w = first.w.saturating_sub(42).max(16);
            self.left(header.first(id_w), "Model", Style::fg(c.muted));
            self.right(header.skip(id_w + 1).first(6), "Ctx", Style::fg(c.muted));
            self.right(header.skip(id_w + 8).first(5), "Out", Style::fg(c.muted));
            self.right(
                header.skip(id_w + 14).first(14),
                "In/Out $/1M",
                Style::fg(c.muted),
            );
            self.left(header.skip(id_w + 30), "Caps", Style::fg(c.muted));
        } else {
            let id_w = first.w.saturating_sub(22).max(12);
            self.left(header.first(id_w), "Model", Style::fg(c.muted));
            self.right(header.skip(id_w + 1).first(6), "Ctx", Style::fg(c.muted));
            self.right(header.skip(id_w + 8), "$/1M", Style::fg(c.muted));
        }

        let detail_rows: u32 = if height >= 16 {
            2
        } else if height >= 14 {
            1
        } else {
            0
        };
        let list_top = header.below(1);
        let list_capacity = idx(last.y.saturating_sub(list_top.y + detail_rows));
        let cursor = ep
            .model_cursor
            .min(provider.model_rows.len().saturating_sub(1));
        let start = super::history::window(provider.model_rows.len(), cursor, list_capacity.max(1));

        for (i, model) in provider
            .model_rows
            .iter()
            .skip(start)
            .take(list_capacity)
            .enumerate()
        {
            let row = list_top.below(col(i));
            let selected = start + i == cursor;
            let row_ink = if selected {
                self.badge(c.accent)
            } else {
                Style::fg(c.text)
            };
            if selected {
                if self.mono {
                    self.left(row, &" ".repeat(idx(row.w)), row_ink);
                } else {
                    self.fill(row.area(1), c.accent);
                }
            }
            let ctx_ink = if selected {
                row_ink
            } else if model.context_label == "--" {
                Style::fg(c.muted)
            } else {
                strong(c.down)
            };
            let cost_ink = if selected {
                row_ink
            } else if model.cost_label == "--" {
                Style::fg(c.muted)
            } else if model.cost_label == "free" {
                strong(c.down)
            } else {
                Style::fg(c.ping)
            };
            let caps_ink = if selected {
                row_ink
            } else if model.caps_label == "--" {
                Style::fg(c.muted)
            } else {
                Style::fg(c.accent)
            };

            self.left(row.first(1), if selected { ">" } else { " " }, row_ink);
            if wide {
                let id_w = first.w.saturating_sub(42).max(16);
                self.left(row.skip(1).first(id_w - 1), &model.id, row_ink);
                self.right(row.skip(id_w + 1).first(6), &model.context_label, ctx_ink);
                self.right(row.skip(id_w + 8).first(5), &model.output_label, row_ink);
                self.right(row.skip(id_w + 14).first(14), &model.cost_label, cost_ink);
                self.left(row.skip(id_w + 30), &model.caps_label, caps_ink);
            } else {
                let id_w = first.w.saturating_sub(22).max(12);
                self.left(row.skip(1).first(id_w - 1), &model.id, row_ink);
                self.right(row.skip(id_w + 1).first(6), &model.context_label, ctx_ink);
                self.right(row.skip(id_w + 8), &model.cost_label, cost_ink);
            }
        }

        if detail_rows >= 1
            && let Some(model) = provider.model_rows.get(cursor)
        {
            let detail_top = Line {
                y: last.y.saturating_sub(detail_rows),
                ..last
            };
            let line1 = if model.name.is_empty() || model.name == model.id {
                model.id.clone()
            } else {
                format!("{} · {}", model.id, model.name)
            };
            self.left(detail_top, &line1, strong(c.text));
            if detail_rows >= 2 {
                let line2 = if model.params_summary.is_empty() {
                    "Press Enter for model parameters and pricing"
                } else {
                    model.params_summary.as_str()
                };
                self.left(detail_top.below(1), line2, Style::fg(c.muted));
            }
        }

        let hint = if first.w >= 54 {
            "Enter model specs  Arrows browse  Esc/B back to providers"
        } else {
            "Enter specs  Arrows  Esc/B back"
        };
        self.center(last, hint, strong(c.accent));
    }

    fn endpoints_model_detail(&mut self, ep: &crate::EndpointsOverlay, w: u32, h: u32) {
        let Some(provider) = ep.rows.get(ep.cursor) else {
            return;
        };
        let cursor = ep
            .model_cursor
            .min(provider.model_rows.len().saturating_sub(1));
        let Some(model) = provider.model_rows.get(cursor) else {
            return;
        };
        let width = (w - 2).min(80);
        let height = h.min(22);
        let area = Rect::new((w - width) / 2, (h - height) / 2, width, height);
        let c = self.c;
        self.fill(Rect::new(area.x - 1, area.y, width + 2, height), c.base);
        let title = if model.name.is_empty() {
            model.id.as_str()
        } else {
            model.name.as_str()
        };
        let first = self.panel(area, title, &provider.label, c.accent);
        let last = first.below(height - 3);

        let capacity = idx(last.y.saturating_sub(first.y));
        let lines = &model.detail_lines;
        let clipped = lines.len() > capacity;
        let visible = capacity.saturating_sub(usize::from(clipped));
        let start = ep
            .model_detail_offset
            .min(lines.len().saturating_sub(visible));
        let label_width = lines
            .iter()
            .skip(start)
            .take(visible)
            .map(|(k, _)| col(k.chars().count()))
            .max()
            .map_or(0, |n| n.min(first.w / 3));

        for (i, (label, val)) in lines.iter().skip(start).take(visible).enumerate() {
            let line = first.below(col(i));
            let label_ink = match label.as_str() {
                "Context" | "Max output" => strong(c.down),
                "Input / Output" | "Prompt cache" | "Long-context" => strong(c.ping),
                "Reasoning" | "Effort levels" | "Temperature" | "Tools / JSON" | "Modalities"
                | "Compat" => strong(c.up),
                "Model ID" | "Provider" | "Auth" => strong(c.accent),
                _ => Style::fg(c.muted),
            };
            self.left(line.first(label_width), label, label_ink);
            self.left(line.skip(label_width + 2), val, Style::fg(c.text));
        }

        if clipped {
            let end = (start + visible).min(lines.len());
            self.center(
                first.below(col(capacity) - 1),
                &format!(
                    "Specs {}-{end}/{} · Arrows/PgUp/PgDn",
                    start + 1,
                    lines.len()
                ),
                Style::fg(c.muted),
            );
        }

        let hint = if clipped {
            "Arrows scroll  Esc/B back to models"
        } else {
            "Esc/B back to models"
        };
        self.center(last, hint, strong(c.accent));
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
            ("E  N", "Routes (E) · Providers (N)", "Routes/Prov"),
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
            ("F", "Phase waterfall & SSE strip", "Waterfall"),
            ("C", "Change theme", "Theme"),
            ("P", "Toggle privacy", "Privacy"),
            ("?  H", "Keyboard shortcuts", "Help"),
            ("Q", "Quit", "Quit"),
            ("Ctrl-C", "Interrupt", "Interrupt"),
        ];
        let short = height < 18;
        let first = first.below(u32::from(height >= 19));
        let rows_per_col = col(bindings.len().div_ceil(2));
        for (i, &(key, full, compact)) in bindings.iter().enumerate() {
            let row = col(i);
            let line = if short {
                let col_w = first.w / 2;
                first
                    .skip(row / rows_per_col * col_w)
                    .first(col_w.saturating_sub(1))
                    .below(row % rows_per_col)
            } else {
                first.below(row)
            };
            let key_w = if short { 7 } else { 11 };
            let action = if short { compact } else { full };
            self.left(line, key, strong(self.c.accent));
            self.left(line.skip(key_w), action, Style::fg(self.c.text));
        }
        let end = first.below(height - 1 - u32::from(height >= 19));
        self.center(end, "Esc  Close", strong(self.c.accent));
    }
}

fn endpoints_providers_hint(ep: &crate::EndpointsOverlay, view: &View, width: u32) -> &'static str {
    let selected_has_models = ep
        .rows
        .get(ep.cursor)
        .is_some_and(|item| !item.model_rows.is_empty());
    if ep.running {
        "Probing providers...  Esc cancel"
    } else if view.offline {
        if selected_has_models {
            "Enter/M models  Tab set  Esc close (offline)"
        } else {
            "Tab set  Arrows browse  Esc close (offline)"
        }
    } else if selected_has_models {
        if width >= 66 {
            "Enter/M models  R probe  A harness  Tab set  O hops  Esc"
        } else if width >= 48 {
            "Enter models  R probe  A auth  Tab set  O hops  Esc"
        } else {
            "Enter models  R  A  Tab  Esc"
        }
    } else if width >= 62 {
        "R/Enter probe  A harness  Tab set  O hops  Esc close"
    } else if width >= 46 {
        "R probe  A harness  Tab set  O hops  Esc"
    } else {
        "R probe  A auth  Tab  O hops  Esc"
    }
}
