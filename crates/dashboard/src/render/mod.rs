//! The same direct-buffer path is used for terminal and headless frames.

use std::borrow::Cow;

use opentui_term_sys::{
    Align, OT_ATTR_BOLD, OT_ATTR_INVERSE, OT_ATTR_UNDERLINE, Rect, Rgba, Style, Surface, TextSlot,
};

use crate::{Phase, THEMES, View, theme::Palette};

mod charts;
mod history;
mod metrics;
mod overlay;
#[cfg(test)]
mod tests;
pub(crate) mod waterfall;

#[inline]
pub(super) fn col(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[inline]
pub(super) fn idx(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Floor a finite non-negative float into `0..=max` without lossy `as` casts.
pub(super) fn floor_u32(value: f64, max: u32) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    if value >= f64::from(max) {
        return max;
    }
    let (mut lo, mut hi) = (0u32, max);
    for _ in 0..u32::BITS {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= value {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Round a finite non-negative float into `0..=max` without lossy `as` casts.
pub(super) fn round_usize(value: f64, max: usize) -> usize {
    idx(floor_u32(value.round(), col(max)))
}

/// A single line, measured in terminal columns (not UTF-8 bytes).
#[derive(Clone, Copy)]
struct Line {
    x: u32,
    y: u32,
    w: u32,
}

impl Line {
    fn skip(self, n: u32) -> Self {
        Self {
            x: self.x + n.min(self.w),
            w: self.w.saturating_sub(n),
            ..self
        }
    }

    fn first(self, n: u32) -> Self {
        Self {
            w: self.w.min(n),
            ..self
        }
    }

    fn last(self, n: u32) -> Self {
        self.skip(self.w.saturating_sub(n))
    }

    fn below(self, rows: u32) -> Self {
        Self {
            y: self.y + rows,
            ..self
        }
    }

    fn area(self, height: u32) -> Rect {
        Rect::new(self.x, self.y, self.w, height)
    }
}

/// Reusable per-frame scratch buffers retained on [`crate::Dashboard`] so warm
/// redraws avoid repeated heap allocations for braille grids.
#[derive(Default)]
pub(crate) struct Scratch {
    pub(crate) braille_dots: Vec<u8>,
}

impl Scratch {
    const IDLE_DOTS_CAP: usize = 2048;

    pub(crate) fn trim_idle(&mut self) {
        self.braille_dots.clear();
        self.braille_dots.shrink_to(Self::IDLE_DOTS_CAP);
    }
}

struct Canvas<'a> {
    surface: &'a mut dyn Surface,
    scratch: &'a mut Scratch,
    c: Palette,
    ascii: bool,
    mono: bool,
}

fn clean(text: &str, ascii: bool) -> Cow<'_, str> {
    // A profile label, timestamp or error is never allowed to position the
    // cursor, change the line direction, or spill into a neighbouring row.
    let replace = |ch: char| match ch {
        '\u{061c}'
        | '\u{200e}'
        | '\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2066}'..='\u{2069}' => ' ',
        c if c.is_control() => ' ',
        '─' | '–' | '—' if ascii => '-',
        '·' if ascii => '|',
        '↓' if ascii => 'v',
        '↑' if ascii => '^',
        '›' if ascii => '>',
        '▎' | '┃' if ascii => '|',
        '░' | '▓' | '█' if ascii => '*',
        c if ascii && !c.is_ascii() => '?',
        c => c,
    };
    if text.chars().any(|c| replace(c) != c) {
        Cow::Owned(text.chars().map(replace).collect())
    } else {
        Cow::Borrowed(text)
    }
}

fn strong(color: Rgba) -> Style {
    Style::fg(color).with_bold()
}

impl Canvas<'_> {
    fn text(&mut self, line: Line, align: Align, text: &str, style: Style) {
        let clean = clean(text, self.ascii);
        self.surface.draw_text(
            TextSlot {
                x: line.x,
                y: line.y,
                max_w: line.w,
                align,
                unicode: !self.ascii,
            },
            &clean,
            style,
        );
    }

    fn left(&mut self, line: Line, text: &str, style: Style) {
        self.text(line, Align::Start, text, style);
    }

    fn right(&mut self, line: Line, text: &str, style: Style) {
        self.text(line, Align::End, text, style);
    }

    fn center(&mut self, line: Line, text: &str, style: Style) {
        self.text(line, Align::Center, text, style);
    }

    fn badge(&self, color: Rgba) -> Style {
        if self.mono {
            strong(self.c.text).with_attributes(OT_ATTR_BOLD | OT_ATTR_INVERSE)
        } else {
            strong(self.c.base).with_bg(color)
        }
    }

    fn fill(&mut self, area: Rect, bg: Rgba) {
        self.surface.fill_rect(area, bg);
    }

    fn frame(&mut self, area: Rect, bg: Rgba, border: Rgba) {
        self.fill(area, bg);
        let style = Style::fg(border).with_bg(bg);
        self.surface.draw_box(area, style, self.ascii);
    }

    /// Draw a titled surface and return its first padded content line.
    fn panel(&mut self, area: Rect, title: &str, tail: &str, color: Rgba) -> Line {
        let c = self.c;
        self.frame(area, c.panel, c.line);
        let top = Line {
            x: area.x + 2,
            y: area.y,
            w: area.width.saturating_sub(4),
        };
        self.left(top, &format!(" {title} "), strong(color).with_bg(c.panel));
        if !tail.is_empty() && title.len() + tail.len() + 5 <= idx(top.w) {
            self.right(
                top,
                &format!(" {tail} "),
                Style::fg(c.muted).with_bg(c.panel),
            );
        }
        top.below(1)
    }

    fn header(&mut self, line: Line, view: &View, tall: bool) {
        let c = self.c;
        let privacy = if view.privacy {
            " PRIVATE "
        } else {
            "Privacy off"
        };
        let style = if view.privacy {
            self.badge(c.ping)
        } else {
            Style::fg(c.muted)
        };
        let theme = THEMES.get(view.theme).copied().unwrap_or("default");
        let route_text = if view.route_label.is_empty() {
            String::new()
        } else if view.fallback && !view.regional {
            format!("{} · fb", view.route_label)
        } else {
            view.route_label.clone()
        };
        let route_color = if view.regional || view.fallback {
            c.ping
        } else {
            c.muted
        };
        self.right(line, privacy, style);
        if tall {
            let logo = [
                "█   █ █ █▀▀▄ █▀▀ █▀▀▄ █  █ █   ▄▀▀ █▀▀",
                "█ █ █ █ █▄▄▀ █▀▀ █▄▄▀ █  █ █   ▀▀▄ █▀▀",
                "▀▄▀▄▀ ▀ ▀  ▀ ▀▀▀ ▀    ▀▀▀▀ ▀▀▀ ▀▀  ▀▀▀",
            ];
            for (y, text) in logo.iter().enumerate() {
                for (x, glyph) in text.chars().enumerate() {
                    let ink = c.down.lerp(c.accent, x as f32 / 38.0);
                    let mut buf = [0u8; 4];
                    self.left(
                        line.below(col(y)).skip(col(x)),
                        glyph.encode_utf8(&mut buf),
                        strong(ink),
                    );
                }
            }
            let caption = line.skip(40);
            let version = format!("v{}", env!("CARGO_PKG_VERSION"));
            let row0_w = line.w.saturating_sub(40 + col(privacy.len()) + 1);
            self.left(caption.first(row0_w), "Speed Test", strong(c.text));
            if idx(row0_w) >= 11 + version.len() {
                self.left(caption.first(row0_w).skip(11), &version, Style::fg(c.muted));
            }
            let storage = if view.manual_save {
                "Manual save"
            } else if view.read_only {
                "No save"
            } else {
                "Auto-save on"
            };
            self.right(line.below(1), storage, Style::fg(c.muted));
            let row1_w = line.w.saturating_sub(40 + col(storage.len()) + 1);
            if !route_text.is_empty() {
                self.left(
                    caption.below(1).first(row1_w),
                    &route_text,
                    Style::fg(route_color),
                );
            } else {
                self.left(
                    caption.below(1).first(row1_w),
                    "tempextAI",
                    Style::fg(c.muted),
                );
            }
            let down_part = format!("{} MB  ", view.down_mb);
            let up_part = format!("{} MB", view.up_mb);
            let budget_w = col(2 + down_part.len() + 2 + up_part.len());
            let budget = line.below(2).last(budget_w);
            self.left(budget, "↓ ", strong(c.down));
            self.left(budget.skip(2), &down_part, strong(c.text));
            self.left(budget.skip(2 + col(down_part.len())), "↑ ", strong(c.up));
            self.left(
                budget.skip(4 + col(down_part.len())),
                &up_part,
                strong(c.text),
            );
            let row2_w = line.w.saturating_sub(40 + budget_w + 1);
            let row2 = caption.below(2).first(row2_w);
            if view.loaded_latency {
                if theme.len() + 10 <= idx(row2_w) {
                    self.left(row2, theme, Style::fg(c.accent));
                    self.left(row2.skip(col(theme.len())), " · ", Style::fg(c.muted));
                    self.left(row2.skip(col(theme.len()) + 3), "Load ON", strong(c.ping));
                } else {
                    self.left(row2, "Load ON", strong(c.ping));
                }
            } else {
                self.left(row2, theme, Style::fg(c.accent));
            }
            return;
        }
        let (title_skip, label) = if line.w < 46 {
            (5, "WirePulse")
        } else if line.w < 58 {
            (6, "WirePulse")
        } else {
            (6, "WirePulse · Speed Test")
        };
        let mark = if self.ascii { ".:=#" } else { "▂▄▆█" };
        for (i, (ch, color)) in mark
            .chars()
            .zip([c.up, c.accent, c.down, c.down])
            .enumerate()
        {
            let mut buf = [0u8; 4];
            self.left(line.skip(col(i)), ch.encode_utf8(&mut buf), strong(color));
        }
        self.left(line.skip(title_skip), label, strong(c.text));
        let privacy_gap = if line.w < 46 { 12 } else { 13 };
        let right_meta = line.first(line.w.saturating_sub(privacy_gap));
        let left_end = title_skip + col(label.chars().count()) + 1;
        let room = idx(right_meta.w.saturating_sub(left_end));
        let down_num = format!("{} ", view.down_mb);
        let up_num = format!("{} MB", view.up_mb);
        let full_w = 1 + down_num.len() + 1 + up_num.len();
        let short_budget = format!("{}/{}M", view.down_mb, view.up_mb);
        let drawn_w = if view.loaded_latency && room < full_w + 10 && room >= short_budget.len() {
            self.right(right_meta, &short_budget, strong(c.text));
            short_budget.len()
        } else if room >= full_w {
            let slot = right_meta.last(col(full_w));
            self.left(slot, "↓", strong(c.down));
            self.left(slot.skip(1), &down_num, strong(c.text));
            self.left(slot.skip(1 + col(down_num.len())), "↑", strong(c.up));
            self.left(slot.skip(2 + col(down_num.len())), &up_num, strong(c.text));
            full_w
        } else if room >= short_budget.len() {
            self.right(right_meta, &short_budget, strong(c.text));
            short_budget.len()
        } else {
            0
        };
        let sep_w: usize = if drawn_w > 0 { 3 } else { 0 };
        let meta_room = room.saturating_sub(drawn_w + sep_w);
        let meta_line = right_meta.first(right_meta.w.saturating_sub(col(drawn_w + sep_w)));
        let mut drew_meta = false;
        if view.loaded_latency {
            if meta_room >= theme.len() + 10 {
                let text = format!("{theme} · Load ON");
                self.right(meta_line, &text, strong(c.ping));
                drew_meta = true;
            } else if meta_room >= 7 {
                self.right(meta_line, "Load ON", strong(c.ping));
                drew_meta = true;
            } else if meta_room >= 4 {
                self.right(meta_line, "Load", strong(c.ping));
                drew_meta = true;
            }
        } else if (view.regional || view.fallback)
            && !route_text.is_empty()
            && meta_room >= route_text.chars().count() + theme.len() + 3
        {
            self.right(meta_line, theme, Style::fg(c.accent));
            self.right(
                meta_line.first(meta_line.w.saturating_sub(col(theme.len()))),
                " · ",
                Style::fg(c.muted),
            );
            self.right(
                meta_line.first(meta_line.w.saturating_sub(col(theme.len()) + 3)),
                &route_text,
                Style::fg(route_color),
            );
            drew_meta = true;
        } else if (view.regional || view.fallback)
            && !route_text.is_empty()
            && meta_room >= route_text.chars().count()
        {
            self.right(meta_line, &route_text, Style::fg(route_color));
            drew_meta = true;
        } else if meta_room >= theme.len() {
            self.right(meta_line, theme, Style::fg(c.accent));
            drew_meta = true;
        }
        if drew_meta && drawn_w > 0 {
            self.right(
                right_meta.first(right_meta.w.saturating_sub(col(drawn_w))),
                " · ",
                Style::fg(c.muted),
            );
        }
    }

    fn footer(&mut self, line: Line, view: &View, active: bool) {
        let saved = !view.history.is_empty();
        let nav = if self.ascii { "Up/Dn" } else { "↑↓" };
        let mut keys = vec![("?", "Help"), ("Q", "Quit")];
        let width = |(key, label): &(&str, &str)| key.chars().count() + 1 + label.len();
        let mut used = keys.iter().map(width).sum::<usize>() + 1;
        for (key, label, enabled) in [
            ("Esc", "Cancel", active),
            (
                "W",
                "Save",
                view.manual_save && view.pending_save.is_some() && !active,
            ),
            ("R", "Run", !active && !view.offline),
            ("E", if line.w < 96 { "Route" } else { "Routes" }, !active),
            ("N", if line.w < 96 { "Prov" } else { "Providers" }, !active),
            ("S", "Size", !active),
            (
                "I",
                if line.w < 84 {
                    "Stat"
                } else if line.w < 96 {
                    "Stats"
                } else {
                    "Insights"
                },
                !active && (saved || view.phase == Phase::Done),
            ),
            ("L", if line.w < 96 { "Load" } else { "Load RTT" }, !active),
            ("P", if line.w < 96 { "Priv" } else { "Privacy" }, true),
            ("C", "Theme", true),
            (
                "D",
                if line.w < 96 { "Del" } else { "Delete" },
                saved && !view.read_only && !active,
            ),
            (
                "X",
                "Clear",
                !active && (saved || view.pending_save.is_some() || view.phase == Phase::Error),
            ),
            ("T", "Trends", saved && !active),
            ("F", "Flow", !active),
            ("Enter", "Info", saved || view.current.is_some()),
            (nav, if line.w < 84 { "Move" } else { "Browse" }, saved),
        ] {
            let cost = width(&(key, label)) + 1;
            if enabled && used + cost <= idx(line.w) {
                keys.insert(keys.len() - 2, (key, label));
                used += cost;
            }
        }
        let gaps = col(keys.len()) - 1;
        let spare = line.w - col(used);
        let pad = u32::from(spare >= (gaps + 1) * 2);
        let mut x = 0;
        for (i, (key, label)) in keys.into_iter().enumerate() {
            let extra = (spare - pad * 2 * (gaps + 1)) * col(i) / gaps;
            let pos = line.skip(x + extra);
            let ink = match key {
                "R" => self.c.down,
                "W" => self.c.ping,
                "Esc" => self.c.alert,
                _ => self.c.accent,
            };
            let key = if pad == 1 {
                format!(" {key} ")
            } else {
                key.to_owned()
            };
            self.left(pos, &key, self.badge(ink));
            let offset = col(key.chars().count()) + 1;
            self.left(pos.skip(offset), label, Style::fg(self.c.text));
            x += offset + col(label.len()) + 1;
        }
    }

    fn dashboard(&mut self, top: Line, h: u32, view: &View) {
        let w = top.w;
        let active = view.phase.is_active();
        if w >= 70 && h >= 32 {
            // Spend extra height on plots and breathing room, not empty table rows.
            let header_h = if self.ascii { 1 } else { 3 };
            let pad = u32::from(h >= 42);
            let cards = pad + header_h + 1;
            let status = cards + 7 + u32::from(h >= 36);
            let plots = status + 2 + u32::from(h >= 38);
            let graph_h = 6 + ((h - 32) / 3).min(5);
            let profile = plots + graph_h + u32::from(h >= 37);
            let profile_h = if h >= 39 { 7 } else { 6 };
            let history = profile + profile_h + u32::from(h >= 41);
            let footer = h - 1 - pad;
            self.header(top.below(pad), view, !self.ascii);
            self.cards(top.below(cards), 7, view);
            self.progress(top.below(status), view, active);
            self.plots(top.below(plots), graph_h, view, active);
            self.profile(top.below(profile), profile_h, view);
            self.history(top.below(history), footer - history - 1, view);
            self.footer(top.below(footer), view, active);
            return;
        }
        let card_h = match (w, h) {
            (60.., 23..) => 5,
            (54.., 20..) => 4,
            _ => 3,
        };
        // Keep the controls, three metrics, status, both trend lines and at
        // least one selectable run on screen before spending rows on gutters.
        let history_min = if h >= 20 { 5 } else { 3 };
        let budget = h - card_h - 4 - history_min;
        let side_by_side = w >= 104 && budget >= 6;
        let trend_h = if side_by_side { 0 } else { 2 };
        let profile_h = match budget - trend_h {
            0..=3 => 0,
            4..=5 => 4,
            _ => 6,
        };
        let slack = budget - profile_h - trend_h;
        let top_pad = u32::from(slack >= 5);
        let cards = top_pad + 1 + u32::from(slack >= 1);
        let progress = cards + card_h + u32::from(slack >= 4);
        let profile = progress + 2 + u32::from(slack >= 3);
        let history = profile + profile_h + trend_h + u32::from(slack >= 2);
        let footer = h - 1 - u32::from(slack >= 7);
        self.header(top.below(top_pad), view, false);
        self.cards(top.below(cards), card_h, view);
        self.progress(top.below(progress), view, active);
        let connection = top.below(profile);
        if side_by_side {
            let chart_w = w / 3;
            self.profile(connection.first(w - chart_w - 1), profile_h, view);
            self.trends(connection.last(chart_w), true, view, active);
        } else {
            if profile_h > 0 {
                self.profile(connection, profile_h, view);
            }
            self.trends(connection.below(profile_h), false, view, active);
        }
        self.history(
            top.below(history),
            footer - history - u32::from(slack >= 6),
            view,
        );
        self.footer(top.below(footer), view, active);
    }
}

#[cfg(test)]
pub(super) fn paint(surface: &mut dyn Surface, view: &View) {
    let mut scratch = Scratch::default();
    paint_with_scratch(surface, &mut scratch, view);
}

pub(super) fn paint_with_scratch(surface: &mut dyn Surface, scratch: &mut Scratch, view: &View) {
    let (w, h) = surface.size();
    let c = Palette::for_theme(view.theme);
    surface.fill_rect(Rect::new(0, 0, w, h), c.base);
    let mut canvas = Canvas {
        surface,
        scratch,
        c,
        ascii: view.ascii,
        mono: view.no_color,
    };
    if w < 40 || h < 12 {
        let line = Line {
            x: 0,
            y: h.saturating_sub(2) / 2,
            w,
        };
        canvas.center(line, "Resize to 40x12", strong(c.ping));
        if h >= 2 {
            canvas.center(line.below(1), "Esc back   Q quit", Style::fg(c.text));
        }
        return;
    }
    let width = (w - if w >= 84 { 4 } else { 2 }).min(154);
    let top = Line {
        x: (w - width) / 2,
        y: 0,
        w: width,
    };
    let modal = view.help
        || view.details
        || view.confirm_delete
        || view.confirm_save
        || view.confirm_clear.is_some()
        || view.confirm_load.is_some()
        || view.routes.is_some()
        || view.insights.is_some()
        || view.endpoints.is_some()
        || view.waterfall.is_some();
    if modal {
        canvas.c = c.subdued();
    }
    canvas.dashboard(top, h, view);
    if modal {
        canvas.c = c;
        canvas.overlay(view);
    }
}
