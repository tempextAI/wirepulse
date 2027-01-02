//! Direct-buffer OpenTUI frontend for WirePulse.
//! The caller owns measurements, history, redaction, and all state transitions.

use std::env;
use std::io::{self, IsTerminal};
use std::time::Duration;

use opentui_term_sys::{
    ColorSupport, Surface, TerminalRenderer, terminal_size, terminal_size_or_default,
};

mod input;
mod render;
mod theme;

pub use input::Key;
pub use render::waterfall::{MAX_SSE_GAPS, allocate_phase_segments, render_sse_burst_bar};
pub use theme::THEMES;

/// One saved run. Detail values, like profile values, are ready for display.
#[derive(Clone, Default)]
pub struct Row {
    pub tested_at: String,
    pub ping_ms: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub jitter_ms: f64,
    pub route: String,
    pub size: String,
    pub details: Vec<(String, String)>,
}

/// The host supplies only approved endpoints. Choosing one never starts a run.
#[derive(Clone)]
pub struct Endpoint {
    pub id: &'static str,
    pub label: &'static str,
    pub download: &'static str,
    pub upload: &'static str,
    pub up_mb: u32,
    pub suggested: bool,
}

#[derive(Clone)]
pub struct RouteMenu {
    pub basis: String,
    pub choices: Vec<Endpoint>,
    pub cursor: usize,
    pub current: &'static str,
}

/// One scrollable report, prepared with the current privacy setting.
#[derive(Default)]
pub struct Insights {
    pub lines: Vec<(String, String)>,
    pub offset: usize,
}

/// One display-ready model row for the Providers -> Models -> Model Detail drill-down.
#[derive(Clone, Default)]
pub struct ModelRow {
    pub id: String,
    pub name: String,
    pub context_label: String,
    pub output_label: String,
    pub cost_label: String,
    pub caps_label: String,
    pub params_summary: String,
    pub detail_lines: Vec<(String, String)>,
}

/// Active drill-down depth inside the Providers overlay.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EndpointsDrill {
    #[default]
    Providers,
    Models,
    ModelDetail,
}

/// One display-ready endpoint row inside the on-demand Providers overlay.
#[derive(Clone, Default)]
pub struct EndpointProbeRow {
    pub label: String,
    pub host: String,
    pub qos_score: Option<u8>,
    pub qos_band: String,
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub warm_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub hops: Option<u8>,
    pub status: String,
    pub detail: String,
    pub models: String,
    pub active: Option<bool>,
    pub model_rows: Vec<ModelRow>,
}

/// On-demand edge transport probe & QoS overlay. Opening never sends packets.
#[derive(Clone, Default)]
pub struct EndpointsOverlay {
    pub set_name: String,
    pub running: bool,
    pub hops_enabled: bool,
    pub status: String,
    pub cursor: usize,
    pub rows: Vec<EndpointProbeRow>,
    pub drill: EndpointsDrill,
    pub model_cursor: usize,
    pub model_detail_offset: usize,
}

/// One measured endpoint row inside the `[DNS][TCP][TLS][TTFB]` Phase-Waterfall overlay.
#[derive(Clone, Default)]
pub struct WaterfallRow {
    pub label: String,
    pub host: String,
    pub qos_band: String,
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub total_ms: Option<f64>,
    pub status: String,
}

/// Offline SSE inter-event burst cadence summary rendered inside the Phase-Waterfall overlay.
#[derive(Clone, Default)]
pub struct SseBurstStrip {
    pub target_label: String,
    pub ttfe_ms: Option<f64>,
    pub buffering_ratio: Option<f64>,
    pub proxy_buffered: bool,
    pub inter_event_gaps_ms: Vec<f64>,
}

/// Interactive Phase-Waterfall (`[DNS][TCP][TLS][TTFB]`) and SSE burst strip modal (`F` key).
#[derive(Clone, Default)]
pub struct WaterfallOverlay {
    pub title: String,
    pub rows: Vec<WaterfallRow>,
    pub cursor: usize,
    pub sse: Option<SseBurstStrip>,
    pub status: String,
}

/// Lifecycle phase for the dashboard view.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Phase {
    #[default]
    Idle,
    Ping,
    Download,
    Upload,
    Done,
    Error,
}

impl Phase {
    pub fn from_engine(phase: &str) -> Self {
        match phase {
            "ping" => Self::Ping,
            "download" => Self::Download,
            "upload" => Self::Upload,
            "done" => Self::Done,
            "error" => Self::Error,
            _ => Self::Idle,
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Ping | Self::Download | Self::Upload)
    }
}

/// Snapshot for a single frame. History is newest first, samples oldest first.
#[derive(Default)]
pub struct View {
    pub status: String,
    pub phase: Phase,
    pub progress: f64,
    pub down_mb: u32,
    pub up_mb: u32,
    pub ping_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub down_samples: Vec<f64>,
    pub up_samples: Vec<f64>,
    pub profile: Vec<(String, String)>,
    pub history: Vec<Row>,
    /// Completed unsaved run shown while `phase == Phase::Done`.
    pub current: Option<Row>,
    pub selected: usize,
    pub theme: usize,
    pub privacy: bool,
    pub offline: bool,
    /// History deletion and preference writes are disabled.
    pub read_only: bool,
    /// Allow a separate confirmation for one unsaved measurement.
    pub manual_save: bool,
    /// Timestamp of the completed, unsaved test, even while browsing history.
    pub pending_save: Option<String>,
    pub confirm_save: bool,
    pub ascii: bool,
    pub no_color: bool,
    pub details: bool,
    pub details_offset: usize,
    pub help: bool,
    pub latency_trends: bool,
    pub confirm_delete: bool,
    /// Number of saved results to delete, or visible results to hide in read-only mode.
    pub confirm_clear: Option<usize>,
    /// Proposed direct Cloudflare upload size in decimal MB.
    pub confirm_load: Option<u32>,
    pub routes: Option<RouteMenu>,
    pub route_label: String,
    pub fallback: bool,
    pub regional: bool,
    pub loaded_latency: bool,
    /// Prior same-route and same-size medians: ping, download, upload.
    pub typical: Option<[f64; 3]>,
    pub insights: Option<Insights>,
    pub endpoints: Option<EndpointsOverlay>,
    pub waterfall: Option<WaterfallOverlay>,
}

/// Owns the terminal until dropped. Call `draw` again after an idle poll to
/// reflect changes in terminal size even when there are no key events.
pub struct Dashboard {
    renderer: TerminalRenderer,
    colors: ColorSupport,
    input: input::Input,
    scratch: render::Scratch,
}

/// Color depth of this terminal without `NO_COLOR`, by the renderer's own rules.
/// The renderer reports no color while `NO_COLOR` is set, but `View::no_color`
/// already applies it, and an explicit `--color` must be able to override it.
fn color_depth(lookup: impl Fn(&str) -> Option<String>) -> ColorSupport {
    let get = |name| lookup(name).unwrap_or_default();
    let (term, program, color) = (get("TERM"), get("TERM_PROGRAM"), get("COLORTERM"));
    let is = |value: &str, name: &str| value.eq_ignore_ascii_case(name);
    let apple = is(&program, "Apple_Terminal");
    let screen =
        lookup("STY").is_some() || (term.starts_with("screen") && lookup("TMUX").is_none());
    let truecolor = is(&color, "truecolor")
        || is(&color, "24bit")
        || lookup("WT_SESSION").is_some()
        || is(&program, "Windows_Terminal")
        || ["24bit", "truecolor"]
            .iter()
            .any(|mark| term.contains(mark))
        || ["alacritty", "kitty", "wezterm", "ghostty", "foot"]
            .iter()
            .any(|name| term.contains(name) || is(&program, name) || program.contains(name));
    if screen && !apple {
        ColorSupport::Extended
    } else if truecolor && !apple {
        ColorSupport::TrueColor
    } else if term.contains("256") {
        ColorSupport::Extended
    } else if apple || !term.is_empty() {
        ColorSupport::Basic
    } else {
        ColorSupport::None
    }
}

impl Dashboard {
    pub fn open() -> io::Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "dashboard needs a terminal on stdin and stdout",
            ));
        }
        let (width, height) = terminal_size_or_default();
        let renderer = TerminalRenderer::open(width, height)?;
        let mut colors = renderer.color_support();
        if colors == ColorSupport::None {
            colors = color_depth(|name| env::var(name).ok());
        }
        let input = input::Input::new()?;
        Ok(Self {
            renderer,
            colors,
            input,
            scratch: render::Scratch::default(),
        })
    }

    /// True when the terminal dimensions changed since the last frame.
    pub fn needs_resize(&self) -> bool {
        terminal_size().is_ok_and(|size| size != self.renderer.size())
    }

    /// Release oversized scratch allocations after an idle period.
    pub fn trim_idle(&mut self) {
        self.scratch.trim_idle();
    }

    /// Pump the background terminal writer thread so coalesced frames flush promptly.
    pub fn poll_output(&mut self) -> io::Result<()> {
        self.renderer.poll_output()
    }

    pub fn draw(&mut self, view: &View) -> io::Result<()> {
        if let Ok(size) = terminal_size()
            && size != self.renderer.size()
        {
            self.renderer.resize(size.0, size.1)?;
        }
        self.renderer.set_color_support(if view.no_color {
            ColorSupport::None
        } else if self.colors == ColorSupport::None {
            ColorSupport::Basic
        } else {
            self.colors
        })?;
        render::paint_with_scratch(&mut self.renderer, &mut self.scratch, view);
        self.renderer.present()
    }

    /// Wait for one command, a resize, or the timeout. Additional commands in
    /// the same read remain queued; `Duration::ZERO` never waits for input.
    pub fn poll(&mut self, timeout: Duration) -> io::Result<Option<Key>> {
        self.input.poll(timeout, self.renderer.size())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_does_not_hide_the_terminal_color_depth() {
        let depth = |vars: &[(&str, &str)]| {
            color_depth(|name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        let term = ("TERM", "xterm-256color");
        let truecolor = ("COLORTERM", "truecolor");
        let off = ("NO_COLOR", "1");
        for (vars, expected) in [
            (vec![off], ColorSupport::None),
            (vec![off, ("TERM", "xterm")], ColorSupport::Basic),
            (vec![off, term], ColorSupport::Extended),
            (vec![off, term, truecolor], ColorSupport::TrueColor),
            (vec![off, ("TERM", "xterm-kitty")], ColorSupport::TrueColor),
            (vec![off, ("WT_SESSION", "1")], ColorSupport::TrueColor),
            (
                vec![off, ("TERM", "screen"), truecolor],
                ColorSupport::Extended,
            ),
            (
                vec![off, term, truecolor, ("TERM_PROGRAM", "Apple_Terminal")],
                ColorSupport::Extended,
            ),
        ] {
            assert_eq!(depth(&vars), expected, "{vars:?}");
        }
    }

    #[test]
    fn phase_from_engine_maps_known_and_unknown_phases_and_activity() {
        for (raw, expected, active) in [
            ("ping", Phase::Ping, true),
            ("download", Phase::Download, true),
            ("upload", Phase::Upload, true),
            ("done", Phase::Done, false),
            ("error", Phase::Error, false),
            ("idle", Phase::Idle, false),
            ("unknown-phase", Phase::Idle, false),
            ("", Phase::Idle, false),
        ] {
            let phase = Phase::from_engine(raw);
            assert_eq!(phase, expected, "raw={raw:?}");
            assert_eq!(phase.is_active(), active, "raw={raw:?}");
        }
    }
}
