use opentui_term_sys::Rgba;

pub const THEMES: [&str; 8] = [
    "default",
    "catppuccin",
    "dracula",
    "tokyo-night",
    "nord",
    "gruvbox",
    "solarized-dark",
    "solarized-light",
];

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub base: Rgba,
    pub panel: Rgba,
    pub selected: Rgba,
    pub line: Rgba,
    pub text: Rgba,
    pub muted: Rgba,
    pub accent: Rgba,
    pub ping: Rgba,
    pub down: Rgba,
    pub up: Rgba,
    pub alert: Rgba,
}

impl Palette {
    pub fn for_theme(index: usize) -> Self {
        // Canvas, surface, ink, secondary ink, brand, ping, download, upload, error.
        let colors = match index {
            1 => [
                0x1e1e2e, 0x29293b, 0xcdd6f4, 0xabb3ce, 0xcba6f7, 0xf9e2af, 0xa6e3a1, 0x89b4fa,
                0xf38ba8,
            ],
            2 => [
                0x20212b, 0x282a36, 0xf8f8f2, 0xb0b5d8, 0xff79c6, 0xf1fa8c, 0x50fa7b, 0xbd93f9,
                0xff6e6e,
            ],
            3 => [
                0x1a1b26, 0x222436, 0xc0caf5, 0x9da9d3, 0x7aa2f7, 0xe0af68, 0x73daca, 0xbb9af7,
                0xf7768e,
            ],
            4 => [
                0x2e3440, 0x3b4252, 0xeceff4, 0xc0cad9, 0x88c0d0, 0xebcb8b, 0xa3be8c, 0xb6ccef,
                0xf29b9e,
            ],
            5 => [
                0x1d2021, 0x282828, 0xebdbb2, 0xbdae93, 0xfe8019, 0xfabd2f, 0xb8bb26, 0x83a598,
                0xfb6656,
            ],
            6 => [
                0x002b36, 0x073642, 0xeee8d5, 0x9db0b2, 0x52b8f2, 0xe1af32, 0x43c5b9, 0xbb9cf0,
                0xff7770,
            ],
            7 => [
                0xfdf6e3, 0xeee8d5, 0x073642, 0x526a70, 0x135d90, 0x8a5500, 0x006961, 0x5e509d,
                0xb02e27,
            ],
            _ => [
                0x0a1120, 0x101d30, 0xe6f1ff, 0x9eb3cc, 0x6acbff, 0xffcb71, 0x4be2bd, 0xb69aff,
                0xff8590,
            ],
        };
        let [base, panel, text, muted, accent, ping, down, up, alert] =
            colors.map(Rgba::from_rgb_hex);
        let light = index == 7;
        Self {
            base,
            panel,
            selected: base.lerp(accent, if light { 0.06 } else { 0.14 }),
            line: panel.lerp(muted, if light { 0.62 } else { 0.46 }),
            text,
            muted,
            accent,
            ping,
            down,
            up,
            alert,
        }
    }

    /// Promote secondary ink on selected rows so contrast stays at or above 4.5:1.
    pub fn selected_ink(self, ink: Rgba) -> Rgba {
        if ink == self.muted { self.text } else { ink }
    }

    /// Card fill background that preserves >= 4.5:1 text contrast on idle and active cards.
    pub fn card_bg(self, accent: Rgba, active: bool) -> Rgba {
        if !active {
            return self.panel;
        }
        let light = self.base.r > 0.5 && self.base.g > 0.5 && self.base.b > 0.5;
        if light {
            self.panel.lerp(accent, 0.08)
        } else {
            self.base.lerp(accent, 0.14)
        }
    }

    /// Recede the underlying dashboard without changing the modal's contrast.
    pub fn subdued(self) -> Self {
        let faint = self.base.lerp(self.muted, 0.40);
        Self {
            panel: self.base,
            selected: self.base,
            line: self.base.lerp(self.line, 0.55),
            text: faint,
            muted: faint,
            accent: faint,
            ping: faint,
            down: faint,
            up: faint,
            alert: faint,
            ..self
        }
    }
}
