//! Safe Rust wrappers over the versioned `opentui-term-abi` (v1) C static library.
//!
//! All `unsafe` FFI calls are isolated in this crate so `wirepulse-dashboard`
//! and `wirepulse` retain `#![forbid(unsafe_code)]`.

#![allow(non_camel_case_types)]

use std::io;
use std::ptr;
use std::time::Duration;

pub const OPENTUI_TERM_ABI_VERSION: u32 = 1;

pub const OT_OK: i32 = 0;
pub const OT_ERR_NULL: i32 = -1;
pub const OT_ERR_INVALID: i32 = -2;
pub const OT_ERR_IO: i32 = -3;
pub const OT_ERR_BUFFER_TOO_SMALL: i32 = -4;
pub const OT_ERR_PANIC: i32 = -5;

pub const OT_ATTR_BOLD: u32 = 0x01;
pub const OT_ATTR_UNDERLINE: u32 = 0x08;
pub const OT_ATTR_INVERSE: u32 = 0x20;

pub const OT_MOD_SHIFT: u8 = 0x01;
pub const OT_MOD_ALT: u8 = 0x02;
pub const OT_MOD_CTRL: u8 = 0x04;
pub const OT_MOD_SUPER: u8 = 0x08;

const OT_KEY_PRESS: u8 = 0;
const OT_KEY_REPEAT: u8 = 1;
const OT_KEY_RELEASE: u8 = 2;

const OT_KEYCODE_CHAR: u32 = 1;
const OT_KEYCODE_UP: u32 = 2;
const OT_KEYCODE_DOWN: u32 = 3;
const OT_KEYCODE_LEFT: u32 = 4;
const OT_KEYCODE_RIGHT: u32 = 5;
const OT_KEYCODE_PAGE_UP: u32 = 6;
const OT_KEYCODE_PAGE_DOWN: u32 = 7;
const OT_KEYCODE_HOME: u32 = 8;
const OT_KEYCODE_END: u32 = 9;
const OT_KEYCODE_ENTER: u32 = 10;
const OT_KEYCODE_ESC: u32 = 11;
const OT_KEYCODE_DELETE: u32 = 12;
const OT_KEYCODE_CTRL_C: u32 = 13;
const OT_KEYCODE_TAB: u32 = 14;
const OT_KEYCODE_BACKSPACE: u32 = 15;

#[repr(C)]
struct OtRenderer {
    _private: [u8; 0],
}

#[repr(C)]
struct OtBuffer {
    _private: [u8; 0],
}

#[repr(C)]
struct OtInput {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rgba {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Rgba {
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    pub fn from_rgb_hex(hex: u32) -> Self {
        let r = ((hex >> 16) & 0xff) as f32 / 255.0;
        let g = ((hex >> 8) & 0xff) as f32 / 255.0;
        let b = (hex & 0xff) as f32 / 255.0;
        Self { r, g, b, a: 1.0 }
    }

    pub fn lerp(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        Self {
            r: self.r + (other.r - self.r) * t,
            g: self.g + (other.g - self.g) * t,
            b: self.b + (other.b - self.b) * t,
            a: self.a + (other.a - self.a) * t,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Style {
    pub fg: Rgba,
    pub bg: Rgba,
    pub has_fg: u8,
    pub has_bg: u8,
    pub _pad: u16,
    pub attrs: u32,
}

impl Style {
    pub const fn fg(color: Rgba) -> Self {
        Self {
            fg: color,
            bg: Rgba::new(0.0, 0.0, 0.0, 0.0),
            has_fg: 1,
            has_bg: 0,
            _pad: 0,
            attrs: 0,
        }
    }

    pub const fn with_bg(mut self, color: Rgba) -> Self {
        self.bg = color;
        self.has_bg = 1;
        self
    }

    pub const fn with_bold(mut self) -> Self {
        self.attrs |= OT_ATTR_BOLD;
        self
    }

    pub const fn with_attributes(mut self, attrs: u32) -> Self {
        self.attrs |= attrs;
        self
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Align {
    Start = 0,
    Center = 1,
    End = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ColorSupport {
    None = 0,
    Basic = 1,
    Extended = 2,
    TrueColor = 3,
}

impl ColorSupport {
    fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Basic,
            2 => Self::Extended,
            3 => Self::TrueColor,
            _ => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEventType {
    Press,
    Repeat,
    Release,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCode {
    Char(char),
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Esc,
    Delete,
    CtrlC,
    Tab,
    Backspace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub code: KeyCode,
    pub event_type: KeyEventType,
    pub modifiers: u8,
}

impl KeyEvent {
    pub fn has_non_shift_modifiers(self) -> bool {
        (self.modifiers & !OT_MOD_SHIFT) != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct OtKeyEvent {
    code: u32,
    ch: u32,
    event_type: u8,
    modifiers: u8,
    _pad: u16,
}

unsafe extern "C" {
    fn ot_abi_version() -> u32;
    fn ot_terminal_size(out_w: *mut u32, out_h: *mut u32) -> i32;
    fn ot_terminal_size_or_default(out_w: *mut u32, out_h: *mut u32);
    fn ot_poll_stdin(timeout_ms: u64, out_ready: *mut u8) -> i32;

    fn ot_renderer_open(
        width: u32,
        height: u32,
        out_handle: *mut *mut OtRenderer,
        out_color_support: *mut u8,
    ) -> i32;
    fn ot_renderer_close(handle: *mut OtRenderer) -> i32;
    fn ot_renderer_size(handle: *const OtRenderer, out_w: *mut u32, out_h: *mut u32) -> i32;
    fn ot_renderer_resize(handle: *mut OtRenderer, width: u32, height: u32) -> i32;
    fn ot_renderer_set_color_support(handle: *mut OtRenderer, color_support: u8) -> i32;
    fn ot_renderer_present(handle: *mut OtRenderer) -> i32;
    fn ot_renderer_poll_output(handle: *mut OtRenderer) -> i32;
    fn ot_renderer_fill_rect(
        handle: *mut OtRenderer,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        bg: Rgba,
    ) -> i32;
    fn ot_renderer_draw_box(
        handle: *mut OtRenderer,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        style: Style,
        ascii: u8,
    ) -> i32;
    fn ot_renderer_draw_text(
        handle: *mut OtRenderer,
        x: u32,
        y: u32,
        max_w: u32,
        align: u8,
        unicode: u8,
        text_ptr: *const u8,
        text_len: usize,
        style: Style,
    ) -> i32;

    fn ot_buffer_new(width: u32, height: u32) -> *mut OtBuffer;
    fn ot_buffer_free(buf: *mut OtBuffer);
    fn ot_buffer_size(buf: *const OtBuffer, out_w: *mut u32, out_h: *mut u32) -> i32;
    fn ot_buffer_fill_rect(buf: *mut OtBuffer, x: u32, y: u32, w: u32, h: u32, bg: Rgba) -> i32;
    fn ot_buffer_draw_box(
        buf: *mut OtBuffer,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        style: Style,
        ascii: u8,
    ) -> i32;
    fn ot_buffer_draw_text(
        buf: *mut OtBuffer,
        x: u32,
        y: u32,
        max_w: u32,
        align: u8,
        unicode: u8,
        text_ptr: *const u8,
        text_len: usize,
        style: Style,
    ) -> i32;
    fn ot_buffer_cell_bg(buf: *const OtBuffer, x: u32, y: u32, out_bg: *mut Rgba) -> i32;
    fn ot_buffer_plain_text(
        buf: *const OtBuffer,
        out_buf: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;

    fn ot_input_new() -> *mut OtInput;
    fn ot_input_free(input: *mut OtInput);
    fn ot_input_lone_esc_delay_ms() -> u64;
    fn ot_input_feed(
        input: *mut OtInput,
        bytes_ptr: *const u8,
        bytes_len: usize,
        now_ms: u64,
        out_events: *mut OtKeyEvent,
        out_cap: usize,
        out_count: *mut usize,
        out_pending_esc: *mut u8,
    ) -> i32;
}

fn check_status(code: i32, context: &str) -> io::Result<()> {
    match code {
        OT_OK => Ok(()),
        OT_ERR_NULL => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context}: null pointer"),
        )),
        OT_ERR_INVALID => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{context}: invalid argument"),
        )),
        OT_ERR_IO => Err(io::Error::other(format!("{context}: terminal I/O error"))),
        OT_ERR_BUFFER_TOO_SMALL => Err(io::Error::other(format!(
            "{context}: output buffer too small"
        ))),
        _ => Err(io::Error::other(format!("{context}: internal ABI error"))),
    }
}

pub fn abi_version() -> u32 {
    // SAFETY: Pure version getter with no pointer arguments.
    unsafe { ot_abi_version() }
}

pub fn terminal_size() -> io::Result<(u32, u32)> {
    let (mut w, mut h) = (0u32, 0u32);
    // SAFETY: Stack pointers are valid and writable for the call duration.
    let rc = unsafe { ot_terminal_size(&mut w, &mut h) };
    check_status(rc, "terminal_size")?;
    Ok((w, h))
}

pub fn terminal_size_or_default() -> (u32, u32) {
    let (mut w, mut h) = (80u32, 24u32);
    // SAFETY: Stack pointers are valid and writable for the call duration.
    unsafe { ot_terminal_size_or_default(&mut w, &mut h) };
    (w, h)
}

pub fn poll_stdin(timeout: Duration) -> io::Result<bool> {
    let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let mut ready = 0u8;
    // SAFETY: Stack pointer is valid and writable for the call duration.
    let rc = unsafe { ot_poll_stdin(ms, &mut ready) };
    check_status(rc, "poll_stdin")?;
    Ok(ready != 0)
}

pub fn lone_esc_delay() -> Duration {
    // SAFETY: Pure constant getter with no pointer arguments.
    Duration::from_millis(unsafe { ot_input_lone_esc_delay_ms() })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSlot {
    pub x: u32,
    pub y: u32,
    pub max_w: u32,
    pub align: Align,
    pub unicode: bool,
}

/// Unified drawing surface shared by the live terminal renderer and headless test buffers.
pub trait Surface {
    fn size(&self) -> (u32, u32);
    fn fill_rect(&mut self, area: Rect, bg: Rgba);
    fn draw_box(&mut self, area: Rect, style: Style, ascii: bool);
    fn draw_text(&mut self, slot: TextSlot, text: &str, style: Style);
}

pub struct TerminalRenderer {
    handle: *mut OtRenderer,
    colors: ColorSupport,
}

impl TerminalRenderer {
    pub fn open(width: u32, height: u32) -> io::Result<Self> {
        let ver = abi_version();
        if ver != OPENTUI_TERM_ABI_VERSION {
            return Err(io::Error::other(format!(
                "opentui-term-abi version mismatch: expected {OPENTUI_TERM_ABI_VERSION}, got {ver}"
            )));
        }
        let mut handle = ptr::null_mut();
        let mut support = 0u8;
        // SAFETY: Output pointers are valid stack locals.
        let rc = unsafe { ot_renderer_open(width, height, &mut handle, &mut support) };
        check_status(rc, "renderer_open")?;
        if handle.is_null() {
            return Err(io::Error::other("renderer_open returned null handle"));
        }
        Ok(Self {
            handle,
            colors: ColorSupport::from_u8(support),
        })
    }

    pub fn color_support(&self) -> ColorSupport {
        self.colors
    }

    pub fn set_color_support(&mut self, support: ColorSupport) -> io::Result<()> {
        // SAFETY: `self.handle` is owned and live until Drop.
        let rc = unsafe { ot_renderer_set_color_support(self.handle, support as u8) };
        check_status(rc, "set_color_support")
    }

    pub fn resize(&mut self, width: u32, height: u32) -> io::Result<()> {
        // SAFETY: `self.handle` is owned and live until Drop.
        let rc = unsafe { ot_renderer_resize(self.handle, width, height) };
        check_status(rc, "renderer_resize")
    }

    pub fn present(&mut self) -> io::Result<()> {
        // SAFETY: `self.handle` is owned and live until Drop.
        let rc = unsafe { ot_renderer_present(self.handle) };
        check_status(rc, "renderer_present")
    }

    pub fn poll_output(&mut self) -> io::Result<()> {
        // SAFETY: `self.handle` is owned and live until Drop.
        let rc = unsafe { ot_renderer_poll_output(self.handle) };
        check_status(rc, "renderer_poll_output")
    }
}

impl Surface for TerminalRenderer {
    fn size(&self) -> (u32, u32) {
        let (mut w, mut h) = (0u32, 0u32);
        // SAFETY: `self.handle` is live and output pointers are valid stack locals.
        let _ = unsafe { ot_renderer_size(self.handle, &mut w, &mut h) };
        (w, h)
    }

    fn fill_rect(&mut self, area: Rect, bg: Rgba) {
        // SAFETY: `self.handle` is live for this synchronous call.
        let _ = unsafe {
            ot_renderer_fill_rect(self.handle, area.x, area.y, area.width, area.height, bg)
        };
    }

    fn draw_box(&mut self, area: Rect, style: Style, ascii: bool) {
        // SAFETY: `self.handle` is live for this synchronous call.
        let _ = unsafe {
            ot_renderer_draw_box(
                self.handle,
                area.x,
                area.y,
                area.width,
                area.height,
                style,
                u8::from(ascii),
            )
        };
    }

    fn draw_text(&mut self, slot: TextSlot, text: &str, style: Style) {
        // SAFETY: `self.handle` is live and `text` slice pointer/length are valid UTF-8.
        let _ = unsafe {
            ot_renderer_draw_text(
                self.handle,
                slot.x,
                slot.y,
                slot.max_w,
                slot.align as u8,
                u8::from(slot.unicode),
                text.as_ptr(),
                text.len(),
                style,
            )
        };
    }
}

impl Drop for TerminalRenderer {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Consumes `self.handle` exactly once on drop.
            let rc = unsafe { ot_renderer_close(self.handle) };
            self.handle = ptr::null_mut();
            if rc != OT_OK {
                use std::io::Write;
                let _: io::Result<()> = writeln!(
                    io::stderr().lock(),
                    "Could not cleanly restore terminal state (code {rc})"
                );
            }
        }
    }
}

pub struct HeadlessBuffer {
    handle: *mut OtBuffer,
}

impl HeadlessBuffer {
    pub fn new(width: u32, height: u32) -> io::Result<Self> {
        // SAFETY: Allocates an opaque buffer handle on the ABI side.
        let handle = unsafe { ot_buffer_new(width, height) };
        if handle.is_null() {
            return Err(io::Error::other("ot_buffer_new returned null"));
        }
        Ok(Self { handle })
    }

    pub fn cell_bg(&self, x: u32, y: u32) -> Option<Rgba> {
        let mut bg = Rgba::default();
        // SAFETY: `self.handle` is live and `bg` is a valid stack local.
        let rc = unsafe { ot_buffer_cell_bg(self.handle, x, y, &mut bg) };
        (rc == OT_OK).then_some(bg)
    }

    pub fn plain_text(&self) -> io::Result<String> {
        let mut needed = 0usize;
        // SAFETY: Sizing query with null output buffer and valid `needed` pointer.
        let rc = unsafe { ot_buffer_plain_text(self.handle, ptr::null_mut(), 0, &mut needed) };
        if rc != OT_OK && rc != OT_ERR_BUFFER_TOO_SMALL {
            check_status(rc, "buffer_plain_text")?;
        }
        let mut buf = vec![0u8; needed];
        let mut written = 0usize;
        // SAFETY: `buf` has exact length `needed`.
        let rc =
            unsafe { ot_buffer_plain_text(self.handle, buf.as_mut_ptr(), buf.len(), &mut written) };
        check_status(rc, "buffer_plain_text")?;
        buf.truncate(written);
        String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl Surface for HeadlessBuffer {
    fn size(&self) -> (u32, u32) {
        let (mut w, mut h) = (0u32, 0u32);
        // SAFETY: `self.handle` is live and output pointers are valid stack locals.
        let _ = unsafe { ot_buffer_size(self.handle, &mut w, &mut h) };
        (w, h)
    }

    fn fill_rect(&mut self, area: Rect, bg: Rgba) {
        // SAFETY: `self.handle` is live for this synchronous call.
        let _ = unsafe {
            ot_buffer_fill_rect(self.handle, area.x, area.y, area.width, area.height, bg)
        };
    }

    fn draw_box(&mut self, area: Rect, style: Style, ascii: bool) {
        // SAFETY: `self.handle` is live for this synchronous call.
        let _ = unsafe {
            ot_buffer_draw_box(
                self.handle,
                area.x,
                area.y,
                area.width,
                area.height,
                style,
                u8::from(ascii),
            )
        };
    }

    fn draw_text(&mut self, slot: TextSlot, text: &str, style: Style) {
        // SAFETY: `self.handle` is live and `text` slice pointer/length are valid UTF-8.
        let _ = unsafe {
            ot_buffer_draw_text(
                self.handle,
                slot.x,
                slot.y,
                slot.max_w,
                slot.align as u8,
                u8::from(slot.unicode),
                text.as_ptr(),
                text.len(),
                style,
            )
        };
    }
}

impl Drop for HeadlessBuffer {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Frees `self.handle` exactly once.
            unsafe { ot_buffer_free(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

pub struct InputPump {
    handle: *mut OtInput,
}

impl InputPump {
    pub fn new() -> io::Result<Self> {
        // SAFETY: Allocates an opaque input parser handle on the ABI side.
        let handle = unsafe { ot_input_new() };
        if handle.is_null() {
            return Err(io::Error::other("ot_input_new returned null"));
        }
        Ok(Self { handle })
    }

    pub fn feed(&mut self, bytes: &[u8], now_ms: u64) -> (Vec<KeyEvent>, bool) {
        let mut events = Vec::new();
        let mut pending = 0u8;
        let mut first = true;
        let mut batch = [OtKeyEvent::default(); 64];
        for _ in 0..256 {
            let (ptr, len) = if first {
                first = false;
                (bytes.as_ptr(), bytes.len())
            } else {
                (ptr::null(), 0)
            };
            let mut count = 0usize;
            // SAFETY: `self.handle` is live and output buffer/pointers are valid stack locals.
            let rc = unsafe {
                ot_input_feed(
                    self.handle,
                    ptr,
                    len,
                    now_ms,
                    batch.as_mut_ptr(),
                    batch.len(),
                    &mut count,
                    &mut pending,
                )
            };
            for item in batch.iter().take(count.min(batch.len())) {
                if let Some(ev) = map_event(*item) {
                    events.push(ev);
                }
            }
            if rc != OT_ERR_BUFFER_TOO_SMALL {
                break;
            }
        }
        (events, pending != 0)
    }
}

impl Drop for InputPump {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: Frees `self.handle` exactly once.
            unsafe { ot_input_free(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

fn map_event(raw: OtKeyEvent) -> Option<KeyEvent> {
    let event_type = match raw.event_type {
        OT_KEY_PRESS => KeyEventType::Press,
        OT_KEY_REPEAT => KeyEventType::Repeat,
        OT_KEY_RELEASE => KeyEventType::Release,
        _ => return None,
    };
    let code = match raw.code {
        OT_KEYCODE_CHAR => KeyCode::Char(char::from_u32(raw.ch)?),
        OT_KEYCODE_UP => KeyCode::Up,
        OT_KEYCODE_DOWN => KeyCode::Down,
        OT_KEYCODE_LEFT => KeyCode::Left,
        OT_KEYCODE_RIGHT => KeyCode::Right,
        OT_KEYCODE_PAGE_UP => KeyCode::PageUp,
        OT_KEYCODE_PAGE_DOWN => KeyCode::PageDown,
        OT_KEYCODE_HOME => KeyCode::Home,
        OT_KEYCODE_END => KeyCode::End,
        OT_KEYCODE_ENTER => KeyCode::Enter,
        OT_KEYCODE_ESC => KeyCode::Esc,
        OT_KEYCODE_DELETE => KeyCode::Delete,
        OT_KEYCODE_CTRL_C => KeyCode::CtrlC,
        OT_KEYCODE_TAB => KeyCode::Tab,
        OT_KEYCODE_BACKSPACE => KeyCode::Backspace,
        _ => return None,
    };
    Some(KeyEvent {
        code,
        event_type,
        modifiers: raw.modifiers,
    })
}
