use std::collections::VecDeque;
use std::io::{self, Read};
use std::time::{Duration, Instant};

use opentui_term_sys::{
    InputPump, KeyCode, KeyEvent, KeyEventType, lone_esc_delay, poll_stdin, terminal_size,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Run,
    Routes,
    Endpoints,
    Harness,
    Models,
    Back,
    Tab,
    Hops,
    Insights,
    Waterfall,
    LoadedLatency,
    Size,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Escape,
    Quit,
    Theme,
    Privacy,
    Delete,
    Save,
    Clear,
    Trends,
    Help,
    Interrupt,
}

fn command(key: KeyEvent) -> Option<Key> {
    if key.event_type == KeyEventType::Release {
        return None;
    }
    if key.code == KeyCode::CtrlC {
        return Some(Key::Interrupt);
    }
    if key.has_non_shift_modifiers() {
        return None;
    }
    Some(match key.code {
        KeyCode::Up | KeyCode::Left | KeyCode::Char('k' | 'K') => Key::Up,
        KeyCode::Down | KeyCode::Right | KeyCode::Char('j' | 'J') => Key::Down,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        _ if key.event_type == KeyEventType::Repeat => return None,
        KeyCode::Home | KeyCode::Char('g') => Key::Home,
        KeyCode::End | KeyCode::Char('G') => Key::End,
        KeyCode::Enter => Key::Enter,
        KeyCode::Backspace | KeyCode::Char('b' | 'B') => Key::Back,
        KeyCode::Esc => Key::Escape,
        KeyCode::Char('r' | 'R') => Key::Run,
        KeyCode::Char('e' | 'E') => Key::Routes,
        KeyCode::Char('n' | 'N') => Key::Endpoints,
        KeyCode::Char('a' | 'A') => Key::Harness,
        KeyCode::Char('m' | 'M') => Key::Models,
        KeyCode::Tab | KeyCode::Char(']') => Key::Tab,
        KeyCode::Char('o' | 'O') => Key::Hops,
        KeyCode::Char('i' | 'I') => Key::Insights,
        KeyCode::Char('f' | 'F') => Key::Waterfall,
        KeyCode::Char('l' | 'L') => Key::LoadedLatency,
        KeyCode::Char('s' | 'S') => Key::Size,
        KeyCode::Char('q' | 'Q') => Key::Quit,
        KeyCode::Char('c' | 'C') => Key::Theme,
        KeyCode::Char('p' | 'P') => Key::Privacy,
        KeyCode::Char('d' | 'D') | KeyCode::Delete => Key::Delete,
        KeyCode::Char('x' | 'X') => Key::Clear,
        KeyCode::Char('w' | 'W') => Key::Save,
        KeyCode::Char('t' | 'T') => Key::Trends,
        KeyCode::Char('?' | 'h' | 'H') => Key::Help,
        _ => return None,
    })
}

pub(super) struct Input {
    pump: InputPump,
    epoch: Instant,
    keys: VecDeque<Key>,
    escape_since: Option<Instant>,
}

impl Input {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            pump: InputPump::new()?,
            epoch: Instant::now(),
            keys: VecDeque::new(),
            escape_since: None,
        })
    }

    fn feed(&mut self, bytes: &[u8], now: Instant) {
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX);
        let (events, pending_esc) = self.pump.feed(bytes, elapsed_ms);
        self.keys.extend(events.into_iter().filter_map(command));
        if pending_esc {
            self.escape_since.get_or_insert(now);
        } else {
            self.escape_since = None;
        }
    }

    pub fn poll(&mut self, timeout: Duration, size: (u32, u32)) -> io::Result<Option<Key>> {
        let visible = |key| {
            let usable = size.0 >= 40
                && size.1 >= 12
                && !terminal_size().is_ok_and(|(w, h)| w < 40 || h < 12);
            (usable || matches!(key, Key::Escape | Key::Quit | Key::Interrupt)).then_some(key)
        };
        if let Some(key) = self.keys.pop_front() {
            return Ok(visible(key));
        }
        let start = Instant::now();
        let esc_delay = lone_esc_delay();
        loop {
            let mut wait = timeout
                .saturating_sub(start.elapsed())
                .min(Duration::from_millis(200));
            if let Some(esc) = self.escape_since {
                wait = wait.min(esc_delay.saturating_sub(esc.elapsed()));
            }
            if poll_stdin(wait)? {
                let mut buf = [0; 16384];
                match io::stdin().read(&mut buf) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => self.feed(buf.get(..n).unwrap_or_default(), Instant::now()),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
            } else {
                self.feed(&[], Instant::now());
            }
            if let Some(key) = self.keys.pop_front() {
                return Ok(visible(key));
            }
            if start.elapsed() >= timeout || terminal_size().is_ok_and(|cur| size != cur) {
                return Ok(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_bursts_in_order_and_distinguishes_interrupt() -> io::Result<()> {
        let mut input = Input::new()?;
        input.feed(
            b"Rs\x1b[A\x1b[B\x1b[D\x1b[C\rqc\x03PdwWxXt?nambf]o",
            Instant::now(),
        );
        assert_eq!(
            input.keys,
            [
                Key::Run,
                Key::Size,
                Key::Up,
                Key::Down,
                Key::Up,
                Key::Down,
                Key::Enter,
                Key::Quit,
                Key::Theme,
                Key::Interrupt,
                Key::Privacy,
                Key::Delete,
                Key::Save,
                Key::Save,
                Key::Clear,
                Key::Clear,
                Key::Trends,
                Key::Help,
                Key::Endpoints,
                Key::Harness,
                Key::Models,
                Key::Back,
                Key::Waterfall,
                Key::Tab,
                Key::Hops
            ]
        );
        Ok(())
    }

    #[test]
    fn poll_drains_queued_commands_without_waiting_on_the_terminal() -> io::Result<()> {
        let mut input = Input::new()?;
        input.feed(b"?q", Instant::now());
        assert_eq!(input.poll(Duration::ZERO, (80, 24))?, Some(Key::Help));
        assert_eq!(input.poll(Duration::ZERO, (80, 24))?, Some(Key::Quit));
        Ok(())
    }

    #[test]
    fn hidden_commands_cannot_transfer_or_confirm_deletion_after_a_resize() -> io::Result<()> {
        let mut input = Input::new()?;
        input.feed(b"rd\rq", Instant::now());
        for size in [(39, 12), (80, 11), (1, 1)] {
            assert_eq!(input.poll(Duration::ZERO, size)?, None);
        }
        assert_eq!(input.poll(Duration::ZERO, (39, 12))?, Some(Key::Quit));
        Ok(())
    }

    #[test]
    fn standalone_escape_waits_but_a_split_arrow_never_cancels() -> io::Result<()> {
        let mut input = Input::new()?;
        let now = input.epoch;
        let delay = lone_esc_delay();
        input.feed(b"\x1b", now);
        input.feed(&[], now + delay / 2);
        assert!(input.keys.is_empty());
        input.feed(b"[", now + delay / 2);
        input.feed(&[], now + delay);
        input.feed(b"A\x1b", now + delay);
        assert_eq!(input.keys, [Key::Up]);
        input.feed(&[], now + delay * 2);
        input.feed(&[], now + delay * 3);
        assert_eq!(input.keys, [Key::Up, Key::Escape]);
        Ok(())
    }

    #[test]
    fn paste_actions_are_inert_even_across_timeouts_and_split_markers() -> io::Result<()> {
        let mut input = Input::new()?;
        let now = input.epoch;
        input.feed(b"\x1b[20", now);
        input.feed(b"0~w\rd\rr\x03\x1b[Aq\x1b[20", now);
        input.feed(&[], now + Duration::from_secs(2));
        assert!(input.keys.is_empty());
        input.feed(b"1~d\rr\x03\x1b[Aq", now + Duration::from_secs(3));
        assert_eq!(
            input.keys,
            [
                Key::Delete,
                Key::Enter,
                Key::Run,
                Key::Interrupt,
                Key::Up,
                Key::Quit
            ]
        );
        Ok(())
    }

    #[test]
    fn suppresses_modifiers_releases_and_destructive_repeats() -> io::Result<()> {
        let mut input = Input::new()?;
        input.feed(b"\x04\x1br\x1b[?1;2c", Instant::now());
        assert!(input.keys.is_empty());
        for kind in [KeyEventType::Release, KeyEventType::Repeat] {
            for ch in ['d', 'x', 'w', 'g'] {
                let key = KeyEvent {
                    code: KeyCode::Char(ch),
                    event_type: kind,
                    modifiers: 0,
                };
                assert_eq!(command(key), None);
            }
        }
        input.feed(b"jkgG\x1b[5~\x1b[6~\x1b[H\x1b[F", Instant::now());
        assert_eq!(
            input.keys,
            [
                Key::Down,
                Key::Up,
                Key::Home,
                Key::End,
                Key::PageUp,
                Key::PageDown,
                Key::Home,
                Key::End,
            ]
        );
        Ok(())
    }

    #[test]
    fn waterfall_key_maps_f_and_rejects_modified_ctrl_f() {
        let lower = KeyEvent {
            code: KeyCode::Char('f'),
            event_type: KeyEventType::Press,
            modifiers: 0,
        };
        let upper = KeyEvent {
            code: KeyCode::Char('F'),
            event_type: KeyEventType::Press,
            modifiers: 0,
        };
        let ctrl_f = KeyEvent {
            code: KeyCode::Char('f'),
            event_type: KeyEventType::Press,
            modifiers: 4,
        };
        assert_eq!(command(lower), Some(Key::Waterfall));
        assert_eq!(command(upper), Some(Key::Waterfall));
        assert_eq!(command(ctrl_f), None);
    }
}
