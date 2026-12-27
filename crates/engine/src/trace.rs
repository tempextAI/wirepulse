//! Strictly validated W3C Trace Context (`traceparent`) header support.
//!
//! Opt-in only: never sent unless the caller passes `--traceparent` (or enables
//! tracing via `RunOptions` / `ProbeOptions` / `SseOptions`). Never permits
//! arbitrary HTTP headers.

use crate::events::new_run_id;
use serde::{Deserialize, Serialize};

const TRACEPARENT_LEN: usize = 55;

/// Validated W3C Trace Context Level 1 `traceparent` header value:
/// `00-<32 lowercase hex trace-id>-<16 lowercase hex parent-id>-<2 lowercase hex flags>`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct W3cTraceparent {
    raw: String,
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

impl W3cTraceparent {
    /// Parse and strictly validate a W3C `traceparent` value (`00-32hex-16hex-2hex`).
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.len() != TRACEPARENT_LEN || !trimmed.is_ascii() {
            return Err(
                "Invalid --traceparent: expected W3C format `00-<32hex>-<16hex>-<2hex>`".into(),
            );
        }
        let mut parts = trimmed.split('-');
        let (Some(ver), Some(trace_id), Some(parent_id), Some(flags), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(
                "Invalid --traceparent: expected W3C format `00-<32hex>-<16hex>-<2hex>`".into(),
            );
        };
        if ver != "00" {
            return Err("Invalid --traceparent: only W3C version `00` is supported".into());
        }
        if trace_id.len() != 32 || !is_lower_hex(trace_id) || is_all_zero(trace_id) {
            return Err(
                "Invalid --traceparent: trace-id must be 32 non-zero lowercase hex characters"
                    .into(),
            );
        }
        if parent_id.len() != 16 || !is_lower_hex(parent_id) || is_all_zero(parent_id) {
            return Err(
                "Invalid --traceparent: parent-id must be 16 non-zero lowercase hex characters"
                    .into(),
            );
        }
        if flags.len() != 2 || !is_lower_hex(flags) {
            return Err(
                "Invalid --traceparent: trace-flags must be 2 lowercase hex characters".into(),
            );
        }
        Ok(Self {
            raw: trimmed.to_owned(),
        })
    }

    /// Generate a fresh sampled W3C `traceparent` (`00-<32hex>-<16hex>-01`) using
    /// ephemeral time-and-counter entropy with zero persistent host fingerprint.
    pub fn generate() -> Self {
        let mut hi = new_run_id();
        let mut lo = new_run_id();
        if is_all_zero(&hi) && is_all_zero(&lo) {
            hi = "0000000000000001".into();
        }
        let mut parent = new_run_id();
        if is_all_zero(&parent) {
            parent = "0000000000000001".into();
        }
        if lo.len() != 16 {
            lo = "0000000000000001".into();
        }
        Self {
            raw: format!("00-{hi}{lo}-{parent}-01"),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn trace_id(&self) -> &str {
        self.raw.get(3..35).unwrap_or("")
    }

    pub fn parent_id(&self) -> &str {
        self.raw.get(36..52).unwrap_or("")
    }

    pub fn flags(&self) -> &str {
        self.raw.get(53..55).unwrap_or("")
    }
}

/// Validate a raw optional traceparent string and return its 32-char `trace_id`.
pub fn trace_id_from_raw(raw: Option<&str>) -> Option<String> {
    raw.and_then(|s| W3cTraceparent::parse(s).ok())
        .map(|tp| tp.trace_id().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_generated_traceparents_roundtrip_fields() -> Result<(), String> {
        let raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tp = W3cTraceparent::parse(raw)?;
        assert_eq!(tp.as_str(), raw);
        assert_eq!(tp.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_id(), "00f067aa0ba902b7");
        assert_eq!(tp.flags(), "01");

        let gen1 = W3cTraceparent::generate();
        let gen2 = W3cTraceparent::generate();
        assert_eq!(W3cTraceparent::parse(gen1.as_str())?, gen1);
        assert_ne!(gen1.trace_id(), gen2.trace_id());
        assert_eq!(trace_id_from_raw(Some(raw)).as_deref(), Some(tp.trace_id()));
        assert_eq!(trace_id_from_raw(None), None);
        Ok(())
    }

    #[test]
    fn rejects_invalid_versions_zero_ids_uppercase_and_header_injection() {
        for bad in [
            "",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Bad: 1",
            "00-short-00f067aa0ba902b7-01",
        ] {
            assert!(W3cTraceparent::parse(bad).is_err(), "accepted {bad:?}");
        }
    }
}
