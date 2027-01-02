//! Offline WCAG AA Pulse Card generator (`wirepulse card`) emitting
//! privacy-redacted Markdown (`$GITHUB_STEP_SUMMARY`), self-contained SVG,
//! ANSI terminal proof cards, or structured JSON with zero network access.

use crate::{
    Result, denied,
    history::{self, Run},
    options::{CardCommand, CardFormat, Format, Options, SaveMode, Settings},
    report,
};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    sync::atomic::{AtomicU64, Ordering},
};
use wirepulse_core::{Measurement, Responsiveness, compute_responsiveness};

const MAX_CARD_INPUT_BYTES: u64 = 256 * 1024;
static CARD_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn responsiveness_for(m: &Measurement) -> Option<Responsiveness> {
    let loaded = m.diagnostics.as_ref().and_then(|d| d.loaded.as_ref());
    compute_responsiveness(
        m.ping_ms,
        loaded.and_then(|l| l.download_ms),
        loaded.and_then(|l| l.upload_ms),
    )
}

pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ch if ch.is_control() => {}
            ch => out.push(ch),
        }
    }
    out
}

fn clean_md_cell(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '|' || c == '`' { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect()
}

fn clean_svg_route(input: &str) -> String {
    let capped: String = input.chars().filter(|c| !c.is_control()).take(64).collect();
    xml_escape(capped.trim())
}

pub(crate) fn load_run_from_input(path: &Path, private: bool) -> Result<Run> {
    let mut raw = Vec::new();
    if path.as_os_str() == "-" {
        io::stdin()
            .take(MAX_CARD_INPUT_BYTES + 1)
            .read_to_end(&mut raw)?;
    } else {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err("Refusing symlinked card input file".into());
        }
        if !meta.is_file() {
            return Err("Card input path is not a regular file".into());
        }
        if meta.len() > MAX_CARD_INPUT_BYTES {
            return Err("Card input file exceeds 256 KiB cap".into());
        }
        fs::File::open(path)?
            .take(MAX_CARD_INPUT_BYTES + 1)
            .read_to_end(&mut raw)?;
    }
    if (raw.len() as u64) > MAX_CARD_INPUT_BYTES {
        return Err("Card input exceeds 256 KiB cap".into());
    }
    let val: Value = serde_json::from_slice(&raw)?;
    let target = val.get("payload").unwrap_or(&val);
    let tested_at = target
        .get("tested_at")
        .and_then(Value::as_str)
        .map_or_else(|| "offline-input".to_owned(), str::to_owned);

    // Deserialize full Measurement directly first so `profile`, `diagnostics`
    // (loaded latency, proxied, streams), `down_mb`, and `up_mb` are preserved.
    let data = if let Ok(full) = serde_json::from_value::<Measurement>(target.clone()) {
        full
    } else {
        Measurement {
            ping_ms: target.get("ping_ms").and_then(Value::as_f64).unwrap_or(0.0),
            jitter_ms: target
                .get("jitter_ms")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            download_mbps: target
                .get("download_mbps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            upload_mbps: target
                .get("upload_mbps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            down_mb: target.get("down_mb").and_then(Value::as_f64).unwrap_or(0.0),
            up_mb: target.get("up_mb").and_then(Value::as_f64).unwrap_or(0.0),
            ..Measurement::default()
        }
    };
    let mut run = Run {
        id: 0,
        tested_at,
        jitter_recorded: true,
        data,
    };
    if private {
        run.redact();
    }
    Ok(run)
}

pub(crate) fn load_card_run(settings: &Settings, input: Option<&Path>) -> Result<Run> {
    if let Some(p) = input {
        return load_run_from_input(p, settings.private);
    }
    let (_, rows) = history::read(&settings.path, 1, settings.private)?;
    rows.into_iter()
        .next()
        .ok_or_else(|| "No saved runs found; pass --input <JSON|-> or save a run first".into())
}

/// Render a privacy-safe Markdown Pulse Card ready for `$GITHUB_STEP_SUMMARY`.
#[must_use]
pub fn render_markdown(run: &Run, private: bool) -> String {
    let d = &run.data;
    let resp = responsiveness_for(d);
    let grade = resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map_or("n/a", |g| g.as_str());
    let rpm = resp
        .as_ref()
        .and_then(|r| r.rpm_working)
        .map_or_else(|| "n/a".into(), |v| format!("{v} RPM"));
    let route = if private || d.profile.server.is_empty() {
        "redacted".to_owned()
    } else {
        clean_md_cell(&d.profile.server)
    };
    let when = if private {
        "redacted".to_owned()
    } else {
        clean_md_cell(&run.tested_at)
    };
    format!(
        concat!(
            "### WirePulse Proof Card\n\n",
            "| Metric | Value |\n",
            "|---|---|\n",
            "| Download | **{:.1} Mbps** |\n",
            "| Upload | **{:.1} Mbps** |\n",
            "| Idle Ping / Jitter | **{:.1} ms** / {:.1} ms |\n",
            "| Bufferbloat Grade | **{}** |\n",
            "| Working Responsiveness | **{}** |\n",
            "| Route | `{}` |\n",
            "| Observed | `{}` |\n",
            "| Privacy | `{}` |\n"
        ),
        d.download_mbps, d.upload_mbps, d.ping_ms, d.jitter_ms, grade, rpm, route, when, private
    )
}

/// Render a self-contained, zero-script, zero-external-asset WCAG AA SVG card.
#[must_use]
pub fn render_svg(run: &Run, private: bool) -> String {
    let d = &run.data;
    let resp = responsiveness_for(d);
    let grade = resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map_or("N/A", |g| g.as_str());
    let rpm = resp
        .as_ref()
        .and_then(|r| r.rpm_working)
        .map_or_else(|| "N/A".into(), |v| format!("{v} RPM"));
    let route = if private || d.profile.server.is_empty() {
        "Privacy Redacted".to_owned()
    } else {
        clean_svg_route(&d.profile.server)
    };
    let badge_bg = match grade {
        "A+" | "A" => "#14532D",
        "B" | "C" => "#713F12",
        "D" | "F" => "#7F1D1D",
        _ => "#1E293B",
    };
    let badge_fg = match grade {
        "A+" | "A" => "#86EFAC",
        "B" | "C" => "#FDE047",
        "D" | "F" => "#FCA5A5",
        _ => "#CBD5E1",
    };
    format!(
        concat!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"680\" height=\"260\" viewBox=\"0 0 680 260\" role=\"img\" aria-label=\"WirePulse Proof Card\">\n",
            "  <rect width=\"680\" height=\"260\" rx=\"16\" fill=\"#0F172A\"/>\n",
            "  <rect x=\"12\" y=\"12\" width=\"656\" height=\"236\" rx=\"12\" fill=\"#111827\" stroke=\"#334155\" stroke-width=\"1.5\"/>\n",
            "  <text x=\"32\" y=\"48\" fill=\"#38BDF8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"15\" font-weight=\"700\">WIREPULSE · PROOF CARD</text>\n",
            "  <rect x=\"556\" y=\"26\" width=\"92\" height=\"30\" rx=\"8\" fill=\"{badge_bg}\"/>\n",
            "  <text x=\"602\" y=\"46\" text-anchor=\"middle\" fill=\"{badge_fg}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\" font-weight=\"700\">BLOAT {grade}</text>\n",
            "  <text x=\"32\" y=\"92\" fill=\"#94A3B8\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"13\">DOWNLOAD</text>\n",
            "  <text x=\"32\" y=\"128\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"30\" font-weight=\"700\">{down:.1} Mbps</text>\n",
            "  <text x=\"256\" y=\"92\" fill=\"#94A3B8\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"13\">UPLOAD</text>\n",
            "  <text x=\"256\" y=\"128\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"30\" font-weight=\"700\">{up:.1} Mbps</text>\n",
            "  <text x=\"480\" y=\"92\" fill=\"#94A3B8\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"13\">IDLE PING</text>\n",
            "  <text x=\"480\" y=\"128\" fill=\"#F8FAFC\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"30\" font-weight=\"700\">{ping:.1} ms</text>\n",
            "  <line x1=\"32\" y1=\"156\" x2=\"648\" y2=\"156\" stroke=\"#1E293B\" stroke-width=\"1.5\"/>\n",
            "  <text x=\"32\" y=\"188\" fill=\"#CBD5E1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"14\">Jitter: {jitter:.1} ms · Working: {rpm}</text>\n",
            "  <text x=\"32\" y=\"218\" fill=\"#94A3B8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"13\">Route: {route} · Privacy: {privacy}</text>\n",
            "</svg>\n"
        ),
        badge_bg = badge_bg,
        badge_fg = badge_fg,
        grade = xml_escape(grade),
        down = d.download_mbps,
        up = d.upload_mbps,
        ping = d.ping_ms,
        jitter = d.jitter_ms,
        rpm = xml_escape(&rpm),
        route = route,
        privacy = private
    )
}

#[must_use]
pub(crate) fn render_ansi(run: &Run, private: bool, color: bool) -> String {
    let d = &run.data;
    let resp = responsiveness_for(d);
    let grade = resp
        .as_ref()
        .and_then(|r| r.bufferbloat_grade)
        .map_or("n/a", |g| g.as_str());
    let (h, r) = if color {
        ("\x1b[1;36m", "\x1b[0m")
    } else {
        ("", "")
    };
    let route = if private || d.profile.server.is_empty() {
        "redacted".to_owned()
    } else {
        clean_md_cell(&d.profile.server)
    };
    format!(
        "{h}WirePulse Proof Card{r}\n  Down: {:.1} Mbps   Up: {:.1} Mbps   Ping: {:.1} ms (jitter {:.1} ms)\n  Bufferbloat: {}   Route: {}   Privacy: {}\n",
        d.download_mbps, d.upload_mbps, d.ping_ms, d.jitter_ms, grade, route, private
    )
}

pub(crate) fn write_card_output(path: &Path, body: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("Refusing to write card to a symbolic link".into());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(pm) = fs::symlink_metadata(parent)
        && pm.file_type().is_symlink()
    {
        return Err("Refusing symlinked card output directory".into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("card.out");
    let seq = CARD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
        opts.custom_flags(platform_nofollow_nonblock());
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        drop(fs::remove_file(&tmp));
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        drop(fs::remove_file(&tmp));
        return Err(err.into());
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) const fn platform_nofollow_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100 | 0x0004 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000 | 0o4000 // Linux ARM/AArch64 O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000 | 0o4000 // Linux x86_64/etc O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

pub fn run(args: &Options, settings: &Settings, cmd: &CardCommand) -> Result<ExitCode> {
    if cmd.output.is_some() && settings.save == SaveMode::Disabled && !args.dry_run {
        return denied(args, "Writing --output card is forbidden under --no-save");
    }
    let mut run_row = load_card_run(settings, cmd.input.as_deref())?;
    let effective_fmt = if matches!(args.output.chosen(), Some(Format::Json | Format::Ndjson)) {
        CardFormat::Json
    } else {
        cmd.card_format
    };
    if args.dry_run {
        let preview = json!({
            "ok": true,
            "dry_run": true,
            "format": format!("{effective_fmt:?}").to_ascii_lowercase(),
            "would_write_output": cmd.output.is_some(),
            "privacy": settings.private,
        });
        if args.output.structured() || effective_fmt == CardFormat::Json {
            report::response(&preview, 0)?;
        } else {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "Dry run: card ({effective_fmt:?}, would_write_output={}, privacy={})",
                cmd.output.is_some(),
                settings.private
            )?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    let rendered = match effective_fmt {
        CardFormat::Markdown => render_markdown(&run_row, settings.private),
        CardFormat::Svg => render_svg(&run_row, settings.private),
        CardFormat::Ansi => render_ansi(&run_row, settings.private, !settings.no_color),
        CardFormat::Json => {
            if settings.private {
                run_row.redact();
                run_row.tested_at = "redacted".into();
                if let Some(diag) = &mut run_row.data.diagnostics {
                    diag.trace_id = None;
                }
            }
            let doc = json!({
                "ok": true,
                "privacy": settings.private,
                "markdown": render_markdown(&run_row, settings.private),
                "svg": render_svg(&run_row, settings.private),
                "run": run_row,
            });
            if let Some(out_path) = &cmd.output {
                write_card_output(
                    out_path,
                    &format!("{}\n", serde_json::to_string_pretty(&doc)?),
                )?;
            }
            report::response(&doc, 0)?;
            return Ok(ExitCode::SUCCESS);
        }
    };
    if let Some(out_path) = &cmd.output {
        write_card_output(out_path, &rendered)?;
    } else {
        let mut out = io::stdout().lock();
        out.write_all(rendered.as_bytes())?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirepulse_core::{Diagnostics, LoadedLatency, Profile};

    #[test]
    fn card_renders_escaped_svg_privacy_markdown_and_preserves_full_measurement_json()
    -> std::result::Result<(), String> {
        let mut run = Run::now(Measurement {
            ping_ms: 12.5,
            jitter_ms: 1.1,
            download_mbps: 510.4,
            upload_mbps: 210.2,
            down_mb: 25.0,
            up_mb: 10.0,
            profile: Profile {
                server: "<script>alert(1)</script>".into(),
                ip: "198.51.100.7".into(),
                ..Profile::default()
            },
            diagnostics: Some(Diagnostics {
                download_ms: 400.0,
                upload_ms: 400.0,
                proxied: true,
                loaded: Some(LoadedLatency {
                    download_ms: Some(15.0),
                    download_samples: 5,
                    upload_ms: Some(16.0),
                    upload_samples: 5,
                }),
                ..Diagnostics::default()
            }),
        });

        // Round-trip full run --json envelope preserves profile, diagnostics, and down_mb/up_mb.
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let p = dir.path().join("run.json");
        let serialized = serde_json::to_string(&run).map_err(|e| e.to_string())?;
        fs::write(&p, serialized).map_err(|e| e.to_string())?;
        let loaded = load_run_from_input(&p, false).map_err(|e| e.to_string())?;
        assert_eq!(loaded.data.down_mb, 25.0);
        assert_eq!(loaded.data.profile.server, "<script>alert(1)</script>");
        assert_eq!(
            loaded.data.diagnostics.as_ref().map(|d| d.proxied),
            Some(true)
        );
        assert!(responsiveness_for(&loaded.data).is_some());

        let svg_pub = render_svg(&run, false);
        assert!(svg_pub.starts_with("<svg "));
        assert!(!svg_pub.contains("<script>"));
        assert!(svg_pub.contains("&lt;script&gt;"));

        run.redact();
        let md_priv = render_markdown(&run, true);
        assert!(md_priv.contains("510.4 Mbps"));
        assert!(md_priv.contains("| Bufferbloat Grade | **A+** |"));
        assert!(md_priv.contains("| Route | `redacted` |"));
        assert!(!md_priv.contains("198.51.100.7"));
        Ok(())
    }
}
