//! Opt-in W3C `traceparent` resolution and `0600` trace correlation file writer.

use crate::{Result, options::Options};
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use wirepulse_core::{W3cTraceparent, now_utc_rfc3339_ms, trace_id_from_raw};

/// Resolve the effective W3C `traceparent` header for a command.
/// Returns `None` unless `--traceparent` or `--trace-file` was explicitly passed.
pub fn resolve_traceparent(args: &Options) -> Result<Option<String>> {
    if let Some(raw) = &args.traceparent {
        let parsed = W3cTraceparent::parse(raw)?;
        return Ok(Some(parsed.as_str().to_owned()));
    }
    if args.trace_file.is_some() {
        return Ok(Some(W3cTraceparent::generate().as_str().to_owned()));
    }
    Ok(None)
}

/// Write a `0600` JSON correlation artifact containing the W3C `traceparent`
/// and extracted 32-hex `trace_id`, refusing symlinks and non-regular files.
pub fn write_trace_file(
    path: &Path,
    traceparent: &str,
    command: &str,
    run_id: Option<&str>,
) -> Result<()> {
    let parsed = W3cTraceparent::parse(traceparent)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("--trace-file cannot target a symbolic link".into());
        }
        if !meta.file_type().is_file() {
            return Err("--trace-file must target a regular file".into());
        }
    }
    if let Some(parent) = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && !p.exists())
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }

    let doc = json!({
        "traceparent": parsed.as_str(),
        "trace_id": trace_id_from_raw(Some(parsed.as_str())).unwrap_or_else(|| parsed.trace_id().to_owned()),
        "parent_id": parsed.parent_id(),
        "flags": parsed.flags(),
        "command": command,
        "run_id": run_id,
        "recorded_at_utc": now_utc_rfc3339_ms(),
    });
    let mut payload = serde_json::to_vec_pretty(&doc)?;
    payload.push(b'\n');

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".trace-{}-{}.tmp",
        std::process::id(),
        wirepulse_core::new_run_id()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        drop(fs::remove_file(&tmp_path));
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::tempdir;

    #[test]
    fn write_trace_file_creates_0600_json_and_refuses_symlinks() -> Result<()> {
        let dir = tempdir()?;
        let out = dir.path().join("nested").join("trace.json");
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        write_trace_file(&out, tp, "run", Some("aabbccdd00112233"))?;

        let raw = fs::read_to_string(&out)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["traceparent"], tp);
        assert_eq!(parsed["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed["command"], "run");
        assert_eq!(parsed["run_id"], "aabbccdd00112233");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&out, &link)?;
            assert!(write_trace_file(&link, tp, "run", None).is_err());
        }

        // Auto-generates traceparent when only --trace-file is supplied.
        let args = Options::try_parse_from([
            "wirepulse",
            "--offline",
            "--dry-run",
            "--trace-file",
            &out.display().to_string(),
            "run",
        ])?;
        let generated = resolve_traceparent(&args)?.ok_or("expected generated traceparent")?;
        assert!(W3cTraceparent::parse(&generated).is_ok());
        Ok(())
    }
}
