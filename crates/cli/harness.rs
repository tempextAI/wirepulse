//! Read-only discovery of authenticated AI providers and models from installed
//! agent harnesses (`opencode`, `codex`, `claude`).
//!
//! Invokes only non-secret status and model-listing subcommands via direct
//! process execution (no shell, bounded output, bounded timeout). Never reads
//! credential files, environment secrets, or API keys.

use crate::Result;
use clap::ValueEnum;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashSet},
    env,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};
use wirepulse_core::{MAX_PROBE_TARGETS, MAX_TARGET_MODELS, ProbePolicy, ProbeTarget};

const HARNESS_CMD_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HARNESS_STDOUT_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum HarnessKind {
    /// Detect installed harnesses in priority order and merge authenticated providers.
    Auto,
    /// Query `opencode auth list` and `opencode models`.
    Opencode,
    /// Query `codex login status`.
    Codex,
    /// Query `claude auth status --json`.
    Claude,
}

impl HarnessKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Opencode => "opencode",
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }

    const fn binary_name(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Opencode => Some("opencode"),
            Self::Codex => Some("codex"),
            Self::Claude => Some("claude"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct HarnessDiscovery {
    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub harnesses_used: Vec<String>,
    pub targets: Vec<ProbeTarget>,
    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub skipped_unmapped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProviderRecord {
    id: String,
    active: Option<bool>,
    auth_note: Option<String>,
    models: Vec<String>,
}

/// Detect installed harness binaries on `PATH` without executing any commands
/// or making any network requests. Safe for `--dry-run` and offline inspection.
pub fn detect_installed() -> Vec<HarnessKind> {
    [
        HarnessKind::Opencode,
        HarnessKind::Codex,
        HarnessKind::Claude,
    ]
    .into_iter()
    .filter(|kind| kind.binary_name().and_then(find_on_path).is_some())
    .collect()
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    find_in_path_list(binary, env::split_paths(&path_var))
}

fn find_in_path_list<I: IntoIterator<Item = PathBuf>>(binary: &str, dirs: I) -> Option<PathBuf> {
    if binary.is_empty() || binary.contains('/') || binary.contains('\\') || binary.contains('\0') {
        return None;
    }
    for dir in dirs {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{binary}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

async fn run_readonly_cmd(
    label: &str,
    bin: &Path,
    args: &[&str],
) -> std::result::Result<(bool, String), String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| format!("Could not start `{label}`"))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture harness output".to_owned())?;

    let read_and_wait = async {
        let mut buf = Vec::new();
        let cap = u64::try_from(MAX_HARNESS_STDOUT_BYTES).unwrap_or(u64::MAX);
        (&mut stdout)
            .take(cap)
            .read_to_end(&mut buf)
            .await
            .map_err(|_| "Failed reading harness output".to_owned())?;
        drop(stdout);
        let status = child
            .wait()
            .await
            .map_err(|_| "Failed waiting for harness command".to_owned())?;
        Ok::<(bool, String), String>((status.success(), String::from_utf8_lossy(&buf).into_owned()))
    };

    tokio::time::timeout(HARNESS_CMD_TIMEOUT, read_and_wait)
        .await
        .map_err(|_| "Harness discovery command timed out".to_owned())?
}

/// Discover authenticated providers and available models from the requested
/// installed harness (or auto-detected harnesses).
pub async fn discover(kind: HarnessKind, policy: ProbePolicy) -> Result<HarnessDiscovery> {
    let mut records: BTreeMap<String, ProviderRecord> = BTreeMap::new();
    let mut used: Vec<String> = Vec::new();

    match kind {
        HarnessKind::Opencode => {
            let bin = find_on_path("opencode").ok_or("`opencode` was not found on PATH")?;
            query_opencode(&bin, &mut records).await?;
            used.push("opencode".into());
        }
        HarnessKind::Codex => {
            let bin = find_on_path("codex").ok_or("`codex` was not found on PATH")?;
            query_codex(&bin, &mut records).await?;
            used.push("codex".into());
        }
        HarnessKind::Claude => {
            let bin = find_on_path("claude").ok_or("`claude` was not found on PATH")?;
            query_claude(&bin, &mut records).await?;
            used.push("claude".into());
        }
        HarnessKind::Auto => {
            let opencode_bin = find_on_path("opencode");
            let codex_bin = find_on_path("codex");
            let claude_bin = find_on_path("claude");

            if opencode_bin.is_none() && codex_bin.is_none() && claude_bin.is_none() {
                return Err(
                    "No supported harness found on PATH (checked: opencode, codex, claude). Use --targets-json <PATH> or --preset ai."
                        .into(),
                );
            }

            if let Some(bin) = opencode_bin {
                let mut sub = BTreeMap::new();
                if query_opencode(&bin, &mut sub).await.is_ok() && !sub.is_empty() {
                    merge_records(&mut records, sub);
                    used.push("opencode".into());
                }
            }

            let (codex_res, claude_res) = tokio::join!(
                async {
                    match codex_bin {
                        Some(bin) => {
                            let mut sub = BTreeMap::new();
                            query_codex(&bin, &mut sub).await.ok().map(|()| sub)
                        }
                        None => None,
                    }
                },
                async {
                    match claude_bin {
                        Some(bin) => {
                            let mut sub = BTreeMap::new();
                            query_claude(&bin, &mut sub).await.ok().map(|()| sub)
                        }
                        None => None,
                    }
                }
            );

            if let Some(sub) = codex_res
                && !sub.is_empty()
                && merge_if_useful(&mut records, sub)
            {
                used.push("codex".into());
            }
            if let Some(sub) = claude_res
                && !sub.is_empty()
                && merge_if_useful(&mut records, sub)
            {
                used.push("claude".into());
            }
        }
    }

    let catalog = tokio::task::spawn_blocking(crate::catalog::ModelCatalog::load_local)
        .await
        .unwrap_or_default();
    let (targets, skipped_unmapped) =
        build_targets(records.into_values().collect(), policy, Some(&catalog))?;
    if targets.is_empty() {
        return Err("No remote HTTPS providers were reported by the installed harness".into());
    }
    Ok(HarnessDiscovery {
        harnesses_used: used,
        targets,
        skipped_unmapped,
    })
}

async fn query_opencode(
    bin: &Path,
    out: &mut BTreeMap<String, ProviderRecord>,
) -> std::result::Result<(), String> {
    let (auth_res, models_res) = tokio::join!(
        run_readonly_cmd("opencode", bin, &["auth", "list"]),
        run_readonly_cmd("opencode", bin, &["models"]),
    );
    let auth_rows = match auth_res {
        Ok((_, stdout)) => parse_opencode_auth_list(&stdout),
        Err(_) => Vec::new(),
    };
    let models_map = match models_res {
        Ok((true, stdout)) => parse_slash_models(&stdout),
        _ => BTreeMap::new(),
    };
    if auth_rows.is_empty() && models_map.is_empty() {
        return Err("`opencode` reported no providers or models".into());
    }
    merge_auth_and_models("opencode", auth_rows, models_map, out);
    Ok(())
}

async fn query_codex(
    bin: &Path,
    out: &mut BTreeMap<String, ProviderRecord>,
) -> std::result::Result<(), String> {
    let (ok, stdout) = run_readonly_cmd("codex", bin, &["login", "status"]).await?;
    if let Some(rec) = parse_codex_login_status(&stdout, ok) {
        out.insert(rec.id.clone(), rec);
    }
    Ok(())
}

async fn query_claude(
    bin: &Path,
    out: &mut BTreeMap<String, ProviderRecord>,
) -> std::result::Result<(), String> {
    let (_, stdout) = run_readonly_cmd("claude", bin, &["auth", "status", "--json"]).await?;
    if let Some(rec) = parse_claude_auth_status_json(&stdout) {
        out.insert(rec.id.clone(), rec);
    }
    Ok(())
}

fn merge_auth_and_models(
    harness_name: &str,
    auth_rows: Vec<ProviderRecord>,
    mut models_map: BTreeMap<String, Vec<String>>,
    out: &mut BTreeMap<String, ProviderRecord>,
) {
    for mut rec in auth_rows {
        if let Some(models) = models_map.remove(&rec.id) {
            rec.models = models;
        }
        merge_single_record(out, rec);
    }
    for (id, models) in models_map {
        if models.is_empty() {
            continue;
        }
        out.entry(id.clone()).or_insert(ProviderRecord {
            id,
            active: Some(true),
            auth_note: Some(format!("{harness_name} · models listed")),
            models,
        });
    }
}

fn merge_single_record(target: &mut BTreeMap<String, ProviderRecord>, rec: ProviderRecord) {
    match target.get_mut(&rec.id) {
        Some(existing) => {
            if existing.active != Some(true) && rec.active == Some(true) {
                existing.active = Some(true);
                existing.auth_note = rec.auth_note;
            }
            for m in rec.models {
                if existing.models.len() >= MAX_TARGET_MODELS {
                    break;
                }
                if !existing.models.contains(&m) {
                    existing.models.push(m);
                }
            }
        }
        None => {
            target.insert(rec.id.clone(), rec);
        }
    }
}

fn merge_records(
    target: &mut BTreeMap<String, ProviderRecord>,
    incoming: BTreeMap<String, ProviderRecord>,
) {
    for (_, rec) in incoming {
        merge_single_record(target, rec);
    }
}

/// Merge secondary standalone harness records (`codex`, `claude`) only when they
/// add a new provider or upgrade an inactive/expired provider to active.
fn merge_if_useful(
    target: &mut BTreeMap<String, ProviderRecord>,
    incoming: BTreeMap<String, ProviderRecord>,
) -> bool {
    let mut changed = false;
    for (id, rec) in incoming {
        match target.get_mut(&id) {
            Some(existing) => {
                if existing.active != Some(true) && rec.active == Some(true) {
                    existing.active = Some(true);
                    existing.auth_note = rec.auth_note;
                    changed = true;
                }
            }
            None => {
                if rec.active == Some(true) || target.is_empty() {
                    target.insert(id, rec);
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Split a table row by runs of two or more ASCII spaces or tabs.
fn split_columns_2plus(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut cols = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes.get(i), Some(b' ' | b'\t')) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() {
            let b = bytes.get(i).copied().unwrap_or(b' ');
            if b == b'\t' {
                break;
            }
            if b == b' ' && bytes.get(i + 1) == Some(&b' ') {
                break;
            }
            i += 1;
        }
        if let Some(slice) = line.get(start..i) {
            let trimmed = slice.trim();
            if !trimmed.is_empty() {
                cols.push(trimmed);
            }
        }
    }
    cols
}

/// Extract an allowlisted, non-secret auth classification and concise note
/// from a status column (stripping commands, URLs, and arbitrary payload text).
fn classify_status_text(harness: &str, raw: &str) -> Option<(bool, String)> {
    let clean = raw.split('[').next().unwrap_or(raw).trim();
    let lower = clean.to_ascii_lowercase();
    if lower.is_empty() || lower == "local" || lower.starts_with("none needed") {
        return None;
    }
    if lower.starts_with("valid") {
        let suffix = safe_paren_detail(clean);
        let note = match suffix {
            Some(detail) => format!("{harness} · valid ({detail})"),
            None => format!("{harness} · valid"),
        };
        return Some((true, note));
    }
    if lower.starts_with("expired") {
        let suffix = safe_paren_detail(clean);
        let note = match suffix {
            Some(detail) => format!("{harness} · expired ({detail})"),
            None => format!("{harness} · expired"),
        };
        return Some((false, note));
    }
    if lower.contains("inactive")
        || lower.contains("not active")
        || lower.contains("missing")
        || lower.contains("not logged")
        || lower.contains("invalid")
    {
        return Some((false, format!("{harness} · not configured")));
    }
    if lower.contains("api key") && lower.contains("stored") {
        return Some((true, format!("{harness} · API key stored")));
    }
    if lower == "stored"
        || lower.starts_with("stored ")
        || lower == "active"
        || lower.starts_with("active ")
    {
        return Some((true, format!("{harness} · credential stored")));
    }
    None
}

/// Extract only allowlisted duration tokens inside parentheses (e.g. `3d remaining`,
/// `15d 13h ago`, `35m left`) so emails or token prefixes can never echo into `auth_note`.
fn safe_paren_detail(text: &str) -> Option<String> {
    let open = text.find('(')?;
    let rest = text.get(open + 1..)?;
    let close = rest.find(')')?;
    let inner = rest.get(..close)?;
    let mut kept: Vec<&str> = Vec::new();
    for token in inner.split_whitespace().take(4) {
        let lower = token.to_ascii_lowercase();
        let is_word = matches!(lower.as_str(), "remaining" | "left" | "ago");
        let is_duration = {
            let bytes = lower.as_bytes();
            bytes.len() >= 2
                && bytes.len() <= 6
                && bytes
                    .last()
                    .is_some_and(|u| matches!(u, b's' | b'm' | b'h' | b'd' | b'w'))
                && bytes
                    .get(..bytes.len().saturating_sub(1))
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
        };
        if is_word || is_duration {
            kept.push(token);
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(" "))
    }
}

fn parse_opencode_auth_list(stdout: &str) -> Vec<ProviderRecord> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = split_columns_2plus(trimmed);
        if cols.len() < 2 {
            continue;
        }
        let Some(&display_raw) = cols.first() else {
            continue;
        };
        let Some(&status_raw) = cols.last() else {
            continue;
        };
        let Some(id) = normalize_opencode_display_name(display_raw) else {
            continue;
        };
        let Some((active, note)) = classify_status_text("opencode", status_raw) else {
            continue;
        };
        out.push(ProviderRecord {
            id: id.to_owned(),
            active: Some(active),
            auth_note: Some(note),
            models: Vec::new(),
        });
    }
    out
}

fn parse_slash_models(stdout: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains(' ') {
            continue;
        }
        let Some((provider_raw, model_raw)) = trimmed.split_once('/') else {
            continue;
        };
        let id = canonical_provider_id(provider_raw);
        let model = model_raw.trim();
        if id.is_empty() || model.is_empty() {
            continue;
        }
        let list = map.entry(id).or_default();
        if list.len() < MAX_TARGET_MODELS && !list.iter().any(|existing| existing == model) {
            list.push(model.to_owned());
        }
    }
    map
}

fn parse_codex_login_status(stdout: &str, exit_ok: bool) -> Option<ProviderRecord> {
    let lower = stdout.to_ascii_lowercase();
    if exit_ok && lower.contains("logged in") && !lower.contains("not logged in") {
        let method = if lower.contains("chatgpt") {
            "codex · ChatGPT login"
        } else if lower.contains("api key") {
            "codex · API key"
        } else {
            "codex · logged in"
        };
        Some(ProviderRecord {
            id: "openai-codex".into(),
            active: Some(true),
            auth_note: Some(method.into()),
            models: Vec::new(),
        })
    } else if !stdout.trim().is_empty() {
        Some(ProviderRecord {
            id: "openai-codex".into(),
            active: Some(false),
            auth_note: Some("codex · not logged in".into()),
            models: Vec::new(),
        })
    } else {
        None
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeAuthStatus {
    logged_in: bool,
    #[serde(default)]
    auth_method: Option<String>,
}

fn parse_claude_auth_status_json(stdout: &str) -> Option<ProviderRecord> {
    let parsed: ClaudeAuthStatus = serde_json::from_str(stdout.trim()).ok()?;
    let note = if parsed.logged_in {
        let method = parsed
            .auth_method
            .as_deref()
            .filter(|m| !m.is_empty() && *m != "none")
            .map(|m| {
                m.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
                    .take(20)
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .filter(|s| !s.is_empty());
        match method {
            Some(m) => format!("claude · logged in ({m})"),
            None => "claude · logged in".into(),
        }
    } else {
        "claude · not logged in".into()
    };
    Some(ProviderRecord {
        id: "anthropic".into(),
        active: Some(parsed.logged_in),
        auth_note: Some(note),
        models: Vec::new(),
    })
}

fn canonical_provider_id(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" | "anthropic" => "anthropic".into(),
        "google-gemini" | "gemini" | "google" => "google".into(),
        "grok" | "grok-acp" | "xai" => "xai".into(),
        "kimi" | "kimi-acp" | "kimi-for-coding" => "kimi-for-coding".into(),
        "opencode" | "opencode-go" => "opencode-go".into(),
        "minimax" | "minimax-coding-plan" => "minimax-coding-plan".into(),
        "zai" | "zai-coding-plan" => "zai-coding-plan".into(),
        other => other.to_owned(),
    }
}

fn normalize_opencode_display_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with("alibaba coding") {
        Some("alibaba-coding-plan")
    } else if lower.starts_with("alibaba") {
        Some("alibaba")
    } else if lower == "deepseek" {
        Some("deepseek")
    } else if lower == "google" || lower.starts_with("google gemini") {
        Some("google")
    } else if lower.starts_with("google vertex") {
        Some("google-vertex")
    } else if lower.starts_with("kimi") || lower.starts_with("moonshot") {
        Some("kimi-for-coding")
    } else if lower.starts_with("minimax") {
        Some("minimax-coding-plan")
    } else if lower == "openai" {
        Some("openai")
    } else if lower.starts_with("openai codex") || lower == "codex" {
        Some("openai-codex")
    } else if lower == "xai" || lower == "x.ai" {
        Some("xai")
    } else if lower.starts_with("z.ai") || lower.starts_with("zai") {
        Some("zai-coding-plan")
    } else if lower == "anthropic" || lower.starts_with("claude") {
        Some("anthropic")
    } else if lower.starts_with("github copilot") || lower == "copilot" {
        Some("github-copilot")
    } else if lower == "groq" {
        Some("groq")
    } else if lower == "mistral" {
        Some("mistral")
    } else if lower == "openrouter" {
        Some("openrouter")
    } else if lower == "meta" || lower == "meta ai" {
        Some("meta")
    } else if lower.starts_with("opencode") {
        Some("opencode-go")
    } else {
        None
    }
}

/// Map canonical provider IDs reported by agent harnesses to their public
/// HTTPS API endpoint URLs. Local-only providers return `None`.
fn provider_endpoint(id: &str) -> Option<(&'static str, &'static str)> {
    match id {
        "anthropic" => Some(("Anthropic", "https://api.anthropic.com/v1/models")),
        "openai" => Some(("OpenAI", "https://api.openai.com/v1/models")),
        "openai-codex" => Some((
            "OpenAI Codex",
            "https://chatgpt.com/backend-api/codex/responses",
        )),
        "google" => Some((
            "Google Gemini",
            "https://generativelanguage.googleapis.com/v1beta/models",
        )),
        "google-vertex" => Some(("Google Vertex", "https://aiplatform.googleapis.com/")),
        "xai" => Some(("xAI", "https://api.x.ai/v1/models")),
        "deepseek" => Some(("DeepSeek", "https://api.deepseek.com/v1/models")),
        "groq" => Some(("Groq", "https://api.groq.com/openai/v1/models")),
        "mistral" => Some(("Mistral", "https://api.mistral.ai/v1/models")),
        "openrouter" => Some(("OpenRouter", "https://openrouter.ai/api/v1/models")),
        "meta" => Some(("Meta AI", "https://api.meta.ai/v1/models")),
        "github-copilot" => Some((
            "GitHub Copilot",
            "https://api.individual.githubcopilot.com/models",
        )),
        "kimi-for-coding" => Some(("Kimi", "https://api.kimi.com/coding/v1/models")),
        "moonshot" | "moonshotai" => Some(("Moonshot", "https://api.moonshot.ai/v1/models")),
        "alibaba-coding-plan" => Some((
            "Alibaba Coding",
            "https://coding-intl.dashscope.aliyuncs.com/v1/models",
        )),
        "alibaba" => Some((
            "Alibaba",
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models",
        )),
        "minimax-coding-plan" => Some(("MiniMax", "https://api.minimax.io/anthropic/v1/models")),
        "zai-coding-plan" => Some(("Z.AI", "https://api.z.ai/api/coding/paas/v4/models")),
        "opencode-go" => Some(("OpenCode", "https://opencode.ai/zen/v1/models")),
        "typesafe" => Some(("Typesafe", "https://api.typesafe.ai/v1/models")),
        "cloudflare" => Some((
            "Cloudflare AI",
            "https://api.cloudflare.com/client/v4/user/tokens/verify",
        )),
        _ => None,
    }
}

fn build_targets(
    mut records: Vec<ProviderRecord>,
    policy: ProbePolicy,
    catalog: Option<&crate::catalog::ModelCatalog>,
) -> Result<(Vec<ProbeTarget>, usize)> {
    // Active providers first, then highest model count, then alphabetical ID.
    records.sort_by(|a, b| {
        let rank = |active: Option<bool>| match active {
            Some(true) => 0u8,
            None => 1u8,
            Some(false) => 2u8,
        };
        rank(a.active)
            .cmp(&rank(b.active))
            .then_with(|| b.models.len().cmp(&a.models.len()))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut targets = Vec::new();
    let mut seen_urls = HashSet::new();
    let mut skipped_unmapped = 0usize;

    for rec in records {
        let Some((label, url)) = provider_endpoint(&rec.id) else {
            skipped_unmapped += 1;
            continue;
        };
        if !seen_urls.insert(url) {
            continue;
        }
        let specs = catalog
            .map(|cat| cat.enrich_models(&rec.id, &rec.models))
            .unwrap_or_default();
        let target = ProbeTarget::parse(url, Some(label), policy)?
            .with_harness_metadata(rec.active, rec.models)
            .with_auth_note(rec.auth_note.as_deref())
            .with_model_specs(specs);
        targets.push(target);
        if targets.len() >= MAX_PROBE_TARGETS {
            break;
        }
    }
    Ok((targets, skipped_unmapped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_opencode_codex_and_claude_harnesses_and_merges_models() -> Result<()> {
        let oc_auth = "\
Alibaba Coding Plan              API key                     stored
DeepSeek                         API key                     stored
MiniMax Token Plan (minimax.io)  API key                     stored
OpenAI                           OAuth                       stored
Z.AI Coding Plan                 API key                     stored
Anthropic                        OAuth                       expired (15d 13h ago) [refreshable; run: opencode auth login]
";
        let oc_models = "\
openai/gpt-5
openai/o4-mini
anthropic/claude-sonnet-4
local-llm/custom-local
";
        let oc_rows = parse_opencode_auth_list(oc_auth);
        assert_eq!(oc_rows.len(), 6);
        let models_map = parse_slash_models(oc_models);
        let mut merged = BTreeMap::new();
        merge_auth_and_models("opencode", oc_rows, models_map, &mut merged);

        let (targets, skipped) =
            build_targets(merged.into_values().collect(), ProbePolicy::default(), None)?;
        assert_eq!(skipped, 1); // local-llm skipped as unmapped
        assert_eq!(targets.len(), 6);
        let anthropic = targets
            .iter()
            .find(|t| t.label == "Anthropic")
            .ok_or("missing Anthropic")?;
        assert_eq!(anthropic.active, Some(false));
        assert_eq!(
            anthropic.auth_note.as_deref(),
            Some("opencode · expired (15d 13h ago)")
        );
        assert!(
            anthropic
                .auth_note
                .as_deref()
                .is_some_and(|n| !n.contains("auth login"))
        );
        assert_eq!(targets.last().map(|t| t.label.as_str()), Some("Anthropic"));

        let codex_ok = parse_codex_login_status("Logged in using ChatGPT\n", true)
            .ok_or("expected codex record")?;
        assert_eq!(codex_ok.active, Some(true));
        assert_eq!(codex_ok.auth_note.as_deref(), Some("codex · ChatGPT login"));

        let codex_out = parse_codex_login_status("Not logged in\n", false)
            .ok_or("expected codex logged-out record")?;
        assert_eq!(codex_out.active, Some(false));

        let claude_in = parse_claude_auth_status_json(
            r#"{"loggedIn":true,"authMethod":"oauth","apiProvider":"firstParty"}"#,
        )
        .ok_or("expected claude record")?;
        assert_eq!(claude_in.active, Some(true));
        assert_eq!(
            claude_in.auth_note.as_deref(),
            Some("claude · logged in (oauth)")
        );

        let claude_out = parse_claude_auth_status_json(r#"{"loggedIn":false,"authMethod":"none"}"#)
            .ok_or("expected claude logged-out record")?;
        assert_eq!(claude_out.active, Some(false));

        // Secondary harness upgrades an expired provider to active cleanly.
        let mut base = BTreeMap::new();
        base.insert(
            "anthropic".into(),
            ProviderRecord {
                id: "anthropic".into(),
                active: Some(false),
                auth_note: Some("opencode · expired (15d ago)".into()),
                models: vec!["claude-sonnet-4".into()],
            },
        );
        let mut secondary = BTreeMap::new();
        secondary.insert(claude_in.id.clone(), claude_in);
        assert!(merge_if_useful(&mut base, secondary));
        assert_eq!(base.get("anthropic").and_then(|r| r.active), Some(true));
        assert_eq!(base.get("anthropic").map(|r| r.models.len()), Some(1));
        Ok(())
    }

    #[test]
    fn enforces_model_cap_and_rejects_malformed_lines() {
        let mut lines =
            String::from("not-a-model-line\nwith space/model\n/missing-provider\nopenai/\n");
        for i in 0..80 {
            lines.push_str(&format!("openai/model-{i}\n"));
        }
        let parsed = parse_slash_models(&lines);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.get("openai").map(Vec::len), Some(MAX_TARGET_MODELS));
    }

    #[test]
    fn guards_against_relative_path_inactive_negation_collision_and_paren_leaks() -> Result<()> {
        // Relative or empty PATH entries must never resolve binaries from CWD.
        assert!(find_in_path_list("sh", [PathBuf::new(), PathBuf::from(".")]).is_none());

        // "inactive" and "not active" must never classify as active.
        assert_eq!(
            classify_status_text("opencode", "inactive").map(|(a, _)| a),
            Some(false)
        );
        assert_eq!(
            classify_status_text("opencode", "not active").map(|(a, _)| a),
            Some(false)
        );
        assert_eq!(
            classify_status_text("opencode", "active").map(|(a, _)| a),
            Some(true)
        );

        // Non-duration parenthetical text (e.g. key prefix or identifier) must not leak.
        let (_, note) = classify_status_text("opencode", "valid (sk-secret123 2h remaining)")
            .ok_or("expected valid status")?;
        assert_eq!(note, "opencode · valid (2h remaining)");
        assert!(!note.contains("secret"));

        // Exit-0 "Not logged in" must stay inactive.
        let codex_zero =
            parse_codex_login_status("Not logged in\n", true).ok_or("expected codex record")?;
        assert_eq!(codex_zero.active, Some(false));

        // Whitespace-only Claude auth_method must not render empty parentheses.
        let claude_ws = parse_claude_auth_status_json(r#"{"loggedIn":true,"authMethod":"   "}"#)
            .ok_or("expected claude record")?;
        assert_eq!(claude_ws.auth_note.as_deref(), Some("claude · logged in"));

        // Colliding canonical IDs keep active=true and retain models.
        let auth_rows = parse_opencode_auth_list(
            "\
Anthropic    Claude OAuth  valid (1h remaining)
Claude       Claude OAuth  expired (5d ago)
",
        );
        let models_map = parse_slash_models("anthropic/claude-sonnet-4\n");
        let mut merged = BTreeMap::new();
        merge_auth_and_models("opencode", auth_rows, models_map, &mut merged);
        let anth = merged.get("anthropic").ok_or("missing anthropic")?;
        assert_eq!(anth.active, Some(true));
        assert_eq!(anth.models, vec!["claude-sonnet-4"]);
        Ok(())
    }
}
