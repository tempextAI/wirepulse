//! Read-only enrichment of discovered AI model identifiers from local
//! non-secret model catalog caches (OpenCode `models.dev` cache and optional
//! `~/.wirepulse/models.json` overrides).
//!
//! Strictly allowlists display/spec fields (pricing, context/output limits,
//! modalities, reasoning/effort options, temperature settability, tool support,
//! compat flags). Never reads credential files or deserializes secret fields.

use jiff::Timestamp;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use wirepulse_core::{MAX_TARGET_MODELS, ModelCatalogEntry, ModelCost, ModelFilter, ModelSpec};

const MAX_OPENCODE_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOCAL_OVERRIDE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct FallbackEntry {
    priority: u8,
    provider: String,
    spec: ModelSpec,
}

#[derive(Default)]
pub struct ModelCatalog {
    /// Exact `(canonical_provider_id, model_id_lower)` -> spec.
    by_provider: BTreeMap<(String, String), ModelSpec>,
    /// Normalized `(canonical_provider_id, normalized_id)` -> spec.
    by_provider_norm: BTreeMap<(String, String), ModelSpec>,
    /// Cross-provider fallback by exact lowercase model ID (first-party priority).
    by_model: BTreeMap<String, FallbackEntry>,
    /// Cross-provider fallback by normalized model ID (`.` -> `-`).
    by_model_norm: BTreeMap<String, FallbackEntry>,
}

/// Default local cache file written only when a user or agent runs `wirepulse models refresh`.
pub fn local_cache_path() -> Option<PathBuf> {
    let home = env::home_dir().filter(|p| p.is_absolute())?;
    Some(home.join(".wirepulse").join("models-cache.json"))
}

/// Count providers and models in a models.dev JSON payload.
pub fn raw_catalog_stats(bytes: &[u8]) -> std::result::Result<(usize, usize), &'static str> {
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(bytes) else {
        return Err("invalid models.dev JSON");
    };
    let mut providers = 0usize;
    let mut models = 0usize;
    for prov_val in root.values() {
        if let Some(m) = prov_val.get("models").and_then(Value::as_object)
            && !m.is_empty()
        {
            providers += 1;
            models += m.len();
        }
    }
    Ok((providers, models))
}

/// Validate and atomically save a fresh `models.dev` JSON catalogue (`0600`, symlink refusal).
pub fn write_refreshed_cache(bytes: &[u8]) -> std::result::Result<PathBuf, String> {
    let target = local_cache_path().ok_or_else(|| "No home directory".to_owned())?;
    write_refreshed_cache_to(&target, bytes)
}

fn write_refreshed_cache_to(target: &Path, bytes: &[u8]) -> std::result::Result<PathBuf, String> {
    if bytes.len() > MAX_OPENCODE_CATALOG_BYTES {
        return Err("Catalogue exceeds the 16 MiB limit".into());
    }
    let (providers, models) = raw_catalog_stats(bytes).map_err(str::to_owned)?;
    if providers == 0 || models == 0 {
        return Err("Catalogue JSON contains no provider models".into());
    }
    let parent = target
        .parent()
        .ok_or_else(|| "Invalid local cache path".to_owned())?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if !meta.file_type().is_dir() {
            return Err("Cache directory cannot be a symbolic link or non-directory".into());
        }
    } else {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .map_err(|e| format!("Cannot create cache directory: {e}"))?;
    }
    if let Ok(meta) = fs::symlink_metadata(target)
        && !meta.file_type().is_file()
    {
        return Err("Local model cache path cannot be a symbolic link".into());
    }
    let tmp_name = format!(
        ".models-cache.{}.{}.tmp",
        std::process::id(),
        Timestamp::now().as_nanosecond()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Cannot create temporary cache file: {e}"))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _removed = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing local model cache: {err}"));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _removed = fs::remove_file(&tmp_path);
        return Err(format!("Failed installing local model cache: {err}"));
    }
    Ok(target.to_path_buf())
}

/// Inspect presence and modification timestamp of `~/.wirepulse/models-cache.json`.
pub fn cache_metadata() -> (Option<PathBuf>, bool, Option<String>, Vec<&'static str>) {
    let mut sources = Vec::new();
    let path = local_cache_path();
    let mut present = false;
    let mut updated = None;
    if let Some(p) = &path
        && let Ok(meta) = fs::symlink_metadata(p)
        && meta.file_type().is_file()
    {
        present = true;
        sources.push("local models-cache.json");
        updated = meta
            .modified()
            .ok()
            .and_then(|t| Timestamp::try_from(t).ok())
            .map(|ts| ts.to_string());
    }
    if let Some(home) = env::home_dir().filter(|p| p.is_absolute()) {
        let xdg_cache = env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        if fs::symlink_metadata(xdg_cache.join("opencode").join("models.json"))
            .is_ok_and(|m| m.file_type().is_file())
        {
            sources.push("opencode models.json");
        }
        if fs::symlink_metadata(home.join(".wirepulse").join("models.json"))
            .is_ok_and(|m| m.file_type().is_file())
        {
            sources.push("wirepulse models.json");
        }
    }
    (path, present, updated, sources)
}

/// Strict `YYYY-MM-DD` or `YYYY-MM` release date validation.
pub fn release_date(spec: &ModelSpec) -> Option<&str> {
    let date = spec.release_date.as_deref()?.trim();
    let bytes = date.as_bytes();
    if bytes.len() != 7 && bytes.len() != 10 {
        return None;
    }
    if bytes.get(4) != Some(&b'-') {
        return None;
    }
    let year: u16 = date.get(0..4)?.parse().ok()?;
    let month: u8 = date.get(5..7)?.parse().ok()?;
    if !(1000..=2999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    if bytes.len() == 10 {
        if bytes.get(7) != Some(&b'-') {
            return None;
        }
        let day: u8 = date.get(8..10)?.parse().ok()?;
        if !(1..=31).contains(&day) {
            return None;
        }
    }
    Some(date)
}

/// Canonical `models.dev` key for a provider whose public list matches what it serves.
pub fn public_list_key(provider: &str) -> Option<&str> {
    match provider {
        "moonshot" | "moonshotai" => Some("moonshotai"),
        "anthropic" | "openai" | "google" | "google-vertex" | "xai" | "deepseek" | "groq"
        | "mistral" | "openrouter" | "meta" | "github-copilot" => Some(provider),
        _ => None,
    }
}

impl ModelCatalog {
    /// Load non-secret model metadata from standard local cache paths.
    /// Missing, symlinked, unreadable, oversized, or malformed files are
    /// ignored cleanly so discovery never fails.
    ///
    /// Precedence (lowest -> highest):
    /// 1. `models.dev` cache (`$XDG_CACHE_HOME/opencode/models.json`)
    /// 2. On-demand refreshed cache (`~/.wirepulse/models-cache.json`)
    /// 3. Optional user overrides (`~/.wirepulse/models.json`)
    pub fn load_local() -> Self {
        let mut catalog = Self::default();
        let Some(home) = env::home_dir().filter(|p| p.is_absolute()) else {
            return catalog;
        };

        let xdg_cache = env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        let opencode_cache = xdg_cache.join("opencode").join("models.json");
        if let Some(bytes) = read_regular_file_capped(&opencode_cache, MAX_OPENCODE_CATALOG_BYTES) {
            catalog.ingest_opencode_catalog(&bytes);
        }

        let refreshed_cache = home.join(".wirepulse").join("models-cache.json");
        if let Some(bytes) = read_regular_file_capped(&refreshed_cache, MAX_OPENCODE_CATALOG_BYTES)
        {
            catalog.ingest_opencode_catalog(&bytes);
        }

        let local_models = home.join(".wirepulse").join("models.json");
        if let Some(bytes) = read_regular_file_capped(&local_models, MAX_LOCAL_OVERRIDE_BYTES) {
            catalog.ingest_local_models(&bytes);
        }

        catalog
    }

    /// Return every deduplicated catalog entry without truncation (used by offline
    /// model lookup and swarm cost estimation).
    pub fn all_entries(&self) -> Vec<ModelCatalogEntry> {
        let mut seen = BTreeSet::new();
        let mut all = Vec::with_capacity(self.by_provider.len());
        for ((provider, _), spec) in &self.by_provider {
            let dedup_key = (provider.as_str(), spec.id.to_ascii_lowercase());
            if !seen.insert(dedup_key) {
                continue;
            }
            all.push(ModelCatalogEntry {
                provider: provider.clone(),
                spec: spec.clone(),
            });
        }
        all
    }

    /// Return filtered catalog entries ordered newest-first, deduplicating
    /// canonical aliases under the same provider.
    pub fn list_entries(&self, filter: &ModelFilter) -> (usize, Vec<ModelCatalogEntry>) {
        let mut seen = BTreeSet::new();
        let mut matched = Vec::new();
        for ((provider, _), spec) in &self.by_provider {
            let dedup_key = (provider.as_str(), spec.id.to_ascii_lowercase());
            if !seen.insert(dedup_key) {
                continue;
            }
            if !filter.matches_provider(provider) || !filter.matches(spec) {
                continue;
            }
            matched.push(ModelCatalogEntry {
                provider: provider.clone(),
                spec: spec.clone(),
            });
        }
        matched.sort_by(|a, b| {
            Reverse(release_date(&a.spec))
                .cmp(&Reverse(release_date(&b.spec)))
                .then_with(|| a.provider.cmp(&b.provider))
                .then_with(|| a.spec.id.cmp(&b.spec.id))
        });
        let total = matched.len();
        matched.truncate(filter.capped_limit());
        (total, matched)
    }

    /// Return all model IDs currently indexed for one canonical provider, newest first.
    pub fn models_for_provider(&self, provider_id: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut specs = Vec::new();
        for candidate in provider_lookup_order(provider_id) {
            for ((prov, _), spec) in &self.by_provider {
                if prov == &candidate && seen.insert(spec.id.to_ascii_lowercase()) {
                    specs.push(spec);
                }
            }
            if !specs.is_empty() {
                break;
            }
        }
        specs.sort_by(|a, b| {
            Reverse(release_date(a))
                .cmp(&Reverse(release_date(b)))
                .then_with(|| a.id.cmp(&b.id))
        });
        specs
            .into_iter()
            .take(MAX_TARGET_MODELS)
            .map(|s| s.id.clone())
            .collect()
    }

    /// Build enriched `ModelSpec` entries for every discovered model ID under a
    /// canonical provider ID (always returning an entry per ID up to the cap).
    pub fn enrich_models(&self, provider_id: &str, model_ids: &[String]) -> Vec<ModelSpec> {
        let mut out = Vec::with_capacity(model_ids.len().min(MAX_TARGET_MODELS));
        for raw_id in model_ids.iter().take(MAX_TARGET_MODELS) {
            let mut spec = self
                .lookup(provider_id, raw_id)
                .unwrap_or_else(|| ModelSpec {
                    id: raw_id.clone(),
                    ..ModelSpec::default()
                });
            // Preserve the exact model identifier reported by the harness.
            spec.id = raw_id.clone();
            if let Some(clean) = spec.sanitized() {
                out.push(clean);
            }
        }
        out
    }

    pub fn lookup(&self, provider_id: &str, model_id: &str) -> Option<ModelSpec> {
        let low = model_id.trim().to_ascii_lowercase();
        if low.is_empty() {
            return None;
        }
        let norm = normalize_model_id(&low);

        // Try exact canonical provider ID first, then known catalog aliases.
        for candidate_provider in provider_lookup_order(provider_id) {
            if let Some(spec) = self
                .by_provider
                .get(&(candidate_provider.clone(), low.clone()))
            {
                return Some(spec.clone());
            }
            if let Some(spec) = self
                .by_provider_norm
                .get(&(candidate_provider, norm.clone()))
            {
                return Some(spec.clone());
            }
        }

        // Cross-provider fallback (e.g. GitHub Copilot / OpenCode proxies).
        if let Some(entry) = self.by_model.get(&low) {
            return Some(entry.spec.clone());
        }
        if let Some(entry) = self.by_model_norm.get(&norm) {
            return Some(entry.spec.clone());
        }
        None
    }

    fn insert(&mut self, provider_id: &str, spec: ModelSpec, canonical_alias: Option<&str>) {
        let Some(clean) = spec.sanitized() else {
            return;
        };
        let pid = canonical_catalog_provider(provider_id);
        let priority = provider_fallback_priority(&pid);
        let low = clean.id.to_ascii_lowercase();
        let norm = normalize_model_id(&low);

        merge_into_provider_map(&mut self.by_provider, (pid.clone(), low.clone()), &clean);
        merge_into_provider_map(
            &mut self.by_provider_norm,
            (pid.clone(), norm.clone()),
            &clean,
        );
        insert_fallback(&mut self.by_model, low, priority, &pid, &clean);
        insert_fallback(&mut self.by_model_norm, norm, priority, &pid, &clean);

        if let Some(alias) = canonical_alias {
            let alias_low = alias.trim().to_ascii_lowercase();
            if !alias_low.is_empty() {
                let alias_norm = normalize_model_id(&alias_low);
                merge_into_provider_map(
                    &mut self.by_provider,
                    (pid.clone(), alias_low.clone()),
                    &clean,
                );
                merge_into_provider_map(
                    &mut self.by_provider_norm,
                    (pid.clone(), alias_norm.clone()),
                    &clean,
                );
                insert_fallback(&mut self.by_model, alias_low, priority, &pid, &clean);
                insert_fallback(&mut self.by_model_norm, alias_norm, priority, &pid, &clean);
            }
        }
    }

    pub fn ingest_opencode_catalog(&mut self, raw: &[u8]) {
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        for (provider_id, prov_val) in root {
            let Some(models_obj) = prov_val.get("models").and_then(Value::as_object) else {
                continue;
            };
            for (model_key, model_val) in models_obj {
                let Ok(model) = serde_json::from_value::<OpenCodeModel>(model_val.clone()) else {
                    continue;
                };
                let id = model.id.unwrap_or_else(|| model_key.clone());
                let mut effort_levels = Vec::new();
                let mut reasoning_toggle = None;
                for opt in model.reasoning_options {
                    match opt.kind.as_deref() {
                        Some("toggle") => reasoning_toggle = Some(true),
                        Some("effort") => {
                            for val in opt.values {
                                if !effort_levels.contains(&val) {
                                    effort_levels.push(val);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let cost = model.cost.and_then(OpenCodeCost::into_model_cost);
                let (context_window, max_output) = match model.limit {
                    Some(lim) => (lim.context, lim.output),
                    None => (None, None),
                };
                let (input_modalities, output_modalities) = match model.modalities {
                    Some(m) => (m.input, m.output),
                    None => (Vec::new(), Vec::new()),
                };
                let spec = ModelSpec {
                    id,
                    name: model.name,
                    family: model.family,
                    api: None,
                    description: model.description,
                    context_window,
                    max_output,
                    cost,
                    reasoning: model.reasoning,
                    effort_levels,
                    reasoning_toggle,
                    temperature: model.temperature,
                    tool_call: model.tool_call,
                    structured_output: model.structured_output,
                    attachment: model.attachment,
                    open_weights: model.open_weights,
                    input_modalities,
                    output_modalities,
                    knowledge_cutoff: model.knowledge,
                    release_date: model.release_date,
                    compat_flags: Vec::new(),
                    source: Some("models.dev cache".into()),
                };
                self.insert(&provider_id, spec, model.canonical_model_id.as_deref());
            }
        }
    }

    pub fn ingest_local_models(&mut self, raw: &[u8]) {
        let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        let Some(providers) = root.get("providers").and_then(Value::as_object) else {
            return;
        };
        for (provider_id, block_val) in providers {
            let Some(models_arr) = block_val.get("models").and_then(Value::as_array) else {
                continue;
            };
            for item in models_arr {
                if let Ok(entry) = serde_json::from_value::<LocalModelEntry>(item.clone()) {
                    self.insert(
                        provider_id,
                        entry.into_model_spec("local models.json"),
                        None,
                    );
                }
            }
        }
    }
}

fn open_regular_file_nofollow(path: &Path) -> Option<File> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const FLAGS: i32 = 0o100000 | 0o4000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        ))]
        opts.custom_flags(FLAGS);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    Some(file)
}

fn read_regular_file_capped(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let file = open_regular_file_nofollow(path)?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > u64::try_from(max_bytes).unwrap_or(u64::MAX) {
        return None;
    }
    let mut bytes = Vec::new();
    let cap = u64::try_from(max_bytes + 1).unwrap_or(u64::MAX);
    file.take(cap).read_to_end(&mut bytes).ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    Some(bytes)
}

fn merge_into_provider_map<K: Ord>(map: &mut BTreeMap<K, ModelSpec>, key: K, incoming: &ModelSpec) {
    match map.get_mut(&key) {
        Some(existing) => merge_spec(existing, incoming),
        None => {
            map.insert(key, incoming.clone());
        }
    }
}

/// First-party model vendors take priority over third-party resellers in the
/// cross-provider fallback map; entries from distinct providers never merge.
fn provider_fallback_priority(canonical_provider: &str) -> u8 {
    match canonical_provider {
        "anthropic"
        | "openai"
        | "openai-codex"
        | "google"
        | "xai"
        | "deepseek"
        | "mistral"
        | "meta"
        | "kimi-for-coding"
        | "alibaba"
        | "alibaba-coding-plan"
        | "minimax-coding-plan"
        | "zai-coding-plan" => 0,
        _ => 1,
    }
}

fn insert_fallback(
    map: &mut BTreeMap<String, FallbackEntry>,
    key: String,
    priority: u8,
    provider: &str,
    incoming: &ModelSpec,
) {
    match map.get_mut(&key) {
        Some(existing) => {
            if existing.provider == provider {
                merge_spec(&mut existing.spec, incoming);
            } else if priority < existing.priority {
                existing.priority = priority;
                existing.provider = provider.to_owned();
                existing.spec = incoming.clone();
            }
        }
        None => {
            map.insert(
                key,
                FallbackEntry {
                    priority,
                    provider: provider.to_owned(),
                    spec: incoming.clone(),
                },
            );
        }
    }
}

/// Overlay non-empty fields from a higher-precedence catalog source while
/// retaining fields only known by an earlier source.
fn merge_spec(base: &mut ModelSpec, overlay: &ModelSpec) {
    if overlay.name.is_some() {
        base.name = overlay.name.clone();
    }
    if overlay.family.is_some() {
        base.family = overlay.family.clone();
    }
    if overlay.api.is_some() {
        base.api = overlay.api.clone();
    }
    if overlay.description.is_some() {
        base.description = overlay.description.clone();
    }
    if overlay.context_window.is_some() {
        base.context_window = overlay.context_window;
    }
    if overlay.max_output.is_some() {
        base.max_output = overlay.max_output;
    }
    if let Some(inc_cost) = &overlay.cost {
        match &mut base.cost {
            Some(c) => {
                if inc_cost.input.is_some() {
                    c.input = inc_cost.input;
                }
                if inc_cost.output.is_some() {
                    c.output = inc_cost.output;
                }
                if inc_cost.cache_read.is_some() {
                    c.cache_read = inc_cost.cache_read;
                }
                if inc_cost.cache_write.is_some() {
                    c.cache_write = inc_cost.cache_write;
                }
                if inc_cost.tier_threshold_tokens.is_some() {
                    c.tier_threshold_tokens = inc_cost.tier_threshold_tokens;
                }
                if inc_cost.tier_input.is_some() {
                    c.tier_input = inc_cost.tier_input;
                }
                if inc_cost.tier_output.is_some() {
                    c.tier_output = inc_cost.tier_output;
                }
            }
            None => base.cost = Some(inc_cost.clone()),
        }
    }
    if overlay.reasoning.is_some() {
        base.reasoning = overlay.reasoning;
    }
    if !overlay.effort_levels.is_empty() {
        base.effort_levels = overlay.effort_levels.clone();
    }
    if overlay.reasoning_toggle.is_some() {
        base.reasoning_toggle = overlay.reasoning_toggle;
    }
    if overlay.temperature.is_some() {
        base.temperature = overlay.temperature;
    }
    if overlay.tool_call.is_some() {
        base.tool_call = overlay.tool_call;
    }
    if overlay.structured_output.is_some() {
        base.structured_output = overlay.structured_output;
    }
    if overlay.attachment.is_some() {
        base.attachment = overlay.attachment;
    }
    if overlay.open_weights.is_some() {
        base.open_weights = overlay.open_weights;
    }
    if !overlay.input_modalities.is_empty() {
        base.input_modalities = overlay.input_modalities.clone();
    }
    if !overlay.output_modalities.is_empty() {
        base.output_modalities = overlay.output_modalities.clone();
    }
    if overlay.knowledge_cutoff.is_some() {
        base.knowledge_cutoff = overlay.knowledge_cutoff.clone();
    }
    if overlay.release_date.is_some() {
        base.release_date = overlay.release_date.clone();
    }
    for flag in &overlay.compat_flags {
        if base.compat_flags.len() < 12 && !base.compat_flags.contains(flag) {
            base.compat_flags.push(flag.clone());
        }
    }
    if let Some(src) = &overlay.source {
        match &base.source {
            Some(prev) if !prev.contains(src.as_str()) => {
                base.source = Some(format!("{prev} + {src}"));
            }
            None => base.source = Some(src.clone()),
            _ => {}
        }
    }
}

fn canonical_catalog_provider(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" | "claude-bridge" | "anthropic" => "anthropic".into(),
        "google-gemini" | "gemini" | "google" => "google".into(),
        "grok" | "xai" => "xai".into(),
        "moonshot" | "moonshotai" | "kimi" | "kimi-for-coding" => "kimi-for-coding".into(),
        "opencode" | "opencode-go" => "opencode-go".into(),
        "minimax" | "minimax-coding-plan" => "minimax-coding-plan".into(),
        "zai" | "zai-coding-plan" => "zai-coding-plan".into(),
        other => other.to_owned(),
    }
}

fn provider_lookup_order(provider_id: &str) -> Vec<String> {
    let canonical = canonical_catalog_provider(provider_id);
    match canonical.as_str() {
        "openai" => vec!["openai".into(), "openai-codex".into()],
        "openai-codex" => vec!["openai-codex".into(), "openai".into()],
        "google-vertex" => vec!["google-vertex".into(), "google".into()],
        "alibaba-coding-plan" => vec!["alibaba-coding-plan".into(), "alibaba".into()],
        "alibaba" => vec!["alibaba".into(), "alibaba-coding-plan".into()],
        "kimi-for-coding" => vec!["kimi-for-coding".into(), "moonshotai".into()],
        "minimax-coding-plan" => vec!["minimax-coding-plan".into(), "minimax".into()],
        "zai-coding-plan" => vec!["zai-coding-plan".into(), "zai".into()],
        "opencode-go" => vec!["opencode-go".into(), "opencode".into()],
        other if !other.is_empty() => vec![other.to_owned()],
        _ => Vec::new(),
    }
}

fn normalize_model_id(low: &str) -> String {
    low.chars()
        .map(|c| if matches!(c, '.' | '_') { '-' } else { c })
        .collect()
}

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// --- Allowlisted non-secret serde schemas ---

#[derive(Deserialize)]
struct OpenCodeModel {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    canonical_model_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    family: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    cost: Option<OpenCodeCost>,
    #[serde(default)]
    limit: Option<OpenCodeLimit>,
    #[serde(default)]
    modalities: Option<OpenCodeModalities>,
    #[serde(default)]
    reasoning: Option<bool>,
    #[serde(default, deserialize_with = "null_as_default")]
    reasoning_options: Vec<OpenCodeReasoningOpt>,
    #[serde(default)]
    temperature: Option<bool>,
    #[serde(default)]
    tool_call: Option<bool>,
    #[serde(default)]
    structured_output: Option<bool>,
    #[serde(default)]
    attachment: Option<bool>,
    #[serde(default)]
    open_weights: Option<bool>,
    #[serde(default)]
    knowledge: Option<String>,
    #[serde(default)]
    release_date: Option<String>,
}

#[derive(Deserialize)]
struct OpenCodeReasoningOpt {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    values: Vec<String>,
}

#[derive(Deserialize)]
struct OpenCodeLimit {
    #[serde(default)]
    context: Option<u64>,
    #[serde(default)]
    output: Option<u64>,
}

#[derive(Deserialize)]
struct OpenCodeModalities {
    #[serde(default, deserialize_with = "null_as_default")]
    input: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    output: Vec<String>,
}

#[derive(Deserialize)]
struct OpenCodeTierCondition {
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Deserialize)]
struct OpenCodeCostTier {
    #[serde(default)]
    input: Option<f64>,
    #[serde(default)]
    output: Option<f64>,
    #[serde(default)]
    tier: Option<OpenCodeTierCondition>,
    #[serde(rename = "inputTokensAbove", default)]
    input_tokens_above: Option<u64>,
}

#[derive(Deserialize)]
struct OpenCodeCost {
    #[serde(default)]
    input: Option<f64>,
    #[serde(default)]
    output: Option<f64>,
    #[serde(default, alias = "cacheRead")]
    cache_read: Option<f64>,
    #[serde(default, alias = "cacheWrite")]
    cache_write: Option<f64>,
    #[serde(default, deserialize_with = "null_as_default")]
    tiers: Vec<OpenCodeCostTier>,
}

impl OpenCodeCost {
    fn into_model_cost(self) -> Option<ModelCost> {
        let first_tier = self.tiers.first();
        let tier_threshold_tokens = first_tier.and_then(|t| {
            t.input_tokens_above
                .or_else(|| t.tier.as_ref().and_then(|c| c.size))
        });
        let tier_input = first_tier.and_then(|t| t.input);
        let tier_output = first_tier.and_then(|t| t.output);
        ModelCost {
            input: self.input,
            output: self.output,
            cache_read: self.cache_read,
            cache_write: self.cache_write,
            tier_threshold_tokens,
            tier_input,
            tier_output,
        }
        .sanitized()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalModelEntry {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    api: Option<String>,
    #[serde(default)]
    reasoning: Option<bool>,
    #[serde(default, deserialize_with = "null_as_default")]
    input: Vec<String>,
    #[serde(default)]
    cost: Option<OpenCodeCost>,
    #[serde(default)]
    context_window: Option<u64>,
    #[serde(default)]
    max_tokens: Option<u64>,
    #[serde(default, deserialize_with = "null_as_default")]
    thinking_level_map: BTreeMap<String, Option<String>>,
    #[serde(default, deserialize_with = "null_as_default")]
    compat: BTreeMap<String, Value>,
}

impl LocalModelEntry {
    fn into_model_spec(self, source: &str) -> ModelSpec {
        let ordered = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];
        let mut effort_levels = Vec::new();
        for level in ordered {
            if let Some(Some(mapped)) = self.thinking_level_map.get(level)
                && !effort_levels.contains(mapped)
            {
                effort_levels.push(mapped.clone());
            }
        }
        for mapped in self.thinking_level_map.values().flatten() {
            if !effort_levels.contains(mapped) {
                effort_levels.push(mapped.clone());
            }
        }
        let mut compat_flags = Vec::new();
        for (key, val) in self.compat {
            if val.as_bool() == Some(true)
                && let Some(label) = friendly_compat_label(&key)
            {
                compat_flags.push(label.to_owned());
            }
        }
        ModelSpec {
            id: self.id,
            name: self.name,
            family: None,
            api: self.api,
            description: None,
            context_window: self.context_window,
            max_output: self.max_tokens,
            cost: self.cost.and_then(OpenCodeCost::into_model_cost),
            reasoning: self.reasoning,
            effort_levels,
            reasoning_toggle: None,
            temperature: None,
            tool_call: None,
            structured_output: None,
            attachment: None,
            open_weights: None,
            input_modalities: self.input,
            output_modalities: Vec::new(),
            knowledge_cutoff: None,
            release_date: None,
            compat_flags,
            source: Some(source.into()),
        }
    }
}

fn friendly_compat_label(key: &str) -> Option<&'static str> {
    match key {
        "supportsMidConvoEffort" => Some("mid-convo effort"),
        "supportsMidConvoSystemMessages" => Some("mid-convo system"),
        "supportsMidConvoToolChanges" => Some("mid-convo tools"),
        "forceAdaptiveThinking" => Some("adaptive thinking"),
        "supportsStrictTools" | "supportsStrictMode" => Some("strict tools"),
        "supportsOpenAIGrammarTools" => Some("grammar tools"),
        "supportsToolSearch" => Some("tool search"),
        "supportsExplicitPromptCacheMode" => Some("explicit prompt cache"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ingests_merges_and_protects_first_party_precedence_and_tolerance() -> crate::Result<()> {
        let mut catalog = ModelCatalog::default();
        let oc_json = br#"{
            "version": 2,
            "openai": {
                "models": {
                    "gpt-5": {
                        "id": "gpt-5",
                        "name": "GPT-5",
                        "family": "gpt",
                        "description": "General coding and reasoning model.",
                        "cost": {
                            "input": 2.0,
                            "output": 10.0,
                            "cache_read": 0.1,
                            "cache_write": 2.5,
                            "tiers": [{"input": 4.0, "output": 15.0, "tier": {"type": "context", "size": 272000}}]
                        },
                        "limit": {"context": 1050000, "output": 128000},
                        "modalities": {"input": ["text", "image", "pdf"], "output": ["text"]},
                        "reasoning": true,
                        "reasoning_options": [{"type": "effort", "values": ["low", "medium", "high", "max"]}],
                        "temperature": false,
                        "tool_call": true,
                        "structured_output": true,
                        "attachment": true,
                        "open_weights": false,
                        "knowledge": "2026-04-30",
                        "release_date": "2026-09-21"
                    }
                }
            },
            "zz-reseller": {
                "models": {
                    "gpt-5": {
                        "id": "gpt-5",
                        "cost": {"input": 99.0, "output": 199.0, "tiers": null},
                        "reasoning_options": null,
                        "limit": {"context": 32000, "output": 4096}
                    }
                }
            }
        }"#;
        let local_models = br#"{
            "providers": {
                "anthropic": {
                    "apiKey": "must-never-be-read",
                    "models": [{
                        "id": "claude-sonnet-4",
                        "name": "Claude Sonnet 4",
                        "api": "anthropic-messages",
                        "reasoning": true,
                        "input": ["text", "image"],
                        "cost": {"input": 3, "output": 15, "cacheRead": 0.3, "cacheWrite": 3.75},
                        "contextWindow": 200000,
                        "maxTokens": 64000,
                        "thinkingLevelMap": {"off": null, "high": "high", "max": "max"},
                        "compat": {"supportsMidConvoEffort": true, "supportsStrictTools": true}
                    }]
                }
            }
        }"#;

        catalog.ingest_opencode_catalog(oc_json);
        catalog.ingest_local_models(local_models);

        let copilot_gpt = catalog
            .lookup("github-copilot", "gpt-5")
            .ok_or("expected first-party fallback for github-copilot")?;
        assert_eq!(copilot_gpt.cost.as_ref().and_then(|c| c.input), Some(2.0));
        assert_eq!(copilot_gpt.context_window, Some(1_050_000));

        let sonnet = catalog
            .lookup("anthropic", "claude-sonnet-4")
            .ok_or("expected claude-sonnet-4")?;
        assert_eq!(sonnet.name.as_deref(), Some("Claude Sonnet 4"));
        assert_eq!(sonnet.context_window, Some(200_000));
        assert_eq!(sonnet.max_output, Some(64_000));
        assert_eq!(sonnet.effort_levels, vec!["high", "max"]);
        assert!(sonnet.compat_flags.contains(&"mid-convo effort".to_owned()));
        Ok(())
    }

    #[test]
    fn rejects_symlinks_and_oversized_catalog_files() -> crate::Result<()> {
        let dir = tempdir()?;
        let regular = dir.path().join("models.json");
        std::fs::write(&regular, b"{}")?;
        assert!(read_regular_file_capped(&regular, 16).is_some());
        assert!(read_regular_file_capped(&regular, 1).is_none());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&regular, &link)?;
            assert!(read_regular_file_capped(&link, 1024).is_none());
        }
        Ok(())
    }

    #[test]
    fn write_refreshed_cache_enforces_0600_symlinks_and_payload_validation() -> crate::Result<()> {
        let dir = tempdir()?;
        let valid =
            br#"{"openai":{"models":{"gpt-5":{"name":"GPT-5","limit":{"context":400000}}}}}"#;

        let target = dir.path().join("nested").join("models-cache.json");
        let written = write_refreshed_cache_to(&target, valid)?;
        assert_eq!(written, target);
        assert_eq!(fs::read(&target)?, valid);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&target)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "cache file must be 0600, got {mode:o}");
        }

        assert!(write_refreshed_cache_to(&target, b"{}").is_err());
        assert!(write_refreshed_cache_to(&target, b"not-json").is_err());
        let oversized = vec![b' '; MAX_OPENCODE_CATALOG_BYTES + 1];
        assert!(write_refreshed_cache_to(&target, &oversized).is_err());
        let parent = target.parent().ok_or("parent")?;
        let leftover_tmps = fs::read_dir(parent)?
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftover_tmps, 0);

        #[cfg(unix)]
        {
            let decoy = dir.path().join("decoy.json");
            fs::write(&decoy, b"untouched")?;
            let link_target = dir.path().join("link-cache.json");
            std::os::unix::fs::symlink(&decoy, &link_target)?;
            assert!(write_refreshed_cache_to(&link_target, valid).is_err());
            assert_eq!(fs::read(&decoy)?, b"untouched");

            let real_dir = dir.path().join("real-dir");
            fs::create_dir(&real_dir)?;
            let link_dir = dir.path().join("link-dir");
            std::os::unix::fs::symlink(&real_dir, &link_dir)?;
            assert!(write_refreshed_cache_to(&link_dir.join("models-cache.json"), valid).is_err());
            assert!(!real_dir.join("models-cache.json").exists());
        }
        Ok(())
    }
}
