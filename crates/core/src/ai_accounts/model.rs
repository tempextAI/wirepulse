//! Domain types for multi-account AI provider slots and multi-window quotas.

use crate::sanitize_display_text;
use serde::{Deserialize, Serialize};

/// Maximum accounts tracked across all providers in one snapshot or registry.
pub const MAX_ACCOUNTS: usize = 256;
const MAX_ID_CHARS: usize = 96;
const MAX_LABEL_CHARS: usize = 96;

/// Ten canonical provider families supported by multi-account and quota surfaces.
pub const KNOWN_PROVIDER_FAMILIES: [&str; 10] = [
    "google",
    "anthropic",
    "openai",
    "xai",
    "github",
    "muse",
    "kimi",
    "alibaba",
    "ollama",
    "mistral",
];

const PROVIDER_ALIASES: [(&str, &str); 25] = [
    ("gemini", "google"),
    ("google-gemini", "google"),
    ("google-ai", "google"),
    ("google-ultra", "google"),
    ("antigravity", "google"),
    ("vertex", "google"),
    ("claude", "anthropic"),
    ("claude-code", "anthropic"),
    ("anthropic-claude", "anthropic"),
    ("openai-codex", "openai"),
    ("codex", "openai"),
    ("chatgpt", "openai"),
    ("grok", "xai"),
    ("supergrok", "xai"),
    ("grok1", "xai"),
    ("x.ai", "xai"),
    ("github-copilot", "github"),
    ("copilot", "github"),
    ("gh", "github"),
    ("muse-code", "muse"),
    ("kimi-for-coding", "kimi"),
    ("moonshot", "kimi"),
    ("moonshotai", "kimi"),
    ("alibaba-coding-plan", "alibaba"),
    ("mistralai", "mistral"),
];

const EXTRA_PROVIDER_ALIASES: [(&str, &str); 6] = [
    ("qwen", "alibaba"),
    ("dashscope", "alibaba"),
    ("aliyun", "alibaba"),
    ("local-ollama", "ollama"),
    ("omlx", "ollama"),
    ("vibe", "mistral"),
];

/// Canonicalize provider aliases into a stable lowercase provider family ID.
pub fn canonical_provider_id(raw: &str) -> String {
    let clean = sanitize_display_text(raw.trim(), 64).to_ascii_lowercase();
    for &(alias, canonical) in PROVIDER_ALIASES.iter().chain(EXTRA_PROVIDER_ALIASES.iter()) {
        if clean == alias {
            return canonical.to_owned();
        }
    }
    clean
}

/// Mask an account identifier (such as an email address) into a stable,
/// non-identifying fingerprint safe for `--privacy` output and Prometheus labels.
pub fn redact_identifier(raw: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in raw.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("acct-{hash:012x}")
}

/// Sanitize a stable `(provider_id, account_id)` component.
pub fn sanitize_slug(raw: &str) -> String {
    let clean = sanitize_display_text(raw.trim(), MAX_ID_CHARS);
    clean
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    OAuth,
    AcpSession,
    ApiKeyRef,
    LocalDaemon,
    None,
}

impl AuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OAuth => "oauth",
            Self::AcpSession => "acp_session",
            Self::ApiKeyRef => "api_key_ref",
            Self::LocalDaemon => "local_daemon",
            Self::None => "none",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "oauth" => Ok(Self::OAuth),
            "acp" | "acp_session" => Ok(Self::AcpSession),
            "api_key" | "api_key_ref" | "apikey" => Ok(Self::ApiKeyRef),
            "local" | "local_daemon" => Ok(Self::LocalDaemon),
            "none" => Ok(Self::None),
            other => Err(format!(
                "Unknown auth mode `{other}`; expected oauth, acp_session, api_key_ref, local_daemon, or none"
            )),
        }
    }
}

/// Subscription or entitlement tier across all 10 supported provider families.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    Free,
    Pro,
    Team,
    Max5x,
    Max20x,
    Max100x,
    Max200x,
    Max500x,
    Ultra,
    SuperGrok,
    Grok1,
    CodingPlan,
    Local,
    Unknown,
    Custom(String),
}

impl PlanTier {
    pub fn parse_str(raw: &str) -> Self {
        let norm = sanitize_display_text(raw.trim(), 48).to_ascii_lowercase();
        let compact: String = norm.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        match compact.as_str() {
            "" | "unknown" | "none" => Self::Unknown,
            "free" => Self::Free,
            "pro" | "plus" => Self::Pro,
            "team" | "business" | "enterprise" => Self::Team,
            "5x" | "max5x" | "defaultclaude5x" | "defaultclaudemax5x" => Self::Max5x,
            "20x" | "max20x" | "defaultclaude20x" | "defaultclaudemax20x" => Self::Max20x,
            "100x" | "max100x" => Self::Max100x,
            "200x" | "max200x" => Self::Max200x,
            "500x" | "max500x" => Self::Max500x,
            "ultra" | "googleultra" | "aiultra" => Self::Ultra,
            "supergrok" => Self::SuperGrok,
            "grok1" => Self::Grok1,
            "codingplan" | "copilot" | "kimi" | "alibabacodingplan" => Self::CodingPlan,
            "local" | "ollama" => Self::Local,
            _ => Self::Custom(norm),
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Free => "free",
            Self::Pro => "pro",
            Self::Team => "team",
            Self::Max5x => "max_5x",
            Self::Max20x => "max_20x",
            Self::Max100x => "100x",
            Self::Max200x => "200x",
            Self::Max500x => "500x",
            Self::Ultra => "ultra",
            Self::SuperGrok => "supergrok",
            Self::Grok1 => "grok1",
            Self::CodingPlan => "coding_plan",
            Self::Local => "local",
            Self::Unknown => "unknown",
            Self::Custom(s) => s.as_str(),
        }
    }
}

/// Non-secret provider account slot uniquely keyed by `(provider_id, account_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAccount {
    pub provider_id: String,
    pub account_id: String,
    pub display_label: String,
    pub auth_mode: AuthMode,
    pub harness_source: String,
    pub plan_tier: PlanTier,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_expires_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_ttl_secs: Option<i64>,
    pub credentials_present: bool,
}

impl ProviderAccount {
    pub fn key(&self) -> (&str, &str) {
        (self.provider_id.as_str(), self.account_id.as_str())
    }

    /// Mask account identity and display label for `--privacy` mode.
    pub fn redact(&mut self) {
        let masked = redact_identifier(&format!("{}:{}", self.provider_id, self.account_id));
        self.account_id = masked.clone();
        self.display_label = masked;
    }

    pub fn normalize(mut self) -> Self {
        self.provider_id = canonical_provider_id(&self.provider_id);
        self.account_id = sanitize_slug(&self.account_id);
        if self.account_id.is_empty() {
            self.account_id = "default".into();
        }
        self.display_label = sanitize_display_text(&self.display_label, MAX_LABEL_CHARS);
        if self.display_label.is_empty() {
            self.display_label = self.account_id.clone();
        }
        self.harness_source = sanitize_display_text(&self.harness_source, 48);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaProvenance {
    VerifiedHeader,
    VerifiedCli,
    LocalTelemetry,
    ConfiguredEstimate,
    Unavailable,
}

impl QuotaProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedHeader => "verified_header",
            Self::VerifiedCli => "verified_cli",
            Self::LocalTelemetry => "local_telemetry",
            Self::ConfiguredEstimate => "configured_estimate",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaHealth {
    Healthy,
    Low,
    Exhausted,
    ExpiredAuth,
    RateLimited,
    Unknown,
}

impl QuotaHealth {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Low => "low",
            Self::Exhausted => "exhausted",
            Self::ExpiredAuth => "expired_auth",
            Self::RateLimited => "rate_limited",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    Rolling5h,
    Daily,
    Weekly,
    Monthly,
    Rpm,
    Tpm,
    CreditsUsd,
    LocalVram,
}

impl WindowKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rolling5h => "rolling_5h",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::Rpm => "rpm",
            Self::Tpm => "tpm",
            Self::CreditsUsd => "credits_usd",
            Self::LocalVram => "local_vram",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaWindow {
    pub kind: WindowKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_secs: Option<u64>,
}

/// Active quota snapshot tied to one `(provider_id, account_id)` slot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaSnapshot {
    pub provider_id: String,
    pub account_id: String,
    pub plan_tier: PlanTier,
    pub active: bool,
    pub observed_at_utc: String,
    pub provenance: QuotaProvenance,
    pub health: QuotaHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_ttl_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<QuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl QuotaSnapshot {
    /// Minimum remaining percentage across all populated quota windows.
    pub fn min_remaining_pct(&self) -> Option<f64> {
        let mut min_val: Option<f64> = None;
        for w in &self.windows {
            if let Some(pct) = w.remaining_pct.filter(|v| v.is_finite()) {
                let clamped = pct.clamp(0.0, 100.0);
                min_val = Some(match min_val {
                    Some(prev) => prev.min(clamped),
                    None => clamped,
                });
            }
        }
        min_val
    }

    pub fn redact(&mut self) {
        self.account_id = redact_identifier(&format!("{}:{}", self.provider_id, self.account_id));
        self.note = None;
    }

    pub fn derive_health(&mut self) {
        if let Some(ttl) = self.oauth_ttl_secs
            && ttl <= 0
        {
            self.health = QuotaHealth::ExpiredAuth;
            return;
        }
        if let Some(min_pct) = self.min_remaining_pct() {
            self.health = if min_pct <= 0.0 {
                QuotaHealth::Exhausted
            } else if min_pct < 15.0 {
                QuotaHealth::Low
            } else {
                QuotaHealth::Healthy
            };
        }
    }
}
