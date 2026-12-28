//! Multi-account AI provider discovery, active quota tracking, `0600` non-secret
//! account registry, and composite route recommendation.
//!
//! Security model:
//! - Tier 1 (delegated discovery): invokes installed local CLI tools through
//!   `crate::proc_contain` with strict timeouts and byte caps, and reads only
//!   explicitly non-secret account index files (`~/.gemini/google_accounts.json`)
//!   with symlink refusal. Never reads OAuth tokens, API keys, or Keychain items.
//! - Tier 2 (`0600` registry): stores strictly non-secret account metadata and
//!   optional operator-configured quota bounds with `#[serde(deny_unknown_fields)]`.
//! - Tier 3 (header parsing): provides pure parsers for `anthropic-ratelimit-*`
//!   and `x-ratelimit-*` response headers without performing unapproved egress.

pub mod discovery;
pub mod model;
pub mod parsers;
pub mod registry;
pub mod routing;

pub use discovery::{DiscoveryOptions, DiscoveryReport, discover_accounts_and_quotas};
pub use model::{
    AuthMode, KNOWN_PROVIDER_FAMILIES, MAX_ACCOUNTS, PlanTier, ProviderAccount, QuotaHealth,
    QuotaProvenance, QuotaSnapshot, QuotaWindow, WindowKind, canonical_provider_id,
    redact_identifier,
};
pub use parsers::{
    parse_acp_accounts, parse_claude_auth_status_json, parse_gemini_google_accounts_json,
    parse_gh_auth_status, parse_ollama_ps_json, parse_opencode_auth_list, parse_rate_limit_headers,
};
pub use registry::{
    AccountRegistry, MAX_REGISTRY_BYTES, RegistryAccountInput, default_registry_path,
    load_registry, load_registry_from, save_registry, save_registry_to,
};
pub use routing::{RouteCandidate, RouteRecommendation, RoutingPolicy, score_routes};

#[cfg(test)]
mod tests;
