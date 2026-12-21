# Changelog

All user-visible changes to WirePulse are documented in this file.
This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Credential-free edge transport probes (`wirepulse probe`):** Stateless HTTP `HEAD` probe splitting DNS lookup (`dns_ms`), TCP connect (`tcp_ms`), TLS handshake (`tls_ms`), HTTP header (`http_header_ms`), combined `cold_ms`, warm keep-alive median (`warm_median_ms`), warm jitter (`jitter_ms`), and HTTP status class (`401`/`403`/`404`/`405`/`3xx` decoupled from `transport_ok`), with transparent offline-previewable presets (`--preset ai|dev`), user-defined `config.json` `probe_sets` (`--set <NAME>`), custom targets, `--max-ping`/`--max-jitter` SLA assertions, `--csv`/`--simple`/`--json`/`--ndjson`/`--privacy`, and single-use `wirepulse_core::ProbeGrant`.
- **Single-resolve SSRF hardening:** WHATWG URL canonicalization via `reqwest::Url::parse`, full-answer DNS validation prior to IP-family filtering, fail-closed `PinnedResolver`, explicit `--allow-local` and `--allow-insecure-http` gates, unconditional blocking of link-local/cloud metadata ranges, and IPv4-policy unwrapping across embedded-IPv4 IPv6 prefixes (`::ffff:0:0/96`, SIIT, IPv4-compatible, NAT64, 6to4).
- **Environment and dual-stack diagnostics (`wirepulse doctor --agent-env --dual-stack`):** Read-only audit of proxy environment variables, uppercase/lowercase conflicts, missing loopback `NO_PROXY` entries, and PEM/X.509 CA bundles with zero outbound traffic; ambient `proxy_env_present` on `doctor`, `support-summary`, and `probe`; local interface IPv4/IPv6/VPN inspection (`--dual-stack`); and opt-in `--loopback-port <PORT>` parity checks (`127.0.0.1` vs `::1`).
- **UTC correlation, `http_step` NDJSON streaming, and explicit proxy/CA seam:** Added RFC 3339 millisecond UTC timestamps (`started_at_utc`, `finished_at_utc`, `ts_utc`), ephemeral `run_id`, closed `ErrorClass`, and redacted `http_step` streaming under `--ndjson --stream` for both `run` and `probe`. Added opt-in `--proxy`, `--use-env-proxy`, `--ca-cert`, and `--use-env-ca` while keeping `.no_proxy()` the default, refusing `--insecure`, resolving `NO_PROXY` per target URL to preserve SSRF pinning on bypassed hosts, validating PEM certificates with `rustls::RootCertStore::add`, and isolating `proxied: true` runs from direct history baselines.
- **Documentation:** Added and updated [guides/probes.md](guides/probes.md) and [guides/cli.md](guides/cli.md) covering phase-split probes, `doctor --agent-env`/`--dual-stack`, explicit proxy/CA flags, SSRF controls, and `ProbeGrant` SDK usage.

## [1.0.0] - 2026-12-19

Initial public release of WirePulse.

### Added

- **Interactive terminal dashboard (`wirepulse`):** Responsive OpenTUI dashboard scaling from `40×12` compact sparklines to wide braille download/upload charts, with eight WCAG AA (`>= 4.5:1`) themes (`default`, `catppuccin`, `dracula`, `tokyo-night`, `nord`, `gruvbox`, `solarized-dark`, `solarized-light`), monochrome (`--no-color`), and ASCII (`--no-unicode`) modes.
- **Explicit data budget and consent controls:** Zero network traffic on startup; choose `25/10`, `50/20`, or `100/25` MB presets before starting a test, preview exact payload and probe budgets with `--dry-run`, and cancel active transfers cleanly with `Esc` or `Ctrl-C`.
- **Multi-route selection (`routes`, `--route`, **E**):** Direct Cloudflare testing plus six regional routes (`hil`, `ash`, `nbg1`, `fsn1`, `hel1`, `sin`) pairing Hetzner latency/download hosts with nearby public LibreSpeed `/backend/empty.php` upload endpoints (15 MB upload cap, 64 KiB reply cap), with an offline local time-zone suggestion and opt-in `--fallback`.
- **Latency under load (`--loaded-latency`, **L**):** Opt-in concurrent HTTP latency probing (up to 10 zero-byte probes per direction) during direct Cloudflare transfers to surface bufferbloat deltas (`+ms` and sample counts).
- **Run insights and personal baselines (**I**):** Compare any run against the median of 3–20 prior matching route+payload tests (`vs med`), inspect directional hosts, durations, retry/echo traffic, and view best/median/worst history summaries.
- **Manual-save local SQLite history:** Automatic saving is off by default; press **W** then **Enter** to save a single result, pass `--save` for automatic session saving, or `--no-save` to block all writes. Includes SQL filtering (`--since`, `--until`, `--route`, `--offset`), extended CSV export (`--csv --csv-full`), JSON/NDJSON exports, and `--save`-gated `history prune --before <TIMESTAMP>` with `PRAGMA secure_delete = ON` and `VACUUM`.
- **Automation and CI/SLA gates:** `--min-down`, `--min-up`, `--max-ping`, `--max-jitter`, and `--max-loaded-delta` threshold assertions (exit `1` on breach), live `--ndjson --stream` progress events, `--ipv4`/`--ipv6` socket selection, `config show [--json]` value provenance, and offline redacted `support-summary [--json]`.
- **Standalone Rust SDK and modular build:** Embed `wirepulse-core` and `wirepulse-engine` directly, compile pure-source headless binaries with `--no-default-features`, or link the versioned `opentui-term-abi` C static library via `opentui-term-sys`.
- **Shell completions and manual page:** Built-in `completions <shell>` (`bash`, `zsh`, `fish`, `powershell`, `elvish`) and `--man` troff manual generation.
