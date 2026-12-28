# CLI Reference

Run `wirepulse --help` for the complete flag summary. Running `wirepulse` with no subcommand opens the interactive dashboard when stdin and stdout are terminals and no one-shot output format is requested.

| Command or flag | Effect |
| --- | --- |
| `--offline` | Disable all network tests and connectivity probes. |
| `routes [--probe]` | List destinations, upload limits, and a local time-zone suggestion without sending any network probe. Add `--probe` to opt in to tiny 0/1-byte latency probes across all 7 approved routes ranked fastest first (supports `--route ID`, `--dry-run`, and exits `3` under `--offline`). |
| `--route ID` | Select a fixed endpoint (`cloudflare`, `hil`, `ash`, `nbg1`, `fsn1`, `hel1`, `sin`) for a session, or filter `history` by route ID. Regional routes cannot be combined with `--fallback`. |
| `--ipv4`, `--ipv6` | Constrain measurement sockets to IPv4 or IPv6 (mutually exclusive). |
| `--dry-run` | Preview the planned payload, stream count, IP family, retry policy, echo cap, and loaded-latency probe budget without sending traffic or writing files. |
| `--loaded-latency` | Probe HTTP latency during transfers on direct Cloudflare or `--peer` runs without `--fallback` (at most 10 zero-byte probes per direction) and compute Apple `networkQuality`-style RPM responsiveness plus Waveform bufferbloat grading (`A+`–`F`). |
| `--download-only`, `--upload-only` | Limit a one-shot run to latency plus download only or latency plus upload only (mutually exclusive). |
| `--streams N` | Split the fixed download and upload payload budgets across `1–8` parallel HTTP transfers on one-shot runs (default `1`). |
| `--peer URL` | Measure against an explicit `peer serve` origin instead of Cloudflare or regional routes (requires `--allow-local` / `--allow-insecure-http` for local HTTP peers; conflicts with `--route` and `--fallback`). |
| `peer serve` | Start a foreground, TTL-bounded HTTP/1.1 speed and SSE peer (`--bind 127.0.0.1:0`, `--allow-lan`, `--ttl-secs 10..=600`, `--max-requests 1..=200`; supports `--dry-run`, exits `3` under `--offline`). |
| `sse URL` | Measure credential-free SSE time-to-first-event, inter-event gaps, compression, and reverse-proxy buffering (`--max-events 1..=200`, zero event-body retention, supports `--dry-run` and `--prometheus`). |
| `--traceparent VALUE`, `--trace-file PATH` | Opt in to W3C Trace Context (`00-<32hex>-<16hex>-<2hex>`) on outgoing requests and write an atomic `0600` JSON trace artifact (auto-generates a valid header if only `--trace-file` is passed; exits `3` under `--no-save`). |
| `--watch SECS`, `--iterations N` | Repeat a one-shot run every `10–3600` seconds for `1–100` iterations (default `3`, never infinite), with interruptible sleep and a watch summary. |
| `--history [N]`, `history [N]` | Show the latest `N` saved runs (default 20, `0` for all). Combine with `--since`, `--until`, `--route`, `--offset`, and `--csv --csv-full`. |
| `history [N] stats [--limit N]` | Compute offline `min`, `p50`, `p95`, `max`, `mean`, `stddev`, and per-route statistics over matching saved runs (`--privacy` omits route names; supports `--json` and `--csv`). |
| `history prune --before TS` | Delete saved rows strictly earlier than `YYYY-MM-DD[ HH:MM]` and run `VACUUM`. Requires `--save` (use `--dry-run` to preview). |
| `config show [--json]` | Print every active setting and its provenance (`cli`, `env`, `config.json`, `sqlite`, or `default`) without modifying disk. |
| `--config PATH` | Load a specific JSON configuration file (overrides `WIREPULSE_CONFIG`; fails if missing). |
| `support-summary [--json]` | Print a redacted offline diagnostic block omitting IPs, ISP, location, edge, interface, VPN, exact timestamps, and file paths. |
| `--cli`, `run` | Run one test. Use `--timeout-ms` (`1`–`120000` ms) and optional `--ndjson --stream` for live progress events. |
| `probe [TARGETS...]` | Measure credential-free edge transport latency (DNS, TCP, TLS, HTTP header, warm RTT, p95/p99, jitter, loss, `transport_qos` score, and `--ndjson --stream` `http_step` events) via `--preset ai\|dev`, `--set NAME`, `--harness`, `--targets-json`, or custom URLs. Use `--count` (`1`–`30`) to set samples per target and `--hops` to add a bounded hop trace. See [Endpoint Probes](probes.md). |
| `--harness auto\|opencode\|codex\|claude` | Discover providers and models from an installed AI tool with read-only status commands. Applies to `probe` and the dashboard. |
| `--targets-json PATH\|-` | Load credential-free provider targets from a JSON file or stdin (`512 KiB` cap; unknown fields are rejected). Applies to `probe` and the dashboard; stdin (`-`) works with `probe` only. |
| `--proxy URL`, `--use-env-proxy` | Opt into an explicit `http://`/`https://` proxy or ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY` variables (strict `.no_proxy()` remains the default). Proxied runs are marked `proxied: true` and excluded from direct history baselines. |
| `--ca-cert PATH`, `--use-env-ca` | Add up to 8 PEM root CA bundles (`4 MiB` each) or honor `SSL_CERT_FILE`/`CURL_CA_BUNDLE` additively. Certificate verification is never disabled. |
| `--min-down`, `--min-up`, `--max-ping`, `--max-jitter`, `--max-loaded-delta` | Assert CI/SLA thresholds on one-shot runs or the latest matching history row. Exits `1` on breach. |
| `--simple`, `--json`, `--ndjson`, `--csv`, `--prometheus` | Select one-shot output format (`--prometheus` / `--format prometheus` emits zero-dependency OpenMetrics text on `run`, `history stats`, `probe`, `sse`, and `quota status`, honoring `--privacy`), or export saved history when paired with `history` / `--history`. |
| `--format pretty` | Human-readable one-shot report. Use `--format tui` to require dashboard mode. |
| `--doctor`, `doctor` | Check SQLite storage and terminal support. Add `--offline` to skip Cloudflare's zero-byte reachability probe, `--agent-env` to audit proxy env conflicts/`NO_PROXY` loopback coverage/CA bundles without outbound traffic, `--dual-stack` for local IPv4/IPv6/VPN inspection, and `--loopback-port PORT` for `127.0.0.1` vs `::1` listener parity. |
| `--save` | Automatically save completed results (and dashboard preference changes) for this invocation only. |
| `--no-save` | Block all history and preference writes, including manual saves, pruning, and `init`. Conflicts with `--save`. |
| `init` | Create or open the SQLite database unless `--no-save` or `--dry-run` is set. Does not enable automatic saving. |
| `version` | Print the binary version in a JSON envelope. |
| `completions <shell>`, `--man` | Write shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`) or a troff manual page to stdout. |

## Output envelopes and exit codes

JSON output uses a `wirepulse.cli/v1` envelope containing `schema`, `tool`, `version`, `status`, `exit_code`, `ok`, and `payload`, while retaining top-level object fields for direct script access.

| Exit code | Meaning |
| ---: | --- |
| `0` | Success (including clean `BrokenPipe` exit when piped to `head`). |
| `1` | Health check failed or an SLA threshold assertion was breached. |
| `2` | Invalid arguments, bad config/timestamp, or runtime failure. |
| `3` | Policy denial (`--offline` network block or missing `--save` on destructive maintenance). |
| `130` | Interrupted by `Ctrl-C` (`SIGINT`). |
| `143` | Terminated by `SIGTERM` on Unix. |

## Configuration and precedence

Settings resolve in strict order: **CLI flags → environment variables → `config.json` → SQLite preferences → built-in defaults**. Inspect active values and provenance with `wirepulse config show --offline`.

- `--config PATH` or `WIREPULSE_CONFIG` selects the JSON file (default `~/.wirepulse/config.json`). Unknown JSON keys fail with the file path. Optional `"probe_sets"` maps named target lists for `wirepulse probe --set <NAME>`.
- `--theme` and `WIREPULSE_THEME` select one of eight WCAG AA themes: `default`, `catppuccin`, `dracula`, `tokyo-night`, `nord`, `gruvbox`, `solarized-dark`, `solarized-light`.
- `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, and `TERM=dumb` control color in the dashboard; `--color` and `--no-color` override them. See [Themes, Contrast, and Color Settings](themes.md) for the full order.

Example `~/.wirepulse/config.json`:

```json
{"size":25,"theme":"default","privacy":true,"color":true,"unicode":true}
```

## Saving, clearing, and pruning history

**Automatic saving is off by default.** Opening the dashboard and changing themes or routes does not create a database.

- **Manual single-run save:** Press **W**, confirm whether profile details are included, and press **Enter** (**Esc** cancels).
- **Session auto-save:** Start with `wirepulse --save` or `wirepulse run --save`.
- **Read-only mode:** Start with `wirepulse --no-save` to block all writes.
- **Delete one row:** With `--save`, select a row and press **D**, then **Enter**.
- **Clear view / clear history:** Press **X**, check the count, and press **Enter**. Only `--save` sessions delete stored rows (with `PRAGMA secure_delete = ON` and `VACUUM`).
- **Date-based pruning:** Preview with `wirepulse history prune --before 2026-06-01 --dry-run`, then execute with `--save`.

## Routes, payloads, and loaded latency

| `--size` | Download | Upload (Cloudflare) | Upload (Regional / Fallback) |
| ---: | ---: | ---: | ---: |
| `25` | 25 MB | 10 MB | 10 MB |
| `50` | 50 MB | 20 MB | 15 MB |
| `100` | 100 MB | 25 MB | 15 MB |

| Route ID | Latency & Download | Upload |
| --- | --- | --- |
| `cloudflare` | Cloudflare edge (default) | Cloudflare |
| `hil` | Hillsboro, OR (`hil-speed.hetzner.com`) | Los Angeles (`laxspeed.sharktech.net`) |
| `ash` | Ashburn, VA (`ash-speed.hetzner.com`) | Chicago (`chispeed.sharktech.net`) |
| `nbg1` | Nuremberg, DE (`nbg1-speed.hetzner.com`) | Prague (`speedtest.cesnet.cz`) |
| `fsn1` | Falkenstein, DE (`fsn1-speed.hetzner.com`) | Prague (`speedtest.cesnet.cz`) |
| `hel1` | Helsinki, FI (`hel1-speed.hetzner.com`) | Amsterdam (`amsspeed.sharktech.net`) |
| `sin` | Singapore (`sin-speed.hetzner.com`) | Tokyo (`librespeed.a573.net`) |

A test runs one warmup probe followed by four timed latency probes (median of the middle pair, jitter from adjacent deltas), then streams download and upload in 16 KiB upload chunks with a 20 s per-chunk stall timeout. Regional latency probes enforce HTTP 206 and exactly one returned byte; regional upload replies are capped at 64 KiB.

With `--loaded-latency` (or **L** on direct Cloudflare), WirePulse sends up to 10 extra zero-byte HTTP probes per direction during active transfers, subtracting idle RTT from the loaded median when at least three samples complete. `Insights` also derives Apple `networkQuality`-style RPM responsiveness (`rpm_idle`, `rpm_download`, `rpm_upload`, `rpm_working`, `High`/`Medium`/`Low`) and a Waveform bufferbloat grade (`A+` <= 5 ms, `A` <= 30 ms, `B` <= 60 ms, `C` <= 200 ms, `D` <= 400 ms, `F` > 400 ms).

To rank routes by measured round-trip latency, run `wirepulse routes --probe` (4 tiny requests per route: 1 warmup + 3 scored; `0` payload bytes on Cloudflare, `4` bytes per regional route, `24` bytes total across all 7 routes). Add `--route ID` to probe a single route or `--dry-run --offline` to preview the exact request budget without sending traffic.

## Automation recipes

```sh
# Offline CI gate against latest saved run
wirepulse --offline history 1 --json --min-down 100 --min-up 20 --max-ping 30 --max-jitter 5

# Stream live NDJSON progress over IPv4
wirepulse run --ipv4 --ndjson --stream

# Filter saved regional history and export full diagnostics CSV
wirepulse --offline history 50 --since 2026-12-01 --until 2026-12-31 --route hil --csv --csv-full

# Generate a redacted issue-report block
wirepulse --offline support-summary
```

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `HTTP 403` during a Cloudflare test | Press **E** to choose a regional route, or relaunch with `--fallback` to permit one retry via Nuremberg/Prague. |
| `OFFLINE` banner in dashboard | Quit with **Q** and relaunch without `--offline` when ready to run a test. |
| Clipped display or `Resize to 40x12` | Enlarge the terminal to at least `40 × 12`, or run headless with `--cli` / `history`. |
| Exit code `3` | A policy denied the operation (`--offline` blocked network use, or `history prune` requires `--save`). |
| Corrupt SQLite warning in `--doctor` | Back up `~/.wirepulse/history.db` or pass `--db /path/to/new.db`. `support-summary` and `--doctor` remain safe to run. |


## Multi-account discovery, quotas, and composite routing

- `wirepulse accounts list [--provider <PROVIDER>] [--json] [--privacy]` — discover non-secret multi-account slots across 10 provider families (`google`, `anthropic`, `openai`, `xai`, `github`, `muse`, `kimi`, `alibaba`, `ollama`, `mistral`) via Tier-1 read-only CLI checks (`claude`, `opencode`, `gh`, `ollama`), symlink-checked `~/.gemini/google_accounts.json`, and the local `0600` registry (`~/.wirepulse/accounts.json`).
- `wirepulse accounts add --provider <P> --account <ID> [--tier <T>] [--active] [--remaining-pct <0-100>]` and `wirepulse accounts remove --provider <P> --account <ID>` — manage non-secret account entries in `~/.wirepulse/accounts.json` (denied with exit code `3` under `--no-save`).
- `wirepulse quota status [--provider <P>] [--json|--prometheus] [--privacy]` — inspect active quota windows, OAuth TTLs, and provenance, or emit OpenMetrics gauges (`wirepulse_provider_account_active`, `wirepulse_provider_quota_remaining_pct`, `wirepulse_provider_quota_reset_seconds`, `wirepulse_provider_oauth_ttl_seconds`).
- `wirepulse route recommend [--provider <P>] [--model <M>] [--min-quota-pct <PCT>] [--min-oauth-ttl-secs <SECS>] [--json]` — rank eligible provider/account slots by active quota headroom, OAuth TTL, plan tier, and latency policy.
