# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `1.0.x` | Supported |

## Reporting a Vulnerability

Do not post security or privacy findings in public issues or pull requests. Send a private report to **no-reply@tempext.com**, or use GitHub Private Vulnerability Reporting (**Security → Report a vulnerability**) on this repository.

Include the WirePulse version, operating system, expected behavior, observed impact, and the smallest safe reproduction. Use synthetic data. Never include credentials, personal IP addresses, ISP names, raw history databases, or full network captures.

## Security and Privacy Boundaries

- **No background or startup traffic:** Opening the dashboard, running `routes`, `history`, `config show`, `support-summary`, `--dry-run`, or `--doctor --offline` sends zero network requests.
- **Explicit transfer triggers:** Only pressing **R** in the dashboard, invoking `run` / `--cli`, or passing a standalone one-shot output flag starts a speed test. `--doctor` without `--offline` sends a zero-byte connectivity probe to Cloudflare.
- **Provider exposure:** Live tests contact Cloudflare by default (sending `Referer: https://speed.cloudflare.com/` only to Cloudflare alongside `User-Agent: wirepulse/<version>`). Selecting a regional route contacts Hetzner for latency and download and the paired public LibreSpeed `/backend/empty.php` server for upload, with a 15 MB upload cap and 64 KiB reply cap.
- **Opt-in fallback:** Only `--fallback` plus an HTTP 403 refusal during a Cloudflare measurement permits one retry through Nuremberg (`nbg1-speed.hetzner.com`) and Prague (`speedtest.cesnet.cz`), capped at 15 MB upload.
- **Opt-in loaded latency:** Only `--loaded-latency` or pressing **L** on direct Cloudflare permits at most 10 additional zero-byte HTTP probes per transfer direction.
- **Privacy and local storage:** `--offline` blocks all network access. `--privacy` skips profile discovery and redacts output, though live transfers still expose your source IP to the chosen test provider. Automatic saving is off by default; pressing **W** then **Enter** saves one completed result, `--save` enables automatic saving for that invocation, and `--no-save` forbids all disk writes. Protect `~/.wirepulse/history.db` as private data; deletions use SQLite `PRAGMA secure_delete = ON` followed by `VACUUM`.
- **Memory safety and dependency hygiene:** Application, engine, core SDK, and dashboard crates enforce `#![forbid(unsafe_code)]`; raw C-ABI bindings live strictly inside `crates/opentui-term-sys`. Dependencies are audited with `cargo deny check` and carry zero copyleft-only crates.
