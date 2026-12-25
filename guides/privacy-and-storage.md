# Privacy and Local Storage

Every network action, HTTP header, and local SQLite write in WirePulse is explicit and inspectable.

## Zero-traffic startup

Opening the dashboard, inspecting `routes`, viewing `history`, running `config show`, running `support-summary`, running `--dry-run`, or running `doctor --offline` sends zero network packets.

WirePulse performs network I/O only when you run a live measurement (`run`, `--cli`, an output format flag alone, or pressing `R` in the dashboard), trigger an on-demand endpoint probe (`probe` or pressing `N` then `R`/`A`), or run `doctor` without `--offline`.

## Exact HTTP headers by provider

Every HTTP request sets `Cache-Control: no-cache`, `Accept-Encoding: identity`, and the application `User-Agent`. Redirects are disabled (`redirect::Policy::none()`) and automatic retries are disabled.

| Provider | Requests | Extra headers | Notes |
| --- | --- | --- | --- |
| Cloudflare (`speed.cloudflare.com`) | `GET /__down?bytes=...`, `POST /__up`, optional `GET /meta` | `Referer: https://speed.cloudflare.com/` | `/meta` runs only when `--privacy` is off |
| Regional download (`<id>-speed.hetzner.com`) | `GET /100MB.bin` with `Range: bytes=0-0` (latency) and `Range: bytes=0-<N>` (download) | `Range` only (never Cloudflare `Referer`) | Uses Hetzner regional file hosts |
| Regional upload (paired LibreSpeed hosts) | `POST /backend/empty.php` with `Content-Type: application/octet-stream` | None | Capped at 15 MB upload and 64 KiB reply |
| Endpoint probes (`probe` / `N`) | `HEAD` to configured target URLs | None (zero `Authorization` or API-key headers) | Pins resolved IP against SSRF blocklist before dialing |

## Privacy mode (`--privacy` / `P`)

When `--privacy` is enabled (via CLI, `config.json`, or pressing `P` in the dashboard):

- Cloudflare `/meta` profile lookup is skipped.
- Provider, location, public IP, LAN IP, interface name, VPN interface name, edge airport code, and resolved probe IPs are omitted from output and hidden from the dashboard.
- Route suggestions skip reading the local system time zone.
- Endpoint hop traces (`--hops`) redact every intermediate and target IP while preserving hop counts and round-trip times.
- `--privacy` does not rewrite older rows already saved in SQLite and does not hide your IP address from the remote test server.

## Local SQLite storage and save modes

History and dashboard preferences live in `~/.wirepulse/history.db` (or `--db PATH`), opened with owner-only permissions (`0600` file, `0700` directory on Unix) and rejected if the path is a symbolic link.

| Mode | Flag | Automatic saves | Manual `W` save | Clear saved history (`X` / `prune`) |
| --- | --- | --- | --- | --- |
| Manual save (default) | *(none)* | Off | Allowed after confirmation | Blocked (clears screen view only) |
| Automatic save | `--save` | On | Automatic | Allowed after confirmation |
| No save | `--no-save` | Off | Blocked | Blocked (`init` and `prune` denied) |

### Schema and secure deletion

The `results` table stores `id`, `tested_at`, `ping_ms`, `jitter_ms`, `download_mbps`, `upload_mbps`, `down_mb`, `up_mb`, `isp`, `location`, `ip`, `iface`, `vpn`, `edge`, `server`, `protocol`, `lan_ip`, and `diagnostics` (JSON), indexed on `tested_at` (`idx_results_tested_at`). Preferences (`size`, `theme`, `privacy`, `trends_mode`) are stored in a separate `preferences` key-value table.

Every writable database connection sets `PRAGMA secure_delete = ON` so deleted rows overwrite freed B-tree pages with zeroes immediately. Deleting rows (`D`, `X` under `--save`, or `history prune --before`) follows up with a best-effort `VACUUM` to compact freed pages.
