# CI, Automation, and SLA Gating Guide

WirePulse evaluates network quality budgets directly from the CLI and exits with code `1` whenever any configured threshold fails. Every automation pattern below uses explicit payload caps, structured JSON (`schema: "wirepulse.cli/v1"`), and zero hidden writes unless `--save` is passed.

## 1. Threshold Flags and Exit Codes

Pass one or more SLA flags on `wirepulse run` (live measurement) or `wirepulse history` (offline check against the latest matching saved row):

| Flag | JSON metric | Pass condition | Missing / non-finite metric |
| --- | --- | --- | --- |
| `--min-down <MBPS>` | `download_mbps` | `actual >= threshold` | Fails (`passed: false`) |
| `--min-up <MBPS>` | `upload_mbps` | `actual >= threshold` | Fails (`passed: false`) |
| `--max-ping <MS>` | `ping_ms` | `actual <= threshold` | Fails (`passed: false`) |
| `--max-jitter <MS>` | `jitter_ms` | `actual <= threshold` | Fails (`passed: false`) |
| `--max-loaded-delta <MS>` | `loaded_delta_ms` | `max(down_delta, up_delta) <= threshold` | Fails (`passed: false`) |

- Exit `0`: all checks passed (`"ok": true`, `"assertions": { "passed": true, ... }`).
- Exit `1`: one or more thresholds breached (`"ok": false`, `"status": "error"`, `"assertions": { "passed": false, ... }`), or transport/validation failure.
- Negative or non-finite threshold arguments fail immediately before any network traffic is sent.

## 2. Dry-Run Verification (Zero Network Traffic)

Validate route selection, IP family, and exact payload budget in CI or local scripts before scheduling live checks:

```sh
wirepulse run --offline --dry-run --size 25 --route hil --ipv4 --json
```

Expected fields include `"dry_run": true`, `"payload_mb": 35`, `"download_host": "hil-speed.hetzner.com"`, `"upload_host": "laxspeed.sharktech.net"`, `"ip_family": "ipv4"`, and `"saved": false`.

## 3. One-Shot SLA Gate with `jq`

Run a bounded 25/10 MB measurement over IPv4, enforce throughput and bufferbloat limits, and extract any failed checks with `jq`:

```sh
#!/usr/bin/env sh
set -eu

OUT="$(wirepulse run --size 25 --ipv4 --loaded-latency --no-save --json \
  --min-down 100 --min-up 20 --max-ping 35 --max-jitter 10 --max-loaded-delta 80)" || RC=$?
RC="${RC:-0}"

if [ "$RC" -ne 0 ]; then
  printf '%s\n' "$OUT" | jq -r '
    .assertions.checks[]
    | select(.passed == false)
    | "BREACH \(.metric): actual=\(.actual) required \(.op) \(.threshold)"' >&2
  exit 1
fi

printf '%s\n' "$OUT" | jq -r '"PASS down=\(.runs[0].download_mbps // .download_mbps) Mbps ping=\(.runs[0].ping_ms // .ping_ms) ms"'
```

For offline checks against an existing SQLite history database (zero network traffic):

```sh
wirepulse --offline history 1 --json \
  --min-down 100 --min-up 20 --max-ping 35 --max-jitter 10 --max-loaded-delta 80
```

Each failed threshold appears under `.assertions.checks[]`:

```json
{
  "assertions": {
    "passed": false,
    "checks": [
      { "metric": "download_mbps", "op": ">=", "threshold": 500.0, "actual": 349.28, "passed": false },
      { "metric": "loaded_delta_ms", "op": "<=", "threshold": 50.0, "actual": 71.0, "passed": false }
    ]
  },
  "exit_code": 1,
  "ok": false,
  "status": "error"
}
```

## 4. Streaming Live Progress (`--ndjson --stream`)

Consume phase progress and final results line by line without waiting for completion:

```sh
wirepulse run --size 25 --no-save --ndjson --stream \
  | jq -c '{event, phase, progress, ping_ms, download_mbps, upload_mbps, ok}'
```

Progress lines carry `"event": "progress"` with `phase`, `status`, `progress` (`0.0`–`1.0`), `ping_ms`, `download_mbps`, and `upload_mbps`. Interrupting with `Ctrl-C` or `SIGTERM` emits `"event": "cancelled"` (`"ok": false`); completion emits `"event": "result"` with full metrics and any `"assertions"` block.

## 5. Scheduled Monitoring Recipes

Keep scheduled runs small (`--size 25` = 35 MB decimal payload per run), pass `--privacy` when ISP/IP storage is unnecessary, and cap database retention with `--save`-gated pruning.

### Unix `cron` (hourly check + weekly 90-day prune)

```cron
# Hourly 25/10 MB check saved to dedicated monitoring database
0 * * * * /usr/local/bin/wirepulse run --size 25 --save --privacy --db /var/lib/wirepulse/monitor.db --json --min-down 100 --max-ping 40 >> /var/log/wirepulse.ndjson 2>&1

# Weekly pruning of rows older than 90 days (runs PRAGMA secure_delete = ON and VACUUM)
15 3 * * 0 /usr/local/bin/wirepulse --offline --save --db /var/lib/wirepulse/monitor.db history prune --before "$(date -u -d '90 days ago' '+%Y-%m-%d 00:00')"
```

### Linux `systemd` Timer

`/etc/systemd/system/wirepulse-sla.service`:

```ini
[Unit]
Description=WirePulse bounded SLA check
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/wirepulse run --size 25 --save --privacy --db /var/lib/wirepulse/monitor.db --json --min-down 100 --min-up 20 --max-ping 40
```

`/etc/systemd/system/wirepulse-sla.timer`:

```ini
[Unit]
Description=Run WirePulse SLA check every 4 hours

[Timer]
OnCalendar=00/4:00:00
RandomizedDelaySec=5m
Persistent=true

[Install]
WantedBy=timers.target
```

### macOS `launchd` Agent

Save as `~/Library/LaunchAgents/com.example.wirepulse-sla.plist` (every 4 hours, `StartInterval = 14400`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.example.wirepulse-sla</string>
  <key>ProgramArguments</key>
  <array>
    <string>/opt/homebrew/bin/wirepulse</string>
    <string>run</string>
    <string>--size</string>
    <string>25</string>
    <string>--save</string>
    <string>--privacy</string>
    <string>--json</string>
    <string>--min-down</string>
    <string>100</string>
    <string>--max-ping</string>
    <string>40</string>
  </array>
  <key>StartInterval</key>
  <integer>14400</integer>
  <key>StandardOutPath</key>
  <string>/tmp/wirepulse-sla.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/wirepulse-sla.err</string>
</dict>
</plist>
```

## 6. Exporting Filtered Reports for Incidents

Export a bounded window to CSV with full route, duration, and loaded-latency columns without touching the network:

```sh
wirepulse --offline history 500 \
  --since "2026-12-01 00:00" \
  --until "2026-12-20 23:59" \
  --route cloudflare \
  --csv --csv-full > wirepulse-window.csv
```

All CSV fields neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, and leading tabs) automatically.
