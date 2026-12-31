# WirePulse Stdio MCP Server Guide

`wirepulse mcp` runs a zero-dependency, newline-delimited JSON-RPC 2.0 Model Context Protocol (MCP) server over standard input and output. AI coding agents can query routes, local SQLite history, proxy and CA diagnostics, and cached model metadata offline, and verify live AI endpoints or refresh `models.dev` only when the user explicitly grants permission on the command line.

![WirePulse agent workflow diagram showing MCP clients, policy gates, local 0600 caches, and opt-in endpoint probes](../assets/agent-mcp-flow.svg)

## Security and consent defaults

| Launch command | Offline tools | `endpoint_probe` / `models_verify` | `models_refresh` | Bulk speed tests |
| --- | --- | --- | --- | --- |
| `wirepulse --offline mcp` | Allowed | Denied (`dry_run: true` allowed) | Denied (`dry_run: true` allowed) | Not exposed |
| `wirepulse mcp` | Allowed | Denied (`dry_run: true` allowed) | Denied (`dry_run: true` allowed) | Not exposed |
| `wirepulse mcp --allow-probes` | Allowed | Allowed (HTTPS global edges only) | Denied (`dry_run: true` allowed) | Not exposed |
| `wirepulse mcp --allow-probes --allow-refresh` | Allowed | Allowed (HTTPS global edges only) | Allowed (`0600` atomic cache write) | Not exposed |

Safety guardrails enforced by the server:

- **Zero bulk bandwidth transfers:** Multi-megabyte speed tests (`wirepulse run`) are excluded from MCP so automated loops cannot consume metered data plans.
- **Bounded stdio framing:** Each JSON-RPC line is capped at `64 KiB` (`65,536` bytes) and sessions are capped at `10,000` messages.
- **Single-resolve SSRF pinning:** `endpoint_probe` and `models_verify` allow HTTPS global IPs only unless `--allow-local` and/or `--allow-insecure-http` are explicitly passed. Cloud metadata and link-local ranges remain blocked unconditionally.
- **Zero credentials:** No tool reads API keys, sends `Authorization` headers, or runs model inference prompts.

## Tool inventory

Protocol versions supported: `2025-11-25` (default), `2025-06-18`, `2025-03-26`, and `2024-11-05`. Every `tools/call` response returns both JSON text (`content[0].text`) and typed `structuredContent`.

| Tool | Network | Opt-in flag | Key parameters |
| --- | --- | --- | --- |
| `speed_routes` | No | None | `size_mb` (`25`, `50`, `100`), `privacy` |
| `speed_history` | No | None | `limit` (`1..=200`), `route`, `since`, `until`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `speed_stats` | No | None | `limit` (`1..=5000`, default `5000`), `route`, `since`, `until`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `speed_doctor` | No | None | `agent_env`, `dual_stack`, `privacy` |
| `models_list` | No | None | `provider`, `query`, `min_context`, `max_input_cost`, `reasoning`, `tools`, `structured`, `open_weights`, `limit` |
| `accounts_list` | No | None | `provider`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `quota_status` | No | None | `provider`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `routing_recommend` | No | None | `provider`, `model`, `min_quota_pct`, `min_oauth_ttl_secs`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `speed_statusline` | No | None | None (zero-packet offline pill and summary) |
| `speed_card` | No | None | `privacy` (default `true`; cannot override operator `--privacy`) |
| `speed_diff` | No | None | `left_id`, `right_id`, `privacy` (default `true`; cannot override operator `--privacy`) |
| `models_estimate` | No | None | `model`, `provider`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `agents` (`1..=1000`), `turns` (`1..=1000`), `alternatives` (`0..=20`) |
| `playbook_validate` | No | None | `content` (`.wirepulse.toml` or JSON playbook text, capped at `256 KiB`) |
| `models_refresh` | Yes | `--allow-refresh` | `dry_run` (`true` works offline without opt-in) |
| `endpoint_probe` | Yes | `--allow-probes` | `preset` (`ai` or `dev`), `targets`, `count` (`1..=30`), `hops`, `privacy`, `dry_run` |
| `sse_probe` | Yes | `--allow-probes` | `url`, `max_events` (`1..=200`), `timeout_ms`, `privacy`, `dry_run` |
| `models_verify` | Yes | `--allow-probes` (+ `--allow-refresh` if `refresh: true`) | `preset`, `targets`, filter fields, `count`, `hops`, `refresh`, `dry_run` |
| `tls_audit` | Yes | `--allow-probes` | `target`, `resumption`, `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |
| `proto_probe` | Yes | `--allow-probes` | `target`, `quic_udp`, `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |
| `local_probe` | Yes | `--allow-probes` | `hosts` (max `16`), `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |
| `ws_probe` | Yes | `--allow-probes` | `target`, `pings` (`1..=30`), `payload_bytes` (`0..=125`), `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |
| `path_probe` | Yes | `--allow-probes` | `target`, `doh`, `doh_url`, `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |
| `mcp_probe` | Yes | `--allow-probes` | `url` (Streamable HTTP only; stdio exec is never exposed over MCP), `privacy`, `dry_run`, `timeout_ms` (`1000..=30000`) |

## Client configuration examples

### Read-only offline profile (default)

```json
{
  "mcpServers": {
    "wirepulse": {
      "command": "wirepulse",
      "args": ["--offline", "mcp"]
    }
  }
}
```

### Active endpoint verification and on-demand catalogue refresh

```json
{
  "mcpServers": {
    "wirepulse": {
      "command": "wirepulse",
      "args": ["mcp", "--allow-probes", "--allow-refresh"]
    }
  }
}
```

## Quick stdio smoke test

```sh
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"cli-check","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | wirepulse --offline mcp
```

See [Model Verification and Agents](models-and-agents.md) and the [Rust SDK Guide](sdk.md).
