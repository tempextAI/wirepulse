# Model Verification, Endpoint Quality, and Agent Workflows

WirePulse combines terminal speed testing with a credential-free toolkit for AI operators and coding agents: query current model specifications offline, refresh the public `models.dev` catalogue on demand, and verify AI provider edge transport quality before routing requests.

## Three explicit agent stages

1. **Query local model metadata offline (`wirepulse models list`):** Sends zero network packets. Reads `~/.wirepulse/models-cache.json`, `$XDG_CACHE_HOME/opencode/models.json`, `~/.wirepulse/models.json`, or a `--targets-json` feed, then filters by provider, substring, minimum context window, maximum per-1M input price, reasoning, tool calling, structured output, or open weights.
2. **Refresh current model information on demand (`wirepulse models refresh`):** Sends one anonymous HTTPS `GET` to `https://models.dev/api.json` (`16 MiB` response cap, `15 s` timeout, zero redirects, zero retries, zero credentials), validates the JSON payload, and installs `~/.wirepulse/models-cache.json` atomically with `0600` permissions while refusing symbolic links.
3. **Verify endpoint quality and models together (`wirepulse models verify`):** Pairs single-resolve SSRF-pinned edge transport probes (DNS, TCP, TLS, cold HTTP `HEAD` header, warm keep-alive median, `p95`, `p99`, jitter, packet loss, optional `--hops`, and transparent `0–100` `transport_qos`) with the matching verified model specifications in one JSON response.

Every `probe` and `models verify` JSON payload declares `"measures_inference": false`. Transport QoS measures network reachability and stability to the provider's API edge without sending API keys or inference prompts.

## Command examples

### Offline model queries

```sh
# List cached reasoning models with tool calling, >= 200k context, <= $5/1M input
wirepulse --offline models list \
  --reasoning --tools --min-context 200000 --max-input-cost 5.0 --json

# Export all Anthropic models from local caches to CSV
wirepulse --offline --csv models list --provider anthropic

# Filter models inside a credential-free harness feed
wirepulse --offline --json --targets-json providers.json models list --structured

# Estimate multi-agent, multi-turn USD cost offline with tiered pricing and cheaper alternatives
wirepulse --offline --json models estimate \
  --model claude-sonnet-4 --input-tokens 250000 --output-tokens 10000 --agents 2 --turns 5
```

### Explicit on-demand catalogue refresh

```sh
# Preview exact URL, 16 MiB cap, and destination path with zero traffic or writes
wirepulse --offline --dry-run --json models refresh

# Download current models.dev data and update ~/.wirepulse/models-cache.json
wirepulse models refresh --json
```

Passing `--offline` or `--no-save` with `models refresh` (without `--dry-run`) exits `3` and performs no I/O.

### Combined endpoint QoS and model verification

```sh
# Preview AI preset endpoints and matching local models offline
wirepulse --offline --dry-run --json models verify --preset ai --reasoning

# Measure live edge transport QoS + matching model specs across all 7 AI preset edges
wirepulse models verify --preset ai --count 5 --max-ping 250 --json

# Refresh models.dev first, then verify Anthropic edges with hop traces
wirepulse models verify --preset ai --provider anthropic --refresh --hops --json
```

Exit codes match CI/SLA conventions: `0` when every probed endpoint succeeds and passes `--max-ping` / `--max-jitter` assertions, `1` on transport failure or SLA breach, `2` on invalid flags or target errors, and `3` when `--offline` denies a live check.

## Agent CLI and MCP preview

![Terminal capture showing wirepulse models list, models refresh dry-run, models verify dry-run, and stdio MCP tool discovery](../assets/cli-models-agent.png)

## Combining CLI, MCP, and interactive dashboard

- Press **N** in the interactive dashboard to open the Providers overlay (zero packets on open), **Enter** to inspect models with pricing and release dates, and **Enter** again for full token limits and reasoning parameters.
- Any catalogue refreshed via `wirepulse models refresh` (or MCP `models_refresh`) is immediately visible to `models list`, `models verify`, `probe`, `mcp`, and the dashboard **N** view without repeating the download.
- See [Stdio MCP Server Guide](mcp.md) for JSON-RPC 2.0 integration and [Rust SDK Guide](sdk.md) for embedding `CatalogRefreshGrant`, `ProbeGrant`, and `ModelFilter`.
