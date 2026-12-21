# Endpoint Transport Probes

`wirepulse probe` measures edge transport latency to HTTPS API hosts, package registries, and explicitly permitted local endpoints without sending API keys, request bodies, or inference payloads.

## What it measures and what it does not

| Measured | Not measured |
| --- | --- |
| DNS lookup time (`dns_ms`) | API key validity or account quota |
| Cold handshake split into TCP connect (`tcp_ms`), TLS handshake (`tls_ms`), HTTP header (`http_header_ms`), and combined `cold_ms` | Model inference queueing, time to first token (TTFT), or tokens per second |
| Warm keep-alive median RTT (`warm_median_ms`) across samples `2..=N` | Response body download time (bodies are never read) |
| Inter-sample warm jitter (`jitter_ms`) | Redirect chains (`redirect::Policy::none()`) |
| Negotiated HTTP version, IP family, status class, UTC timestamps (`started_at_utc`/`finished_at_utc`), and redacted `http_step` NDJSON streaming (`--ndjson --stream`) | Speed-test history baselines (`probe` never opens or writes `history.db`) |

Every structured report stamps `"scope": "edge_transport_only"` and `"measures_inference": false`.

Unauthenticated API edges commonly respond with `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `405 Method Not Allowed`, or `3xx` redirects. Because the TLS handshake and HTTP status line completed, `wirepulse probe` marks those responses `transport_ok: true` and classifies the HTTP code under `status_class` (`ok`, `redirect`, `auth_required`, `forbidden`, `not_found`, `method_not_allowed`, `client_error`, `server_error`).

## Previewing targets offline

Use `--dry-run` (with or without `--offline`) to inspect every resolved URL, sample count, and policy flag before sending a packet:

```sh
wirepulse probe --preset ai --offline --dry-run
wirepulse probe --preset dev --offline --dry-run --json
```

Built-in presets are static, require zero remote updates, and stay small:

| Preset | Targets |
| --- | --- |
| `ai` | `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `api.groq.com`, `api.mistral.ai`, `openrouter.ai` |
| `dev` | `api.github.com`, `crates.io`, `registry.npmjs.org`, `pypi.org` |

## Custom target lists in `config.json`

Define reusable named groups under `"probe_sets"` in `~/.wirepulse/config.json` (or a file passed via `--config PATH`):

```json
{
  "probe_sets": {
    "llm-gateways": [
      "api.anthropic.com",
      "api.openai.com",
      "generativelanguage.googleapis.com"
    ],
    "registries": [
      "https://crates.io/",
      "https://registry.npmjs.org/",
      "https://pypi.org/"
    ],
    "local-llm": [
      "http://127.0.0.1:11434/",
      "http://127.0.0.1:8000/"
    ]
  }
}
```

Run a configured set with `--set <NAME>` (combinable with positional targets or `--preset`, deduplicated and capped at `16` unique targets per invocation):

```sh
# Probe a named set with 5 HEAD samples per host over IPv4
wirepulse probe --set llm-gateways --count 5 --ipv4

# Probe local Ollama or vLLM sockets (both opt-in flags required)
wirepulse probe --set local-llm --allow-local --allow-insecure-http --ipv4
```

## Security and SSRF controls

`wirepulse probe` treats user-supplied and script-supplied hostnames as untrusted:

1. **HTTPS by default:** Plaintext `http://` targets require `--allow-insecure-http`. Other schemes, embedded credentials (`user:pass@`), queries (`?`), fragments (`#`), backslashes, whitespace, and control characters are rejected.
2. **WHATWG URL canonicalization:** Inputs parse through `reqwest::Url::parse` so non-canonical IPv4 forms (hex, integer, octal, shorthand) and IPv6 literals canonicalize identically to outbound dialing and are checked before any socket call.
3. **Single-resolve fail-closed DNS pinning:** DNS resolves once via `tokio::net::lookup_host`. Every returned address is checked against the IP policy before IP-family filtering, and a fail-closed `PinnedResolver` binds the HTTP client strictly to the validated address.
4. **Private and metadata range blocking:** Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, RFC 6598 shared/CGNAT space, and IPv6 ULA (`fc00::/7`) require `--allow-local`. Unspecified, multicast, reserved, deprecated site-local (`fec0::/10`), and link-local / cloud metadata addresses (`169.254.0.0/16`, RFC 6598 cloud metadata, `fe80::/10`, `fd00:ec2::254`) stay blocked even when `--allow-local` is set. Embedded-IPv4 IPv6 prefixes (`::ffff:0:0/96`, SIIT, IPv4-compatible, NAT64, 6to4) are unwrapped and checked against the same IPv4 policy (with local-use NAT64 `64:ff9b:1::/48` also requiring `--allow-local`).
5. **Bounded stateless execution and explicit proxy/CA opt-in:** Caps at `16` targets, `10` samples per target, `5 s` per sample, and `60 s` overall deadline; sends zero redirects, zero retries, and enforces `.no_proxy()` by default; never opens or writes `~/.wirepulse/history.db`. Opt into corporate or debugging proxies with `--proxy <URL>` or `--use-env-proxy` (per-target `NO_PROXY` rules keep bypassed targets on SSRF-pinned direct connections) and additive PEM trust roots with `--ca-cert <PATH>` or `--use-env-ca` (up to `8` files, `4 MiB` each; certificate verification is never disabled).

## Output formats and CI/SLA checks

`wirepulse probe` supports human tables, `--simple` tab-separated rows, formula-safe `--csv`, `--json` / `--ndjson` (`wirepulse.cli/v1` envelope), `--no-unicode` ASCII output, and `--privacy` (redacts `resolved_ip`).

Gate scripts or CI jobs on latency and jitter using `--max-ping` and `--max-jitter` (throughput flags such as `--min-down` are rejected on `probe`):

```sh
# Fail with exit code 1 if any target exceeds 150 ms warm median RTT or 25 ms jitter
wirepulse probe --preset dev --count 5 --max-ping 150 --max-jitter 25 --json

# Export a probe table as CSV without printing resolved IPs
wirepulse probe api.github.com crates.io --privacy --csv
```

Exit codes match the rest of WirePulse: `0` when all targets succeed and pass assertions, `1` on transport failure, runtime DNS SSRF block (`ssrf_blocked`), or SLA breach, `2` on invalid arguments or parse-time literal-IP SSRF rejection, and `3` when `--offline` denies network probes.

## Rust SDK (`ProbeGrant`)

Embed `wirepulse-core` to run bounded edge transport probes programmatically:

```rust
use std::time::Duration;
use wirepulse_core::{IpFamily, ProbeGrant, ProbePolicy, ProbeTarget};

async fn check_edge() -> Result<(), String> {
    let policy = ProbePolicy::default();
    let targets = vec![
        ProbeTarget::parse("api.github.com", Some("GitHub"), policy)?,
        ProbeTarget::parse("crates.io", Some("crates.io"), policy)?,
    ];
    let grant = ProbeGrant::new(targets, 3, IpFamily::Auto, policy, Duration::from_secs(15))?;
    let report = grant.run().await?;
    for item in report.results {
        println!("{}: ok={} warm={:?}ms", item.label, item.transport_ok, item.warm_median_ms);
    }
    Ok(())
}
```
