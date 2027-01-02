//! Zero-credential Streamable HTTP MCP transport & schema-tax probe
//! (`wirepulse mcp-probe --url <HTTPS_URL>`).
//!
//! Strictly `#![forbid(unsafe_code)]`, single-resolve SSRF pinning, isolated OS
//! TLS root loading, zero redirects, `2 MiB` bounded body cap, `15 s` timeout,
//! and zero API keys or bearer tokens sent. Measures `initialize` -> `ping` ->
//! `tools/list` RTT, `Mcp-Session-Id` header presence, response content-type,
//! tool count, serialized schema bytes, and estimated prompt token tax.

use crate::{
    IpFamily,
    events::now_utc_rfc3339_ms,
    probe::{
        ProbeErrorClass, ProbePolicy, ProbeTarget, resolve_pinned, round1, sanitize_display_text,
    },
    transport::TransportConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Maximum JSON/SSE body accepted from a remote MCP server (`2 MiB`).
pub const MAX_MCP_PROBE_BYTES: usize = 2 * 1024 * 1024;
/// Per-step HTTP timeout for Streamable HTTP MCP probing (`8 s`).
pub const MCP_HTTP_STEP_TIMEOUT: Duration = Duration::from_secs(8);

/// Options for one single-use Streamable HTTP MCP transport probe.
#[derive(Clone, Debug, Default)]
pub struct McpHttpProbeOptions {
    pub ip_family: IpFamily,
    pub policy: ProbePolicy,
    pub transport: TransportConfig,
    pub privacy: bool,
}

/// Measured MCP transport & schema-tax report (shared shape for HTTP and stdio modes).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpProbeReport {
    pub scope: String,
    pub transport: String,
    pub target: String,
    pub observed_at_utc: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub session_id_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initialize_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools_list_ms: Option<f64>,
    pub tool_count: usize,
    pub schema_bytes: usize,
    pub estimated_token_tax: usize,
    pub dirty_stdout_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_class: Option<ProbeErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse either direct JSON-RPC or Streamable HTTP SSE (`data: {...}`) into a JSON object.
#[must_use]
pub fn extract_jsonrpc_value(raw: &[u8]) -> Option<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(raw)
        && v.is_object()
    {
        return Some(v);
    }
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(payload) = trimmed.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(payload.trim())
            && v.is_object()
        {
            return Some(v);
        }
    }
    None
}

/// Count tools and compute byte/token schema tax from a JSON-RPC `tools/list` reply.
#[must_use]
pub fn measure_tools_schema_tax(reply: &Value) -> (usize, usize, usize) {
    let Some(tools) = reply
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
    else {
        return (0, 0, 0);
    };
    let bytes = serde_json::to_vec(tools).map_or(0, |v| v.len());
    (tools.len(), bytes, bytes.div_ceil(4))
}

struct StepReply {
    status: u16,
    content_type: Option<String>,
    session_id: Option<String>,
    elapsed_ms: f64,
    json: Option<Value>,
}

async fn post_mcp_step(
    client: &reqwest::Client,
    url: &str,
    session_id: Option<&str>,
    body: &Value,
) -> Result<StepReply, (ProbeErrorClass, String)> {
    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }
    let raw_body = serde_json::to_vec(body).map_err(|e| {
        (
            ProbeErrorClass::Transport,
            format!("JSON encode error: {e}"),
        )
    })?;

    let start = Instant::now();
    let mut resp = req.body(raw_body).send().await.map_err(|e| {
        if e.is_timeout() {
            (ProbeErrorClass::Timeout, "MCP HTTP step timed out".into())
        } else if e.is_connect() {
            (
                ProbeErrorClass::Connect,
                "Cannot connect to MCP HTTP endpoint".into(),
            )
        } else {
            (ProbeErrorClass::Transport, "MCP HTTP request failed".into())
        }
    })?;
    let elapsed_ms = round1(start.elapsed().as_secs_f64() * 1000.0);
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut bytes = Vec::with_capacity(4096);
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if e.is_timeout() {
            (ProbeErrorClass::Timeout, "MCP response timed out".into())
        } else {
            (
                ProbeErrorClass::Transport,
                "MCP response body interrupted".into(),
            )
        }
    })? {
        if bytes.len().saturating_add(chunk.len()) > MAX_MCP_PROBE_BYTES {
            return Err((
                ProbeErrorClass::Transport,
                format!("MCP response exceeded {MAX_MCP_PROBE_BYTES}-byte safety cap"),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(StepReply {
        status,
        content_type,
        session_id: sid,
        elapsed_ms,
        json: extract_jsonrpc_value(&bytes),
    })
}

fn fail_mcp_http(
    target: &ProbeTarget,
    privacy: bool,
    http_status: Option<u16>,
    class: ProbeErrorClass,
    msg: String,
) -> McpProbeReport {
    McpProbeReport {
        scope: "mcp_transport_and_schema_tax".into(),
        transport: "streamable-http".into(),
        target: if privacy {
            "redacted".into()
        } else {
            target.url.clone()
        },
        observed_at_utc: now_utc_rfc3339_ms(),
        ok: false,
        http_status,
        content_type: None,
        session_id_present: false,
        protocol_version: None,
        server_name: None,
        initialize_ms: None,
        ping_ms: None,
        tools_list_ms: None,
        tool_count: 0,
        schema_bytes: 0,
        estimated_token_tax: 0,
        dirty_stdout_bytes: 0,
        error_class: Some(class),
        error: Some(msg),
    }
}

async fn build_mcp_http_client(
    target: &ProbeTarget,
    opts: &McpHttpProbeOptions,
) -> Result<reqwest::Client, (ProbeErrorClass, String)> {
    let validated = opts
        .transport
        .validate()
        .map_err(|e| (ProbeErrorClass::Tls, e.to_string()))?;
    let effective_proxy = validated
        .proxy_for_url(&target.url)
        .map_err(|e| (ProbeErrorClass::Proxy, e.to_string()))?;
    let mut base = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(MCP_HTTP_STEP_TIMEOUT)
        .timeout(MCP_HTTP_STEP_TIMEOUT)
        .user_agent(concat!("wirepulse/", env!("CARGO_PKG_VERSION")));
    if effective_proxy.is_none() {
        let (pinned, _) = resolve_pinned(target, opts.ip_family, opts.policy)
            .await
            .map_err(|(_, class, msg)| (class, msg))?;
        base = base.resolve(&target.host, pinned);
    }
    validated
        .apply_to_reqwest_with_proxy(base, effective_proxy.as_deref())
        .and_then(|b| b.build().map_err(Into::into))
        .map_err(|e| (ProbeErrorClass::Transport, e.to_string()))
}

async fn run_mcp_http_steps(
    client: &reqwest::Client,
    target: &ProbeTarget,
    privacy: bool,
) -> McpProbeReport {
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "wirepulse", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let init = match post_mcp_step(client, &target.url, None, &init_req).await {
        Ok(r) => r,
        Err((c, m)) => return fail_mcp_http(target, privacy, None, c, m),
    };
    if !(200..300).contains(&init.status) {
        return fail_mcp_http(
            target,
            privacy,
            Some(init.status),
            ProbeErrorClass::Transport,
            format!("MCP initialize returned HTTP {}", init.status),
        );
    }
    let Some(init_json) = init.json.as_ref() else {
        return fail_mcp_http(
            target,
            privacy,
            Some(init.status),
            ProbeErrorClass::Transport,
            "MCP initialize did not return a valid JSON-RPC object".into(),
        );
    };
    if init_json.get("error").is_some() || init_json.get("result").is_none() {
        return fail_mcp_http(
            target,
            privacy,
            Some(init.status),
            ProbeErrorClass::Transport,
            "MCP initialize returned a JSON-RPC error or missing result".into(),
        );
    }
    let sid = init.session_id.as_deref();
    let initialized_notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    drop(post_mcp_step(client, &target.url, sid, &initialized_notif).await);
    let ping_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {} });
    let ping_ms = post_mcp_step(client, &target.url, sid, &ping_req)
        .await
        .ok()
        .filter(|r| (200..300).contains(&r.status))
        .map(|r| r.elapsed_ms);
    let list_req = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} });
    let (tools_list_ms, tool_count, schema_bytes, estimated_token_tax) =
        match post_mcp_step(client, &target.url, sid, &list_req).await {
            Ok(r) if (200..300).contains(&r.status) => {
                if let Some(ref v) = r.json {
                    if v.get("error").is_some() {
                        return fail_mcp_http(
                            target,
                            privacy,
                            Some(r.status),
                            ProbeErrorClass::Transport,
                            "MCP tools/list returned a JSON-RPC error".into(),
                        );
                    }
                    let (cnt, bytes, tax) = measure_tools_schema_tax(v);
                    (Some(r.elapsed_ms), cnt, bytes, tax)
                } else {
                    (Some(r.elapsed_ms), 0, 0, 0)
                }
            }
            _ => (None, 0, 0, 0),
        };
    let protocol_version = init_json
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(Value::as_str)
        .map(|s| sanitize_display_text(s, 64))
        .filter(|s| !s.is_empty());
    let server_name = init_json
        .get("result")
        .and_then(|r| r.get("serverInfo"))
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str)
        .map(|s| sanitize_display_text(s, 96))
        .filter(|s| !s.is_empty());
    McpProbeReport {
        scope: "mcp_transport_and_schema_tax".into(),
        transport: "streamable-http".into(),
        target: if privacy {
            "redacted".into()
        } else {
            target.url.clone()
        },
        observed_at_utc: now_utc_rfc3339_ms(),
        ok: true,
        http_status: Some(init.status),
        content_type: init.content_type,
        session_id_present: init.session_id.is_some(),
        protocol_version,
        server_name,
        initialize_ms: Some(init.elapsed_ms),
        ping_ms,
        tools_list_ms,
        tool_count,
        schema_bytes,
        estimated_token_tax,
        dirty_stdout_bytes: 0,
        error_class: None,
        error: None,
    }
}

/// Probe a remote Streamable HTTP MCP endpoint without credentials.
pub async fn probe_mcp_http(target: &ProbeTarget, opts: &McpHttpProbeOptions) -> McpProbeReport {
    match build_mcp_http_client(target, opts).await {
        Ok(client) => run_mcp_http_steps(&client, target, opts.privacy).await,
        Err((class, msg)) => fail_mcp_http(target, opts.privacy, None, class, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mcp_http_probe_measures_initialize_ping_and_schema_tax_on_loopback()
    -> Result<(), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (ct, body) = if req.contains("\"initialize\"") {
                    (
                        "application/json",
                        r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"mock-mcp","version":"1.0"}}}"#,
                    )
                } else if req.contains("notifications/initialized") {
                    ("application/json", "")
                } else if req.contains("\"ping\"") {
                    (
                        "application/json",
                        r#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
                    )
                } else {
                    (
                        "text/event-stream",
                        "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"alpha\",\"description\":\"Read alpha\",\"inputSchema\":{\"type\":\"object\"}},{\"name\":\"beta\",\"description\":\"Read beta\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n",
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nMcp-Session-Id: sess-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let target = ProbeTarget::parse(&format!("http://{addr}/mcp"), None, policy)?;
        let rep = probe_mcp_http(
            &target,
            &McpHttpProbeOptions {
                policy,
                privacy: true,
                ..McpHttpProbeOptions::default()
            },
        )
        .await;
        let _ = server.await;

        assert!(rep.ok, "unexpected failure: {:?}", rep.error);
        assert!(rep.session_id_present);
        assert_eq!(rep.protocol_version.as_deref(), Some("2025-11-25"));
        assert_eq!(rep.server_name.as_deref(), Some("mock-mcp"));
        assert_eq!(rep.tool_count, 2);
        assert!(rep.schema_bytes > 40);
        assert_eq!(rep.estimated_token_tax, rep.schema_bytes.div_ceil(4));
        assert_eq!(rep.target, "redacted");
        Ok(())
    }

    #[tokio::test]
    async fn mcp_http_probe_rejects_non_mcp_html_200_response() -> Result<(), String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = "<html><body>Captive Portal</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let policy = ProbePolicy {
            allow_local: true,
            allow_insecure_http: true,
        };
        let target = ProbeTarget::parse(&format!("http://{addr}/mcp"), None, policy)?;
        let rep = probe_mcp_http(
            &target,
            &McpHttpProbeOptions {
                policy,
                ..McpHttpProbeOptions::default()
            },
        )
        .await;
        let _ = server.await;
        assert!(!rep.ok);
        assert_eq!(rep.error_class, Some(ProbeErrorClass::Transport));
        Ok(())
    }

    #[test]
    fn extract_jsonrpc_and_measure_tools_schema_tax_handle_json_sse_and_invalid()
    -> Result<(), String> {
        let direct =
            br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","description":"d"}]}}"#;
        let parsed = extract_jsonrpc_value(direct).ok_or("expected direct JSON-RPC object")?;
        let (count, bytes, tokens) = measure_tools_schema_tax(&parsed);
        assert_eq!(count, 1);
        assert!(bytes > 10);
        assert_eq!(tokens, bytes.div_ceil(4));

        let sse =
            b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[]}}\n\n";
        let sse_val = extract_jsonrpc_value(sse).ok_or("expected SSE JSON-RPC object")?;
        assert_eq!(measure_tools_schema_tax(&sse_val), (0, 2, 1));

        // Negative controls: non-object JSON, garbage bytes, and missing tools field.
        assert!(extract_jsonrpc_value(b"[1,2,3]").is_none());
        assert!(extract_jsonrpc_value(b"not-json").is_none());
        assert_eq!(
            measure_tools_schema_tax(&serde_json::json!({"ok": true})),
            (0, 0, 0)
        );
        Ok(())
    }
}
