use crate::{
    Profile,
    events::{ErrorClass, EventEmitter, StepRecord},
    transfer,
};
use hyper_util::client::legacy::connect::HttpInfo;
use reqwest::{Client, Response, StatusCode};
use serde_json::Value;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const VPN_TUNNEL_PREFIXES: [&str; 19] = [
    "utun",
    "tun",
    "tap",
    "wg",
    "awg",
    "tailscale",
    "ipsec",
    "xfrm",
    "vti",
    "zt",
    "nordlynx",
    "nordtun",
    "proton",
    "mullvad",
    "cscotun",
    "gpd",
    "cloudflarewarp",
    "warp",
    "nebula",
];

pub(crate) fn is_vpn_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VPN_TUNNEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

// Allow names, not terminal controls, line breaks, bidi overrides or markup.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric() || " .,&()-_/+'’".contains(*c))
        .take(96)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn field(data: &Value, key: &str) -> String {
    data.get(key)
        .and_then(Value::as_str)
        .map_or_else(String::new, clean)
}

fn edge(colo: &Value) -> String {
    if let Some(code) = colo.as_str() {
        return clean(code);
    }
    let mut code = field(colo, "iata");
    if code.is_empty() {
        code = field(colo, "code");
    }
    let city = field(colo, "city");
    match (code.is_empty(), city.is_empty()) {
        (true, _) => city,
        (_, true) => code,
        _ => format!("{code} ({city})"),
    }
}

pub(super) async fn metadata(
    client: &Client,
    origin: &str,
    host: &str,
    proxied: bool,
    profile: &mut Profile,
    events: &EventEmitter,
) {
    let start = Instant::now();
    let mut response = match crate::cloudflare_request(client.get(format!("{origin}/meta")))
        .timeout(crate::time_limit(Duration::from_secs(3)))
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let class = crate::classify_reqwest_error(&err, proxied).class();
            events.emit(StepRecord {
                phase: "meta",
                method: "GET",
                host,
                http_status: None,
                bytes: 0,
                duration: start.elapsed(),
                error_class: Some(class),
            });
            return;
        }
    };
    let status = response.status();
    if status != StatusCode::OK {
        events.emit(StepRecord {
            phase: "meta",
            method: "GET",
            host,
            http_status: Some(status.as_u16()),
            bytes: 0,
            duration: start.elapsed(),
            error_class: Some(ErrorClass::HttpStatus),
        });
        return;
    }
    let mut body = Vec::new();
    if let Err(err) = transfer::read_body(&mut response, 32 * 1024, |chunk, _| {
        body.extend_from_slice(chunk)
    })
    .await
    {
        events.emit(StepRecord {
            phase: "meta",
            method: "GET",
            host,
            http_status: Some(status.as_u16()),
            bytes: u64::try_from(body.len()).unwrap_or(u64::MAX),
            duration: start.elapsed(),
            error_class: Some(err.class()),
        });
        return;
    }
    events.emit(StepRecord {
        phase: "meta",
        method: "GET",
        host,
        http_status: Some(status.as_u16()),
        bytes: u64::try_from(body.len()).unwrap_or(u64::MAX),
        duration: start.elapsed(),
        error_class: None,
    });
    let Ok(data) = serde_json::from_slice::<Value>(&body) else {
        return;
    };
    let org = field(&data, "asOrganization");
    let asn = match data.get("asn") {
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Some(Value::String(s)) => s.trim().trim_start_matches("AS").parse::<u32>().ok(),
        _ => None,
    };
    profile.isp = match asn {
        Some(n) if org.is_empty() => format!("AS{n}"),
        Some(n) => format!("{org} (AS{n})"),
        None => org,
    };
    profile.location = ["city", "region", "country"]
        .iter()
        .map(|key| field(&data, key))
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(ip) = data
        .get("clientIp")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        profile.ip = ip.to_string();
    }
    if let Some(colo) = data.get("colo") {
        profile.edge = edge(colo);
    }
}

pub(super) fn connection(profile: &mut Profile, response: &Response, private: bool) {
    profile.protocol = format!("{:?}", response.version());
    if private {
        return;
    }
    // Use the actual socket route, not the first enumerated interface or a
    // second connection to an unrelated DNS service.
    profile.lan_ip.clear();
    profile.lan_ip.shrink_to_fit();
    profile.iface.clear();
    profile.iface.shrink_to_fit();
    profile.vpn.clear();
    profile.vpn.shrink_to_fit();
    let Some(socket) = response.extensions().get::<HttpInfo>() else {
        return;
    };
    let family = if socket.remote_addr().is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    };
    profile.protocol = format!("{:?} ({family})", response.version());
    let ip = socket.local_addr().ip();
    profile.lan_ip = ip.to_string();
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return;
    };
    if let Some(interface) = interfaces.iter().find(|iface| iface.ip() == ip) {
        profile.iface = clean(&interface.name);
        if is_vpn_interface(&profile.iface) {
            profile.vpn.clone_from(&profile.iface);
        }
    }
}
