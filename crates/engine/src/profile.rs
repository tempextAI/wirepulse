use crate::{Profile, transfer};
use hyper_util::client::legacy::connect::HttpInfo;
use reqwest::{Client, Response, StatusCode};
use serde_json::Value;
use std::net::IpAddr;
use std::time::Duration;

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

pub(super) async fn metadata(client: &Client, origin: &str, profile: &mut Profile) {
    let Ok(mut response) = crate::cloudflare_request(client.get(format!("{origin}/meta")))
        .timeout(Duration::from_secs(3))
        .send()
        .await
    else {
        return;
    };
    if response.status() != StatusCode::OK {
        return;
    }
    let mut body = Vec::new();
    if transfer::read_body(&mut response, 32 * 1024, |chunk, _| {
        body.extend_from_slice(chunk)
    })
    .await
    .is_err()
    {
        return;
    }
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
    profile.iface.clear();
    profile.vpn.clear();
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
        let name = profile.iface.to_ascii_lowercase();
        let tunnels = [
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
        if tunnels.iter().any(|prefix| name.starts_with(prefix)) {
            profile.vpn.clone_from(&profile.iface);
        }
    }
}
