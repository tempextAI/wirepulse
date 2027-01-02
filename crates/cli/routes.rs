//! Local hints by default; opt-in `--probe` ranks approved routes by tiny latency probes.
use crate::{
    Result,
    options::{Options, Settings},
    report::json_line,
    trace_file,
};
use serde_json::json;
use std::{process::ExitCode, time::Duration};
use wirepulse_core::{Route, RouteLatencyGrant};
#[cfg(feature = "tui")]
use wirepulse_dashboard::{Endpoint, RouteMenu};

struct RouteChoice {
    id: &'static str,
    label: &'static str,
    download: &'static str,
    upload: &'static str,
    up_mb: u32,
    suggested: bool,
}

struct RoutePlan {
    basis: String,
    choices: Vec<RouteChoice>,
    #[cfg(any(feature = "tui", test))]
    cursor: usize,
    current: &'static str,
}

// A zone can span a large region. Do not infer a city or claim measured latency.
fn suggestion(zone: &str) -> Option<Route> {
    use Route::*;
    match zone {
        "America/Los_Angeles"
        | "America/Vancouver"
        | "America/Phoenix"
        | "America/Denver"
        | "America/Edmonton"
        | "America/Anchorage"
        | "America/Tijuana"
        | "Pacific/Honolulu"
        | "US/Pacific"
        | "US/Mountain" => Some(Hillsboro),
        "Europe/Helsinki" | "Europe/Tallinn" | "Europe/Riga" | "Europe/Vilnius"
        | "Europe/Stockholm" | "Europe/Oslo" | "Europe/Moscow" => Some(Helsinki),
        "Europe/Berlin" | "Europe/Prague" | "Europe/Warsaw" | "Europe/Vienna" => Some(Falkenstein),
        "Asia/Dubai" | "Asia/Jerusalem" | "Asia/Beirut" | "Asia/Riyadh" => Some(Nuremberg),
        _ => match zone.split_once('/')?.0 {
            "America" | "Brazil" | "Canada" | "US" => Some(Ashburn),
            "Europe" | "Africa" => Some(Nuremberg),
            "Asia" | "Australia" | "Indian" => Some(Singapore),
            "Pacific" if matches!(zone, "Pacific/Auckland" | "Pacific/Fiji" | "Pacific/Guam") => {
                Some(Singapore)
            }
            _ => None,
        },
    }
}

fn plan(current: Route, size: u32, private: bool) -> Result<RoutePlan> {
    let zone = if private {
        None
    } else {
        jiff::tz::TimeZone::try_system().ok()
    };
    let name = zone.as_ref().and_then(|tz| tz.iana_name());
    let suggested = name.and_then(suggestion);
    let basis = match name {
        _ if private => "Private: location hidden".to_owned(),
        Some(zone) if suggested.is_some() => format!("Time zone: {zone}"),
        _ => "Location unknown: choose a route".to_owned(),
    };
    let mut choices = Vec::with_capacity(Route::ALL.len());
    for route in Route::ALL {
        choices.push(RouteChoice {
            id: route.id(),
            label: route.label(),
            download: route.download_host(),
            upload: route.upload_host(),
            up_mb: route.payload(size)?.1,
            suggested: Some(route) == suggested,
        });
    }
    choices.sort_by_key(|item| (item.id != Route::Cloudflare.id(), !item.suggested));
    #[cfg(any(feature = "tui", test))]
    let cursor = choices
        .iter()
        .position(|item| item.id == current.id())
        .ok_or("Unknown route")?;
    Ok(RoutePlan {
        basis,
        choices,
        #[cfg(any(feature = "tui", test))]
        cursor,
        current: current.id(),
    })
}

#[cfg(feature = "tui")]
pub fn menu(current: Route, size: u32, private: bool) -> Result<RouteMenu> {
    let p = plan(current, size, private)?;
    Ok(RouteMenu {
        basis: p.basis,
        choices: p
            .choices
            .into_iter()
            .map(|c| Endpoint {
                id: c.id,
                label: c.label,
                download: c.download,
                upload: c.upload,
                up_mb: c.up_mb,
                suggested: c.suggested,
            })
            .collect(),
        cursor: p.cursor,
        current: p.current,
    })
}

pub fn routes_json(current: Route, size: u32, private: bool) -> Result<serde_json::Value> {
    let p = plan(current, size, private)?;
    let routes: Vec<_> = p
        .choices
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "label": item.label,
                "suggested": item.suggested,
                "download_host": item.download,
                "upload_host": item.upload,
                "down_mb": size,
                "up_mb": item.up_mb,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "basis": p.basis,
        "selected_route": p.current,
        "routes": routes,
    }))
}

pub fn list(settings: &Settings, structured: bool) -> Result<()> {
    let p = plan(settings.route, settings.size, settings.private)?;
    if structured {
        let routes: Vec<_> = p
            .choices
            .iter()
            .map(|item| {
                json!({
                    "id": item.id, "label": item.label, "suggested": item.suggested,
                    "download_host": item.download, "upload_host": item.upload, "up_mb": item.up_mb
                })
            })
            .collect();
        return json_line(
            &json!({"basis": p.basis, "route": p.current, "down_mb": settings.size, "routes": routes}),
        );
    }
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let sep = if settings.ascii { "|" } else { "·" };
    writeln!(
        out,
        "{} {sep} {} MB down {sep} no probes",
        p.basis, settings.size
    )?;
    for item in p.choices {
        let tag = if item.suggested { " (suggested)" } else { "" };
        let mark = if item.id == p.current { '*' } else { ' ' };
        writeln!(
            out,
            "{mark} {:<10} {:<18} {} / {} ({} MB up){tag}",
            item.id, item.label, item.download, item.upload, item.up_mb
        )?;
    }
    writeln!(
        out,
        "* Selected. Preview: wirepulse run --route ID --dry-run --offline"
    )?;
    Ok(())
}

pub(crate) async fn probe_all(args: &Options, settings: &Settings) -> Result<ExitCode> {
    // 1 warmup + 3 scored requests per route (matches wirepulse_engine::probe_route_latency).
    const REQUESTS_PER_ROUTE: u64 = 4;
    let routes = match args.route {
        Some(only) => vec![only],
        None => Route::ALL.to_vec(),
    };
    let effective_timeout = settings.timeout.min(Duration::from_secs(30));
    if args.dry_run {
        let preview_routes: Vec<_> = routes
            .iter()
            .map(|r| {
                let bytes_per_req = u64::from(*r != Route::Cloudflare);
                json!({
                    "id": r.id(),
                    "label": r.label(),
                    "download_host": r.download_host(),
                    "requests": REQUESTS_PER_ROUTE,
                    "payload_bytes": bytes_per_req * REQUESTS_PER_ROUTE,
                })
            })
            .collect();
        let total_bytes: u64 = routes
            .iter()
            .map(|r| u64::from(*r != Route::Cloudflare) * REQUESTS_PER_ROUTE)
            .sum();
        if args.output.structured() {
            json_line(&json!({
                "ok": true,
                "dry_run": true,
                "probed": false,
                "route_count": routes.len(),
                "requests_per_route": REQUESTS_PER_ROUTE,
                "total_requests": u64::try_from(routes.len()).unwrap_or(0) * REQUESTS_PER_ROUTE,
                "total_payload_bytes": total_bytes,
                "timeout_ms": effective_timeout.as_millis(),
                "ip_family": settings.ip_family.as_str(),
                "proxied": settings.transport.is_proxied(),
                "routes": preview_routes,
            }))?;
        } else {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            writeln!(
                out,
                "Dry run: would send {REQUESTS_PER_ROUTE} tiny latency probes (1 warmup + 3 scored) to each of {} route(s) ({total_bytes} payload bytes total, excluding HTTP/TLS overhead).",
                routes.len()
            )?;
            for r in &routes {
                writeln!(
                    out,
                    "  {:<10} {:<18} {}",
                    r.id(),
                    r.label(),
                    r.download_host()
                )?;
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.offline {
        return crate::denied(
            args,
            "Offline mode forbids route latency probes (use --dry-run to preview)",
        );
    }
    if args.no_save && args.trace_file.is_some() {
        return crate::denied(args, "--no-save forbids writing --trace-file");
    }
    let traceparent = trace_file::resolve_traceparent(args)?;
    let mut grant = RouteLatencyGrant::new(routes, effective_timeout)?
        .with_ip_family(settings.ip_family)
        .with_transport(settings.transport.clone());
    if let Some(tp) = traceparent.clone() {
        grant = grant.with_traceparent(tp)?;
    }
    let samples = tokio::select! {
        res = grant.run() => res?,
        stop = crate::wait_interrupt() => return Ok(ExitCode::from(stop?)),
    };
    if let (Some(path), Some(tp)) = (args.trace_file.as_deref(), traceparent.as_deref()) {
        trace_file::write_trace_file(path, tp, "routes --probe", None)?;
    }
    let fastest = samples
        .iter()
        .find(|s| s.ok && s.median_ms.is_some())
        .map(|s| s.id.as_str());
    let any_ok = fastest.is_some();
    if args.output.structured() {
        crate::report::response(
            &json!({
                "ok": any_ok,
                "probed": true,
                "fastest": fastest,
                "ip_family": settings.ip_family.as_str(),
                "proxied": settings.transport.is_proxied(),
                "routes": samples,
            }),
            u8::from(!any_ok),
        )?;
    } else {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        writeln!(out, "Route latency probe (sorted fastest first)")?;
        for s in &samples {
            let mark = if fastest == Some(s.id.as_str()) {
                '*'
            } else {
                ' '
            };
            let reading = match s.median_ms {
                Some(ms) => format!("{ms:>6.1} ms"),
                None => format!("error ({})", s.error.as_deref().unwrap_or("failed")),
            };
            writeln!(
                out,
                "{mark} {:<10} {:<18} {:<14} {}",
                s.id, s.label, reading, s.download_host
            )?;
        }
        if let Some(best) = fastest {
            writeln!(
                out,
                "* Fastest reachable route. Run: wirepulse run --route {best}"
            )?;
        }
    }
    Ok(if any_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_plan_keeps_the_selected_route_without_a_suggestion() -> Result<()> {
        let picker = plan(Route::Singapore, 50, true)?;
        assert_eq!(picker.basis, "Private: location hidden");
        assert_eq!(picker.choices.len(), Route::ALL.len());
        assert!(picker.choices.iter().all(|item| !item.suggested));
        let selected = picker
            .choices
            .get(picker.cursor)
            .ok_or("Missing selection")?;
        assert_eq!((selected.id, selected.up_mb), ("sin", 15));
        assert!(plan(Route::Singapore, 26, true).is_err());
        Ok(())
    }

    #[test]
    fn regional_hints_are_not_guesses_for_unknown_zones() {
        assert_eq!(suggestion("America/Los_Angeles"), Some(Route::Hillsboro));
        assert_eq!(suggestion("America/New_York"), Some(Route::Ashburn));
        assert_eq!(suggestion("Europe/Helsinki"), Some(Route::Helsinki));
        assert_eq!(suggestion("Asia/Tokyo"), Some(Route::Singapore));
        assert_eq!(suggestion("Etc/UTC"), None);
        assert_eq!(suggestion("UTC"), None);
    }
}
