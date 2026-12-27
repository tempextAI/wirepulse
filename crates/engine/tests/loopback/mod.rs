mod fixture;
mod loaded;

use crate::{
    Endpoints, Error, ErrorClass, IpFamily, Mode, Profile, Progress, ProxyMode, Route, RunOptions,
    Session, TransferDirection, TransportConfig, client,
    events::EventEmitter,
    latency, measure_at, ping, probe_at, run_at_with_options, time_limit,
    transfer::{Transfers, read_body},
};
use fixture::{Fixture, exercise};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const PING: &str = "GET /__down?bytes=0";

#[test]
fn median_averages_middle_pair_and_jitter_uses_request_order() {
    assert_eq!(latency([10.0, 90.0, 30.0, 20.0]), (25.0, 50.0));
}

#[tokio::test]
async fn full_decimal_payloads_and_live_progress_without_private_data() -> TestResult {
    for (size, down, up) in [
        (25, 25_000_000, 10_000_000),
        (50, 50_000_000, 20_000_000),
        (100, 100_000_000, 25_000_000),
    ] {
        let fixture = Fixture::new().await?;
        let (tx, mut rx) = watch::channel(Progress::default());
        let server = async {
            let mut get = fixture.download(down).await?;
            sleep(Duration::from_millis(40)).await;
            get.data(down).await?;
            let mut post = fixture.request("POST /__up").await?;
            post.read_payload(up).await?;
            sleep(Duration::from_millis(40)).await;
            post.reply(200, "ok").await
        };
        let observer = async {
            let mut previous = 0.0;
            let mut live_down = false;
            let mut live_up = false;
            const MAX_UPDATES: usize = 2000;
            for _ in 0..MAX_UPDATES {
                if rx.changed().await.is_err() {
                    break;
                }
                let p = rx.borrow_and_update();
                let monotonic = (previous..=1.0).contains(&p.progress);
                assert!(monotonic);
                previous = p.progress;
                assert!(!p.status.is_empty());
                live_down |= p.phase == "download" && p.download_mbps.is_some();
                live_up |= p.phase == "upload" && p.upload_mbps.is_some();
                for field in [
                    &p.profile.ip,
                    &p.profile.isp,
                    &p.profile.location,
                    &p.profile.lan_ip,
                    &p.profile.iface,
                    &p.profile.vpn,
                    &p.profile.edge,
                ] {
                    assert!(field.is_empty());
                }
            }
            assert!(live_down && live_up);
            rx.borrow().clone()
        };
        let client = async {
            tokio::join!(
                measure_at(size, true, false, tx, fixture.endpoints()),
                observer
            )
        };
        let (outcome, last) = exercise(server, client).await?;
        let m = outcome?;
        assert_eq!((m.down_mb, m.up_mb), (down as f64 / 1e6, up as f64 / 1e6));
        assert!(m.ping_ms > 0.0 && m.jitter_ms >= 0.0);
        // Request latency and the wait for the upload acknowledgement both count.
        assert!(m.download_mbps > 0.0 && m.download_mbps <= m.down_mb * 8.0 / 0.04);
        assert!(m.upload_mbps > 0.0 && m.upload_mbps <= m.up_mb * 8.0 / 0.04);
        let diagnostics = m.diagnostics.ok_or("missing transfer data")?;
        assert!(diagnostics.loaded.is_none());
        assert!(!diagnostics.retry);
        assert_eq!(
            (
                diagnostics.prior_download_bytes,
                diagnostics.prior_upload_bytes
            ),
            (0, 0)
        );
        assert_eq!(diagnostics.echo_bytes, 2);
        assert!((m.download_mbps * diagnostics.download_ms - m.down_mb * 8000.0).abs() < 1e-6);
        assert!((m.upload_mbps * diagnostics.upload_ms - m.up_mb * 8000.0).abs() < 1e-6);
        assert!(fixture.no_requests().await?);
        assert_eq!(last.phase, "done");
        assert_eq!(last.progress, 1.0);
        assert_eq!(last.ping_ms, Some(m.ping_ms));
        assert_eq!(last.download_mbps, Some(m.download_mbps));
        assert_eq!(last.upload_mbps, Some(m.upload_mbps));
        for samples in [last.down_samples, last.up_samples] {
            let bounded = (1..=64).contains(&samples.len());
            assert!(bounded);
            assert!(samples.iter().all(|v| v.is_finite() && *v > 0.0));
        }
    }
    Ok(())
}

#[tokio::test]
async fn only_cloudflare_metadata_and_clean_profile() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        let data = r#"{"asOrganization":"Example\u001b\n\u202eNet","asn":64512,"city":"São Paulo","country":"BR","clientIp":"192.0.2.1","colo":{"iata":"GRU","city":"São Paulo"}}"#;
        let mut meta = fixture.request("GET /meta").await?;
        assert!(
            meta.head
                .contains("\r\nreferer: https://speed.cloudflare.com/\r\n")
        );
        meta.reply(200, data).await?;
        let mut down = fixture.download(25_000_000).await?;
        assert!(
            down.head
                .contains("\r\nreferer: https://speed.cloudflare.com/\r\n")
        );
        down.data(25_000_000).await?;
        let mut post = fixture.request("POST /__up").await?;
        assert!(
            post.head
                .contains("\r\nreferer: https://speed.cloudflare.com/\r\n")
        );
        post.read_payload(10_000_000).await?;
        post.reply(204, "").await
    };
    let m = exercise(
        server,
        measure_at(25, false, false, tx, fixture.endpoints()),
    )
    .await??;
    let p = m.profile;
    assert!(p.isp.contains("AS64512") && p.isp.contains("Example"));
    assert!(!p.isp.chars().any(char::is_control) && !p.isp.contains('\u{202e}'));
    assert_eq!(p.location, "São Paulo, BR");
    assert_eq!(p.ip, "192.0.2.1");
    assert_eq!(p.lan_ip, "127.0.0.1");
    assert!(!p.iface.is_empty());
    assert!(p.edge.contains("GRU"));
    assert!(p.protocol.contains("HTTP/1.1"));
    assert_eq!(rx.borrow().profile.isp, p.isp);
    Ok(())
}

#[tokio::test]
async fn oversized_metadata_without_content_length_is_cut_off_and_optional() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        let mut meta = fixture.request("GET /meta").await?;
        meta.raw("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"asOrganization\":\"untrusted\"}")
            .await?;
        meta.raw(&" ".repeat(65_537)).await?;
        // Keep this socket open: a reader waiting for EOF cannot reach the ping promptly.
        timeout(time_limit(Duration::from_secs(2)), fixture.request(PING))
            .await??
            .reply(502, "")
            .await
    };
    let result = exercise(server, measure_at(25, false, true, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(crate::Error::Http(502))));
    assert!(rx.borrow().profile.isp.is_empty());
    Ok(())
}

#[tokio::test]
async fn interruption_on_connect_identifies_the_regional_provider() -> TestResult {
    // Close during the handshake. A non-listening port can time out instead.
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let origin = format!("https://{}", listener.local_addr()?);
    let server = async {
        let (mut stream, peer) = listener.accept().await?;
        assert!(peer.ip().is_loopback());
        stream.read_exact(&mut [0; 1]).await?;
        Ok(())
    };
    let fixture = Fixture::new().await?;
    let mut endpoints = fixture.for_route(Route::Helsinki);
    endpoints.hetzner = &origin;
    let (tx, rx) = watch::channel(Progress::default());
    let result = exercise(server, measure_at(25, true, false, tx, endpoints)).await?;
    assert!(matches!(result, Err(Error::Connect)), "{result:?}");
    assert_eq!(
        rx.borrow().status,
        "Hetzner latency failed. Cannot connect. Check network access"
    );
    assert!(fixture.no_requests().await?);
    Ok(())
}

#[tokio::test]
async fn interruption_before_headers_does_not_trigger_fallback() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        drop(fixture.request(PING).await?);
        Ok(())
    };
    let result = exercise(server, measure_at(25, true, true, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(Error::Transport)));
    assert_eq!(rx.borrow().phase, "error");
    assert_eq!(
        rx.borrow().status,
        "Cloudflare latency failed. Request interrupted. Try again later"
    );
    assert!(fixture.no_requests().await?);
    Ok(())
}

#[tokio::test]
async fn interruption_on_shared_upload_discards_profile_and_rates() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture
            .request("GET /meta")
            .await?
            .reply(200, r#"{"city":"Redacted"}"#)
            .await?;
        fixture.request(PING).await?.reply(403, "").await?;
        fixture.regional_pings().await?;
        fixture
            .request("GET /hetzner/100MB.bin")
            .await?
            .data(25_000_000)
            .await?;
        let mut post = fixture
            .request("POST /librespeed/backend/empty.php")
            .await?;
        post.read_payload(10_000_000).await?;
        post.raw("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nprivate")
            .await
    };
    let result = exercise(server, measure_at(25, false, true, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(Error::ReplyInterrupted)));
    assert!(fixture.no_requests().await?);
    let last = rx.borrow();
    assert_eq!(last.phase, "error");
    assert_eq!(
        last.status,
        "LibreSpeed upload failed. Reply interrupted. Try again later"
    );
    assert!(last.profile.location.is_empty() && last.profile.server.is_empty());
    assert!(last.ping_ms.is_none() && last.download_mbps.is_none() && last.upload_mbps.is_none());
    assert!(last.down_samples.is_empty() && last.up_samples.is_empty());
    Ok(())
}

#[tokio::test]
async fn reject_short_truncated_and_oversized_downloads() -> TestResult {
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntiny",
        "HTTP/1.1 200 OK\r\nContent-Length: 25000000\r\n\r\ntiny",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntiny\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 25000001\r\n\r\n",
    ] {
        let fixture = Fixture::new().await?;
        let (tx, rx) = watch::channel(Progress::default());
        let server = async { fixture.download(25_000_000).await?.raw(response).await };
        let result = exercise(server, measure_at(25, true, true, tx, fixture.endpoints())).await?;
        assert!(result.is_err());
        let last = rx.borrow();
        assert_eq!(last.phase, "error");
        assert!(last.status.starts_with("Cloudflare download failed. "));
        if response.contains("25000000") {
            assert!(matches!(result, Err(Error::ReplyInterrupted)));
            assert!(last.status.contains("Reply interrupted"));
        }
        assert!(last.download_mbps.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn early_success_or_truncated_upload_reply_cannot_complete() -> TestResult {
    for early in [true, false] {
        let fixture = Fixture::new().await?;
        let (tx, rx) = watch::channel(Progress::default());
        let server = async {
            fixture.download(25_000_000).await?.data(25_000_000).await?;
            let mut post = fixture.request("POST /__up").await?;
            if early {
                post.reply(200, "ok").await?;
                sleep(Duration::from_millis(100)).await;
                Ok(())
            } else {
                post.read_payload(10_000_000).await?;
                post.raw("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nok")
                    .await
            }
        };
        let result = exercise(server, measure_at(25, true, false, tx, fixture.endpoints())).await?;
        assert!(result.is_err());
        let last = rx.borrow();
        assert_eq!(last.phase, "error");
        assert!(last.status.starts_with("Cloudflare upload failed. "));
        assert_eq!(last.progress, 0.0);
        assert!(last.download_mbps.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn dropping_the_future_closes_an_in_flight_download_or_upload() -> TestResult {
    for upload in [false, true] {
        let fixture = Fixture::new().await?;
        let (tx, rx) = watch::channel(Progress::default());
        let partial = async {
            let mut get = fixture.download(25_000_000).await?;
            if upload {
                get.data(25_000_000).await?;
                let mut post = fixture.request("POST /__up").await?;
                post.stream.read_exact(&mut [0_u8; 256]).await?;
                Ok::<_, Box<dyn std::error::Error>>(post)
            } else {
                get.raw("HTTP/1.1 200 OK\r\nContent-Length: 25000000\r\n\r\npartial")
                    .await?;
                sleep(Duration::from_millis(10)).await;
                Ok(get)
            }
        };
        let mut socket = tokio::select! {
            request = timeout(time_limit(Duration::from_secs(5)), partial) => request??,
            _ = measure_at(25, true, false, tx, fixture.endpoints()) => return Err("completed before cancellation".into()),
        };
        assert!(rx.has_changed().is_err());
        assert_eq!(
            rx.borrow().phase,
            if upload { "upload" } else { "download" }
        );
        let mut sink = tokio::io::sink();
        let drained = timeout(
            time_limit(Duration::from_secs(2)),
            tokio::io::copy(&mut socket.stream, &mut sink),
        )
        .await?;
        match drained {
            Ok(n) => assert!(n < 10_000_000 - 256),
            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
        }
    }
    Ok(())
}

#[tokio::test]
async fn fallback_requires_both_permission_and_403_and_redirects_are_errors() -> TestResult {
    for (code, opt_in) in [(403, false), (429, true), (302, true)] {
        let fixture = Fixture::new().await?;
        let (tx, _) = watch::channel(Progress::default());
        let server = async {
            fixture
                .request(PING)
                .await?
                .raw(&format!(
                    "HTTP/1.1 {code} Denied\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n"
                ))
                .await
        };
        let result = exercise(
            server,
            measure_at(25, true, opt_in, tx, fixture.endpoints()),
        )
        .await?;
        assert!(matches!(result, Err(crate::Error::Http(n)) if n == code));
    }
    Ok(())
}

#[tokio::test]
async fn forbidden_download_identifies_the_failed_step_without_leaking_the_body() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture
            .download(25_000_000)
            .await?
            .reply(403, "private")
            .await
    };
    let result = exercise(server, measure_at(25, true, false, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    let last = rx.borrow();
    assert_eq!(last.phase, "error");
    assert_eq!(
        last.status,
        "HTTP 403: Cloudflare download. Wait or restart with --fallback"
    );
    assert!(last.ping_ms.is_none());
    Ok(())
}

#[tokio::test]
async fn alternate_refusal_names_the_provider_and_stops() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture.request(PING).await?.reply(403, "").await?;
        let mut probe = fixture.regional_ping().await?;
        assert_eq!(rx.borrow().status, "Connecting to Hetzner after HTTP 403");
        probe.reply(403, "").await
    };
    let result = exercise(server, measure_at(25, true, true, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    assert_eq!(rx.borrow().status, "HTTP 403: Hetzner latency. Try later");
    Ok(())
}

#[tokio::test]
async fn alternate_upload_refusal_clears_partial_download() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture.request(PING).await?.reply(403, "").await?;
        fixture.regional_pings().await?;
        fixture
            .request("GET /hetzner/100MB.bin")
            .await?
            .data(25_000_000)
            .await?;
        let mut post = fixture
            .request("POST /librespeed/backend/empty.php")
            .await?;
        post.read_payload(10_000_000).await?;
        post.reply(403, "denied").await
    };
    let result = exercise(server, measure_at(25, true, true, tx, fixture.endpoints())).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    let last = rx.borrow();
    assert_eq!(last.status, "HTTP 403: LibreSpeed upload. Try later");
    assert!(last.download_mbps.is_none());
    assert!(last.down_samples.is_empty());
    Ok(())
}

#[test]
fn public_origins_use_https_and_the_selected_region_or_legacy_fallback() {
    for route in Route::ALL {
        let origins = Endpoints::for_route(route);
        assert_eq!(origins.primary, route);
        assert_eq!(origins.cloudflare, "https://speed.cloudflare.com");
        let region = if route == Route::Cloudflare {
            "nbg1"
        } else {
            route.id()
        };
        assert_eq!(
            origins.hetzner,
            format!("https://{region}-speed.hetzner.com")
        );
        let expected_upload = if route == Route::Cloudflare {
            crate::FALLBACK.upload_origin()
        } else {
            route.upload_origin()
        };
        assert_eq!(origins.upload, expected_upload);
    }
}

#[tokio::test]
async fn direct_region_uses_byte_probes_range_and_capped_echo_without_private_data() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture.regional_pings().await?;
        let mut get = fixture.request("GET /hetzner/100MB.bin").await?;
        assert!(!get.head.contains("\r\nreferer:"));
        get.data(50_000_000).await?;
        let mut post = fixture
            .request("POST /librespeed/backend/empty.php")
            .await?;
        assert!(!post.head.contains("\r\nreferer:"));
        post.read_payload(15_000_000).await?;
        post.reply(200, "ok").await
    };
    let m = exercise(
        server,
        measure_at(50, true, false, tx, fixture.for_route(Route::Hillsboro)),
    )
    .await??;
    assert_eq!((m.down_mb, m.up_mb), (50.0, 15.0));
    let diagnostics = m.diagnostics.ok_or("missing regional data")?;
    assert!(!diagnostics.retry);
    assert_eq!(diagnostics.echo_bytes, 2);
    assert!(diagnostics.loaded.is_none());
    assert_eq!(
        m.profile.server,
        "hil-speed.hetzner.com / laxspeed.sharktech.net"
    );
    assert_eq!(rx.borrow().profile.server, m.profile.server);
    assert!(m.profile.ip.is_empty() && m.profile.lan_ip.is_empty());
    assert!(m.profile.iface.is_empty() && m.profile.vpn.is_empty());
    assert!(m.profile.isp.is_empty() && m.profile.location.is_empty() && m.profile.edge.is_empty());
    Ok(())
}

#[tokio::test]
async fn direct_region_drops_an_ignored_range_before_waiting_for_body_bytes() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = fixture.endpoints().hetzner;
    let request = client()
        .build()?
        .get(format!("{origin}/100MB.bin"))
        .header("Range", "bytes=0-0");
    let server = async {
        let mut peer = fixture.request("GET /hetzner/100MB.bin").await?;
        peer.raw("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await?;
        // Withhold the body. The client must close without waiting for EOF.
        let mut byte = [0; 1];
        assert_eq!(
            timeout(
                time_limit(Duration::from_secs(2)),
                peer.stream.read(&mut byte)
            )
            .await??,
            0
        );
        Ok(())
    };
    let check = async {
        assert!(matches!(
            crate::regional_ping(request).await,
            Err(Error::InvalidDownload)
        ));
    };
    exercise(server, check).await
}

#[tokio::test]
async fn direct_region_rejects_ignored_wrong_or_unbounded_probe_replies() -> TestResult {
    for response in [
        "200 OK\r\nContent-Length: 100000000\r\n\r\n",
        "206 Partial\r\nContent-Length: 1\r\n\r\nx",
        "206 Partial\r\nContent-Range: bytes 1-1/99\r\nContent-Length: 1\r\n\r\nx",
        "206 Partial\r\nContent-Range: bytes 0-0/0\r\nContent-Length: 1\r\n\r\nx",
        "206 Partial\r\nContent-Range: bytes 0-0/99\r\nContent-Range: bytes 1-1/99\r\nContent-Length: 1\r\n\r\nx",
        "206 Partial\r\nContent-Range: bytes 0-0/99\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\nx",
        "206 Partial\r\nContent-Range: bytes 0-0/99\r\nContent-Length: 0\r\n\r\n",
        "206 Partial\r\nContent-Range: bytes 0-0/99\r\nContent-Length: 2\r\n\r\nxx",
        "206 Partial\r\nContent-Range: bytes 0-0/99\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nxx\r\n0\r\n\r\n",
    ] {
        let fixture = Fixture::new().await?;
        let (tx, rx) = watch::channel(Progress::default());
        let server = async {
            fixture
                .regional_ping()
                .await?
                .raw(&format!("HTTP/1.1 {response}"))
                .await
        };
        let result = exercise(
            server,
            measure_at(25, true, false, tx, fixture.for_route(Route::Ashburn)),
        )
        .await?;
        assert!(matches!(
            result,
            Err(Error::InvalidDownload | Error::OversizedResponse)
        ));
        assert!(rx.borrow().status.starts_with("Hetzner latency failed."));
        if matches!(result, Err(Error::InvalidDownload)) {
            assert_eq!(
                rx.borrow().status,
                "Hetzner latency failed. Unexpected probe reply"
            );
        }
        assert!(rx.borrow().ping_ms.is_none());
        assert!(fixture.no_requests().await?);
    }
    Ok(())
}

#[tokio::test]
async fn direct_region_skips_metadata_and_never_retries_a_refusal() -> TestResult {
    // Even if an SDK caller passes the legacy fallback flag, do not change routes.
    for (route, fallback) in [(Route::Singapore, false), (Route::Nuremberg, true)] {
        let fixture = Fixture::new().await?;
        let (tx, rx) = watch::channel(Progress::default());
        let server = async {
            let mut probe = fixture.regional_ping().await?;
            assert_eq!(rx.borrow().status, "Connecting to Hetzner");
            assert_eq!(
                rx.borrow().profile.server,
                format!("{} / {}", route.download_host(), route.upload_host())
            );
            probe.reply(403, "").await
        };
        let result = exercise(
            server,
            measure_at(25, false, fallback, tx, fixture.for_route(route)),
        )
        .await?;
        assert!(matches!(result, Err(Error::Http(403))));
        assert_eq!(rx.borrow().status, "HTTP 403: Hetzner latency. Try later");
    }
    Ok(())
}

#[tokio::test]
async fn forbidden_download_restarts_with_hetzner_range_and_capped_regional_upload() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        fixture
            .download(50_000_000)
            .await?
            .reply(403, "refusal")
            .await?;
        fixture.regional_pings().await?;
        fixture
            .request("GET /hetzner/100MB.bin")
            .await?
            .data(50_000_000)
            .await?;
        let mut post = fixture
            .request("POST /librespeed/backend/empty.php")
            .await?;
        assert!(!post.head.contains("\r\nreferer:"));
        post.read_payload(15_000_000).await?;
        post.reply(200, "ok").await
    };
    let m = exercise(server, measure_at(50, true, true, tx, fixture.endpoints())).await??;
    assert_eq!((m.down_mb, m.up_mb), (50.0, 15.0));
    assert_eq!(
        m.profile.server,
        "nbg1-speed.hetzner.com / speedtest.cesnet.cz"
    );
    let diagnostics = m.diagnostics.ok_or("missing retry data")?;
    assert!(diagnostics.retry);
    assert_eq!(
        (
            diagnostics.prior_download_bytes,
            diagnostics.prior_upload_bytes
        ),
        (0, 0)
    );
    assert_eq!(diagnostics.echo_bytes, 2);
    assert!(diagnostics.loaded.is_none());
    assert_eq!(rx.borrow().phase, "done");
    Ok(())
}

#[tokio::test]
async fn upload_refusal_counts_primary_payloads_separately_from_chunked_echo() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, _) = watch::channel(Progress::default());
    let server = async {
        fixture.download(50_000_000).await?.data(50_000_000).await?;
        let mut post = fixture.request("POST /__up").await?;
        post.read_payload(20_000_000).await?;
        post.reply(403, "not counted").await?;
        fixture.regional_pings().await?;
        fixture
            .request("GET /hetzner/100MB.bin")
            .await?
            .data(50_000_000)
            .await?;
        let mut echo = fixture
            .request("POST /librespeed/backend/empty.php")
            .await?;
        echo.read_payload(15_000_000).await?;
        echo.raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        )
        .await
    };
    let result = exercise(server, measure_at(50, true, true, tx, fixture.endpoints())).await??;
    let diagnostics = result.diagnostics.ok_or("missing retry data")?;
    assert!(diagnostics.retry);
    assert_eq!(diagnostics.prior_download_bytes, 50_000_000);
    assert_eq!(diagnostics.prior_upload_bytes, 20_000_000);
    assert_ne!(diagnostics.prior_upload_bytes, 15_000_000);
    assert_eq!(diagnostics.echo_bytes, 5);
    assert!(diagnostics.loaded.is_none());
    Ok(())
}

#[tokio::test]
async fn nonempty_latency_body_and_unexpected_success_code_are_not_valid_samples() -> TestResult {
    let fixture = Fixture::new().await?;
    let origins = fixture.endpoints();
    let request = || {
        client()
            .build()
            .map(|c| c.get(format!("{}/__down?bytes=0", origins.cloudflare)))
    };
    let server = async {
        fixture
            .request(PING)
            .await?
            .reply(200, "unexpected")
            .await?;
        fixture.request(PING).await?.reply(204, "").await
    };
    let checks = async {
        let mut response = request()?.send().await?;
        let mut consumed = false;
        let result = read_body(&mut response, 0, |_, _| consumed = true).await;
        assert!(matches!(result, Err(Error::OversizedResponse)));
        assert!(!consumed);
        assert!(matches!(ping(request()?).await, Err(Error::Http(204))));
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    exercise(server, checks).await?
}

#[tokio::test]
async fn rejected_attempt_cannot_publish_a_result_or_trigger_its_own_retry() -> TestResult {
    let fixture = Fixture::new().await?;
    let (progress, rx) = watch::channel(Progress::default());
    let session = Session {
        client: client().build()?,
        origins: fixture.endpoints(),
        private: true,
        proxied: false,
        is_peer: false,
        streams: 1,
        traceparent: None,
        trace_id: None,
        progress,
        events: EventEmitter::new(None, None, true, false),
    };
    let server = async { fixture.request(PING).await?.reply(403, "").await };
    let check = async {
        let mut profile = Profile::default();
        assert!(matches!(
            session
                .attempt(
                    25,
                    10,
                    Route::Cloudflare,
                    &mut profile,
                    &mut Transfers::default(),
                    "2026-12-20T23:00:00.000Z"
                )
                .await,
            Err(Error::Http(403))
        ));
        assert_eq!(rx.borrow().progress, 0.0);
        assert!(rx.borrow().ping_ms.is_none());
    };
    exercise(server, check).await?;
    Ok(())
}

#[tokio::test]
async fn wrong_range_and_upload_refusal_leave_rates_unset() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let origin = fixture.endpoints().cloudflare;
    let http = client().build()?;
    let server = async {
        fixture.request("GET /range").await?.raw("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-6/8\r\nContent-Length: 4\r\n\r\nTEST").await?;
        let mut post = fixture.request("POST /submit").await?;
        post.read_payload(4).await?;
        post.reply(429, "busy").await
    };
    let checks = async {
        let mut transfers = Transfers::default();
        let get = http.get(format!("{origin}/range"));
        assert!(matches!(
            transfers.download(get, 4, true, &tx).await,
            Err(Error::InvalidDownload)
        ));
        let post = http.post(format!("{origin}/submit"));
        assert!(matches!(
            transfers.upload(post, 4, &tx).await,
            Err(Error::Http(429))
        ));
        assert!(rx.borrow().download_mbps.is_none());
        assert_ne!(rx.borrow().phase, "done");
    };
    exercise(server, checks).await?;
    Ok(())
}

#[tokio::test]
async fn early_refusal_counts_generated_blocks_not_the_planned_upload() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, _) = watch::channel(Progress::default());
    let http = client().build()?;
    let request = http.post(format!("{}/__up", fixture.endpoints().cloudflare));
    let server = async {
        let mut post = fixture.request("POST /__up").await?;
        post.stream.read_exact(&mut [0_u8; 256]).await?;
        post.reply(403, "refused").await?;
        sleep(Duration::from_millis(100)).await;
        Ok(())
    };
    let mut transfers = Transfers::default();
    let result = exercise(server, transfers.upload(request, 25_000_000, &tx)).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    let retry = transfers.retry().diagnostics;
    assert!(retry.retry);
    assert_eq!(retry.prior_download_bytes, 0);
    assert!((16_384..25_000_000).contains(&retry.prior_upload_bytes));
    assert_eq!(retry.prior_upload_bytes % 16_384, 0);
    assert_eq!(retry.echo_bytes, 0);
    Ok(())
}

#[tokio::test]
async fn doctor_only_uses_the_zero_byte_endpoint() -> TestResult {
    let fixture = Fixture::new().await?;
    let ok = async {
        let mut req = fixture.request(PING).await?;
        assert!(req.head.contains(concat!(
            "\r\nuser-agent: wirepulse/",
            env!("CARGO_PKG_VERSION"),
            "\r\n"
        )));
        req.reply(200, "").await
    };
    let success = exercise(ok, probe_at(fixture.endpoints().cloudflare)).await?;
    assert!(success.is_ok());

    let refused = async { fixture.request(PING).await?.reply(403, "").await };
    let result = exercise(refused, probe_at(fixture.endpoints().cloudflare)).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    Ok(())
}

#[tokio::test]
async fn ranged_download_rejects_malformed_or_duplicate_headers_and_ignored_range() -> TestResult {
    let http = client().build()?;
    for response in [
        "HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-3/abc\r\nContent-Length: 4\r\n\r\nTEST",
        "HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-3/3\r\nContent-Length: 4\r\n\r\nTEST",
        "HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-3/8\r\nContent-Range: bytes 0-3/8\r\nContent-Length: 4\r\n\r\nTEST",
        "HTTP/1.1 206 Partial\r\nContent-Range: bytes 0-3/8\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nTEST",
    ] {
        let fixture = Fixture::new().await?;
        let (tx, _) = watch::channel(Progress::default());
        let server = async {
            fixture
                .request("GET /hetzner/100MB.bin")
                .await?
                .raw(response)
                .await
        };
        let mut transfers = Transfers::default();
        let get = http.get(format!("{}/100MB.bin", fixture.endpoints().hetzner));
        let res = exercise(server, transfers.download(get, 4, true, &tx)).await?;
        assert!(matches!(res, Err(Error::InvalidDownload)), "{response}");
    }
    let fixture = Fixture::new().await?;
    let (tx, _) = watch::channel(Progress::default());
    let server = async {
        let mut peer = fixture.request("GET /hetzner/100MB.bin").await?;
        peer.raw("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await?;
        let mut byte = [0; 1];
        assert_eq!(
            timeout(
                time_limit(Duration::from_secs(2)),
                peer.stream.read(&mut byte)
            )
            .await??,
            0
        );
        Ok(())
    };
    let mut transfers = Transfers::default();
    let get = http.get(format!("{}/100MB.bin", fixture.endpoints().hetzner));
    assert!(matches!(
        exercise(server, transfers.download(get, 4, true, &tx)).await?,
        Err(Error::InvalidDownload)
    ));
    Ok(())
}

#[tokio::test]
async fn deadline_during_metadata_still_identifies_cloudflare() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, mut rx) = watch::channel(Progress::default());
    let mut run = Box::pin(measure_at(25, false, false, tx, fixture.endpoints()));
    let _meta = tokio::select! {
        req = timeout(time_limit(Duration::from_secs(5)), fixture.request("GET /meta")) => req??,
        _ = &mut run => return Err("finished without metadata".into()),
    };
    rx.wait_for(|p| p.status == "Checking network profile")
        .await?;
    let mut progress = rx.borrow().clone();
    progress.deadline_expired();
    assert_eq!(
        progress.status,
        "Cloudflare latency failed. Test deadline expired"
    );
    Ok(())
}

#[tokio::test]
async fn http_step_events_and_utc_diagnostics_emit_on_loopback_run() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, _) = watch::channel(Progress::default());
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(64);
    let server = async {
        let mut get = fixture.download(25_000_000).await?;
        get.data(25_000_000).await?;
        let mut post = fixture.request("POST /__up").await?;
        post.read_payload(10_000_000).await?;
        post.reply(200, "").await?;
        Ok(())
    };
    let options = RunOptions {
        ip_family: IpFamily::V4,
        direction: TransferDirection::Both,
        transport: TransportConfig::default(),
        events: Some(ev_tx),
        run_id: Some("aabbccdd00112233".into()),
        ..RunOptions::default()
    };
    let measurement = exercise(
        server,
        run_at_with_options(25, true, Mode::Direct, options, tx, fixture.endpoints()),
    )
    .await??;
    let diag = measurement
        .diagnostics
        .as_ref()
        .ok_or("missing diagnostics")?;
    assert!(!diag.proxied);
    assert!(
        diag.started_at_utc
            .as_deref()
            .is_some_and(|s| s.ends_with('Z'))
    );
    assert!(
        diag.finished_at_utc
            .as_deref()
            .is_some_and(|s| s.ends_with('Z'))
    );

    const MAX_TEST_EVENTS: usize = 64;
    let mut events = Vec::new();
    for _ in 0..MAX_TEST_EVENTS {
        let Ok(ev) = ev_rx.try_recv() else { break };
        events.push(ev);
    }
    assert_eq!(events.len(), 7);
    assert!(events.iter().all(|e| e.run_id == "aabbccdd00112233"
        && e.host == "redacted"
        && !e.proxied
        && e.error_class.is_none()));
    assert_eq!(events.iter().filter(|e| e.phase == "ping").count(), 5);
    assert_eq!(events.iter().filter(|e| e.phase == "download").count(), 1);
    assert_eq!(events.iter().filter(|e| e.phase == "upload").count(), 1);

    // Explicit proxy pointing to a closed loopback port classifies as ErrorClass::Proxy.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);
    let (tx2, _) = watch::channel(Progress::default());
    let proxied_opts = RunOptions {
        ip_family: IpFamily::V4,
        direction: TransferDirection::Both,
        transport: TransportConfig {
            proxy: ProxyMode::Explicit(format!("http://127.0.0.1:{closed_port}")),
            ca_certs: Vec::new(),
            use_env_ca: false,
        },
        ..RunOptions::default()
    };
    let proxy_err = run_at_with_options(
        25,
        true,
        Mode::Direct,
        proxied_opts,
        tx2,
        fixture.endpoints(),
    )
    .await;
    assert!(matches!(proxy_err, Err(Error::Proxy)));
    if let Err(err) = proxy_err {
        assert_eq!(err.class(), ErrorClass::Proxy);
    }
    Ok(())
}

#[tokio::test]
async fn directional_download_only_and_upload_only_skip_opposite_phase() -> TestResult {
    // 1. Download-only performs latency + download, zero upload POSTs.
    let fixture = Fixture::new().await?;
    let (tx, _) = watch::channel(Progress::default());
    let server = async {
        let mut get = fixture.download(25_000_000).await?;
        sleep(Duration::from_millis(20)).await;
        get.data(25_000_000).await?;
        Ok(())
    };
    let down_opts = RunOptions {
        direction: TransferDirection::DownloadOnly,
        ..RunOptions::default()
    };
    let down_only = exercise(
        server,
        run_at_with_options(25, true, Mode::Direct, down_opts, tx, fixture.endpoints()),
    )
    .await??;
    assert_eq!((down_only.down_mb, down_only.up_mb), (25.0, 0.0));
    assert!(down_only.download_mbps > 0.0);
    assert_eq!(down_only.upload_mbps, 0.0);
    let diag = down_only.diagnostics.as_ref().ok_or("missing diag")?;
    assert!(diag.download_ms > 0.0);
    assert_eq!(diag.upload_ms, 0.0);
    assert!(fixture.no_requests().await?);

    // 2. Upload-only performs latency + upload, zero bulk download GETs.
    let fixture2 = Fixture::new().await?;
    let (tx2, _) = watch::channel(Progress::default());
    let server2 = async {
        for _ in 0..5 {
            fixture2.request(PING).await?.reply(200, "").await?;
        }
        let mut post = fixture2.request("POST /__up").await?;
        post.read_payload(10_000_000).await?;
        sleep(Duration::from_millis(20)).await;
        post.reply(200, "ok").await?;
        Ok(())
    };
    let up_opts = RunOptions {
        direction: TransferDirection::UploadOnly,
        ..RunOptions::default()
    };
    let up_only = exercise(
        server2,
        run_at_with_options(25, true, Mode::Direct, up_opts, tx2, fixture2.endpoints()),
    )
    .await??;
    assert_eq!((up_only.down_mb, up_only.up_mb), (0.0, 10.0));
    assert_eq!(up_only.download_mbps, 0.0);
    assert!(up_only.upload_mbps > 0.0);
    let diag2 = up_only.diagnostics.as_ref().ok_or("missing diag2")?;
    assert_eq!(diag2.download_ms, 0.0);
    assert!(diag2.upload_ms > 0.0);
    assert!(fixture2.no_requests().await?);

    // 3. Upload-only with Mode::Fallback retries on Nuremberg after HTTP 403 upload refusal.
    let fixture3 = Fixture::new().await?;
    let (tx3, _) = watch::channel(Progress::default());
    let server3 = async {
        for _ in 0..5 {
            fixture3.request(PING).await?.reply(200, "").await?;
        }
        let mut refused = fixture3.request("POST /__up").await?;
        refused.read_payload(20_000_000).await?;
        refused.reply(403, "refused").await?;
        fixture3.regional_pings().await?;
        let mut retry_post = fixture3
            .request("POST /librespeed/backend/empty.php")
            .await?;
        retry_post.read_payload(15_000_000).await?;
        sleep(Duration::from_millis(20)).await;
        retry_post.reply(200, "").await?;
        Ok(())
    };
    let fallback_up = exercise(
        server3,
        run_at_with_options(
            50,
            true,
            Mode::Fallback,
            RunOptions {
                direction: TransferDirection::UploadOnly,
                ..RunOptions::default()
            },
            tx3,
            fixture3.endpoints(),
        ),
    )
    .await??;
    assert_eq!((fallback_up.down_mb, fallback_up.up_mb), (0.0, 15.0));
    let diag3 = fallback_up.diagnostics.as_ref().ok_or("missing diag3")?;
    assert!(diag3.retry);
    assert_eq!(diag3.prior_download_bytes, 0);
    assert_eq!(diag3.prior_upload_bytes, 20_000_000);
    assert_eq!(diag3.download_ms, 0.0);
    assert!(diag3.upload_ms > 0.0);
    assert!(fixture3.no_requests().await?);
    Ok(())
}

#[tokio::test]
async fn multi_stream_conserves_budget_and_propagates_opt_in_traceparent() -> TestResult {
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let expected_header = format!("\r\ntraceparent: {tp}\r\n");

    let listener = crate::PeerListener::bind(crate::PeerServerConfig {
        bind: std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
        allow_lan: false,
        ttl: Duration::from_secs(30),
        max_requests: 40,
    })
    .await
    .map_err(|e| format!("peer bind: {e}"))?;
    let addr = listener.local_addr();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let peer_srv = tokio::spawn(listener.serve(cancel_rx));

    let policy = crate::ProbePolicy {
        allow_local: true,
        allow_insecure_http: true,
    };
    let target = crate::ProbeTarget::parse(&format!("http://{addr}/"), Some("Peer"), policy)?;
    let (tx, rx) = watch::channel(Progress::default());
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(64);
    let opts = RunOptions {
        ip_family: IpFamily::V4,
        direction: TransferDirection::Both,
        streams: 4,
        transport: TransportConfig::default(),
        events: Some(ev_tx),
        run_id: Some("feedface00112233".into()),
        traceparent: Some(tp.into()),
    };
    let measurement = crate::measure_peer(&target, 25, false, false, policy, opts, tx).await?;
    assert_eq!((measurement.down_mb, measurement.up_mb), (25.0, 10.0));
    assert_eq!(measurement.profile.server, "peer");
    assert!(measurement.download_mbps > 0.0 && measurement.upload_mbps > 0.0);
    let diag = measurement
        .diagnostics
        .as_ref()
        .ok_or("missing diagnostics")?;
    assert_eq!(diag.streams, Some(4));
    assert_eq!(diag.trace_id.as_deref(), Some(expected_trace_id));
    assert!(!rx.borrow().down_samples.is_empty());
    assert!(!rx.borrow().up_samples.is_empty());

    let mut events = Vec::new();
    for _ in 0..64 {
        let Ok(ev) = ev_rx.try_recv() else { break };
        events.push(ev);
    }
    assert_eq!(events.len(), 7);
    assert!(
        events
            .iter()
            .all(|e| e.host == "peer" && e.trace_id.as_deref() == Some(expected_trace_id))
    );

    let _stopped: bool = cancel_tx.send(true).is_ok();
    let summary = peer_srv.await?;
    // 5 pings + 4 download streams (25 MB total) + 4 upload streams (10 MB total) = 13 requests.
    assert_eq!(summary.requests_handled, 13);
    assert_eq!(summary.bytes_sent, 25_000_000);
    assert_eq!(summary.bytes_received, 10_000_000);

    // Verify Cloudflare fixture receives opt-in traceparent and omits it when unset.
    let fixture = Fixture::new().await?;
    let (tx2, _) = watch::channel(Progress::default());
    let server = async {
        for _ in 0..5 {
            let mut p = fixture.request(PING).await?;
            assert!(p.head.contains(&expected_header));
            p.reply(200, "").await?;
        }
        let mut get = fixture.request("GET /__down?bytes=25000000").await?;
        assert!(get.head.contains(&expected_header));
        get.data(25_000_000).await?;
        Ok(())
    };
    let down_res = exercise(
        server,
        run_at_with_options(
            25,
            true,
            Mode::Direct,
            RunOptions {
                direction: TransferDirection::DownloadOnly,
                traceparent: Some(tp.into()),
                ..RunOptions::default()
            },
            tx2,
            fixture.endpoints(),
        ),
    )
    .await??;
    assert_eq!(
        down_res
            .diagnostics
            .as_ref()
            .and_then(|d| d.trace_id.as_deref()),
        Some(expected_trace_id)
    );
    Ok(())
}
