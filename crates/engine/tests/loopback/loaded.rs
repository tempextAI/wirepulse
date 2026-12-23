use super::{Fixture, PING, TestResult, exercise, fixture::Request};
use crate::{
    Error, MAX_LOADED_PROBES_PER_DIRECTION, Mode, Progress, client,
    loaded::{Position, Probes},
    run_at, time_limit,
    transfer::Transfers,
};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

const DOWNLOAD: u64 = 50_000_000;
const UPLOAD: u64 = 20_000_000;
const UPLOAD_BYTES: usize = 20_000_000;
const CHUNK: u64 = 256 * 1024;
// The public meter publishes on a byte threshold or after 100 ms.
const METER_TICK: Duration = Duration::from_millis(110);

async fn begin(fixture: &Fixture) -> TestResult<Request> {
    let mut transfer = fixture.download(50_000_000).await?;
    transfer
        .raw("HTTP/1.1 200 OK\r\nContent-Length: 50000000\r\nConnection: close\r\n\r\nx")
        .await?;
    Ok(transfer)
}

async fn write_chunk(transfer: &mut Request, bytes: u64) -> TestResult {
    let written =
        tokio::io::copy(&mut tokio::io::repeat(1).take(bytes), &mut transfer.stream).await?;
    assert_eq!(written, bytes);
    Ok(())
}

async fn read_chunk(transfer: &mut Request, bytes: u64) -> TestResult {
    let read = tokio::io::copy(
        &mut (&mut transfer.stream).take(bytes),
        &mut tokio::io::sink(),
    )
    .await?;
    assert_eq!(read, bytes);
    Ok(())
}

async fn download_step(
    transfer: &mut Request,
    rx: &mut watch::Receiver<Progress>,
    bytes: u64,
) -> TestResult {
    sleep(METER_TICK).await;
    let before = rx.borrow().progress;
    write_chunk(transfer, bytes).await?;
    rx.wait_for(|p| p.phase == "download" && p.progress > before)
        .await?;
    Ok(())
}

async fn moving_upload(
    fixture: &Fixture,
    transfer: &mut Request,
    meter: &mut watch::Receiver<Progress>,
) -> TestResult {
    // Keep draining while waiting for probes. Waiting for the next request
    // before reading again can leave the sender blocked on a full socket.
    let drain = async {
        const MAX_UPLOAD_CHUNKS: usize = 512;
        let mut remaining = UPLOAD;
        for _ in 0..MAX_UPLOAD_CHUNKS {
            if remaining == 0 {
                break;
            }
            let bytes = remaining.min(64 * 1024);
            read_chunk(transfer, bytes).await?;
            remaining -= bytes;
            sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(remaining, 0);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let probes = async {
        for _ in 1..MAX_LOADED_PROBES_PER_DIRECTION {
            let mut probe =
                timeout(time_limit(Duration::from_secs(2)), fixture.request(PING)).await??;
            let before = meter.borrow().progress;
            sleep(METER_TICK).await;
            meter
                .wait_for(|p| p.phase == "upload" && p.progress > before)
                .await?;
            probe.reply(200, "").await?;
        }
        assert!(fixture.no_requests().await?);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::try_join!(drain, probes)?;
    Ok(())
}

#[tokio::test]
async fn probes_do_not_run_before_payload_or_after_the_last_byte() -> TestResult {
    let fixture = Fixture::new().await?;
    let mut probes = Probes::new(fixture.endpoints().cloudflare);
    for count in [0, 100] {
        let (_tx, position) = watch::channel(Position {
            bytes: count,
            closed: false,
        });
        let (quiet, median, samples) = probes.during(fixture.no_requests(), position, 100).await;
        assert!(quiet?);
        assert_eq!(median, None);
        assert_eq!(samples, 0);
    }
    Ok(())
}

#[tokio::test]
async fn opted_in_refused_download_cannot_start_probes() -> TestResult {
    let fixture = Fixture::new().await?;
    let origin = fixture.endpoints().cloudflare;
    let mut transfers = Transfers::with_probes(origin);
    let (tx, _) = watch::channel(Progress::default());
    let server = async {
        let mut download = fixture.request("GET /__down?bytes=10").await?;
        assert!(fixture.no_requests().await?);
        download.reply(403, "denied").await
    };
    let get = client().build()?.get(format!("{origin}/__down?bytes=10"));
    let result = exercise(server, transfers.download(get, 10, false, &tx)).await?;
    assert!(matches!(result, Err(Error::Http(403))));
    assert_eq!(transfers.diagnostics.download_ms, 0.0);
    assert!(fixture.no_requests().await?);
    Ok(())
}

#[tokio::test]
async fn loaded_timings_exclude_warmups_and_stop_at_the_request_cap() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        let mut meter = rx.clone();
        let mut download = begin(&fixture).await?;
        fixture.request(PING).await?.reply(200, "").await?;
        let mut remaining = DOWNLOAD - 1;
        for _ in 1..MAX_LOADED_PROBES_PER_DIRECTION {
            download_step(&mut download, &mut meter, CHUNK).await?;
            let mut probe = fixture.request(PING).await?;
            download_step(&mut download, &mut meter, CHUNK).await?;
            probe.reply(200, "").await?;
            remaining -= 2 * CHUNK;
        }
        assert!(fixture.no_requests().await?);
        write_chunk(&mut download, remaining).await?;
        let mut upload = fixture.request("POST /__up").await?;
        assert!(upload.head.contains("content-length: 20000000\r\n"));
        fixture.request(PING).await?.reply(200, "").await?;
        moving_upload(&fixture, &mut upload, &mut meter).await?;
        upload.reply(200, "ok").await
    };
    let m = exercise(
        server,
        run_at(50, true, Mode::Loaded, tx, fixture.endpoints()),
    )
    .await??;
    let diagnostics = m.diagnostics.ok_or("missing diagnostics")?;
    let loaded = diagnostics.loaded.ok_or("missing loaded latency")?;
    assert_eq!(loaded.download_samples, MAX_LOADED_PROBES_PER_DIRECTION - 1);
    assert_eq!(loaded.upload_samples, MAX_LOADED_PROBES_PER_DIRECTION - 1);
    assert!(loaded.download_ms.is_some_and(|ms| ms >= 100.0));
    assert!(loaded.upload_ms.is_some_and(|ms| ms >= 100.0));
    assert!(!diagnostics.retry);
    assert_eq!(diagnostics.echo_bytes, 2);
    assert_eq!(rx.borrow().phase, "done");
    assert_eq!(rx.borrow().upload_mbps, Some(m.upload_mbps));
    assert_eq!(rx.borrow().download_mbps, Some(m.download_mbps));
    assert!(fixture.no_requests().await?);
    Ok(())
}

#[tokio::test]
async fn pending_intervals_do_not_count_or_delay_completion() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, mut meter) = watch::channel(Progress::default());
    let server = async {
        let mut download = begin(&fixture).await?;
        fixture.request(PING).await?.reply(200, "").await?;
        for _ in 0..2 {
            download_step(&mut download, &mut meter, CHUNK).await?;
            let mut probe = fixture.request(PING).await?;
            download_step(&mut download, &mut meter, CHUNK).await?;
            probe.reply(200, "").await?;
        }
        download_step(&mut download, &mut meter, CHUNK).await?;
        let mut pending = fixture.request(PING).await?;
        write_chunk(&mut download, DOWNLOAD - 1 - 5 * CHUNK).await?;
        let mut upload = fixture.request("POST /__up").await?;
        assert_closed(&mut pending).await?;
        let mut warmup = fixture.request(PING).await?;
        upload.read_payload(UPLOAD_BYTES).await?;
        // Do not acknowledge until the outstanding probe has stopped.
        assert_closed(&mut warmup).await?;
        upload.reply(204, "").await
    };
    let m = exercise(
        server,
        run_at(50, true, Mode::Loaded, tx, fixture.endpoints()),
    )
    .await??;
    let diagnostics = m.diagnostics.ok_or("missing diagnostics")?;
    let loaded = diagnostics.loaded.ok_or("missing loaded latency")?;
    assert_eq!(loaded.download_samples, 2);
    assert_eq!(loaded.upload_samples, 0);
    assert!(loaded.download_ms.is_none());
    assert!(loaded.upload_ms.is_none());
    assert_eq!(diagnostics.echo_bytes, 0);
    Ok(())
}

#[tokio::test]
async fn stalls_during_a_probe_or_between_probes_do_not_score() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, mut meter) = watch::channel(Progress {
        phase: "download".into(),
        ..Progress::default()
    });
    let server = async {
        let mut download = fixture.request("GET /__down?bytes=5").await?;
        download
            .raw("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nx")
            .await?;
        fixture.request(PING).await?.reply(200, "").await?;
        // Start with a stalled download, then move bytes only between probes.
        assert!(fixture.no_requests().await?);
        for _ in 0..3 {
            // A single byte leaves no unread tail during the next probe.
            download_step(&mut download, &mut meter, 1).await?;
            fixture.request(PING).await?.reply(200, "").await?;
        }
        assert!(fixture.no_requests().await?);
        // The final byte ends the payload without creating another load interval.
        write_chunk(&mut download, 1).await?;
        let mut upload = fixture.request("POST /__up").await?;
        let mut warmup = fixture.request(PING).await?;
        // Let the send buffer fill before completing warmup. Read no payload
        // until the gap has passed with no extra probe.
        sleep(METER_TICK).await;
        warmup.reply(200, "").await?;
        assert!(fixture.no_requests().await?);
        upload.read_payload(UPLOAD_BYTES).await?;
        upload.reply(204, "").await
    };
    let origin = fixture.endpoints().cloudflare;
    let http = client().build()?;
    let mut transfers = Transfers::with_probes(origin);
    let measure = async {
        transfers
            .download(http.get(format!("{origin}/__down?bytes=5")), 5, false, &tx)
            .await?;
        transfers
            .upload(http.post(format!("{origin}/__up")), UPLOAD_BYTES, &tx)
            .await?;
        Ok::<_, Error>(())
    };
    exercise(server, measure).await??;
    let loaded = transfers
        .diagnostics
        .loaded
        .ok_or("missing loaded latency")?;
    assert_eq!((loaded.download_samples, loaded.upload_samples), (0, 0));
    assert!(loaded.download_ms.is_none() && loaded.upload_ms.is_none());
    Ok(())
}

#[tokio::test]
async fn probe_refusal_does_not_fail_retry_or_change_the_main_transfer() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let server = async {
        let mut download = begin(&fixture).await?;
        fixture.request(PING).await?.reply(403, "denied").await?;
        assert!(fixture.no_requests().await?);
        write_chunk(&mut download, DOWNLOAD - 1).await?;
        let mut upload = fixture.request("POST /__up").await?;
        assert!(fixture.no_requests().await?);
        upload.read_payload(UPLOAD_BYTES).await?;
        upload.reply(200, "ok").await
    };
    let m = exercise(
        server,
        run_at(50, true, Mode::Loaded, tx, fixture.endpoints()),
    )
    .await??;
    assert_eq!((m.down_mb, m.up_mb), (50.0, 20.0));
    assert!(m.download_mbps > 0.0 && m.upload_mbps > 0.0);
    let diagnostics = m.diagnostics.ok_or("missing diagnostics")?;
    assert!(!diagnostics.retry);
    assert_eq!(diagnostics.echo_bytes, 2);
    let loaded = diagnostics.loaded.ok_or("missing loaded latency")?;
    assert_eq!((loaded.download_samples, loaded.upload_samples), (0, 0));
    assert!(loaded.download_ms.is_none() && loaded.upload_ms.is_none());
    assert_eq!(rx.borrow().phase, "done");
    Ok(())
}

async fn assert_closed(request: &mut Request) -> TestResult {
    let mut byte = [0_u8];
    match timeout(
        time_limit(Duration::from_secs(2)),
        request.stream.read(&mut byte),
    )
    .await?
    {
        Ok(count) => assert_eq!(count, 0),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    Ok(())
}

#[tokio::test]
async fn deadline_closes_both_the_probe_and_the_transfer() -> TestResult {
    let fixture = Fixture::new().await?;
    let (tx, rx) = watch::channel(Progress::default());
    let mut run = Box::pin(run_at(50, true, Mode::Loaded, tx, fixture.endpoints()));
    let active = async {
        let transfer = begin(&fixture).await?;
        let probe = fixture.request(PING).await?;
        Ok::<_, Box<dyn std::error::Error>>((transfer, probe))
    };
    let (mut transfer, mut probe) = tokio::select! {
        sockets = timeout(time_limit(Duration::from_secs(5)), active) => sockets??,
        _ = &mut run => return Err("completed before deadline".into()),
    };
    assert!(timeout(Duration::from_millis(25), run).await.is_err());
    assert!(rx.has_changed().is_err());
    assert_eq!(rx.borrow().phase, "download");
    assert_closed(&mut probe).await?;
    assert_closed(&mut transfer).await?;
    assert!(fixture.no_requests().await?);
    Ok(())
}
