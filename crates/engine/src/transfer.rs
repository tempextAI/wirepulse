use crate::{
    Diagnostics, Error, IpFamily, LoadedLatency, Progress,
    events::EventEmitter,
    loaded::{Position, Probes},
    transport::ValidatedTransport,
};
use reqwest::{Body, RequestBuilder, Response, StatusCode, header};
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const MAX_STREAMS: u8 = 8;

/// Split a fixed payload budget across `1..=MAX_STREAMS` streams without ever
/// increasing total transferred bytes (`sum == total_bytes`).
pub(super) fn split_budget(total_bytes: usize, streams: u8) -> Vec<usize> {
    let n = usize::from(streams.clamp(1, MAX_STREAMS)).min(total_bytes.max(1));
    let base = total_bytes / n;
    let rem = total_bytes % n;
    (0..n).map(|i| base + usize::from(i < rem)).collect()
}

const MIN_DOWNLOAD_SAMPLE: Duration = Duration::from_millis(50);
// Upload progress reads blocks queued into the transport buffer; a wider
// window prevents brief socket-buffer refills from plotting phantom spikes.
const MIN_UPLOAD_SAMPLE: Duration = Duration::from_millis(120);

#[inline]
fn count_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(super) fn has_only_identity_encoding(headers: &header::HeaderMap) -> bool {
    headers.get_all(header::CONTENT_ENCODING).iter().all(|v| {
        v.to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
    })
}

pub(super) fn valid_byte_range(headers: &header::HeaderMap, bytes: usize) -> bool {
    valid_byte_range_at(headers, 0, bytes)
}

pub(super) fn valid_byte_range_at(headers: &header::HeaderMap, start: usize, bytes: usize) -> bool {
    if bytes == 0 {
        return false;
    }
    let Some(last) = start.checked_add(bytes).and_then(|end| end.checked_sub(1)) else {
        return false;
    };
    let mut ranges = headers.get_all(header::CONTENT_RANGE).iter();
    let prefix = format!("bytes {start}-{last}/");
    let total_needed = start.saturating_add(bytes);
    let valid = ranges
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix(&prefix))
        .is_some_and(|size| {
            !size.is_empty()
                && size.bytes().all(|b| b.is_ascii_digit())
                && size
                    .parse::<u64>()
                    .is_ok_and(|n| n >= count_u64(total_needed))
        });
    valid && ranges.next().is_none()
}

const STALL_TIMEOUT: Duration = crate::time_limit(Duration::from_secs(20));

/// Never buffer a transfer. Check the cumulative length even when the peer
/// omits Content-Length or uses chunked framing, and propagate body errors.
pub(super) async fn read_body(
    response: &mut Response,
    limit: usize,
    mut consume: impl FnMut(&[u8], usize),
) -> Result<usize, Error> {
    if response
        .content_length()
        .is_some_and(|n| n > count_u64(limit))
    {
        return Err(Error::OversizedResponse);
    }
    let mut read = 0;
    loop {
        let next = match tokio::time::timeout(STALL_TIMEOUT, response.chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            Ok(Err(err)) => {
                return Err(if err.is_timeout() {
                    Error::Timeout
                } else {
                    Error::ReplyInterrupted
                });
            }
            Err(_elapsed) => return Err(Error::Timeout),
        };
        if next.len() > limit - read {
            return Err(Error::OversizedResponse);
        }
        read += next.len();
        consume(&next, read);
    }
    Ok(read)
}

#[derive(Default)]
pub(super) struct Transfers {
    pub diagnostics: Diagnostics,
    downloaded: u64,
    generated: u64,
    probes: Option<Probes>,
}

impl Transfers {
    #[cfg(test)]
    pub fn with_probes(origin: &str) -> Self {
        Self::with_probes_for_transport(
            origin,
            IpFamily::Auto,
            &ValidatedTransport::default(),
            None,
            None,
            EventEmitter::new(None, None, true, false),
        )
    }

    pub fn with_probes_for_transport(
        origin: &str,
        ip_family: IpFamily,
        transport: &ValidatedTransport,
        effective_proxy: Option<&str>,
        traceparent: Option<String>,
        events: EventEmitter,
    ) -> Self {
        Self::with_probes_for_endpoint(
            origin,
            false,
            None,
            ip_family,
            transport,
            effective_proxy,
            traceparent,
            events,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_probes_for_endpoint(
        origin: &str,
        is_peer: bool,
        pinned: Option<(&str, SocketAddr)>,
        ip_family: IpFamily,
        transport: &ValidatedTransport,
        effective_proxy: Option<&str>,
        traceparent: Option<String>,
        events: EventEmitter,
    ) -> Self {
        Self {
            probes: Some(Probes::new_for_endpoint(
                origin,
                is_peer,
                pinned,
                ip_family,
                transport,
                effective_proxy,
                traceparent,
                events,
            )),
            diagnostics: Diagnostics {
                loaded: Some(LoadedLatency::default()),
                ..Diagnostics::default()
            },
            ..Self::default()
        }
    }

    pub fn retry(self) -> Self {
        Self {
            diagnostics: Diagnostics {
                retry: true,
                prior_download_bytes: self.downloaded,
                prior_upload_bytes: self.generated,
                ..Diagnostics::default()
            },
            ..Self::default()
        }
    }

    pub async fn download(
        &mut self,
        request: RequestBuilder,
        bytes: usize,
        ranged: bool,
        progress: &watch::Sender<Progress>,
    ) -> Result<f64, Error> {
        let mut meter = Meter::new(progress, bytes, false);
        let mut response = request.send().await?;
        match response.status() {
            StatusCode::OK if !ranged => {}
            StatusCode::PARTIAL_CONTENT if ranged => {
                if !valid_byte_range(response.headers(), bytes) {
                    return Err(Error::InvalidDownload);
                }
            }
            status if ranged && status.is_success() => return Err(Error::InvalidDownload),
            status => return Err(Error::Http(status.as_u16())),
        }
        if response
            .content_length()
            .is_some_and(|n| n != count_u64(bytes))
            || !has_only_identity_encoding(response.headers())
        {
            return Err(Error::InvalidDownload);
        }
        let received = if let (Some(probes), Some(loaded)) =
            (&mut self.probes, &mut self.diagnostics.loaded)
        {
            let (position, receiver) = watch::channel(Position::default());
            let read = read_body(&mut response, bytes, |_, count| {
                position.send_replace(Position {
                    bytes: count,
                    closed: false,
                });
                meter.record(count);
            });
            let (result, median, samples) = probes.during(read, receiver, bytes).await;
            loaded.download_ms = median;
            loaded.download_samples = samples;
            result?
        } else {
            read_body(&mut response, bytes, |_, count| meter.record(count)).await?
        };
        if received != bytes {
            return Err(Error::InvalidDownload);
        }
        self.downloaded = count_u64(received);
        Ok(meter.finish(Instant::now(), &mut self.diagnostics.download_ms))
    }

    pub async fn upload(
        &mut self,
        request: RequestBuilder,
        bytes: usize,
        progress: &watch::Sender<Progress>,
    ) -> Result<f64, Error> {
        let (post, accounting, mut counter) = upload_request(request, bytes);
        let mut meter = Meter::new(progress, bytes, true);
        let position = counter.clone();
        let send = async move {
            let result = send_upload(post, &mut counter, &mut meter).await;
            // Time through acknowledgement, before reading the echo. Close
            // the producer before returning this result to the probe scheduler.
            let acknowledged = Instant::now();
            let generated = accounting.close();
            (result, acknowledged, generated, meter)
        };
        let ((response, acknowledged, generated, mut meter), median, samples) =
            if let Some(probes) = &mut self.probes {
                probes.during(send, position, bytes).await
            } else {
                drop(position);
                (send.await, None, 0)
            };
        let mut response = response?;
        if !response.status().is_success() {
            // Only a refusal can lead to a retry that needs this count.
            self.generated = count_u64(generated);
            return Err(Error::Http(response.status().as_u16()));
        }
        if generated != bytes {
            return Err(Error::IncompleteUpload);
        }
        const MAX_UPLOAD_REPLY: usize = 64 * 1024;
        self.diagnostics.echo_bytes =
            count_u64(read_body(&mut response, MAX_UPLOAD_REPLY, |_, _| {}).await?);
        if let Some(loaded) = &mut self.diagnostics.loaded {
            loaded.upload_ms = median;
            loaded.upload_samples = samples;
        }
        Ok(meter.finish(acknowledged, &mut self.diagnostics.upload_ms))
    }

    pub async fn download_multi(
        &mut self,
        streams: Vec<(RequestBuilder, usize, usize)>,
        total_bytes: usize,
        ranged: bool,
        progress: &watch::Sender<Progress>,
    ) -> Result<f64, Error> {
        let mut meter = Meter::new(progress, total_bytes, false);
        let shared = Arc::new(AtomicUsize::new(0));
        let (pos_tx, pos_rx) = watch::channel(Position::default());
        let tasks = streams.into_iter().map(|(request, start, len)| {
            let shared = Arc::clone(&shared);
            let pos_tx = pos_tx.clone();
            async move {
                let mut response = request.send().await?;
                match response.status() {
                    StatusCode::OK if !ranged => {}
                    StatusCode::PARTIAL_CONTENT if ranged => {
                        if !valid_byte_range_at(response.headers(), start, len) {
                            return Err(Error::InvalidDownload);
                        }
                    }
                    status if ranged && status.is_success() => return Err(Error::InvalidDownload),
                    status => return Err(Error::Http(status.as_u16())),
                }
                if response
                    .content_length()
                    .is_some_and(|n| n != count_u64(len))
                    || !has_only_identity_encoding(response.headers())
                {
                    return Err(Error::InvalidDownload);
                }
                let received = read_body(&mut response, len, |chunk, _| {
                    let total = shared.fetch_add(chunk.len(), Ordering::Relaxed) + chunk.len();
                    pos_tx.send_replace(Position {
                        bytes: total,
                        closed: false,
                    });
                })
                .await?;
                if received != len {
                    return Err(Error::InvalidDownload);
                }
                Ok::<usize, Error>(received)
            }
        });
        let mut meter_rx = pos_rx.clone();
        let join_fut = async {
            let mut join = std::pin::pin!(futures_util::future::try_join_all(tasks));
            let mut watching = true;
            loop {
                tokio::select! {
                    biased;
                    res = &mut join => break res,
                    changed = meter_rx.changed(), if watching => {
                        if changed.is_ok() {
                            meter.record(meter_rx.borrow_and_update().bytes);
                        } else {
                            watching = false;
                        }
                    }
                }
            }
        };
        let outcome = if let (Some(probes), Some(loaded)) =
            (&mut self.probes, &mut self.diagnostics.loaded)
        {
            let (res, median, samples) = probes.during(join_fut, pos_rx, total_bytes).await;
            loaded.download_ms = median;
            loaded.download_samples = samples;
            res
        } else {
            drop(pos_rx);
            join_fut.await
        };
        let parts = outcome?;
        let sum: usize = parts.into_iter().sum();
        if sum != total_bytes {
            return Err(Error::InvalidDownload);
        }
        self.downloaded = count_u64(sum);
        Ok(meter.finish(Instant::now(), &mut self.diagnostics.download_ms))
    }

    pub async fn upload_multi(
        &mut self,
        streams: Vec<(RequestBuilder, usize)>,
        total_bytes: usize,
        progress: &watch::Sender<Progress>,
    ) -> Result<f64, Error> {
        const MAX_UPLOAD_REPLY: usize = 64 * 1024;
        let mut meter = Meter::new(progress, total_bytes, true);
        let shared = Arc::new(AtomicUsize::new(0));
        let (pos_tx, pos_rx) = watch::channel(Position::default());
        let tasks = streams.into_iter().map(|(request, len)| {
            let shared = Arc::clone(&shared);
            let pos_tx = pos_tx.clone();
            async move {
                let (post, accounting, mut counter) = upload_request(request, len);
                let send = post.send();
                tokio::pin!(send);
                let stall = tokio::time::sleep(STALL_TIMEOUT);
                tokio::pin!(stall);
                let mut prev = 0usize;
                let mut watching = true;
                let response = loop {
                    tokio::select! {
                        res = &mut send => break res.map_err(Error::from),
                        () = &mut stall => break Err(Error::Timeout),
                        upd = counter.changed(), if watching => {
                            if upd.is_err() {
                                watching = false;
                            } else {
                                let cur = counter.borrow_and_update().bytes;
                                let delta = cur.saturating_sub(prev);
                                prev = cur;
                                if delta > 0 {
                                    let total = shared.fetch_add(delta, Ordering::Relaxed) + delta;
                                    pos_tx.send_replace(Position { bytes: total, closed: false });
                                    stall.as_mut().reset(tokio::time::Instant::now() + STALL_TIMEOUT);
                                }
                            }
                        }
                    }
                };
                let generated = accounting.close();
                let final_delta = generated.saturating_sub(prev);
                if final_delta > 0 {
                    let total = shared.fetch_add(final_delta, Ordering::Relaxed) + final_delta;
                    pos_tx.send_replace(Position {
                        bytes: total,
                        closed: false,
                    });
                }
                let mut resp = response?;
                if !resp.status().is_success() {
                    return Err(Error::Http(resp.status().as_u16()));
                }
                if generated != len {
                    return Err(Error::IncompleteUpload);
                }
                let echo = read_body(&mut resp, MAX_UPLOAD_REPLY, |_, _| {}).await?;
                Ok::<(usize, usize), Error>((generated, echo))
            }
        });
        let mut meter_rx = pos_rx.clone();
        let join_fut = async {
            let mut join = std::pin::pin!(futures_util::future::try_join_all(tasks));
            let mut watching = true;
            let res = loop {
                tokio::select! {
                    biased;
                    res = &mut join => break res,
                    changed = meter_rx.changed(), if watching => {
                        if changed.is_ok() {
                            meter.record(meter_rx.borrow_and_update().bytes);
                        } else {
                            watching = false;
                        }
                    }
                }
            };
            let acknowledged = Instant::now();
            (res, acknowledged)
        };
        let ((res, acknowledged), median, samples) = if let Some(probes) = &mut self.probes {
            probes.during(join_fut, pos_rx, total_bytes).await
        } else {
            drop(pos_rx);
            (join_fut.await, None, 0)
        };
        let parts = match res {
            Ok(p) => p,
            Err(err) => {
                self.generated = count_u64(shared.load(Ordering::Relaxed));
                return Err(err);
            }
        };
        let mut total_gen = 0usize;
        let mut total_echo = 0u64;
        for (g, e) in parts {
            total_gen = total_gen.saturating_add(g);
            total_echo = total_echo.saturating_add(count_u64(e));
        }
        if total_gen != total_bytes {
            return Err(Error::IncompleteUpload);
        }
        self.diagnostics.echo_bytes = total_echo;
        if let Some(loaded) = &mut self.diagnostics.loaded {
            loaded.upload_ms = median;
            loaded.upload_samples = samples;
        }
        Ok(meter.finish(acknowledged, &mut self.diagnostics.upload_ms))
    }
}

// Reqwest pulls blocks under transport backpressure without a producer task.
fn upload_request(
    request: RequestBuilder,
    bytes: usize,
) -> (RequestBuilder, UploadAccounting, watch::Receiver<Position>) {
    static BLOCK: [u8; 16 * 1024] = [b'0'; 16 * 1024];
    let (sent, counter) = watch::channel(Position::default());
    let accounting = UploadAccounting(sent.clone());
    let blocks = (0..bytes).step_by(BLOCK.len()).map(move |start| {
        let len = (bytes - start).min(BLOCK.len());
        let chunk = BLOCK
            .get(..len)
            .ok_or_else(|| std::io::Error::other("upload block exceeds buffer"))?;
        record_block(&sent, start + len)?;
        Ok::<_, std::io::Error>(chunk)
    });
    let post = request
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, bytes)
        .body(Body::wrap_stream(futures_util::stream::iter(blocks)));
    (post, accounting, counter)
}

// Both a body poll and the closing snapshot take the same watch write lock.
// Each block either commits before closure or fails without changing the count.
struct UploadAccounting(watch::Sender<Position>);

impl UploadAccounting {
    fn close(&self) -> usize {
        let mut bytes = 0;
        self.0.send_if_modified(|p| {
            bytes = p.bytes;
            let was_open = !p.closed;
            p.closed = true;
            was_open
        });
        bytes
    }
}

impl Drop for UploadAccounting {
    fn drop(&mut self) {
        self.close();
    }
}

fn record_block(sent: &watch::Sender<Position>, bytes: usize) -> std::io::Result<()> {
    if sent.send_if_modified(|p| {
        if p.closed {
            return false;
        }
        p.bytes = bytes;
        true
    }) {
        Ok(())
    } else {
        Err(std::io::ErrorKind::Interrupted.into())
    }
}

async fn send_upload(
    post: RequestBuilder,
    counter: &mut watch::Receiver<Position>,
    meter: &mut Meter<'_>,
) -> Result<Response, Error> {
    let send = post.send();
    tokio::pin!(send);
    let stall = tokio::time::sleep(STALL_TIMEOUT);
    tokio::pin!(stall);
    let mut watching = true;
    loop {
        tokio::select! {
            result = &mut send => return Ok(result?),
            () = &mut stall => return Err(Error::Timeout),
            update = counter.changed(), if watching => {
                if update.is_err() {
                    watching = false;
                } else {
                    let bytes = counter.borrow_and_update().bytes;
                    meter.record(bytes);
                    stall.as_mut().reset(tokio::time::Instant::now() + STALL_TIMEOUT);
                }
            }
        }
    }
}

struct Meter<'a> {
    progress: &'a watch::Sender<Progress>,
    total: usize,
    uploading: bool,
    start: Instant,
    last: Instant,
    previous: usize,
    sample_at: Instant,
    sample_bytes: usize,
}

fn mbps(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 * 8.0 / (elapsed.as_secs_f64().max(1e-9) * 1_000_000.0)
}

impl<'a> Meter<'a> {
    fn new(progress: &'a watch::Sender<Progress>, total: usize, uploading: bool) -> Self {
        let start = Instant::now();
        Self {
            progress,
            total,
            uploading,
            start,
            last: start,
            previous: 0,
            sample_at: start,
            sample_bytes: 0,
        }
    }

    fn record(&mut self, bytes: usize) {
        let now = Instant::now();
        if bytes.saturating_sub(self.previous) >= self.total / 16
            || now.duration_since(self.last) >= Duration::from_millis(100)
        {
            self.publish(bytes, now, false);
        }
    }

    fn finish(&mut self, end: Instant, elapsed_ms: &mut f64) -> f64 {
        *elapsed_ms = end.duration_since(self.start).as_secs_f64().max(1e-9) * 1000.0;
        self.publish(self.total, end, true)
    }

    fn publish(&mut self, bytes: usize, now: Instant, final_sample: bool) -> f64 {
        let rate = mbps(bytes, now.duration_since(self.start));
        let window = now.duration_since(self.sample_at);
        let delta = bytes.saturating_sub(self.sample_bytes);
        let min_window = if self.uploading {
            MIN_UPLOAD_SAMPLE
        } else {
            MIN_DOWNLOAD_SAMPLE
        };
        let sample = if delta > 0 && window >= min_window {
            self.sample_at = now;
            self.sample_bytes = bytes;
            Some(mbps(delta, window))
        } else {
            None
        };
        let fraction = bytes as f64 / self.total.max(1) as f64;
        self.progress.send_modify(|p| {
            let samples = if self.uploading {
                p.progress = 0.60 + fraction * 0.39;
                p.upload_mbps = Some(rate);
                &mut p.up_samples
            } else {
                p.progress = 0.20 + fraction * 0.40;
                p.download_mbps = Some(rate);
                &mut p.down_samples
            };
            if let Some(value) = sample.filter(|v| *v > 0.0) {
                if samples.len() == 64 {
                    samples.remove(0);
                }
                samples.push(value);
            } else if final_sample && samples.is_empty() && rate > 0.0 {
                samples.push(rate);
            }
        });
        self.last = now;
        self.previous = bytes;
        rate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_upload_request_returns_transport_error_without_progress() -> Result<(), Error>
    {
        let (progress, rx) = watch::channel(Progress::default());
        let mut meter = Meter::new(&progress, 10, true);
        let (_sent, mut count) = watch::channel(Position::default());
        let post = crate::client().build()?.post("/missing-origin");
        let response = send_upload(post, &mut count, &mut meter).await;
        assert!(matches!(response, Err(Error::Transport)));
        assert_eq!(rx.borrow().upload_mbps, None);
        Ok(())
    }

    #[test]
    fn closing_upload_freezes_accounting_even_with_observers() -> std::io::Result<()> {
        let (sent, count) = watch::channel(Position::default());
        let accounting = UploadAccounting(sent.clone());
        record_block(&sent, 64 * 1024)?;
        assert_eq!(accounting.close(), 64 * 1024);
        assert!(
            matches!(record_block(&sent, 128 * 1024), Err(err) if err.kind() == std::io::ErrorKind::Interrupted)
        );
        assert_eq!(accounting.close(), 64 * 1024);
        assert_eq!(count.borrow().bytes, 64 * 1024);

        let (cancelled, observer) = watch::channel(Position::default());
        drop(UploadAccounting(cancelled.clone()));
        assert!(record_block(&cancelled, 64 * 1024).is_err());
        assert_eq!(observer.borrow().bytes, 0);
        Ok(())
    }

    #[test]
    fn decimal_megabits_include_every_second_until_acknowledgement() {
        assert_eq!(mbps(25_000_000, Duration::from_secs(2)), 100.0);
        assert_eq!(mbps(10_000_000, Duration::from_millis(500)), 160.0);
    }

    #[test]
    fn meter_ignores_sub_window_bursts_and_keeps_one_final_sample() {
        let (tx, rx) = watch::channel(Progress::default());
        let mut meter = Meter::new(&tx, 10_000_000, false);
        let start = meter.start;
        meter.publish(5_000_000, start + Duration::from_micros(5), false);
        assert!(rx.borrow().down_samples.is_empty());
        assert!(rx.borrow().download_mbps.is_some());
        meter.publish(10_000_000, start + Duration::from_millis(100), true);
        assert_eq!(rx.borrow().down_samples, vec![800.0]);
        let mut elapsed = 0.0;
        let rate = meter.finish(start + Duration::from_millis(100), &mut elapsed);
        assert_eq!(rate, 800.0);
        assert_eq!(elapsed, 100.0);
        assert_eq!(rx.borrow().down_samples, vec![800.0]);

        let (fast_tx, fast_rx) = watch::channel(Progress::default());
        let mut fast = Meter::new(&fast_tx, 1_000_000, true);
        let fast_start = fast.start;
        fast.finish(fast_start + Duration::from_millis(5), &mut elapsed);
        assert_eq!(fast_rx.borrow().up_samples.len(), 1);

        let (up_tx, up_rx) = watch::channel(Progress::default());
        let mut up = Meter::new(&up_tx, 10_000_000, true);
        let up_start = up.start;
        up.publish(5_000_000, up_start + Duration::from_millis(50), false);
        assert!(up_rx.borrow().up_samples.is_empty());
        up.publish(10_000_000, up_start + Duration::from_millis(200), true);
        assert_eq!(up_rx.borrow().up_samples, vec![400.0]);
    }

    async fn read_fixed_post(stream: &mut tokio::net::TcpStream, body_bytes: usize) {
        use tokio::io::AsyncReadExt;
        const MAX_POST_BYTES: usize = 16 * 1024;
        const MAX_POST_READS: usize = 256;
        let mut req = Vec::with_capacity(512 + body_bytes);
        let mut buf = [0u8; 2048];
        let mut target = None;
        for _ in 0..MAX_POST_READS {
            if req.len() >= MAX_POST_BYTES {
                break;
            }
            let Ok(n) = stream.read(&mut buf).await else {
                break;
            };
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                req.extend_from_slice(slice);
            }
            if target.is_none()
                && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
            {
                target = Some(pos + 4 + body_bytes);
            }
            if target.is_some_and(|need| req.len() >= need) {
                break;
            }
        }
    }

    async fn spawn_upload_echo_server(
        upload_bytes: usize,
        reply_len: usize,
        chunked: bool,
    ) -> Result<(String, tokio::task::JoinHandle<()>), Error> {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::Connect)?;
        let addr = listener.local_addr().map_err(|_| Error::Connect)?;
        let handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                read_fixed_post(&mut stream, upload_bytes).await;
                if chunked {
                    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _: std::io::Result<()> = stream.write_all(head).await;
                    let first = reply_len.min(32 * 1024);
                    let rest = reply_len.saturating_sub(first);
                    for part in [first, rest] {
                        if part == 0 {
                            continue;
                        }
                        let prefix = format!("{part:x}\r\n");
                        let _: std::io::Result<()> = stream.write_all(prefix.as_bytes()).await;
                        let _: std::io::Result<()> = stream.write_all(&vec![b'x'; part]).await;
                        let _: std::io::Result<()> = stream.write_all(b"\r\n").await;
                    }
                    let _: std::io::Result<()> = stream.write_all(b"0\r\n\r\n").await;
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {reply_len}\r\nConnection: close\r\n\r\n"
                    );
                    let _: std::io::Result<()> = stream.write_all(head.as_bytes()).await;
                    let _: std::io::Result<()> = stream.write_all(&vec![b'x'; reply_len]).await;
                }
                let _: std::io::Result<()> = stream.shutdown().await;
            }
        });
        Ok((format!("http://{addr}/backend/empty.php"), handle))
    }

    #[tokio::test]
    async fn upload_reply_cap_allows_exact_64kib_and_rejects_64kib_plus_one_byte()
    -> Result<(), Error> {
        const UPLOAD_BYTES: usize = 1024;
        const CAP: usize = 64 * 1024;
        let client = crate::client().build()?;
        let (tx, _) = watch::channel(Progress::default());

        for chunked in [false, true] {
            let (url, server) = spawn_upload_echo_server(UPLOAD_BYTES, CAP, chunked).await?;
            let mut transfers = Transfers::default();
            let rate = transfers
                .upload(client.post(&url), UPLOAD_BYTES, &tx)
                .await?;
            assert!(rate.is_finite() && rate > 0.0);
            assert_eq!(transfers.diagnostics.echo_bytes, count_u64(CAP));
            let _: Result<(), tokio::task::JoinError> = server.await;

            let (over_url, over_server) =
                spawn_upload_echo_server(UPLOAD_BYTES, CAP + 1, chunked).await?;
            let mut over_transfers = Transfers::default();
            let err = over_transfers
                .upload(client.post(&over_url), UPLOAD_BYTES, &tx)
                .await;
            let oversized = matches!(err, Err(Error::OversizedResponse));
            let msg = format!("expected OversizedResponse for chunked={chunked}, got {err:?}");
            assert!(oversized, "{msg}");
            let _: Result<(), tokio::task::JoinError> = over_server.await;
        }
        Ok(())
    }

    #[test]
    fn ip_family_json_roundtrip_and_invalid_token_rejection() -> Result<(), Error> {
        assert_eq!(IpFamily::default(), IpFamily::Auto);
        for (family, token) in [
            (IpFamily::Auto, "auto"),
            (IpFamily::V4, "ipv4"),
            (IpFamily::V6, "ipv6"),
        ] {
            assert_eq!(family.as_str(), token);
            let json = serde_json::to_string(&family).map_err(|_| Error::Transport)?;
            assert_eq!(json, format!("\"{token}\""));
            let decoded: IpFamily = serde_json::from_str(&json).map_err(|_| Error::Transport)?;
            assert_eq!(decoded, family);
        }
        for invalid in ["\"IPv4\"", "\"IPv6\"", "\"v4\"", "\"both\"", "\"\"", "4"] {
            assert!(
                serde_json::from_str::<IpFamily>(invalid).is_err(),
                "expected invalid IpFamily token {invalid} to fail"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn multi_stream_download_and_upload_reject_invalid_origin_and_split_budget_exactly()
    -> Result<(), Error> {
        assert_eq!(
            split_budget(25_000_000, 4).iter().sum::<usize>(),
            25_000_000
        );
        assert_eq!(
            split_budget(25_000_000, 3),
            vec![8_333_334, 8_333_333, 8_333_333]
        );
        assert_eq!(
            split_budget(100, MAX_STREAMS + 4).len(),
            usize::from(MAX_STREAMS)
        );

        let http = crate::client().build()?;
        let (tx, _) = watch::channel(Progress::default());
        let mut transfers = Transfers::default();
        assert!(matches!(
            transfers
                .download_multi(vec![(http.get("/missing-origin"), 0, 16)], 16, false, &tx)
                .await,
            Err(Error::Transport)
        ));
        assert!(matches!(
            transfers
                .upload_multi(vec![(http.post("/missing-origin"), 16)], 16, &tx)
                .await,
            Err(Error::Transport)
        ));
        Ok(())
    }
}
