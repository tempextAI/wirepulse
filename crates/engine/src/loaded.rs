use crate::{
    IpFamily, Route, attach_traceparent, client_for_transport_proxy,
    events::{EventEmitter, StepRecord},
    map_proxied_error, ping,
    transport::ValidatedTransport,
};
use reqwest::Client;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Includes the unscored warmup request in each direction.
pub const MAX_LOADED_PROBES_PER_DIRECTION: u32 = 10;

#[derive(Clone, Copy, Default)]
pub(super) struct Position {
    pub bytes: usize,
    pub closed: bool,
}

pub(super) struct Probes {
    client: Option<Client>,
    url: String,
    proxied: bool,
    is_peer: bool,
    traceparent: Option<String>,
    events: EventEmitter,
}

impl Probes {
    #[cfg(test)]
    pub fn new(origin: &str) -> Self {
        Self::new_with_transport(
            origin,
            IpFamily::Auto,
            &ValidatedTransport::default(),
            None,
            None,
            EventEmitter::new(None, None, true, false),
        )
    }

    #[cfg(test)]
    pub fn new_with_transport(
        origin: &str,
        ip_family: IpFamily,
        transport: &ValidatedTransport,
        effective_proxy: Option<&str>,
        traceparent: Option<String>,
        events: EventEmitter,
    ) -> Self {
        Self::new_for_endpoint(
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
    pub fn new_for_endpoint(
        origin: &str,
        is_peer: bool,
        pinned: Option<(&str, SocketAddr)>,
        ip_family: IpFamily,
        transport: &ValidatedTransport,
        effective_proxy: Option<&str>,
        traceparent: Option<String>,
        events: EventEmitter,
    ) -> Self {
        let client = client_for_transport_proxy(ip_family, transport, effective_proxy)
            .ok()
            .and_then(|mut b| {
                if effective_proxy.is_none()
                    && let Some((host, addr)) = pinned
                {
                    b = b.resolve(host, addr);
                }
                b.build().ok()
            });
        Self {
            client,
            url: format!("{origin}/__down?bytes=0"),
            proxied: effective_proxy.is_some(),
            is_peer,
            traceparent,
            events,
        }
    }

    /// Poll probes inside the transfer future. Prefer transfer progress when
    /// both are ready, and drop an unfinished interval when the payload ends.
    pub async fn during<F: Future>(
        &mut self,
        transfer: F,
        position: watch::Receiver<Position>,
        bytes: usize,
    ) -> (F::Output, Option<f64>, u32) {
        let Some(http) = &self.client else {
            return (transfer.await, None, 0);
        };
        let mut samples = Vec::new();
        let mut end = position.clone();
        let probe = async {
            tokio::select! {
                biased;
                _ = end.wait_for(|p| p.closed || p.bytes >= bytes) => Ok(()),
                result = collect(
                    http,
                    &self.url,
                    self.proxied,
                    self.is_peer,
                    self.traceparent.as_deref(),
                    &mut samples,
                    position,
                    bytes,
                    &self.events,
                ) => result,
            }
        };
        tokio::pin!(transfer);
        let output = tokio::select! {
            biased;
            result = &mut transfer => result,
            result = probe => {
                if result.is_err() {
                    // A probe failure stops this series and any later one.
                    self.client = None;
                }
                transfer.await
            }
        };
        let count = u32::try_from(samples.len()).unwrap_or(u32::MAX);
        (output, median(&mut samples), count)
    }
}

#[allow(clippy::too_many_arguments)]
async fn collect(
    http: &Client,
    url: &str,
    proxied: bool,
    is_peer: bool,
    traceparent: Option<&str>,
    samples: &mut Vec<f64>,
    mut position: watch::Receiver<Position>,
    bytes: usize,
    events: &EventEmitter,
) -> Result<(), crate::Error> {
    let mut previous = 0;
    let host = if is_peer {
        "peer"
    } else {
        Route::Cloudflare.download_host()
    };
    for index in 0..MAX_LOADED_PROBES_PER_DIRECTION {
        if index > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Require new payload bytes in the gap since the last request.
        // The first request only warms the probe connection.
        let Ok(before) = position
            .wait_for(|p| p.closed || p.bytes > previous)
            .await
            .map(|p| *p)
        else {
            break;
        };
        if before.closed || before.bytes >= bytes {
            break;
        }
        let base_req = if is_peer {
            http.get(url)
        } else {
            crate::cloudflare_request(http.get(url))
        };
        let request = attach_traceparent(base_req, traceparent);
        let start = Instant::now();
        match ping(request)
            .await
            .map_err(|err| map_proxied_error(err, proxied))
        {
            Ok(resp) => {
                let elapsed = start.elapsed();
                events.emit(StepRecord {
                    phase: "loaded_probe",
                    method: "GET",
                    host,
                    http_status: Some(resp.status().as_u16()),
                    bytes: 0,
                    duration: elapsed,
                    error_class: None,
                });
                let after = *position.borrow();
                if after.closed || after.bytes >= bytes {
                    break;
                }
                // A request that completes wholly inside a stall is not a sample.
                if index > 0 && after.bytes > before.bytes {
                    samples.push(elapsed.as_secs_f64() * 1000.0);
                }
                previous = after.bytes;
            }
            Err(err) => {
                events.emit(StepRecord {
                    phase: "loaded_probe",
                    method: "GET",
                    host,
                    http_status: match &err {
                        crate::Error::Http(code) => Some(*code),
                        _ => None,
                    },
                    bytes: 0,
                    duration: start.elapsed(),
                    error_class: Some(err.class()),
                });
                return Err(err);
            }
        }
    }
    Ok(())
}

fn median(times: &mut [f64]) -> Option<f64> {
    if times.len() < 3 {
        return None;
    }
    times.sort_by(f64::total_cmp);
    let upper = times.get(times.len() / 2)?;
    let lower = times.get((times.len() - 1) / 2)?;
    Some((lower + upper) / 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_probe_request_fails_before_collecting_a_sample() -> Result<(), crate::Error> {
        let http = crate::client_for(IpFamily::Auto).build()?;
        let mut samples = Vec::new();
        let (_tx, position) = watch::channel(Position {
            bytes: 1,
            closed: false,
        });
        let emitter = EventEmitter::new(None, None, true, false);
        let result = collect(
            &http,
            "/missing-origin",
            false,
            false,
            None,
            &mut samples,
            position,
            2,
            &emitter,
        )
        .await;
        assert!(matches!(result, Err(crate::Error::Transport)));
        assert!(samples.is_empty());
        Ok(())
    }

    #[test]
    fn loaded_median_requires_three_samples_and_ignores_order() {
        assert_eq!(median(&mut []), None);
        assert_eq!(median(&mut [4.0]), None);
        assert_eq!(median(&mut [4.0, 3.0]), None);
        assert_eq!(median(&mut [4.0, 100.0, 3.0]), Some(4.0));
        assert_eq!(median(&mut [4.0, 100.0, 3.0, 2.0]), Some(3.5));
    }
}
