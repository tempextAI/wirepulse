use crate::{IpFamily, client_for, ping};
use reqwest::Client;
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
}

impl Probes {
    #[cfg(test)]
    pub fn new(origin: &str) -> Self {
        Self::new_with_family(origin, IpFamily::Auto)
    }

    pub fn new_with_family(origin: &str, ip_family: IpFamily) -> Self {
        Self {
            client: client_for(ip_family).build().ok(),
            url: format!("{origin}/__down?bytes=0"),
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
                result = collect(http, &self.url, &mut samples, position, bytes) => result,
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

async fn collect(
    http: &Client,
    url: &str,
    samples: &mut Vec<f64>,
    mut position: watch::Receiver<Position>,
    bytes: usize,
) -> Result<(), crate::Error> {
    let mut previous = 0;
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
        let request = crate::cloudflare_request(http.get(url));
        let start = Instant::now();
        ping(request).await?;
        let elapsed = start.elapsed();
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
        let http = client_for(IpFamily::Auto).build()?;
        let mut samples = Vec::new();
        let (_tx, position) = watch::channel(Position {
            bytes: 1,
            closed: false,
        });
        let result = collect(&http, "/missing-origin", &mut samples, position, 2).await;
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
