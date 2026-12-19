//! Single-use measurement grants, supported routes, and shared types for WirePulse.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};
use tokio::sync::watch;

pub use wirepulse_engine::{
    Diagnostics, IpFamily, LoadedLatency, MAX_LOADED_PROBES_PER_DIRECTION, Measurement, Profile,
    Progress, Route, payload, probe,
};

pub const NAME: &str = "WirePulse";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Built-in dashboard theme names shared by both TUI and headless CLI builds.
pub const THEMES: [&str; 8] = [
    "default",
    "catppuccin",
    "dracula",
    "tokyo-night",
    "nord",
    "gruvbox",
    "solarized-dark",
    "solarized-light",
];

/// Authorizes a fixed payload, destination route, socket family, and deadline.
/// Consuming the grant prevents reuse by an in-process measurement.
pub struct Grant {
    size: u32,
    private: bool,
    fallback: bool,
    loaded_latency: bool,
    route: Route,
    ip_family: IpFamily,
    deadline: Instant,
}

impl Grant {
    pub fn new(
        size: u32,
        private: bool,
        fallback: bool,
        duration: Duration,
    ) -> Result<Self, String> {
        Self::for_route(size, private, fallback, duration, Route::Cloudflare)
    }

    /// Only a Cloudflare grant can authorize a second attempt after an HTTP 403.
    pub fn for_route(
        size: u32,
        private: bool,
        fallback: bool,
        duration: Duration,
        route: Route,
    ) -> Result<Self, String> {
        if fallback && route != Route::Cloudflare {
            return Err("--fallback is only available with Cloudflare".into());
        }
        route.payload(size).map_err(|e| e.to_string())?;
        if duration.is_zero() || duration > Duration::from_secs(120) {
            return Err("Grant outside the 1–120000 ms window".into());
        }
        Ok(Self {
            size,
            private,
            fallback,
            loaded_latency: false,
            route,
            ip_family: IpFamily::Auto,
            deadline: Instant::now() + duration,
        })
    }

    /// Constrain measurement sockets to IPv4 or IPv6 when requested.
    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    /// Authorize up to `MAX_LOADED_PROBES_PER_DIRECTION` additional zero-byte
    /// GETs per transfer. This does not extend the original grant deadline.
    pub fn with_loaded_latency(mut self) -> Result<Self, String> {
        if self.route != Route::Cloudflare || self.fallback {
            return Err("Loaded latency requires Cloudflare without --fallback".into());
        }
        self.loaded_latency = true;
        Ok(self)
    }

    pub async fn run(self, progress: watch::Sender<Progress>) -> Result<Measurement, String> {
        if self.deadline <= Instant::now() {
            return Err("Grant expired".into());
        }
        progress.send_replace(Progress::default());
        let measurement = async {
            if self.loaded_latency {
                wirepulse_engine::measure_with_loaded_latency_and_ip_family(
                    self.size,
                    self.private,
                    self.ip_family,
                    progress.clone(),
                )
                .await
            } else {
                self.route
                    .measure_with_ip_family(
                        self.size,
                        self.private,
                        self.fallback,
                        self.ip_family,
                        progress.clone(),
                    )
                    .await
            }
        };
        self.await_measurement(&progress, measurement).await
    }

    async fn await_measurement(
        &self,
        progress: &watch::Sender<Progress>,
        measurement: impl Future<Output = Result<Measurement, wirepulse_engine::Error>>,
    ) -> Result<Measurement, String> {
        tokio::time::timeout_at(self.deadline.into(), measurement)
            .await
            .map_err(|_| {
                progress.send_modify(Progress::deadline_expired);
                progress.borrow().status.clone()
            })?
            .map_err(|err| {
                let last = progress.borrow();
                if last.phase == "error" {
                    last.status.clone()
                } else {
                    err.to_string()
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn grants_bind_the_route_and_restrict_fallback_to_cloudflare() -> Result<(), String> {
        let ttl = Duration::from_secs(2);
        let default = Grant::new(25, true, false, ttl)?;
        assert_eq!(default.route, Route::Cloudflare);
        assert_eq!(default.ip_family, IpFamily::Auto);
        assert!(!default.fallback);
        assert_eq!(default.with_ip_family(IpFamily::V4).ip_family, IpFamily::V4);
        assert!(Grant::new(25, true, true, ttl)?.fallback);
        for route in Route::ALL {
            let grant = Grant::for_route(50, true, false, ttl, route)?;
            assert_eq!(grant.route, route);
            assert!(grant.private && !grant.fallback);
            assert_eq!(
                Grant::for_route(50, false, true, ttl, route).is_ok(),
                route == Route::Cloudflare
            );
            assert!(Grant::for_route(26, true, false, ttl, route).is_err());
            assert!(Grant::for_route(25, true, false, Duration::ZERO, route).is_err());
        }
        Ok(())
    }

    #[test]
    fn sdk_preserves_unavailable_medians_and_sample_counts() -> Result<(), serde_json::Error> {
        let result = Measurement {
            diagnostics: Some(Diagnostics {
                loaded: Some(LoadedLatency {
                    download_ms: None,
                    upload_ms: Some(17.5),
                    download_samples: 2,
                    upload_samples: 4,
                }),
                ..Diagnostics::default()
            }),
            ..Measurement::default()
        };
        let encoded = serde_json::to_value(result)?;
        assert_eq!(
            encoded["diagnostics"]["loaded"],
            json!({
                "download_ms": null, "upload_ms": 17.5,
                "download_samples": 2, "upload_samples": 4
            })
        );
        assert_ne!(encoded["diagnostics"]["loaded"]["download_ms"], 0.0);
        Ok(())
    }

    #[tokio::test]
    async fn loaded_latency_requires_a_direct_grant_and_cannot_extend_it() -> Result<(), String> {
        let ttl = Duration::from_secs(1);
        assert_eq!(MAX_LOADED_PROBES_PER_DIRECTION, 10);
        assert!(
            Grant::new(25, true, true, ttl)?
                .with_loaded_latency()
                .is_err()
        );
        for route in Route::ALL {
            let grant = Grant::for_route(25, false, false, ttl, route)?;
            assert!(!grant.loaded_latency);
            assert_eq!(
                grant.with_loaded_latency().is_ok(),
                route == Route::Cloudflare
            );
        }
        let mut expired = Grant::new(25, true, false, ttl)?;
        expired.deadline = Instant::now();
        let grant = expired.with_loaded_latency()?;
        assert!(grant.loaded_latency && grant.private);
        let (tx, rx) = watch::channel(Progress::default());
        assert!(matches!(grant.run(tx).await, Err(message) if message == "Grant expired"));
        assert_eq!(rx.borrow().phase, "idle");
        Ok(())
    }

    #[tokio::test]
    async fn interruption_propagates_context_and_resets_stalled_progress() -> Result<(), String> {
        let grant = Grant::new(25, true, true, Duration::from_millis(50))?;
        let status = "Hetzner latency failed. Cannot connect. Check network access";
        let (tx, rx) = watch::channel(Progress {
            phase: "error".into(),
            status: status.into(),
            ..Progress::default()
        });
        let failed = async { Err(wirepulse_engine::Error::Connect) };
        assert!(matches!(grant.await_measurement(&tx, failed).await, Err(s) if s == status));
        tx.send_replace(Progress {
            phase: "upload".into(),
            download_mbps: Some(123.0),
            up_samples: vec![2.0],
            profile: Profile {
                server: "nbg1-speed.hetzner.com / speedtest.cesnet.cz".into(),
                location: "Redacted".into(),
                ..Profile::default()
            },
            ..Progress::default()
        });
        let stalled = grant.await_measurement(&tx, std::future::pending()).await;
        let last = rx.borrow();
        assert_eq!(last.phase, "error");
        assert_eq!(
            last.status,
            "LibreSpeed upload failed. Test deadline expired"
        );
        assert!(matches!(stalled, Err(s) if s == last.status));
        assert!(last.download_mbps.is_none() && last.up_samples.is_empty());
        assert!(last.profile.location.is_empty() && last.profile.server.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn deny_out_of_scope_payloads_and_expired_grants_before_io() -> Result<(), String> {
        assert!(Grant::new(26, true, false, Duration::from_secs(2)).is_err());
        assert!(Grant::new(25, true, false, Duration::from_secs(121)).is_err());
        let mut grant = Grant::new(50, true, false, Duration::from_secs(1))?;
        grant.deadline = Instant::now();
        let (tx, rx) = watch::channel(Progress::default());
        assert!(matches!(grant.run(tx).await, Err(message) if message == "Grant expired"));
        assert_eq!(rx.borrow().progress, 0.0);
        Ok(())
    }
}
