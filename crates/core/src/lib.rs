//! Single-use measurement grants, supported routes, and shared types for WirePulse.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};
use tokio::sync::watch;

pub use wirepulse_engine::{
    AgentEnvReport, CaBundleCheck, CaBundleStatus, DEFAULT_PROBE_SAMPLES, Diagnostics,
    DualStackReport, EnvIssue, ErrorClass, EventSink, HOP_TRACE_TIMEOUT, HopEntry, HopTrace,
    HttpStepEvent, IpFamily, IssueSeverity, LoadedLatency, LoopbackPortCheck, MAX_CA_CERT_BYTES,
    MAX_CA_CERT_FILES, MAX_HOPS, MAX_LOADED_PROBES_PER_DIRECTION, MAX_LOOPBACK_PORTS,
    MAX_PROBE_SAMPLES, MAX_PROBE_TARGETS, MAX_TARGET_MODELS, Measurement, ModelCost, ModelSpec,
    ProbeErrorClass, ProbeOptions, ProbeOutcome, ProbePolicy, ProbePreset, ProbeReport,
    ProbeTarget, Profile, Progress, ProxyCaseConflict, ProxyMode, QosBand, QosInput, Route,
    RunOptions, StatusClass, TransportConfig, TransportQos, TransportQosFactors,
    compute_transport_qos, inspect_agent_env, inspect_dual_stack, new_run_id, now_utc_rfc3339_ms,
    parse_traceroute_output, payload, probe, probe_with_transport, proxy_env_present,
    redact_hop_trace, redacted_proxy_url, trace_hops, validate_ip, validate_proxy_url,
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
    transport: TransportConfig,
    events: Option<EventSink>,
    run_id: Option<String>,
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
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            deadline: Instant::now() + duration,
        })
    }

    /// Constrain measurement sockets to IPv4 or IPv6 when requested.
    pub fn with_ip_family(mut self, ip_family: IpFamily) -> Self {
        self.ip_family = ip_family;
        self
    }

    /// Configure explicit proxy and/or additive PEM root CA bundles.
    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    /// Attach a bounded `http_step` event sink and correlation run ID.
    pub fn with_events(mut self, events: EventSink, run_id: String) -> Self {
        self.events = Some(events);
        self.run_id = Some(run_id);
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
        let options = RunOptions {
            ip_family: self.ip_family,
            transport: self.transport.clone(),
            events: self.events.clone(),
            run_id: self.run_id.clone(),
        };
        let measurement = async {
            if self.loaded_latency {
                wirepulse_engine::measure_with_loaded_latency_and_options(
                    self.size,
                    self.private,
                    options,
                    progress.clone(),
                )
                .await
            } else {
                self.route
                    .measure_with_options(
                        self.size,
                        self.private,
                        self.fallback,
                        options,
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

/// Single-use authorization for bounded, credential-free edge transport probes.
pub struct ProbeGrant {
    targets: Vec<ProbeTarget>,
    samples: u8,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    events: Option<EventSink>,
    run_id: Option<String>,
    privacy: bool,
    hops: bool,
    deadline: Instant,
}

impl ProbeGrant {
    pub fn new(
        targets: Vec<ProbeTarget>,
        samples: u8,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if targets.is_empty() {
            return Err("Provide at least one probe target".into());
        }
        if targets.len() > MAX_PROBE_TARGETS {
            return Err(format!(
                "At most {MAX_PROBE_TARGETS} probe targets are permitted per invocation"
            ));
        }
        if samples == 0 || samples > MAX_PROBE_SAMPLES {
            return Err(format!(
                "Probe sample count must be between 1 and {MAX_PROBE_SAMPLES}"
            ));
        }
        if duration.is_zero() || duration > Duration::from_secs(60) {
            return Err("Probe grant outside the 1–60000 ms window".into());
        }
        Ok(Self {
            targets,
            samples,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            events: None,
            run_id: None,
            privacy: false,
            hops: false,
            deadline: Instant::now() + duration,
        })
    }

    /// Configure explicit proxy and/or additive PEM root CA bundles.
    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    /// Attach a bounded `http_step` event sink and correlation run ID.
    pub fn with_events(mut self, events: EventSink, run_id: String) -> Self {
        self.events = Some(events);
        self.run_id = Some(run_id);
        self
    }

    /// Redact target hostnames in streamed `http_step` telemetry.
    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    /// Enable opt-in bounded OS hop tracing (traceroute/tracert) per target.
    pub fn with_hops(mut self, hops: bool) -> Self {
        self.hops = hops;
        self
    }

    pub fn targets(&self) -> &[ProbeTarget] {
        &self.targets
    }

    pub async fn run(self) -> Result<ProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("Probe grant expired".into());
        }
        let options = ProbeOptions {
            ip_family: self.ip_family,
            policy: self.policy,
            transport: self.transport,
            events: self.events,
            run_id: self.run_id,
            privacy: self.privacy,
            with_hops: self.hops,
        };
        tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::run_probes_with_options(&self.targets, self.samples, options),
        )
        .await
        .map_err(|_| "Probe deadline expired".to_owned())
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

    #[tokio::test]
    async fn probe_grant_enforces_bounds_and_expiry_before_io() -> Result<(), String> {
        let policy = ProbePolicy::default();
        let target = ProbeTarget::parse("https://api.anthropic.com/", Some("Anthropic"), policy)?;
        let ttl = Duration::from_secs(5);

        assert!(ProbeGrant::new(vec![], 3, IpFamily::Auto, policy, ttl).is_err());
        let too_many = vec![target.clone(); MAX_PROBE_TARGETS + 1];
        assert!(ProbeGrant::new(too_many, 3, IpFamily::Auto, policy, ttl).is_err());
        assert!(ProbeGrant::new(vec![target.clone()], 0, IpFamily::Auto, policy, ttl).is_err());
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                MAX_PROBE_SAMPLES + 1,
                IpFamily::Auto,
                policy,
                ttl,
            )
            .is_err()
        );
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                3,
                IpFamily::Auto,
                policy,
                Duration::ZERO,
            )
            .is_err()
        );
        assert!(
            ProbeGrant::new(
                vec![target.clone()],
                3,
                IpFamily::Auto,
                policy,
                Duration::from_secs(61),
            )
            .is_err()
        );

        let mut grant = ProbeGrant::new(vec![target], 3, IpFamily::Auto, policy, ttl)?;
        assert_eq!(grant.targets().len(), 1);
        grant.deadline = Instant::now();
        assert!(matches!(
            grant.run().await,
            Err(message) if message == "Probe grant expired"
        ));
        Ok(())
    }
}
