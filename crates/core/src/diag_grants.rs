//! Single-use capability grants for deep TLS audits, HTTP/2 +
//! stateless QUIC UDP/443 protocol probes, and zero-credential local inference
//! fleet discovery.

use std::time::{Duration, Instant};
use wirepulse_engine::{
    IpFamily, LocalProbeOptions, LocalProbeReport, MAX_LOCAL_HOSTS, ProbePolicy, ProbeTarget,
    ProtoProbeOptions, ProtoProbeReport, TlsAuditOptions, TlsAuditReport, TransportConfig,
    validate_local_host_url,
};

/// Maximum duration allowed for a single-use TLS audit, protocol probe, or local fleet scan.
pub const MAX_DIAG_GRANT_DURATION: Duration = Duration::from_secs(30);

/// Single-use authorization for one bounded deep TLS, PQ key-exchange, and
/// optional session-resumption audit.
pub struct TlsAuditGrant {
    target: ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    test_resumption: bool,
    privacy: bool,
    deadline: Instant,
}

impl TlsAuditGrant {
    pub fn new(
        target: ProbeTarget,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if !target.https {
            return Err("Deep TLS audit requires an https:// target".into());
        }
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("TLS audit grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            test_resumption: false,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_resumption(mut self, enabled: bool) -> Self {
        self.test_resumption = enabled;
        self
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<TlsAuditReport, String> {
        if self.deadline <= Instant::now() {
            return Err("TLS audit grant expired".into());
        }
        let opts = TlsAuditOptions {
            ip_family: self.ip_family,
            transport: self.transport,
            policy: self.policy,
            test_resumption: self.test_resumption,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::audit_tls(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("TLS audit deadline expired".into()),
        }
    }
}

/// Single-use authorization for one bounded HTTP/2 ALPN + `SETTINGS` multiplex
/// and optional stateless QUIC UDP/443 probe.
pub struct ProtoProbeGrant {
    target: ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    probe_quic_udp: bool,
    privacy: bool,
    deadline: Instant,
}

impl ProtoProbeGrant {
    pub fn new(
        target: ProbeTarget,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if !target.https {
            return Err("Protocol probe requires an https:// target".into());
        }
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("Protocol probe grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            probe_quic_udp: false,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_quic_udp(mut self, enabled: bool) -> Self {
        self.probe_quic_udp = enabled;
        self
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<ProtoProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("Protocol probe grant expired".into());
        }
        let opts = ProtoProbeOptions {
            ip_family: self.ip_family,
            transport: self.transport,
            policy: self.policy,
            probe_quic_udp: self.probe_quic_udp,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_proto(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("Protocol probe deadline expired".into()),
        }
    }
}

/// Single-use authorization for one bounded, zero-credential local (and opt-in
/// LAN) inference fleet radar scan.
pub struct LocalProbeGrant {
    hosts: Vec<String>,
    allow_lan: bool,
    privacy: bool,
    deadline: Instant,
}

impl LocalProbeGrant {
    pub fn new(hosts: Vec<String>, allow_lan: bool, duration: Duration) -> Result<Self, String> {
        if hosts.len() > MAX_LOCAL_HOSTS {
            return Err(format!(
                "Too many local inference hosts (max {MAX_LOCAL_HOSTS})"
            ));
        }
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("Local probe grant outside the 1–30000 ms window".into());
        }
        for host in &hosts {
            validate_local_host_url(host, allow_lan)?;
        }
        Ok(Self {
            hosts,
            allow_lan,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<LocalProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("Local probe grant expired".into());
        }
        let opts = LocalProbeOptions {
            hosts: self.hosts,
            allow_lan: self.allow_lan,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_local_fleet(&opts),
        )
        .await
        {
            Ok(res) => res,
            Err(_elapsed) => Err("Local probe deadline expired".into()),
        }
    }
}
