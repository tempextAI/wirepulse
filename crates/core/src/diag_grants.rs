//! Single-use capability grants for deep TLS/PQ audits, HTTP/2 +
//! stateless QUIC UDP/443 protocol probes, and zero-credential local inference
//! fleet discovery.

use std::time::{Duration, Instant};
use wirepulse_engine::{
    IpFamily, LocalProbeOptions, LocalProbeReport, MAX_LOCAL_HOSTS, MAX_WS_PAYLOAD_BYTES,
    MAX_WS_PINGS, McpHttpProbeOptions, McpProbeReport, PathProbeOptions, PathProbeReport,
    ProbePolicy, ProbeTarget, ProtoProbeOptions, ProtoProbeReport, TlsAuditOptions, TlsAuditReport,
    TransportConfig, WsProbeOptions, WsProbeReport, validate_local_host_url,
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

/// Single-use authorization for one bounded RFC 6455 WebSocket upgrade and
/// `PING`/`PONG` jitter probe.
pub struct WsProbeGrant {
    target: ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    pings: u8,
    payload_bytes: usize,
    privacy: bool,
    deadline: Instant,
}

impl WsProbeGrant {
    pub fn new(
        target: ProbeTarget,
        ip_family: IpFamily,
        policy: ProbePolicy,
        pings: u8,
        payload_bytes: usize,
        duration: Duration,
    ) -> Result<Self, String> {
        if !(1..=MAX_WS_PINGS).contains(&pings) {
            return Err(format!("WebSocket ping count must be 1..={MAX_WS_PINGS}"));
        }
        if payload_bytes > MAX_WS_PAYLOAD_BYTES {
            return Err(format!(
                "WebSocket payload exceeds {MAX_WS_PAYLOAD_BYTES} bytes"
            ));
        }
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("WebSocket probe grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            pings,
            payload_bytes,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<WsProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("WebSocket probe grant expired".into());
        }
        let opts = WsProbeOptions {
            ip_family: self.ip_family,
            policy: self.policy,
            transport: self.transport,
            pings: self.pings,
            payload_bytes: self.payload_bytes,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_ws(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("WebSocket probe deadline expired".into()),
        }
    }
}

/// Single-use authorization for one Happy-Eyeballs IPv4/IPv6 race and optional
/// DoH Anycast drift comparison.
pub struct PathProbeGrant {
    target: ProbeTarget,
    policy: ProbePolicy,
    transport: TransportConfig,
    doh_url: Option<String>,
    privacy: bool,
    deadline: Instant,
}

impl PathProbeGrant {
    pub fn new(
        target: ProbeTarget,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("Path probe grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            policy,
            transport: TransportConfig::default(),
            doh_url: None,
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_doh_url(mut self, doh_url: Option<String>) -> Self {
        self.doh_url = doh_url;
        self
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<PathProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("Path probe grant expired".into());
        }
        let opts = PathProbeOptions {
            policy: self.policy,
            transport: self.transport,
            doh_url: self.doh_url,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_path(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("Path probe deadline expired".into()),
        }
    }
}

/// Single-use authorization for one bounded zero-credential Streamable HTTP MCP
/// transport and schema-tax probe.
pub struct McpHttpProbeGrant {
    target: ProbeTarget,
    ip_family: IpFamily,
    policy: ProbePolicy,
    transport: TransportConfig,
    privacy: bool,
    deadline: Instant,
}

impl McpHttpProbeGrant {
    pub fn new(
        target: ProbeTarget,
        ip_family: IpFamily,
        policy: ProbePolicy,
        duration: Duration,
    ) -> Result<Self, String> {
        if duration.is_zero() || duration > MAX_DIAG_GRANT_DURATION {
            return Err("MCP HTTP probe grant outside the 1–30000 ms window".into());
        }
        Ok(Self {
            target,
            ip_family,
            policy,
            transport: TransportConfig::default(),
            privacy: false,
            deadline: Instant::now() + duration,
        })
    }

    pub fn with_transport(mut self, transport: TransportConfig) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_privacy(mut self, privacy: bool) -> Self {
        self.privacy = privacy;
        self
    }

    pub async fn run(self) -> Result<McpProbeReport, String> {
        if self.deadline <= Instant::now() {
            return Err("MCP HTTP probe grant expired".into());
        }
        let opts = McpHttpProbeOptions {
            ip_family: self.ip_family,
            policy: self.policy,
            transport: self.transport,
            privacy: self.privacy,
        };
        match tokio::time::timeout_at(
            self.deadline.into(),
            wirepulse_engine::probe_mcp_http(&self.target, &opts),
        )
        .await
        {
            Ok(report) => Ok(report),
            Err(_elapsed) => Err("MCP HTTP probe deadline expired".into()),
        }
    }
}
