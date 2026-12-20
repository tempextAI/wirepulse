//! Single-stream Internet speed measurements. Only opt-in loaded latency
//! uses a concurrent connection. Dropping the future cancels the run;
//! the caller owns the overall deadline.

mod loaded;
mod probe;
mod profile;
mod route;
mod transfer;

pub use loaded::MAX_LOADED_PROBES_PER_DIRECTION;
pub use probe::{
    DEFAULT_PROBE_SAMPLES, MAX_PROBE_SAMPLES, MAX_PROBE_TARGETS, ProbeErrorClass, ProbeOutcome,
    ProbePolicy, ProbePreset, ProbeReport, ProbeTarget, StatusClass, run_probes, validate_ip,
};
pub use route::Route;

use reqwest::{Client, RequestBuilder, StatusCode, header};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Optional IP address family constraint for measurement sockets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum IpFamily {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "ipv4")]
    V4,
    #[serde(rename = "ipv6")]
    V6,
}

impl IpFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

const MB: usize = 1_000_000;
const FALLBACK: Route = Route::Nuremberg;
// Cloudflare speed metadata requires the same-origin Referer header even with an
// honest application User-Agent. Never forward this header to other providers.
const CLOUDFLARE_REFERER: &str = "https://speed.cloudflare.com/";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Measurement {
    pub ping_ms: f64,
    pub jitter_ms: f64,
    pub download_mbps: f64,
    pub upload_mbps: f64,
    pub down_mb: f64,
    pub up_mb: f64,
    pub profile: Profile,
    #[serde(default)]
    pub diagnostics: Option<Diagnostics>,
}

/// Successful transfer durations use the same intervals as the reported rates.
/// Byte counts exclude headers, framing, metadata and latency requests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Diagnostics {
    pub download_ms: f64,
    pub upload_ms: f64,
    /// Response body read after the successful upload acknowledgement.
    pub echo_bytes: u64,
    pub retry: bool,
    /// Payload read or generated before the original attempt was refused.
    pub prior_download_bytes: u64,
    pub prior_upload_bytes: u64,
    pub loaded: Option<LoadedLatency>,
}

/// Completed HTTP samples, excluding warmup. Fewer than three samples in
/// either direction leave that median absent, not zero.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LoadedLatency {
    pub download_ms: Option<f64>,
    pub upload_ms: Option<f64>,
    pub download_samples: u32,
    pub upload_samples: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub isp: String,
    pub location: String,
    pub ip: String,
    pub lan_ip: String,
    pub iface: String,
    pub vpn: String,
    pub edge: String,
    pub server: String,
    pub protocol: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Progress {
    pub phase: String,
    pub status: String,
    pub progress: f64,
    pub ping_ms: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub down_samples: Vec<f64>,
    pub up_samples: Vec<f64>,
    pub profile: Profile,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            phase: "idle".into(),
            status: "Ready".into(),
            progress: 0.0,
            ping_ms: None,
            download_mbps: None,
            upload_mbps: None,
            down_samples: Vec::new(),
            up_samples: Vec::new(),
            profile: Profile::default(),
        }
    }
}

/// Errors never include response text, URLs, or local network details.
#[derive(Clone, Debug)]
pub enum Error {
    InvalidSize,
    Http(u16),
    Timeout,
    Connect,
    Transport,
    ReplyInterrupted,
    OversizedResponse,
    InvalidDownload,
    IncompleteUpload,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => f.write_str("Choose a download size of 25, 50 or 100 MB"),
            Self::Http(code) => write!(f, "Speed test server returned HTTP {code}"),
            Self::Timeout => f.write_str("Speed test request timed out"),
            Self::Connect => f.write_str("Cannot connect to the speed test server"),
            Self::Transport => f.write_str("Speed test request interrupted"),
            Self::ReplyInterrupted => f.write_str("Speed test reply interrupted"),
            Self::OversizedResponse => f.write_str("Speed test response exceeded its size limit"),
            Self::InvalidDownload => f.write_str("Download did not match the requested payload"),
            Self::IncompleteUpload => f.write_str("Server replied before the upload finished"),
        }
    }
}

impl std::error::Error for Error {}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else if error.is_connect() {
            Self::Connect
        } else {
            Self::Transport
        }
    }
}

/// Planned download and upload sizes in decimal MB. The optional alternate
/// upload provider caps its payload at 15 MB; see `Measurement::up_mb`.
pub fn payload(size_mb: u32) -> Result<(u32, u32), Error> {
    match size_mb {
        25 => Ok((25, 10)),
        50 => Ok((50, 20)),
        100 => Ok((100, 25)),
        _ => Err(Error::InvalidSize),
    }
}

/// Check Cloudflare connectivity with one zero-byte GET, without profiling.
pub async fn probe() -> Result<(), Error> {
    probe_at(Route::Cloudflare.download_origin()).await
}

/// Measure median HTTP latency, mean absolute successive RTT variation and
/// decimal Mbit/s. Privacy mode omits metadata and local interface discovery.
/// Only `fallback = true` and a measurement HTTP 403 permit a new run against
/// Hetzner (latency/download) and the paired LibreSpeed endpoint (upload).
pub async fn measure(
    size_mb: u32,
    privacy: bool,
    fallback: bool,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    Route::Cloudflare
        .measure(size_mb, privacy, fallback, progress)
        .await
}

/// Opt in to concurrent HTTP timings on direct Cloudflare transfers only.
/// Like `measure`, the caller must enforce the overall deadline.
pub async fn measure_with_loaded_latency(
    size_mb: u32,
    privacy: bool,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    measure_with_loaded_latency_and_ip_family(size_mb, privacy, IpFamily::Auto, progress).await
}

/// Opt in to concurrent HTTP timings on direct Cloudflare transfers with an
/// explicit IP address family constraint.
pub async fn measure_with_loaded_latency_and_ip_family(
    size_mb: u32,
    privacy: bool,
    ip_family: IpFamily,
    progress: watch::Sender<Progress>,
) -> Result<Measurement, Error> {
    run_at_with_family(
        size_mb,
        privacy,
        Mode::Loaded,
        ip_family,
        progress,
        Endpoints::for_route(Route::Cloudflare),
    )
    .await
}

impl Route {
    /// Measure on the selected route. Only Cloudflare can use `fallback`.
    /// Regional runs never request Cloudflare metadata or retry a refusal.
    pub async fn measure(
        self,
        size_mb: u32,
        privacy: bool,
        fallback: bool,
        progress: watch::Sender<Progress>,
    ) -> Result<Measurement, Error> {
        self.measure_with_ip_family(size_mb, privacy, fallback, IpFamily::Auto, progress)
            .await
    }

    /// Measure on the selected route with an explicit IP address family constraint.
    pub async fn measure_with_ip_family(
        self,
        size_mb: u32,
        privacy: bool,
        fallback: bool,
        ip_family: IpFamily,
        progress: watch::Sender<Progress>,
    ) -> Result<Measurement, Error> {
        let mode = if fallback {
            Mode::Fallback
        } else {
            Mode::Direct
        };
        run_at_with_family(
            size_mb,
            privacy,
            mode,
            ip_family,
            progress,
            Endpoints::for_route(self),
        )
        .await
    }
}

// Keep fixture origins injectable within the crate, never via environment or public API.
#[derive(Clone, Copy)]
struct Endpoints<'a> {
    primary: Route,
    cloudflare: &'a str,
    hetzner: &'a str,
    upload: &'a str,
}

impl Endpoints<'static> {
    fn for_route(primary: Route) -> Self {
        let regional = match primary {
            Route::Cloudflare => FALLBACK,
            route => route,
        };
        Self {
            primary,
            cloudflare: Route::Cloudflare.download_origin(),
            hetzner: regional.download_origin(),
            upload: regional.upload_origin(),
        }
    }
}

fn cloudflare_request(request: RequestBuilder) -> RequestBuilder {
    request.header(header::REFERER, CLOUDFLARE_REFERER)
}

fn client() -> reqwest::ClientBuilder {
    client_for(IpFamily::Auto)
}

fn client_for(family: IpFamily) -> reqwest::ClientBuilder {
    let mut headers = header::HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    headers.insert(
        header::USER_AGENT,
        header::HeaderValue::from_static(concat!("wirepulse/", env!("CARGO_PKG_VERSION"))),
    );
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .default_headers(headers)
        .connect_timeout(Duration::from_secs(5));
    match family {
        IpFamily::Auto => builder,
        IpFamily::V4 => builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        IpFamily::V6 => builder.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    }
}

async fn ping(request: RequestBuilder) -> Result<reqwest::Response, Error> {
    let mut response = request.timeout(Duration::from_secs(5)).send().await?;
    if response.status() != StatusCode::OK {
        return Err(Error::Http(response.status().as_u16()));
    }
    transfer::read_body(&mut response, 0, |_, _| {}).await?;
    Ok(response)
}

// The regional file servers can close HEAD without sending a status. Never
// read a full-file response when the server ignores our one-byte range.
async fn regional_ping(request: RequestBuilder) -> Result<reqwest::Response, Error> {
    let mut response = request.timeout(Duration::from_secs(5)).send().await?;
    match response.status() {
        StatusCode::PARTIAL_CONTENT => {}
        status if status.is_success() => return Err(Error::InvalidDownload),
        status => return Err(Error::Http(status.as_u16())),
    }
    let headers = response.headers();
    if !transfer::valid_byte_range(headers, 1)
        || !transfer::has_only_identity_encoding(headers)
        || transfer::read_body(&mut response, 1, |_, _| {}).await? != 1
    {
        return Err(Error::InvalidDownload);
    }
    Ok(response)
}

async fn probe_at(origin: &str) -> Result<(), Error> {
    ping(cloudflare_request(
        client().build()?.get(format!("{origin}/__down?bytes=0")),
    ))
    .await?;
    Ok(())
}

fn latency(mut times: [f64; 4]) -> (f64, f64) {
    let jitter = times
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).abs())
        .sum::<f64>()
        / 3.0;
    times.sort_by(f64::total_cmp);
    ((times[1] + times[2]) / 2.0, jitter)
}

struct Session<'a> {
    client: Client,
    origins: Endpoints<'a>,
    private: bool,
    progress: watch::Sender<Progress>,
}

#[cfg(test)]
async fn measure_at(
    size_mb: u32,
    privacy: bool,
    fallback: bool,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    let mode = if fallback {
        Mode::Fallback
    } else {
        Mode::Direct
    };
    run_at(size_mb, privacy, mode, progress, origins).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Direct,
    Fallback,
    Loaded,
}

#[cfg(test)]
async fn run_at(
    size_mb: u32,
    privacy: bool,
    mode: Mode,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    run_at_with_family(size_mb, privacy, mode, IpFamily::Auto, progress, origins).await
}

async fn run_at_with_family(
    size_mb: u32,
    privacy: bool,
    mode: Mode,
    ip_family: IpFamily,
    progress: watch::Sender<Progress>,
    origins: Endpoints<'_>,
) -> Result<Measurement, Error> {
    let mut route = origins.primary;
    let (down, up) = route.payload(size_mb)?;
    let run = Session {
        client: client_for(ip_family).build()?,
        origins,
        private: privacy,
        progress,
    };
    let mut profile = Profile::default();
    if !privacy && route == Route::Cloudflare {
        profile.server = route.download_host().into();
        run.progress.send_replace(Progress {
            phase: "ping".into(),
            status: "Checking network profile".into(),
            profile: profile.clone(),
            ..Progress::default()
        });
        profile::metadata(&run.client, origins.cloudflare, &mut profile).await;
    }
    let mut transfers = if mode == Mode::Loaded && route == Route::Cloudflare {
        transfer::Transfers::with_probes_for(origins.cloudflare, ip_family)
    } else {
        transfer::Transfers::default()
    };
    let mut result = run
        .attempt(down, up, route, &mut profile, &mut transfers)
        .await;
    if route == Route::Cloudflare
        && mode == Mode::Fallback
        && matches!(result, Err(Error::Http(403)))
    {
        route = FALLBACK;
        let (down, up) = route.payload(size_mb)?;
        transfers = transfers.retry();
        result = run
            .attempt(down, up, route, &mut profile, &mut transfers)
            .await;
    }
    if let Err(error) = &result {
        run.progress.send_modify(|last| {
            *last = Progress {
                phase: "error".into(),
                status: failure_status(error, route, &last.phase, mode == Mode::Loaded),
                ..Progress::default()
            };
        });
    }
    result
}

impl Progress {
    /// Clear partial readings when the caller's overall deadline cancels the run.
    pub fn deadline_expired(&mut self) {
        // After a fallback the original grant no longer identifies the provider.
        // Match the active download host against the allowlist; never echo it.
        let host = self.profile.server.split(" / ").next();
        let route = Route::ALL
            .into_iter()
            .find(|r| Some(r.download_host()) == host);
        let status = if let Some(route) = route {
            let (provider, step) = attempt_label(route, &self.phase);
            format!("{provider} {step} failed. Test deadline expired")
        } else {
            "Measurement deadline expired. Check network access".into()
        };
        *self = Self {
            phase: "error".into(),
            status,
            ..Self::default()
        };
    }
}

fn attempt_label(route: Route, phase: &str) -> (&'static str, &'static str) {
    let step = match phase {
        "download" => "download",
        "upload" => "upload",
        _ => "latency",
    };
    let provider = match (route, step) {
        (Route::Cloudflare, _) => "Cloudflare",
        (_, "upload") => "LibreSpeed",
        _ => "Hetzner",
    };
    (provider, step)
}

// Never interpolate network errors, URLs or profile fields. The dashboard
// splits the two lines at ". ".
fn failure_status(error: &Error, route: Route, phase: &str, loaded_latency: bool) -> String {
    let (provider, step) = attempt_label(route, phase);
    if let Error::Http(code) = error {
        let hint = if *code == 403 && route == Route::Cloudflare {
            if loaded_latency {
                "Wait or try a regional route"
            } else {
                "Wait or restart with --fallback"
            }
        } else {
            "Try later"
        };
        return format!("HTTP {code}: {provider} {step}. {hint}");
    }
    let detail = match error {
        Error::Connect => "Cannot connect. Check network access",
        Error::Timeout => "Request timed out. Try again later",
        Error::Transport => "Request interrupted. Try again later",
        Error::ReplyInterrupted => "Reply interrupted. Try again later",
        Error::OversizedResponse => "Reply exceeded the size limit",
        Error::InvalidDownload if step == "latency" => "Unexpected probe reply",
        Error::InvalidDownload => "Unexpected download data",
        Error::IncompleteUpload => "Server replied before upload ended",
        _ => return error.to_string(),
    };
    format!("{provider} {step} failed. {detail}")
}

impl Session<'_> {
    fn regional_file(&self, last: usize) -> RequestBuilder {
        self.client
            .get(format!("{}/100MB.bin", self.origins.hetzner))
            .header(header::RANGE, format!("bytes=0-{last}"))
    }

    async fn send_ping(&self, alternate: bool) -> Result<reqwest::Response, Error> {
        if alternate {
            regional_ping(self.regional_file(0)).await
        } else {
            let url = format!("{}/__down?bytes=0", self.origins.cloudflare);
            ping(cloudflare_request(self.client.get(url))).await
        }
    }

    async fn measure_latency(
        &self,
        route: Route,
        profile: &mut Profile,
    ) -> Result<(f64, f64), Error> {
        let alternate = route != Route::Cloudflare;
        let status = if alternate {
            profile.server = format!("{} / {}", route.download_host(), route.upload_host());
            profile.edge.clear();
            profile.protocol.clear();
            if route == self.origins.primary {
                "Connecting to Hetzner"
            } else {
                "Connecting to Hetzner after HTTP 403"
            }
        } else {
            profile.server = route.download_host().into();
            "Connecting to Cloudflare"
        };
        self.progress.send_replace(Progress {
            phase: "ping".into(),
            status: status.into(),
            profile: profile.clone(),
            ..Progress::default()
        });
        let warm = self.send_ping(alternate).await?;
        profile::connection(profile, &warm, self.private);
        self.progress.send_modify(|p| {
            p.profile = profile.clone();
            p.status = "Measuring latency".into();
        });
        let mut times = [0.0; 4];
        for (index, elapsed) in times.iter_mut().enumerate() {
            let start = Instant::now();
            self.send_ping(alternate).await?;
            *elapsed = start.elapsed().as_secs_f64() * 1000.0;
            self.progress.send_modify(|p| {
                p.progress = (index + 1) as f64 * 0.05;
                p.ping_ms = Some(*elapsed);
                p.status = format!("Measuring latency ({}/4)", index + 1);
            });
        }
        Ok(latency(times))
    }

    async fn measure_download(
        &self,
        down: u32,
        down_bytes: usize,
        alternate: bool,
        transfers: &mut transfer::Transfers,
    ) -> Result<f64, Error> {
        let get = if alternate {
            self.regional_file(down_bytes - 1)
        } else {
            cloudflare_request(self.client.get(format!(
                "{}/__down?bytes={down_bytes}",
                self.origins.cloudflare
            )))
        };
        self.progress.send_modify(|p| {
            p.phase = "download".into();
            p.status = format!("Downloading {down} MB");
        });
        transfers
            .download(get, down_bytes, alternate, &self.progress)
            .await
    }

    async fn measure_upload(
        &self,
        up: u32,
        up_bytes: usize,
        route: Route,
        transfers: &mut transfer::Transfers,
    ) -> Result<f64, Error> {
        let post = if route != Route::Cloudflare {
            self.client
                .post(format!("{}{}", self.origins.upload, route.upload_path()))
        } else {
            cloudflare_request(self.client.post(format!(
                "{}{}",
                self.origins.cloudflare,
                route.upload_path()
            )))
        };
        self.progress.send_modify(|p| {
            p.phase = "upload".into();
            p.status = format!("Uploading {up} MB");
        });
        transfers.upload(post, up_bytes, &self.progress).await
    }

    async fn attempt(
        &self,
        down: u32,
        up: u32,
        route: Route,
        profile: &mut Profile,
        transfers: &mut transfer::Transfers,
    ) -> Result<Measurement, Error> {
        let down_bytes = usize::try_from(down).map_err(|_| Error::InvalidSize)? * MB;
        let up_bytes = usize::try_from(up).map_err(|_| Error::InvalidSize)? * MB;
        let (ping_ms, jitter_ms) = self.measure_latency(route, profile).await?;
        self.progress.send_modify(|p| p.ping_ms = Some(ping_ms));
        let download_mbps = self
            .measure_download(down, down_bytes, route != Route::Cloudflare, transfers)
            .await?;
        let upload_mbps = self.measure_upload(up, up_bytes, route, transfers).await?;
        self.progress.send_modify(|p| {
            p.phase = "done".into();
            p.status = "Measurement complete".into();
            p.progress = 1.0;
        });
        Ok(Measurement {
            ping_ms,
            jitter_ms,
            download_mbps,
            upload_mbps,
            down_mb: f64::from(down),
            up_mb: f64::from(up),
            profile: profile.clone(),
            diagnostics: Some(std::mem::take(&mut transfers.diagnostics)),
        })
    }
}

#[cfg(test)]
#[path = "../tests/loopback/mod.rs"]
mod loopback;

#[cfg(test)]
mod wave_a_tests {
    use super::*;

    #[test]
    fn loaded_latency_403_does_not_advise_incompatible_fallback() {
        let plain = failure_status(&Error::Http(403), Route::Cloudflare, "download", false);
        assert!(plain.contains("--fallback"));
        let loaded = failure_status(&Error::Http(403), Route::Cloudflare, "download", true);
        assert!(loaded.contains("HTTP 403: Cloudflare download"));
        assert!(!loaded.contains("--fallback"));
    }

    #[tokio::test]
    async fn send_ping_and_measure_latency_reject_invalid_origin() -> Result<(), Error> {
        let http = client().build()?;
        let (progress, _) = watch::channel(Progress::default());
        let session = Session {
            client: http,
            origins: Endpoints {
                primary: Route::Cloudflare,
                cloudflare: "/missing-origin",
                hetzner: "/missing-origin",
                upload: "/missing-origin",
            },
            private: true,
            progress,
        };
        let direct_err = session.send_ping(false).await;
        assert!(matches!(direct_err, Err(Error::Transport)));
        let regional_err = session.send_ping(true).await;
        assert!(matches!(regional_err, Err(Error::Transport)));
        let mut profile = Profile::default();
        let latency_err = session
            .measure_latency(Route::Cloudflare, &mut profile)
            .await;
        assert!(matches!(latency_err, Err(Error::Transport)));
        Ok(())
    }

    #[tokio::test]
    async fn ip_family_pins_ipv4_and_rejects_mismatched_ipv4_socket_under_v6() -> Result<(), Error>
    {
        assert_eq!(IpFamily::Auto.as_str(), "auto");
        assert_eq!(IpFamily::V4.as_str(), "ipv4");
        assert_eq!(IpFamily::V6.as_str(), "ipv6");
        for (fam, expected) in [
            (IpFamily::Auto, "\"auto\""),
            (IpFamily::V4, "\"ipv4\""),
            (IpFamily::V6, "\"ipv6\""),
        ] {
            let encoded = serde_json::to_string(&fam).map_err(|_| Error::Transport)?;
            assert_eq!(encoded, expected);
            let decoded: IpFamily = serde_json::from_str(&encoded).map_err(|_| Error::Transport)?;
            assert_eq!(decoded, fam);
        }
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Error::Connect)?;
        let addr = listener.local_addr().map_err(|_| Error::Connect)?;
        let url = format!("http://{addr}/__down?bytes=0");
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 512];
                let _: std::io::Result<usize> = stream.read(&mut buf).await;
                let _: std::io::Result<()> = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        // IPv6-pinned client cannot connect to an IPv4-only loopback address.
        let v6_client = client_for(IpFamily::V6).build()?;
        let v6_res = ping(v6_client.get(&url)).await;
        assert!(matches!(v6_res, Err(Error::Connect | Error::Transport)));
        // IPv4-pinned client connects cleanly to the IPv4 loopback address.
        let v4_client = client_for(IpFamily::V4).build()?;
        ping(v4_client.get(&url)).await?;
        let _: Result<(), tokio::task::JoinError> = server.await;
        let (tx, _) = watch::channel(Progress::default());
        let bad_size = run_at_with_family(
            0,
            true,
            Mode::Direct,
            IpFamily::V4,
            tx,
            Endpoints::for_route(Route::Cloudflare),
        )
        .await;
        assert!(matches!(bad_size, Err(Error::InvalidSize)));
        Ok(())
    }
}
