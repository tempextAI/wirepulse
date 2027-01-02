//! One bounded, credential-free download of the public models.dev catalogue.
//!
//! The caller decides when to send this request. It carries no identifiers
//! beyond the application `User-Agent`, follows no redirects and never retries.

use crate::{
    Error, IpFamily, classify_reqwest_error, client_for_transport_proxy,
    transfer::read_body,
    transport::{TransportConfig, ValidatedTransport},
};
use reqwest::StatusCode;
use std::time::Duration;

/// Fixed public catalogue address, shown wherever the request is documented.
pub const MODEL_CATALOG_URL: &str = "https://models.dev/api.json";
/// Upper bound on the reply.
pub const MAX_MODEL_CATALOG_BYTES: usize = 16 * 1024 * 1024;
const CATALOG_TIMEOUT: Duration = Duration::from_secs(15);

/// Download the public model catalogue as raw JSON bytes.
pub async fn fetch_model_catalog(
    transport: &TransportConfig,
    family: IpFamily,
) -> Result<Vec<u8>, Error> {
    fetch_at(
        MODEL_CATALOG_URL,
        &transport.validate()?,
        family,
        MAX_MODEL_CATALOG_BYTES,
        CATALOG_TIMEOUT,
    )
    .await
}

async fn fetch_at(
    url: &str,
    transport: &ValidatedTransport,
    family: IpFamily,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let proxy = transport.proxy_for_url(url)?;
    let proxied = proxy.is_some();
    let client = client_for_transport_proxy(family, transport, proxy.as_deref())?.build()?;
    let mut response = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(|err| classify_reqwest_error(&err, proxied))?;
    if response.status() != StatusCode::OK {
        return Err(Error::Http(response.status().as_u16()));
    }
    let mut body = Vec::new();
    read_body(&mut response, limit, |chunk, _| {
        body.extend_from_slice(chunk);
    })
    .await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn serve_once(
        reply: Vec<u8>,
    ) -> Result<(String, tokio::task::JoinHandle<String>), Error> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| Error::Connect)?;
        let addr = listener.local_addr().map_err(|_| Error::Connect)?;
        let task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return String::new();
            };
            let mut seen = vec![0; 4096];
            let read = socket.read(&mut seen).await.unwrap_or(0);
            let _: std::io::Result<()> = socket.write_all(&reply).await;
            let _: std::io::Result<()> = socket.shutdown().await;
            String::from_utf8_lossy(seen.get(..read).unwrap_or(&[])).into_owned()
        });
        Ok((format!("http://{addr}/api.json"), task))
    }

    async fn get(url: &str, limit: usize) -> Result<Vec<u8>, Error> {
        fetch_at(
            url,
            &ValidatedTransport::default(),
            IpFamily::Auto,
            limit,
            Duration::from_secs(5),
        )
        .await
    }

    #[tokio::test]
    async fn request_is_anonymous_and_the_body_is_returned_whole() -> Result<(), Error> {
        let (url, server) =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec()).await?;
        assert_eq!(get(&url, 64).await?, b"{}");
        let request = server.await.map_err(|_| Error::Transport)?.to_lowercase();
        assert!(request.starts_with("get /api.json http/1.1"));
        assert!(request.contains("user-agent: wirepulse/"));
        for private in ["authorization", "cookie", "referer", "x-api-key"] {
            assert!(!request.contains(private), "{private} sent: {request}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn declared_and_streamed_oversize_replies_are_refused() -> Result<(), Error> {
        let (url, _server) =
            serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789".to_vec()).await?;
        let direct = ValidatedTransport::default();
        let wait = Duration::from_secs(5);
        assert!(matches!(
            fetch_at(&url, &direct, IpFamily::Auto, 8, wait).await,
            Err(Error::OversizedResponse)
        ));
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n";
        let (url, _server) = serve_once(chunked.to_vec()).await?;
        assert!(matches!(get(&url, 8).await, Err(Error::OversizedResponse)));
        Ok(())
    }

    #[tokio::test]
    async fn redirects_and_server_errors_are_not_followed() -> Result<(), Error> {
        let redirect =
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\nContent-Length: 0\r\n\r\n";
        let (url, _server) = serve_once(redirect.to_vec()).await?;
        assert!(matches!(get(&url, 8).await, Err(Error::Http(302))));
        let (url, _server) =
            serve_once(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n".to_vec()).await?;
        assert!(matches!(get(&url, 8).await, Err(Error::Http(503))));
        Ok(())
    }

    #[tokio::test]
    async fn fetch_model_catalog_fails_closed_before_network_on_invalid_transport() {
        let bad = TransportConfig {
            proxy: crate::transport::ProxyMode::Explicit("://not-a-valid-proxy".into()),
            ..TransportConfig::default()
        };
        let err = fetch_model_catalog(&bad, IpFamily::Auto).await;
        assert!(err.is_err());
    }
}
