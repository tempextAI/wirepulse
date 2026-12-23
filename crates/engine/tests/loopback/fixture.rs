use super::{Endpoints, TestResult};
use crate::{Route, time_limit};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

pub struct Fixture {
    listener: TcpListener,
    base: String,
    file: String,
    echo: String,
}

impl Fixture {
    pub async fn new() -> TestResult<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let base = format!("http://{}", listener.local_addr()?);
        Ok(Self {
            listener,
            file: format!("{base}/hetzner"),
            echo: format!("{base}/librespeed"),
            base,
        })
    }

    pub fn endpoints(&self) -> Endpoints<'_> {
        self.for_route(Route::Cloudflare)
    }

    pub fn for_route(&self, primary: Route) -> Endpoints<'_> {
        Endpoints {
            primary,
            cloudflare: &self.base,
            hetzner: &self.file,
            upload: &self.echo,
        }
    }

    pub async fn no_requests(&self) -> TestResult<bool> {
        match timeout(Duration::from_millis(75), self.listener.accept()).await {
            Err(_) => Ok(true),
            Ok(connection) => {
                connection?;
                Ok(false)
            }
        }
    }

    pub async fn request(&self, request: &str) -> TestResult<Request> {
        let (stream, peer) = self.listener.accept().await?;
        assert!(peer.ip().is_loopback());
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        const MAX_HEAD_BYTES: u64 = 16 * 1024;
        const MAX_HEADERS: usize = 100;
        let mut headers = (&mut stream).take(MAX_HEAD_BYTES);
        headers.read_line(&mut head).await?;
        assert_eq!(head, format!("{request} HTTP/1.1\r\n"));
        for _ in 0..=MAX_HEADERS {
            if headers.read_line(&mut head).await? == 0 || head.ends_with("\r\n\r\n") {
                break;
            }
        }
        if !head.ends_with("\r\n\r\n") {
            return Err("missing or oversized request headers".into());
        }
        Ok(Request {
            stream,
            head: head.to_ascii_lowercase(),
        })
    }

    pub async fn pings(&self, path: &str) -> TestResult {
        for _ in 0..5 {
            self.request(path).await?.reply(200, "").await?;
        }
        Ok(())
    }

    pub async fn regional_ping(&self) -> TestResult<Request> {
        let request = self.request("GET /hetzner/100MB.bin").await?;
        let has_range = request.head.contains("\r\nrange: bytes=0-0\r\n");
        assert!(has_range);
        assert!(request.head.contains("\r\naccept-encoding: identity\r\n"));
        assert!(request.head.contains(concat!(
            "\r\nuser-agent: wirepulse/",
            env!("CARGO_PKG_VERSION"),
            "\r\n"
        )));
        assert!(!request.head.contains("\r\nreferer:"));
        Ok(request)
    }

    pub async fn regional_pings(&self) -> TestResult {
        for _ in 0..5 {
            self.regional_ping().await?.data(1).await?;
        }
        Ok(())
    }

    pub async fn download(&self, bytes: usize) -> TestResult<Request> {
        self.pings("GET /__down?bytes=0").await?;
        self.request(&format!("GET /__down?bytes={bytes}")).await
    }
}

pub struct Request {
    pub stream: BufReader<TcpStream>,
    pub head: String,
}

impl Request {
    pub async fn raw(&mut self, response: &str) -> TestResult {
        self.stream.write_all(response.as_bytes()).await?;
        Ok(())
    }

    pub async fn reply(&mut self, code: u16, body: &str) -> TestResult {
        self.raw(&format!(
            "HTTP/1.1 {code} Reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ))
        .await
    }

    pub async fn data(&mut self, bytes: usize) -> TestResult {
        let (status, range) = if self.head.contains("/hetzner/") {
            let range = format!("range: bytes=0-{}\r\n", bytes - 1);
            assert!(self.head.contains(&range));
            (
                206,
                format!("Content-Range: bytes 0-{}/100000000\r\n", bytes - 1),
            )
        } else {
            (200, String::new())
        };
        self.raw(&format!(
            "HTTP/1.1 {status} Data\r\n{range}Content-Length: {bytes}\r\nConnection: close\r\n\r\n"
        ))
        .await?;
        let byte_len = u64::try_from(bytes)?;
        let written =
            tokio::io::copy(&mut tokio::io::repeat(1).take(byte_len), &mut self.stream).await?;
        assert_eq!(written, byte_len);
        Ok(())
    }

    pub async fn read_payload(&mut self, bytes: usize) -> TestResult {
        assert!(self.head.contains(&format!("content-length: {bytes}\r\n")));
        assert!(
            self.head
                .contains("content-type: application/octet-stream\r\n")
        );
        let byte_len = u64::try_from(bytes)?;
        let mut body = (&mut self.stream).take(byte_len);
        let count = tokio::io::copy(&mut body, &mut tokio::io::sink()).await?;
        assert_eq!(count, byte_len);
        Ok(())
    }
}

// Both halves live inside the test future; no server task survives an error.
pub async fn exercise<T>(
    server: impl Future<Output = TestResult>,
    client: impl Future<Output = T>,
) -> TestResult<T> {
    let ((), outcome) = timeout(time_limit(Duration::from_secs(12)), async {
        tokio::try_join!(server, async { Ok(client.await) })
    })
    .await??;
    Ok(outcome)
}
