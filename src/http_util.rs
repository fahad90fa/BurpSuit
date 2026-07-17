//! Helpers for (de)serializing raw HTTP messages and sending requests upstream.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

/// Maximum response/request body size buffered in memory (defends against OOM
/// and never-ending chunked streams). Downloads larger than this are refused.
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// An upstream proxy to chain outbound requests through.
#[derive(Clone)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
}

impl Upstream {
    /// Parse a `host:port` string (an optional `http://` scheme is stripped).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches("http://").trim_start_matches("https://");
        let s = s.trim_end_matches('/');
        let (host, port) = s.rsplit_once(':')?;
        Some(Self {
            host: host.to_string(),
            port: port.parse().ok()?,
        })
    }
}

/// A parsed raw HTTP request (as edited in Repeater/Intruder).
pub struct ParsedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A response received from an upstream server.
pub struct UpstreamResponse {
    pub status: u16,
    pub reason: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Serialize an HTTP request to raw wire bytes (for history / editors).
pub fn serialize_request(
    method: &str,
    path: &str,
    version: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!("{method} {path} {version}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Serialize an HTTP response to raw wire bytes (for history / editors).
pub fn serialize_response(
    version: &str,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = format!("{version} {status} {reason}\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Parse a raw HTTP request as typed by the user in Repeater/Intruder.
pub fn parse_raw_request(raw: &[u8]) -> Result<ParsedRequest, AnyError> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut req = httparse::Request::new(&mut headers);
    let status = req.parse(raw)?;
    let body_offset = match status {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => {
            return Err("incomplete request: missing blank line after headers".into())
        }
    };
    let method = req.method.unwrap_or("GET").to_string();
    let path = req.path.unwrap_or("/").to_string();
    let hdrs: Vec<(String, String)> = req
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).to_string(),
            )
        })
        .collect();
    let body = raw[body_offset..].to_vec();
    Ok(ParsedRequest {
        method,
        path,
        headers: hdrs,
        body,
    })
}

fn version_str(v: hyper::Version) -> String {
    match v {
        hyper::Version::HTTP_09 => "HTTP/0.9",
        hyper::Version::HTTP_10 => "HTTP/1.0",
        hyper::Version::HTTP_11 => "HTTP/1.1",
        hyper::Version::HTTP_2 => "HTTP/2",
        hyper::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string()
}

/// Headers that must not be forwarded verbatim to the upstream server.
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
    )
}

/// Open a TCP tunnel to `host:port` via an upstream proxy using CONNECT.
async fn connect_via_proxy(
    up: &Upstream,
    host: &str,
    port: u16,
) -> Result<TcpStream, AnyError> {
    let mut stream = TcpStream::connect((up.host.as_str(), up.port)).await?;
    stream.set_nodelay(true).ok();
    let req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err("upstream proxy closed the connection during CONNECT".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 65536 {
            return Err("oversized CONNECT response from upstream proxy".into());
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(format!("upstream proxy refused CONNECT: {status_line}").into());
    }
    Ok(stream)
}

/// Send a request to an upstream server and return the fully-buffered response.
#[allow(clippy::too_many_arguments)]
pub async fn send_upstream(
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    tls: &TlsConnector,
    upstream: Option<Upstream>,
) -> Result<UpstreamResponse, AnyError> {
    let mut builder = Request::builder().method(method).uri(path);
    let mut has_host = false;
    for (k, v) in headers {
        if is_hop_by_hop(k) {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        // Skip headers with invalid names/values instead of failing the request.
        if hyper::header::HeaderName::from_bytes(k.as_bytes()).is_ok()
            && hyper::header::HeaderValue::from_str(v).is_ok()
        {
            builder = builder.header(k, v);
        }
    }
    if !has_host {
        let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
        {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        builder = builder.header("host", host_header);
    }
    let req = builder.body(Full::new(Bytes::from(body.to_vec())))?;

    // Establish the transport: either directly or tunnelled through an upstream proxy.
    let tcp = match upstream {
        Some(up) => connect_via_proxy(&up, host, port).await?,
        None => {
            let t = TcpStream::connect((host, port)).await?;
            t.set_nodelay(true).ok();
            t
        }
    };

    if scheme == "https" {
        let server_name = ServerName::try_from(host.to_string())?;
        let tls_stream = tls.connect(server_name, tcp).await?;
        send_over(tls_stream, req).await
    } else {
        send_over(tcp, req).await
    }
}

async fn send_over<S>(stream: S, req: Request<Full<Bytes>>) -> Result<UpstreamResponse, AnyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let reason = resp
        .status()
        .canonical_reason()
        .unwrap_or("")
        .to_string();
    let version = version_str(resp.version());
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).to_string()))
        .collect();
    let body = match Limited::new(resp.into_body(), MAX_BODY_BYTES).collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => {
            return Err(format!(
                "response body exceeded {} MB limit",
                MAX_BODY_BYTES / (1024 * 1024)
            )
            .into())
        }
    };

    Ok(UpstreamResponse {
        status,
        reason,
        version,
        headers,
        body,
    })
}

/// Build a TLS connector that accepts any upstream certificate.
///
/// A MITM testing proxy routinely targets hosts with self-signed, expired, or
/// otherwise invalid certificates; validating them would defeat the purpose.
pub fn build_tls_connector() -> TlsConnector {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerification::new()))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

#[derive(Debug)]
struct NoCertVerification {
    schemes: Vec<SignatureScheme>,
}

impl NoCertVerification {
    fn new() -> Self {
        Self {
            schemes: rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}
