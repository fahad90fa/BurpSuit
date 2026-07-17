//! Helpers for (de)serializing raw HTTP messages and sending requests upstream.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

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

/// Send a request to an upstream server and return the fully-buffered response.
pub async fn send_upstream(
    scheme: &str,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    tls: &TlsConnector,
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

    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true).ok();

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
    let body = resp.into_body().collect().await?.to_bytes().to_vec();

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
