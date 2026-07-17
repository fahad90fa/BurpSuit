//! The intercepting proxy: plain HTTP forwarding and TLS MITM via CONNECT.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use regex::Regex;
use tokio::net::TcpListener;

use crate::http_util::{self, serialize_request, serialize_response};
use crate::models::{Finding, InterceptView, MatchReplaceRule, Transaction};
use crate::scanner::{self, ScanInput};
use crate::state::{AppState, InterceptDecision};

type FullResponse = Response<Full<Bytes>>;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Run the proxy accept loop.
pub async fn run(state: Arc<AppState>, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    println!("[proxy] listening on http://{addr}");
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[proxy] accept error: {e}");
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            stream.set_nodelay(true).ok();
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| dispatch(req, state.clone()));
            if let Err(e) = http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(true)
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                let msg = e.to_string();
                if !msg.contains("closed") && !msg.contains("reset") {
                    eprintln!("[proxy] connection error: {msg}");
                }
            }
        });
    }
}

/// Top-level dispatch: CONNECT (TLS MITM) vs absolute-form (plain HTTP) vs local page.
/// A host that resolves to the local machine — blocked when the proxy is
/// exposed so remote clients can't reach the localhost-only control API.
fn is_loopback_target(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost"
        || h == "::1"
        || h == "0.0.0.0"
        || h.starts_with("127.")
}

async fn dispatch(req: Request<Incoming>, state: Arc<AppState>) -> Result<FullResponse, Infallible> {
    if req.method() == Method::CONNECT {
        return handle_connect(req, state).await;
    }

    let uri = req.uri().clone();
    let host = uri
        .host()
        .map(|h| h.to_string())
        .or_else(|| host_from_header(&req));

    match host {
        Some(h) if h != "freeburp" && h != "burp" => {
            if state.proxy_exposed && is_loopback_target(&h) {
                return Ok(text_response(
                    StatusCode::FORBIDDEN,
                    "FreeBurp: refusing to proxy to a loopback address on an exposed proxy",
                ));
            }
            let scheme = uri.scheme_str().unwrap_or("http").to_string();
            let port = uri.port_u16().unwrap_or(80);
            let path = uri
                .path_and_query()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "/".to_string());
            proxy_request(req, state, scheme, h, port, path).await
        }
        // Direct hit on the proxy (e.g. http://freeburp) -> CA helper page.
        _ => Ok(local_page(&state, uri.path())),
    }
}

fn host_from_header(req: &Request<Incoming>) -> Option<String> {
    req.headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(':').next().unwrap_or(s).to_string())
}

/// Handle a CONNECT: reply 200, then MITM the tunnelled TLS.
async fn handle_connect(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> Result<FullResponse, Infallible> {
    let authority = req.uri().authority().cloned();
    let (host, port) = match authority {
        Some(a) => (a.host().to_string(), a.port_u16().unwrap_or(443)),
        None => {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "CONNECT requires an authority",
            ))
        }
    };

    if state.proxy_exposed && is_loopback_target(&host) {
        return Ok(text_response(
            StatusCode::FORBIDDEN,
            "FreeBurp: refusing to tunnel to a loopback address on an exposed proxy",
        ));
    }

    let state2 = state.clone();
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => mitm_tunnel(upgraded, host, port, state2).await,
            Err(e) => eprintln!("[proxy] CONNECT upgrade failed: {e}"),
        }
    });

    // Empty 200 tells the client the tunnel is established.
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap())
}

/// Accept TLS from the client using a minted cert, then serve intercepted requests.
async fn mitm_tunnel(upgraded: hyper::upgrade::Upgraded, host: String, port: u16, state: Arc<AppState>) {
    let io = TokioIo::new(upgraded);
    let tls_stream = match state.tls_acceptor.accept(io).await {
        Ok(s) => s,
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("closed") {
                eprintln!("[proxy] TLS accept for {host} failed: {msg}");
            }
            return;
        }
    };
    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        let host = host.clone();
        async move {
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "/".to_string());
            proxy_request(req, state, "https".to_string(), host, port, path).await
        }
    });
    if let Err(e) = http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(io, service)
        .await
    {
        let msg = e.to_string();
        if !msg.contains("closed") && !msg.contains("reset") {
            eprintln!("[proxy] MITM connection error: {msg}");
        }
    }
}

/// The shared request pipeline for both plain and MITM traffic.
async fn proxy_request(
    req: Request<Incoming>,
    state: Arc<AppState>,
    scheme: String,
    host: String,
    port: u16,
    path: String,
) -> Result<FullResponse, Infallible> {
    let (parts, body) = req.into_parts();
    let method = parts.method.to_string();
    let version = "HTTP/1.1".to_string();
    let mut headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).to_string()))
        .collect();
    // Keep responses human-readable by not negotiating compression upstream.
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding"));

    let req_body = match Limited::new(body, http_util::MAX_BODY_BYTES).collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => {
            return Ok(text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "FreeBurp: request body too large or read error",
            ))
        }
    };

    let url = build_url(&scheme, &host, port, &path);
    let rules = state.rules();

    // Build the raw request and apply request-side match/replace rules.
    let mut raw_req = serialize_request(&method, &path, &version, &headers, &req_body);
    raw_req = apply_rules(raw_req, &rules, "request");

    // Interception (request side).
    if state.intercept_enabled() {
        let view = InterceptView {
            id: state.next_intercept_id(),
            kind: "request".into(),
            method: method.clone(),
            url: url.clone(),
            host: host.clone(),
            port,
            scheme: scheme.clone(),
            raw_b64: b64(&raw_req),
        };
        if let Some(rx) = state.try_enqueue_intercept(view) {
            match rx.await {
                Ok(InterceptDecision::Forward(edited)) => raw_req = edited,
                Ok(InterceptDecision::Drop) => {
                    return Ok(text_response(
                        StatusCode::BAD_GATEWAY,
                        "Request dropped by FreeBurp",
                    ));
                }
                Err(_) => {}
            }
        }
    }

    // Parse the (possibly edited) request back into components to send upstream.
    let parsed = match http_util::parse_raw_request(&raw_req) {
        Ok(p) => p,
        Err(e) => {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                &format!("Malformed request after editing: {e}"),
            ))
        }
    };

    let started = AppState::now_ms();
    let upstream = http_util::send_upstream(
        &scheme,
        &host,
        port,
        &parsed.method,
        &parsed.path,
        &parsed.headers,
        &parsed.body,
        &state.tls_connector,
        state.upstream(),
    )
    .await;

    let duration_ms = AppState::now_ms().saturating_sub(started);

    let (status, reason, resp_version, resp_headers, resp_body) = match upstream {
        Ok(r) => (r.status, r.reason, r.version, r.headers, r.body),
        Err(e) => {
            let msg = format!("FreeBurp: upstream request to {url} failed: {e}");
            let err_headers = vec![("Content-Type".to_string(), "text/plain".to_string())];
            record_transaction(
                &state, &scheme, &host, port, &parsed, &raw_req, 502, "Bad Gateway",
                &err_headers, msg.as_bytes(), duration_ms, "proxy",
            );
            return Ok(text_response(StatusCode::BAD_GATEWAY, &msg));
        }
    };

    // Apply response-side rules by round-tripping through raw bytes.
    let raw_resp0 = serialize_response(&resp_version, status, &reason, &resp_headers, &resp_body);
    let raw_resp = apply_rules(raw_resp0, &rules, "response");
    let (final_status, final_reason, final_headers, final_body) = parse_response(&raw_resp);

    record_transaction(
        &state,
        &scheme,
        &host,
        port,
        &parsed,
        &raw_req,
        final_status,
        &final_reason,
        &final_headers,
        &final_body,
        duration_ms,
        "proxy",
    );

    Ok(build_client_response(final_status, &final_headers, final_body))
}

#[allow(clippy::too_many_arguments)]
fn record_transaction(
    state: &Arc<AppState>,
    scheme: &str,
    host: &str,
    port: u16,
    parsed: &http_util::ParsedRequest,
    raw_req: &[u8],
    status: u16,
    reason: &str,
    resp_headers: &[(String, String)],
    resp_body: &[u8],
    duration_ms: u64,
    source: &str,
) {
    let path = &parsed.path;
    let url = build_url(scheme, host, port, path);
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mime = content_type(resp_headers);
    let raw_resp = serialize_response("HTTP/1.1", status, reason, resp_headers, resp_body);

    let id = state.next_txn_id();
    let mut findings: Vec<Finding> = Vec::new();

    if state.in_scope(host) {
        let input = ScanInput {
            scheme,
            req_headers: &parsed.headers,
            status,
            resp_headers,
            resp_body,
            query,
        };
        for issue in scanner::passive_scan(&input) {
            let f = Finding {
                id: state.next_finding_id(),
                severity: issue.severity,
                confidence: issue.confidence,
                name: issue.name,
                detail: issue.detail,
                url: url.clone(),
                txn_id: id,
                kind: "passive".into(),
            };
            state.add_finding(f.clone());
            findings.push(f);
        }
    }

    let txn = Transaction {
        id,
        time_ms: AppState::now_ms(),
        method: parsed.method.clone(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        path: path.clone(),
        url,
        status,
        status_text: reason.to_string(),
        mime,
        req_len: raw_req.len(),
        resp_len: raw_resp.len(),
        duration_ms,
        request_b64: b64(raw_req),
        response_b64: b64(&raw_resp),
        findings,
        notes: String::new(),
        highlight: String::new(),
        source: source.to_string(),
    };
    state.add_transaction(txn);
}

fn build_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    let default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if default {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    }
}

fn content_type(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or(v).trim().to_string())
        .unwrap_or_default()
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "content-length"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

fn build_client_response(status: u16, headers: &[(String, String)], body: Vec<u8>) -> FullResponse {
    let mut builder = Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
    for (k, v) in headers {
        if is_hop_by_hop(k) {
            continue;
        }
        if hyper::header::HeaderName::from_bytes(k.as_bytes()).is_ok()
            && hyper::header::HeaderValue::from_str(v).is_ok()
        {
            builder = builder.header(k, v);
        }
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// Apply match/replace rules of a given side ("request" | "response") at the
/// byte level. Header rules operate on the (textual) header block; body rules
/// operate on raw bytes so binary bodies are never corrupted. When only header
/// rules are enabled, the body is passed through completely untouched.
fn apply_rules(raw: Vec<u8>, rules: &[MatchReplaceRule], side: &str) -> Vec<u8> {
    let header_kind = format!("{side}_header");
    let body_kind = format!("{side}_body");
    let any_header = rules.iter().any(|r| r.enabled && r.kind == header_kind);
    let any_body = rules.iter().any(|r| r.enabled && r.kind == body_kind);
    if !any_header && !any_body {
        return raw;
    }

    let (head_bytes, body_bytes) = match find_subsequence(&raw, b"\r\n\r\n") {
        Some(i) => (raw[..i].to_vec(), raw[i + 4..].to_vec()),
        None => (raw.clone(), Vec::new()),
    };

    // Header rules: headers are ASCII text, safe to process as a string.
    let mut head = String::from_utf8_lossy(&head_bytes).into_owned();
    if any_header {
        for r in rules {
            if r.enabled && r.kind == header_kind {
                if let Ok(re) = Regex::new(&r.match_str) {
                    head = re.replace_all(&head, r.replace_str.as_str()).into_owned();
                }
            }
        }
    }

    // Body rules: operate on raw bytes to preserve binary content.
    let mut body = body_bytes;
    if any_body {
        for r in rules {
            if r.enabled && r.kind == body_kind {
                if let Ok(re) = regex::bytes::Regex::new(&r.match_str) {
                    body = re.replace_all(&body, r.replace_str.as_bytes()).into_owned();
                }
            }
        }
    }

    let mut out = head.into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(&body);
    out
}

/// Minimal response parser used after applying response rules.
fn parse_response(raw: &[u8]) -> (u16, String, Vec<(String, String)>, Vec<u8>) {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(raw) {
        Ok(httparse::Status::Complete(offset)) => {
            let status = resp.code.unwrap_or(200);
            let reason = resp.reason.unwrap_or("").to_string();
            let hdrs: Vec<(String, String)> = resp
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).to_string(),
                    )
                })
                .collect();
            let body = raw[offset..].to_vec();
            (status, reason, hdrs, body)
        }
        _ => (200, "OK".to_string(), Vec::new(), raw.to_vec()),
    }
}

fn text_response(status: StatusCode, msg: &str) -> FullResponse {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap()
}

fn local_page(state: &Arc<AppState>, path: &str) -> FullResponse {
    if path == "/freeburp-ca.pem" || path == "/cert" || path == "/ca" {
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-pem-file")
            .header(
                "content-disposition",
                "attachment; filename=\"freeburp-ca.pem\"",
            )
            .body(Full::new(Bytes::from(state.ca.ca_cert_pem().to_string())))
            .unwrap();
    }
    let body = format!(
        "<!doctype html><html><head><meta charset=utf-8><title>FreeBurp</title>\
        <style>body{{font-family:system-ui;background:#1e1f22;color:#e6e6e6;max-width:640px;margin:60px auto;padding:0 20px}}\
        a{{color:#ff8c42}}code{{background:#2b2d31;padding:2px 6px;border-radius:4px}}</style></head><body>\
        <h1>FreeBurp Proxy</h1><p>The proxy is running. Install the CA certificate below to intercept HTTPS traffic.</p>\
        <p><a href=\"/freeburp-ca.pem\">Download FreeBurp CA certificate (PEM)</a></p>\
        <p>Control panel: <code>http://127.0.0.1:{web}</code></p>\
        <p><strong>Only use this against systems you are authorised to test.</strong></p></body></html>",
        web = state.web_port
    );

    // Serve the CA download when requested via /freeburp-ca.pem is handled here too.
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}
