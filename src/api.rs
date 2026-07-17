//! The local web control panel: serves the SPA and the REST API.
//!
//! Bound to localhost only. The control API is unauthenticated, so it must
//! never be exposed on a routable interface.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::comparer;
use crate::decoder;
use crate::http_util::{self, serialize_response};
use crate::intruder::{self, IntruderRequest};
use crate::models::MatchReplaceRule;
use crate::scanner;
use crate::state::{AppState, InterceptDecision};

type FullResponse = Response<Full<Bytes>>;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
fn b64_decode(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .unwrap_or_default()
}

pub async fn run(state: Arc<AppState>, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    println!("[web]   control panel on http://{addr}");
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[web] accept error: {e}");
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| handle(req, state.clone()));
            if let Err(e) = http1::Builder::new().serve_connection(io, service).await {
                let msg = e.to_string();
                if !msg.contains("closed") && !msg.contains("reset") {
                    eprintln!("[web] connection error: {msg}");
                }
            }
        });
    }
}

fn is_local_host(host: &str) -> bool {
    let h = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h == "localhost" || h == "127.0.0.1" || h == "::1"
}

async fn handle(req: Request<Incoming>, state: Arc<AppState>) -> Result<FullResponse, Infallible> {
    // Reject requests whose Host header isn't loopback. The control API is
    // unauthenticated and localhost-bound; this defeats DNS-rebinding attacks
    // where a victim's browser is tricked into resolving an attacker domain to
    // 127.0.0.1 and issuing cross-origin requests to it.
    if let Some(h) = req.headers().get(hyper::header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_local_host(h) {
            return Ok(error(403, "forbidden host"));
        }
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    let resp = route(&method, &path, &query, &body_bytes, &state).await;
    Ok(resp)
}

async fn route(
    method: &Method,
    path: &str,
    query: &str,
    body: &Bytes,
    state: &Arc<AppState>,
) -> FullResponse {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();

    match (method, seg.as_slice()) {
        // ---- Static assets ----
        (&Method::GET, [""]) | (&Method::GET, []) => {
            asset(INDEX_HTML, "text/html; charset=utf-8")
        }
        (&Method::GET, ["app.js"]) => asset(APP_JS, "application/javascript; charset=utf-8"),
        (&Method::GET, ["style.css"]) => asset(STYLE_CSS, "text/css; charset=utf-8"),
        (&Method::GET, ["freeburp-ca.pem"]) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/x-pem-file")
            .header(
                "content-disposition",
                "attachment; filename=\"freeburp-ca.pem\"",
            )
            .body(Full::new(Bytes::from(state.ca.ca_cert_pem().to_string())))
            .unwrap(),

        // ---- Status ----
        (&Method::GET, ["api", "status"]) => json(
            200,
            &json!({
                "proxy_port": state.proxy_port,
                "web_port": state.web_port,
                "intercept": state.intercept_enabled(),
                "pending": state.pending_intercepts().len(),
                "findings": state.findings().len(),
            }),
        ),

        // ---- History ----
        (&Method::GET, ["api", "history"]) => {
            let since = query_param(query, "since")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            json(200, &state.history_summaries(since))
        }
        (&Method::DELETE, ["api", "history"]) => {
            state.clear_history();
            json(200, &json!({"ok": true}))
        }
        (&Method::GET, ["api", "history", id]) => match id.parse::<u64>().ok().and_then(|i| state.transaction(i)) {
            Some(t) => json(200, &t),
            None => error(404, "transaction not found"),
        },
        (&Method::POST, ["api", "history", id, "note"]) => {
            #[derive(Deserialize)]
            struct N {
                note: String,
            }
            match (id.parse::<u64>(), serde_json::from_slice::<N>(body)) {
                (Ok(i), Ok(n)) => {
                    state.set_note(i, n.note);
                    json(200, &json!({"ok": true}))
                }
                _ => error(400, "bad request"),
            }
        }
        (&Method::POST, ["api", "history", id, "highlight"]) => {
            #[derive(Deserialize)]
            struct H {
                colour: String,
            }
            match (id.parse::<u64>(), serde_json::from_slice::<H>(body)) {
                (Ok(i), Ok(h)) => {
                    state.set_highlight(i, h.colour);
                    json(200, &json!({"ok": true}))
                }
                _ => error(400, "bad request"),
            }
        }

        // ---- Interception ----
        (&Method::GET, ["api", "intercept"]) => json(
            200,
            &json!({
                "enabled": state.intercept_enabled(),
                "queue": state.pending_intercepts(),
            }),
        ),
        (&Method::POST, ["api", "intercept", "toggle"]) => {
            #[derive(Deserialize)]
            struct T {
                enabled: bool,
            }
            match serde_json::from_slice::<T>(body) {
                Ok(t) => {
                    state.set_intercept(t.enabled);
                    json(200, &json!({"enabled": t.enabled}))
                }
                Err(_) => error(400, "bad request"),
            }
        }
        (&Method::POST, ["api", "intercept", id, "forward"]) => {
            #[derive(Deserialize)]
            struct F {
                raw_b64: Option<String>,
            }
            let id = match id.parse::<u64>() {
                Ok(i) => i,
                Err(_) => return error(400, "bad id"),
            };
            let edited = serde_json::from_slice::<F>(body)
                .ok()
                .and_then(|f| f.raw_b64)
                .map(|s| b64_decode(&s));
            let decision = match edited {
                Some(raw) => InterceptDecision::Forward(raw),
                None => {
                    // Forward unchanged: look up the original raw from the queue.
                    match state.pending_intercepts().into_iter().find(|v| v.id == id) {
                        Some(v) => InterceptDecision::Forward(b64_decode(&v.raw_b64)),
                        None => return error(404, "not pending"),
                    }
                }
            };
            if state.resolve_intercept(id, decision) {
                json(200, &json!({"ok": true}))
            } else {
                error(404, "not pending")
            }
        }
        (&Method::POST, ["api", "intercept", id, "drop"]) => {
            let id = match id.parse::<u64>() {
                Ok(i) => i,
                Err(_) => return error(400, "bad id"),
            };
            if state.resolve_intercept(id, InterceptDecision::Drop) {
                json(200, &json!({"ok": true}))
            } else {
                error(404, "not pending")
            }
        }

        // ---- Rules ----
        (&Method::GET, ["api", "rules"]) => json(200, &state.rules()),
        (&Method::PUT, ["api", "rules"]) => match serde_json::from_slice::<Vec<MatchReplaceRule>>(body) {
            Ok(mut rules) => {
                for r in rules.iter_mut() {
                    if r.id == 0 {
                        r.id = state.next_rule_id();
                    }
                }
                state.set_rules(rules.clone());
                json(200, &rules)
            }
            Err(e) => error(400, &format!("bad rules: {e}")),
        },

        // ---- Scope ----
        (&Method::GET, ["api", "scope"]) => json(200, &state.scope()),
        (&Method::PUT, ["api", "scope"]) => match serde_json::from_slice::<Vec<String>>(body) {
            Ok(hosts) => {
                state.set_scope(hosts.clone());
                json(200, &hosts)
            }
            Err(_) => error(400, "bad scope"),
        },

        // ---- Upstream proxy ----
        (&Method::GET, ["api", "upstream"]) => {
            let up = state
                .upstream()
                .map(|u| format!("{}:{}", u.host, u.port))
                .unwrap_or_default();
            json(200, &json!({ "upstream": up }))
        }
        (&Method::PUT, ["api", "upstream"]) => {
            #[derive(Deserialize)]
            struct U {
                upstream: String,
            }
            match serde_json::from_slice::<U>(body) {
                Ok(u) => {
                    let parsed = if u.upstream.trim().is_empty() {
                        None
                    } else {
                        crate::http_util::Upstream::parse(&u.upstream)
                    };
                    state.set_upstream(parsed);
                    json(200, &json!({"ok": true}))
                }
                Err(_) => error(400, "bad request"),
            }
        }

        // ---- Findings ----
        (&Method::GET, ["api", "findings"]) => json(200, &state.findings()),
        (&Method::DELETE, ["api", "findings"]) => {
            state.clear_findings();
            json(200, &json!({"ok": true}))
        }
        (&Method::POST, ["api", "scanner", "active"]) => {
            #[derive(Deserialize)]
            struct A {
                txn_id: u64,
            }
            let a = match serde_json::from_slice::<A>(body) {
                Ok(a) => a,
                Err(_) => return error(400, "bad request"),
            };
            let base = match state.transaction(a.txn_id) {
                Some(t) => t,
                None => return error(404, "transaction not found"),
            };
            let raw_req = b64_decode(&base.request_b64);
            let found = scanner::active_scan(state, &base, &raw_req).await;
            for f in &found {
                state.add_finding(f.clone());
            }
            json(200, &found)
        }

        // ---- Repeater ----
        (&Method::POST, ["api", "repeater", "send"]) => repeater_send(body, state).await,

        // ---- Intruder ----
        (&Method::POST, ["api", "intruder", "run"]) => {
            match serde_json::from_slice::<IntruderRequest>(body) {
                Ok(ir) => {
                    let result = intruder::run_attack(state, ir).await;
                    json(200, &result)
                }
                Err(e) => error(400, &format!("bad intruder request: {e}")),
            }
        }

        // ---- Decoder ----
        (&Method::POST, ["api", "decoder"]) => {
            #[derive(Deserialize)]
            struct D {
                input: String,
                op: String,
            }
            match serde_json::from_slice::<D>(body) {
                Ok(d) => match decoder::transform(&d.input, &d.op) {
                    Ok(out) => json(200, &json!({"output": out})),
                    Err(e) => json(200, &json!({"error": e})),
                },
                Err(_) => error(400, "bad request"),
            }
        }

        // ---- Comparer ----
        (&Method::POST, ["api", "comparer"]) => {
            #[derive(Deserialize)]
            struct C {
                a: String,
                b: String,
            }
            match serde_json::from_slice::<C>(body) {
                Ok(c) => json(200, &comparer::diff_lines(&c.a, &c.b)),
                Err(_) => error(400, "bad request"),
            }
        }

        _ => error(404, "not found"),
    }
}

async fn repeater_send(body: &Bytes, state: &Arc<AppState>) -> FullResponse {
    #[derive(Deserialize)]
    struct R {
        host: String,
        port: u16,
        tls: bool,
        raw_b64: String,
    }
    let r = match serde_json::from_slice::<R>(body) {
        Ok(r) => r,
        Err(_) => return error(400, "bad request"),
    };
    let raw = b64_decode(&r.raw_b64);
    let parsed = match http_util::parse_raw_request(&raw) {
        Ok(p) => p,
        Err(e) => return json(200, &json!({"error": format!("bad request: {e}")})),
    };
    let scheme = if r.tls { "https" } else { "http" };
    let started = AppState::now_ms();
    match http_util::send_upstream(
        scheme,
        &r.host,
        r.port,
        &parsed.method,
        &parsed.path,
        &parsed.headers,
        &parsed.body,
        &state.tls_connector,
        state.upstream(),
    )
    .await
    {
        Ok(resp) => {
            let raw_resp = serialize_response(
                &resp.version,
                resp.status,
                &resp.reason,
                &resp.headers,
                &resp.body,
            );
            let time_ms = AppState::now_ms().saturating_sub(started);
            json(
                200,
                &json!({
                    "status": resp.status,
                    "reason": resp.reason,
                    "length": raw_resp.len(),
                    "time_ms": time_ms,
                    "response_b64": b64_encode(&raw_resp),
                }),
            )
        }
        Err(e) => json(200, &json!({"error": e.to_string()})),
    }
}

fn asset(content: &str, ct: &str) -> FullResponse {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", ct)
        .body(Full::new(Bytes::from(content.to_string())))
        .unwrap()
}

fn json<T: serde::Serialize>(status: u16, value: &T) -> FullResponse {
    let body = serde_json::to_vec(value).unwrap_or_default();
    Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn error(status: u16, msg: &str) -> FullResponse {
    json(status, &json!({ "error": msg }))
}

fn query_param(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let mut it = kv.splitn(2, '=');
        if it.next() == Some(key) {
            it.next().map(|s| s.to_string())
        } else {
            None
        }
    })
}
