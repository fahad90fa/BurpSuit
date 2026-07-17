//! Passive and active vulnerability checks.

use crate::http_util::{self, ParsedRequest};
use crate::models::{Finding, Transaction};
use crate::state::AppState;
use std::sync::Arc;

/// A passive issue detected without sending any extra traffic.
pub struct PassiveIssue {
    pub severity: String,
    pub confidence: String,
    pub name: String,
    pub detail: String,
}

pub struct ScanInput<'a> {
    pub scheme: &'a str,
    pub req_headers: &'a [(String, String)],
    pub status: u16,
    pub resp_headers: &'a [(String, String)],
    pub resp_body: &'a [u8],
    pub query: &'a str,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn all_headers<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Run passive checks over a captured transaction.
pub fn passive_scan(input: &ScanInput) -> Vec<PassiveIssue> {
    let mut issues = Vec::new();
    let ct = header(input.resp_headers, "content-type").unwrap_or("");
    let is_html = ct.contains("text/html");
    let is_https = input.scheme == "https";

    // --- Missing / weak security headers (only meaningful for HTML docs) ---
    if is_html && input.status < 400 {
        if header(input.resp_headers, "content-security-policy").is_none() {
            issues.push(PassiveIssue {
                severity: "Low".into(),
                confidence: "Firm".into(),
                name: "Missing Content-Security-Policy header".into(),
                detail: "The response does not set a Content-Security-Policy, increasing the impact of any XSS.".into(),
            });
        }
        if header(input.resp_headers, "x-frame-options").is_none()
            && !header(input.resp_headers, "content-security-policy")
                .unwrap_or("")
                .contains("frame-ancestors")
        {
            issues.push(PassiveIssue {
                severity: "Low".into(),
                confidence: "Firm".into(),
                name: "Missing X-Frame-Options / frame-ancestors".into(),
                detail: "The page can be framed by any origin, enabling clickjacking.".into(),
            });
        }
        if header(input.resp_headers, "x-content-type-options")
            .map(|v| !v.eq_ignore_ascii_case("nosniff"))
            .unwrap_or(true)
        {
            issues.push(PassiveIssue {
                severity: "Info".into(),
                confidence: "Firm".into(),
                name: "Missing X-Content-Type-Options: nosniff".into(),
                detail: "Browsers may MIME-sniff the response, which can lead to XSS.".into(),
            });
        }
        if is_https && header(input.resp_headers, "strict-transport-security").is_none() {
            issues.push(PassiveIssue {
                severity: "Low".into(),
                confidence: "Firm".into(),
                name: "Missing Strict-Transport-Security header".into(),
                detail: "HTTPS responses should set HSTS to prevent protocol downgrade.".into(),
            });
        }
    }

    // --- Cookie flags ---
    for cookie in all_headers(input.resp_headers, "set-cookie") {
        let lc = cookie.to_ascii_lowercase();
        let name = cookie.split('=').next().unwrap_or("cookie").trim();
        if is_https && !lc.contains("secure") {
            issues.push(PassiveIssue {
                severity: "Medium".into(),
                confidence: "Firm".into(),
                name: format!("Cookie without Secure flag: {name}"),
                detail: "A cookie set over HTTPS is missing the Secure flag and may leak over HTTP.".into(),
            });
        }
        if !lc.contains("httponly") {
            issues.push(PassiveIssue {
                severity: "Low".into(),
                confidence: "Firm".into(),
                name: format!("Cookie without HttpOnly flag: {name}"),
                detail: "The cookie is accessible to JavaScript, increasing XSS impact.".into(),
            });
        }
        if !lc.contains("samesite") {
            issues.push(PassiveIssue {
                severity: "Info".into(),
                confidence: "Firm".into(),
                name: format!("Cookie without SameSite attribute: {name}"),
                detail: "No SameSite attribute set; the cookie may be sent cross-site (CSRF).".into(),
            });
        }
    }

    // --- Basic auth over cleartext HTTP ---
    if !is_https {
        if let Some(auth) = header(input.req_headers, "authorization") {
            if auth.to_ascii_lowercase().starts_with("basic ") {
                issues.push(PassiveIssue {
                    severity: "High".into(),
                    confidence: "Certain".into(),
                    name: "Basic authentication over cleartext HTTP".into(),
                    detail: "Credentials are sent Base64-encoded over an unencrypted channel and can be trivially captured.".into(),
                });
            }
        }
    }

    // --- Permissive CORS ---
    if let Some(acao) = header(input.resp_headers, "access-control-allow-origin") {
        if acao.trim() == "*" {
            let creds = header(input.resp_headers, "access-control-allow-credentials")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            issues.push(PassiveIssue {
                severity: if creds { "High" } else { "Info" }.into(),
                confidence: "Firm".into(),
                name: "Permissive CORS policy".into(),
                detail: format!(
                    "Access-Control-Allow-Origin is '*'{}.",
                    if creds {
                        " together with Allow-Credentials: true, which is a serious misconfiguration"
                    } else {
                        ""
                    }
                ),
            });
        }
    }

    // --- Version / technology disclosure ---
    for h in ["server", "x-powered-by", "x-aspnet-version", "x-generator"] {
        if let Some(v) = header(input.resp_headers, h) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                issues.push(PassiveIssue {
                    severity: "Info".into(),
                    confidence: "Firm".into(),
                    name: format!("Technology/version disclosure via {h}"),
                    detail: format!("The '{h}' header reveals: {v}"),
                });
            }
        }
    }

    // --- Reflected query input (possible XSS, tentative) ---
    if is_html && !input.query.is_empty() {
        let body = String::from_utf8_lossy(input.resp_body);
        for pair in input.query.split('&') {
            let mut it = pair.splitn(2, '=');
            let _k = it.next().unwrap_or("");
            let raw_v = it.next().unwrap_or("");
            let v = urlencoding::decode(raw_v)
                .map(|c| c.into_owned())
                .unwrap_or_else(|_| raw_v.to_string());
            if v.len() >= 4 && body.contains(&v) {
                issues.push(PassiveIssue {
                    severity: "Low".into(),
                    confidence: "Tentative".into(),
                    name: "Reflected parameter value in response".into(),
                    detail: format!(
                        "The value '{v}' from the query string is reflected in the HTML response; test for XSS."
                    ),
                });
                break;
            }
        }
    }

    // --- Private/internal info disclosure in body ---
    let body_str = String::from_utf8_lossy(input.resp_body);
    if body_str.contains("Index of /") && is_html {
        issues.push(PassiveIssue {
            severity: "Low".into(),
            confidence: "Firm".into(),
            name: "Directory listing enabled".into(),
            detail: "The server appears to expose an automatic directory index.".into(),
        });
    }

    issues
}

const SQL_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "sqlstate",
    "pg_query()",
    "psql: error",
    "ora-01756",
    "sqlite3::",
    "sqliteexception",
];

/// Run active checks against a captured request by mutating its query params.
pub async fn active_scan(
    state: &Arc<AppState>,
    base: &Transaction,
    raw_request: &[u8],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let parsed = match http_util::parse_raw_request(raw_request) {
        Ok(p) => p,
        Err(_) => return findings,
    };

    let (path_only, query) = match parsed.path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (parsed.path.clone(), String::new()),
    };
    if query.is_empty() {
        return findings;
    }

    let params: Vec<(String, String)> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let mut it = pair.splitn(2, '=');
            (
                it.next().unwrap_or("").to_string(),
                it.next().unwrap_or("").to_string(),
            )
        })
        .collect();

    let xss_marker = "fbxss7q1z";
    let xss_payload = format!("<{xss_marker}>");

    for (idx, (pname, _)) in params.iter().enumerate() {
        // --- Reflected XSS probe ---
        let mut mutated = params.clone();
        mutated[idx].1 = urlencoding::encode(&xss_payload).into_owned();
        let new_query = rebuild_query(&mutated);
        let new_path = format!("{path_only}?{new_query}");
        if let Some(resp) = send(state, base, &parsed, &new_path).await {
            let body = String::from_utf8_lossy(&resp.body);
            if body.contains(&xss_payload) {
                findings.push(mk_finding(
                    state,
                    base,
                    "High",
                    "Firm",
                    "Reflected XSS",
                    &format!(
                        "Parameter '{pname}' reflects the unencoded payload '{xss_payload}' into the HTML response."
                    ),
                    "active",
                ));
            }
        }

        // --- Error-based SQL injection probe ---
        let mut mutated = params.clone();
        mutated[idx].1 = urlencoding::encode("'\"").into_owned();
        let new_query = rebuild_query(&mutated);
        let new_path = format!("{path_only}?{new_query}");
        if let Some(resp) = send(state, base, &parsed, &new_path).await {
            let body = String::from_utf8_lossy(&resp.body).to_ascii_lowercase();
            if let Some(sig) = SQL_ERRORS.iter().find(|s| body.contains(**s)) {
                findings.push(mk_finding(
                    state,
                    base,
                    "High",
                    "Firm",
                    "SQL Injection (error-based)",
                    &format!(
                        "Injecting a quote into parameter '{pname}' produced a database error signature: '{sig}'."
                    ),
                    "active",
                ));
            }
        }
    }

    findings
}

fn rebuild_query(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

async fn send(
    state: &Arc<AppState>,
    base: &Transaction,
    parsed: &ParsedRequest,
    new_path: &str,
) -> Option<http_util::UpstreamResponse> {
    http_util::send_upstream(
        &base.scheme,
        &base.host,
        base.port,
        &parsed.method,
        new_path,
        &parsed.headers,
        &parsed.body,
        &state.tls_connector,
        state.upstream(),
    )
    .await
    .ok()
}

fn mk_finding(
    state: &Arc<AppState>,
    base: &Transaction,
    severity: &str,
    confidence: &str,
    name: &str,
    detail: &str,
    kind: &str,
) -> Finding {
    Finding {
        id: state.next_finding_id(),
        severity: severity.into(),
        confidence: confidence.into(),
        name: name.into(),
        detail: detail.into(),
        url: base.url.clone(),
        txn_id: base.id,
        kind: kind.into(),
    }
}
