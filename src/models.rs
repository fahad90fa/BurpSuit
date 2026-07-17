//! Serializable data types shared across the proxy engine and the control API.

use serde::{Deserialize, Serialize};

/// A single captured HTTP request/response pair.
#[derive(Clone, Serialize, Deserialize)]
pub struct Transaction {
    pub id: u64,
    pub time_ms: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub mime: String,
    pub req_len: usize,
    pub resp_len: usize,
    pub duration_ms: u64,
    /// Raw request bytes, base64 encoded.
    pub request_b64: String,
    /// Raw response bytes, base64 encoded.
    pub response_b64: String,
    pub findings: Vec<Finding>,
    pub notes: String,
    /// Row highlight colour name (e.g. "red", "orange"), or "" for none.
    pub highlight: String,
    /// Where the transaction came from: "proxy", "repeater", "intruder".
    pub source: String,
}

/// Lightweight transaction view for the history table (omits raw bodies).
#[derive(Clone, Serialize)]
pub struct TransactionSummary {
    pub id: u64,
    pub time_ms: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub mime: String,
    pub resp_len: usize,
    pub duration_ms: u64,
    pub finding_count: usize,
    pub highlight: String,
    pub notes: String,
    pub source: String,
}

impl Transaction {
    pub fn summary(&self) -> TransactionSummary {
        TransactionSummary {
            id: self.id,
            time_ms: self.time_ms,
            method: self.method.clone(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            url: self.url.clone(),
            status: self.status,
            status_text: self.status_text.clone(),
            mime: self.mime.clone(),
            resp_len: self.resp_len,
            duration_ms: self.duration_ms,
            finding_count: self.findings.len(),
            highlight: self.highlight.clone(),
            notes: self.notes.clone(),
            source: self.source.clone(),
        }
    }
}

/// A scanner finding (vulnerability / issue).
#[derive(Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: u64,
    pub severity: String,   // High | Medium | Low | Info
    pub confidence: String, // Certain | Firm | Tentative
    pub name: String,
    pub detail: String,
    pub url: String,
    pub txn_id: u64,
    pub kind: String, // passive | active
}

/// A request currently held by the interceptor, awaiting a user decision.
#[derive(Clone, Serialize)]
pub struct InterceptView {
    pub id: u64,
    pub kind: String, // "request"
    pub method: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub raw_b64: String,
}

/// A match-and-replace rule applied automatically to proxied traffic.
#[derive(Clone, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    pub id: u64,
    pub enabled: bool,
    /// One of: request_header, request_body, response_header, response_body.
    pub kind: String,
    /// Regex to match.
    pub match_str: String,
    pub replace_str: String,
    pub comment: String,
}
