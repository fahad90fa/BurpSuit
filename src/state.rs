//! Shared, thread-safe application state for the whole tool.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::ca::CertAuthority;
use crate::http_util::Upstream;
use crate::models::{Finding, InterceptView, MatchReplaceRule, Transaction, TransactionSummary};

const MAX_HISTORY: usize = 10_000;

/// Decision made by the user about an intercepted request.
pub enum InterceptDecision {
    /// Forward, using the (possibly edited) raw request bytes.
    Forward(Vec<u8>),
    /// Drop the request without forwarding.
    Drop,
}

struct PendingIntercept {
    view: InterceptView,
    sender: oneshot::Sender<InterceptDecision>,
}

pub struct AppState {
    pub ca: Arc<CertAuthority>,
    pub tls_acceptor: TlsAcceptor,
    pub tls_connector: TlsConnector,
    pub proxy_port: u16,
    pub web_port: u16,
    /// True when the proxy is bound to a non-loopback interface.
    pub proxy_exposed: bool,

    history: Mutex<Vec<Transaction>>,
    findings: Mutex<Vec<Finding>>,
    rules: Mutex<Vec<MatchReplaceRule>>,
    scope: Mutex<Vec<String>>,
    upstream: Mutex<Option<Upstream>>,
    pending: Mutex<HashMap<u64, PendingIntercept>>,

    intercept_enabled: AtomicBool,
    txn_counter: AtomicU64,
    finding_counter: AtomicU64,
    intercept_counter: AtomicU64,
    rule_counter: AtomicU64,
}

impl AppState {
    pub fn new(
        ca: Arc<CertAuthority>,
        tls_acceptor: TlsAcceptor,
        tls_connector: TlsConnector,
        proxy_port: u16,
        web_port: u16,
        proxy_exposed: bool,
    ) -> Self {
        Self {
            ca,
            tls_acceptor,
            tls_connector,
            proxy_port,
            web_port,
            proxy_exposed,
            history: Mutex::new(Vec::new()),
            findings: Mutex::new(Vec::new()),
            rules: Mutex::new(Vec::new()),
            scope: Mutex::new(Vec::new()),
            upstream: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            intercept_enabled: AtomicBool::new(false),
            txn_counter: AtomicU64::new(0),
            finding_counter: AtomicU64::new(0),
            intercept_counter: AtomicU64::new(0),
            rule_counter: AtomicU64::new(0),
        }
    }

    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn next_txn_id(&self) -> u64 {
        self.txn_counter.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn next_finding_id(&self) -> u64 {
        self.finding_counter.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn next_intercept_id(&self) -> u64 {
        self.intercept_counter.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn next_rule_id(&self) -> u64 {
        self.rule_counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    // ---- History ----

    pub fn add_transaction(&self, txn: Transaction) {
        let mut h = self.history.lock().unwrap();
        h.push(txn);
        if h.len() > MAX_HISTORY {
            let excess = h.len() - MAX_HISTORY;
            h.drain(0..excess);
        }
    }

    pub fn history_summaries(&self, since: u64) -> Vec<TransactionSummary> {
        self.history
            .lock()
            .unwrap()
            .iter()
            .filter(|t| t.id > since)
            .map(|t| t.summary())
            .collect()
    }

    pub fn transaction(&self, id: u64) -> Option<Transaction> {
        self.history
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == id)
            .cloned()
    }

    pub fn clear_history(&self) {
        self.history.lock().unwrap().clear();
    }

    pub fn set_note(&self, id: u64, note: String) {
        if let Some(t) = self.history.lock().unwrap().iter_mut().find(|t| t.id == id) {
            t.notes = note;
        }
    }

    pub fn set_highlight(&self, id: u64, colour: String) {
        if let Some(t) = self.history.lock().unwrap().iter_mut().find(|t| t.id == id) {
            t.highlight = colour;
        }
    }

    // ---- Findings ----

    pub fn add_finding(&self, f: Finding) {
        self.findings.lock().unwrap().push(f);
    }

    pub fn findings(&self) -> Vec<Finding> {
        self.findings.lock().unwrap().clone()
    }

    pub fn clear_findings(&self) {
        self.findings.lock().unwrap().clear();
    }

    // ---- Rules ----

    pub fn rules(&self) -> Vec<MatchReplaceRule> {
        self.rules.lock().unwrap().clone()
    }

    pub fn set_rules(&self, rules: Vec<MatchReplaceRule>) {
        *self.rules.lock().unwrap() = rules;
    }

    // ---- Scope ----

    pub fn scope(&self) -> Vec<String> {
        self.scope.lock().unwrap().clone()
    }

    pub fn set_scope(&self, hosts: Vec<String>) {
        *self.scope.lock().unwrap() = hosts;
    }

    // ---- Upstream proxy ----

    pub fn upstream(&self) -> Option<Upstream> {
        self.upstream.lock().unwrap().clone()
    }

    pub fn set_upstream(&self, up: Option<Upstream>) {
        *self.upstream.lock().unwrap() = up;
    }

    /// A host is in scope if scope is empty (everything) or any entry matches.
    pub fn in_scope(&self, host: &str) -> bool {
        let s = self.scope.lock().unwrap();
        if s.is_empty() {
            return true;
        }
        s.iter().any(|entry| host.contains(entry.as_str()))
    }

    // ---- Interception ----

    pub fn intercept_enabled(&self) -> bool {
        self.intercept_enabled.load(Ordering::SeqCst)
    }

    pub fn set_intercept(&self, enabled: bool) {
        self.intercept_enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            // Release everything currently held so nothing hangs forever.
            let mut pending = self.pending.lock().unwrap();
            let ids: Vec<u64> = pending.keys().copied().collect();
            for id in ids {
                if let Some(p) = pending.remove(&id) {
                    let raw = base64_decode(&p.view.raw_b64);
                    let _ = p.sender.send(InterceptDecision::Forward(raw));
                }
            }
        }
    }

    /// Register an intercepted request and return a receiver to await on.
    ///
    /// Returns `None` if interception was disabled concurrently, so the caller
    /// forwards the request directly instead of hanging forever. The enabled
    /// check and the insert happen under the same lock that `set_intercept`
    /// takes when draining, which closes the enable/disable race.
    pub fn try_enqueue_intercept(
        &self,
        view: InterceptView,
    ) -> Option<oneshot::Receiver<InterceptDecision>> {
        let mut pending = self.pending.lock().unwrap();
        if !self.intercept_enabled.load(Ordering::SeqCst) {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        pending.insert(view.id, PendingIntercept { view, sender: tx });
        Some(rx)
    }

    pub fn pending_intercepts(&self) -> Vec<InterceptView> {
        let mut v: Vec<InterceptView> = self
            .pending
            .lock()
            .unwrap()
            .values()
            .map(|p| p.view.clone())
            .collect();
        v.sort_by_key(|x| x.id);
        v
    }

    pub fn resolve_intercept(&self, id: u64, decision: InterceptDecision) -> bool {
        let removed = self.pending.lock().unwrap().remove(&id);
        match removed {
            Some(p) => p.sender.send(decision).is_ok(),
            None => false,
        }
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_default()
}
