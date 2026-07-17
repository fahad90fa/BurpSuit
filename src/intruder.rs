//! Intruder: automated request fuzzing with the four classic attack types.

use std::sync::Arc;

use base64::Engine;
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use crate::http_util;
use crate::state::AppState;

const MARKER: char = '§';
const MAX_REQUESTS: usize = 10_000;
const CONCURRENCY: usize = 10;

#[derive(Deserialize)]
pub struct IntruderRequest {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// Raw request template with payload positions wrapped in `§ ... §`.
    pub template: String,
    /// sniper | batteringram | pitchfork | clusterbomb
    pub attack_type: String,
    /// One or more payload lists.
    pub payload_sets: Vec<Vec<String>>,
}

#[derive(Serialize)]
pub struct IntruderResult {
    pub index: usize,
    pub payloads: Vec<String>,
    pub status: u16,
    pub length: usize,
    pub time_ms: u64,
    pub error: String,
    pub response_b64: String,
}

#[derive(Serialize)]
pub struct IntruderResponse {
    pub positions: usize,
    pub total: usize,
    pub truncated: bool,
    pub results: Vec<IntruderResult>,
}

/// Split a template into static segments and the base values of each position.
fn split_template(t: &str) -> (Vec<String>, Vec<String>) {
    let mut segs = Vec::new();
    let mut bases = Vec::new();
    let mut cur = String::new();
    let mut marker_val = String::new();
    let mut in_marker = false;
    for ch in t.chars() {
        if ch == MARKER {
            if !in_marker {
                segs.push(std::mem::take(&mut cur));
                in_marker = true;
            } else {
                bases.push(std::mem::take(&mut marker_val));
                in_marker = false;
            }
        } else if in_marker {
            marker_val.push(ch);
        } else {
            cur.push(ch);
        }
    }
    // If a marker was left open, treat the trailing text as static.
    if in_marker {
        cur = format!("{MARKER}{marker_val}");
    }
    segs.push(cur);
    (segs, bases)
}

fn build(segs: &[String], values: &[String]) -> String {
    let mut out = String::new();
    for (i, seg) in segs.iter().enumerate() {
        out.push_str(seg);
        if let Some(v) = values.get(i) {
            out.push_str(v);
        }
    }
    out
}

fn payload_set<'a>(sets: &'a [Vec<String>], idx: usize) -> &'a [String] {
    sets.get(idx)
        .or_else(|| sets.first())
        .map(|v| v.as_slice())
        .unwrap_or(&[])
}

/// Build the list of value-combinations for each generated request.
fn build_combinations(
    attack_type: &str,
    positions: usize,
    bases: &[String],
    sets: &[Vec<String>],
) -> Vec<Vec<String>> {
    let mut combos: Vec<Vec<String>> = Vec::new();
    if positions == 0 {
        return combos;
    }
    match attack_type {
        "batteringram" => {
            for p in payload_set(sets, 0) {
                combos.push(vec![p.clone(); positions]);
            }
        }
        "pitchfork" => {
            let min_len = (0..positions)
                .map(|i| payload_set(sets, i).len())
                .min()
                .unwrap_or(0);
            for n in 0..min_len {
                let mut values = Vec::with_capacity(positions);
                for p in 0..positions {
                    values.push(payload_set(sets, p)[n].clone());
                }
                combos.push(values);
            }
        }
        "clusterbomb" => {
            combos.push(bases.to_vec());
            for p in 0..positions {
                let set = payload_set(sets, p);
                let mut next = Vec::new();
                for base in &combos {
                    for payload in set {
                        if next.len() >= MAX_REQUESTS {
                            break;
                        }
                        let mut v = base.clone();
                        v[p] = payload.clone();
                        next.push(v);
                    }
                }
                combos = next;
            }
        }
        _ => {
            // sniper: one position at a time, others left at their base value.
            let set = payload_set(sets, 0);
            for p in 0..positions {
                for payload in set {
                    let mut values = bases.to_vec();
                    values[p] = payload.clone();
                    combos.push(values);
                }
            }
        }
    }
    combos
}

/// The number of requests the attack would generate with no cap applied.
fn theoretical_total(
    attack_type: &str,
    positions: usize,
    sets: &[Vec<String>],
) -> usize {
    if positions == 0 {
        return 0;
    }
    match attack_type {
        "batteringram" => payload_set(sets, 0).len(),
        "pitchfork" => (0..positions)
            .map(|i| payload_set(sets, i).len())
            .min()
            .unwrap_or(0),
        "clusterbomb" => (0..positions)
            .map(|i| payload_set(sets, i).len())
            .fold(1usize, |acc, n| acc.saturating_mul(n)),
        _ => positions.saturating_mul(payload_set(sets, 0).len()),
    }
}

pub async fn run_attack(state: &Arc<AppState>, req: IntruderRequest) -> IntruderResponse {
    let (segs, bases) = split_template(&req.template);
    let positions = bases.len();

    let total = theoretical_total(&req.attack_type, positions, &req.payload_sets);
    let mut combos = build_combinations(&req.attack_type, positions, &bases, &req.payload_sets);
    if combos.len() > MAX_REQUESTS {
        combos.truncate(MAX_REQUESTS);
    }
    let truncated = total > combos.len();

    let scheme = if req.tls { "https" } else { "http" };
    let host = Arc::new(req.host);
    let segs = Arc::new(segs);

    let tasks = combos.into_iter().enumerate().map(|(index, values)| {
        let state = state.clone();
        let host = host.clone();
        let segs = segs.clone();
        let scheme = scheme.to_string();
        async move {
            let raw = build(&segs, &values);
            let started = AppState::now_ms();
            match http_util::parse_raw_request(raw.as_bytes()) {
                Ok(parsed) => {
                    match http_util::send_upstream(
                        &scheme,
                        &host,
                        req.port,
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
                            let raw_resp = http_util::serialize_response(
                                &resp.version,
                                resp.status,
                                &resp.reason,
                                &resp.headers,
                                &resp.body,
                            );
                            IntruderResult {
                                index,
                                payloads: values,
                                status: resp.status,
                                length: raw_resp.len(),
                                time_ms: AppState::now_ms().saturating_sub(started),
                                error: String::new(),
                                response_b64: base64::engine::general_purpose::STANDARD
                                    .encode(&raw_resp),
                            }
                        }
                        Err(e) => IntruderResult {
                            index,
                            payloads: values,
                            status: 0,
                            length: 0,
                            time_ms: AppState::now_ms().saturating_sub(started),
                            error: e.to_string(),
                            response_b64: String::new(),
                        },
                    }
                }
                Err(e) => IntruderResult {
                    index,
                    payloads: values,
                    status: 0,
                    length: 0,
                    time_ms: 0,
                    error: format!("bad request template: {e}"),
                    response_b64: String::new(),
                },
            }
        }
    });

    let mut results: Vec<IntruderResult> = stream::iter(tasks)
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;
    results.sort_by_key(|r| r.index);

    IntruderResponse {
        positions,
        total,
        truncated,
        results,
    }
}
