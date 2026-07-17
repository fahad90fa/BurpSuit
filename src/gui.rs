//! Native desktop GUI (egui/eframe). Renders a real window — no browser
//! involved — and drives the same in-process proxy engine and AppState.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use eframe::egui;

use crate::comparer::{self, DiffLine};
use crate::decoder;
use crate::http_util;
use crate::intruder::{self, IntruderResult};
use crate::models::{Finding, InterceptView, MatchReplaceRule, TransactionSummary};
use crate::scanner;
use crate::state::{AppState, InterceptDecision};

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Proxy,
    Repeater,
    Intruder,
    Scanner,
    Decoder,
    Comparer,
    Options,
}

fn dec_b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}
fn dec_b64_bytes(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_default()
}

pub struct FreeBurpApp {
    state: Arc<AppState>,
    rt: tokio::runtime::Runtime,
    tab: Tab,

    history: Vec<TransactionSummary>,
    findings: Vec<Finding>,
    held: Vec<InterceptView>,
    intercept_on: bool,
    last_refresh: Instant,

    history_filter: String,
    selected_txn: Option<u64>,
    sel_host: String,
    sel_port: u16,
    sel_scheme: String,
    detail_req: String,
    detail_resp: String,
    selected_held: Option<u64>,
    held_raw: String,

    rep_host: String,
    rep_port: String,
    rep_tls: bool,
    rep_req: String,
    rep_resp: String,
    rep_meta: String,
    rep_out: Arc<Mutex<Option<(String, String)>>>,

    int_host: String,
    int_port: String,
    int_tls: bool,
    int_attack: String,
    int_template: String,
    int_sets: Vec<String>,
    int_out: Arc<Mutex<Option<intruder::IntruderResponse>>>,
    int_status: Arc<Mutex<String>>,
    int_results: Vec<IntruderResult>,
    int_positions: usize,
    int_selected: Option<usize>,
    int_resp_view: String,

    selected_finding: Option<usize>,
    scan_status: Arc<Mutex<String>>,

    dec_input: String,
    dec_output: String,

    cmp_a: String,
    cmp_b: String,
    cmp_diff: Vec<DiffLine>,

    rules: Vec<MatchReplaceRule>,
    scope_text: String,
    upstream_text: String,
    options_loaded: bool,
}

impl FreeBurpApp {
    pub fn new(state: Arc<AppState>, rt: tokio::runtime::Runtime) -> Self {
        let upstream_text = state
            .upstream()
            .map(|u| format!("{}:{}", u.host, u.port))
            .unwrap_or_default();
        Self {
            state,
            rt,
            tab: Tab::Proxy,
            history: Vec::new(),
            findings: Vec::new(),
            held: Vec::new(),
            intercept_on: false,
            last_refresh: Instant::now() - Duration::from_secs(1),
            history_filter: String::new(),
            selected_txn: None,
            sel_host: String::new(),
            sel_port: 0,
            sel_scheme: String::new(),
            detail_req: String::new(),
            detail_resp: String::new(),
            selected_held: None,
            held_raw: String::new(),
            rep_host: String::new(),
            rep_port: "443".into(),
            rep_tls: true,
            rep_req: String::new(),
            rep_resp: String::new(),
            rep_meta: String::new(),
            rep_out: Arc::new(Mutex::new(None)),
            int_host: String::new(),
            int_port: "443".into(),
            int_tls: true,
            int_attack: "sniper".into(),
            int_template: String::new(),
            int_sets: vec!["admin\npassword\n123456\n' OR '1'='1\n<script>alert(1)</script>".into()],
            int_out: Arc::new(Mutex::new(None)),
            int_status: Arc::new(Mutex::new(String::new())),
            int_results: Vec::new(),
            int_positions: 0,
            int_selected: None,
            int_resp_view: String::new(),
            selected_finding: None,
            scan_status: Arc::new(Mutex::new(String::new())),
            dec_input: String::new(),
            dec_output: String::new(),
            cmp_a: String::new(),
            cmp_b: String::new(),
            cmp_diff: Vec::new(),
            rules: Vec::new(),
            scope_text: String::new(),
            upstream_text,
            options_loaded: false,
        }
    }

    fn refresh(&mut self) {
        if self.last_refresh.elapsed() < Duration::from_millis(400) {
            return;
        }
        self.history = self.state.history_summaries(0);
        self.findings = self.state.findings();
        self.held = self.state.pending_intercepts();
        self.intercept_on = self.state.intercept_enabled();
        self.last_refresh = Instant::now();

        if let Some((resp, meta)) = self.rep_out.lock().unwrap().take() {
            self.rep_resp = resp;
            self.rep_meta = meta;
        }
        if let Some(res) = self.int_out.lock().unwrap().take() {
            self.int_positions = res.positions;
            self.int_results = res.results;
            self.int_selected = None;
            self.int_resp_view.clear();
        }
    }

    fn select_txn(&mut self, id: u64) {
        if let Some(t) = self.state.transaction(id) {
            self.selected_txn = Some(id);
            self.sel_host = t.host.clone();
            self.sel_port = t.port;
            self.sel_scheme = t.scheme.clone();
            self.detail_req = dec_b64(&t.request_b64);
            self.detail_resp = dec_b64(&t.response_b64);
        }
    }

    fn do_repeater(&mut self) {
        let state = self.state.clone();
        let out = self.rep_out.clone();
        let host = self.rep_host.trim().to_string();
        let tls = self.rep_tls;
        let port: u16 = self.rep_port.trim().parse().unwrap_or(if tls { 443 } else { 80 });
        let raw = self.rep_req.clone();
        self.rep_meta = "sending…".into();
        self.rt.spawn(async move {
            let scheme = if tls { "https" } else { "http" };
            let parsed = match http_util::parse_raw_request(raw.as_bytes()) {
                Ok(p) => p,
                Err(e) => {
                    *out.lock().unwrap() = Some((format!("bad request: {e}"), String::new()));
                    return;
                }
            };
            let started = AppState::now_ms();
            match http_util::send_upstream(
                scheme, &host, port, &parsed.method, &parsed.path, &parsed.headers,
                &parsed.body, &state.tls_connector, state.upstream(),
            )
            .await
            {
                Ok(r) => {
                    let raw_resp = http_util::serialize_response(
                        &r.version, r.status, &r.reason, &r.headers, &r.body,
                    );
                    let meta = format!(
                        "{} {} · {} bytes · {} ms",
                        r.status, r.reason, raw_resp.len(),
                        AppState::now_ms().saturating_sub(started)
                    );
                    *out.lock().unwrap() =
                        Some((String::from_utf8_lossy(&raw_resp).into_owned(), meta));
                }
                Err(e) => *out.lock().unwrap() = Some((format!("Error: {e}"), String::new())),
            }
        });
    }

    fn do_intruder(&mut self) {
        let state = self.state.clone();
        let out = self.int_out.clone();
        let status = self.int_status.clone();
        let host = self.int_host.trim().to_string();
        let tls = self.int_tls;
        let port: u16 = self.int_port.trim().parse().unwrap_or(if tls { 443 } else { 80 });
        let template = self.int_template.clone();
        let attack = self.int_attack.clone();
        let sets: Vec<Vec<String>> = self
            .int_sets
            .iter()
            .map(|s| s.lines().filter(|l| !l.is_empty()).map(|l| l.to_string()).collect())
            .collect();
        *status.lock().unwrap() = "running…".into();
        self.rt.spawn(async move {
            let req = intruder::IntruderRequest {
                host, port, tls, template, attack_type: attack, payload_sets: sets,
            };
            let res = intruder::run_attack(&state, req).await;
            *status.lock().unwrap() = if res.positions == 0 {
                "no § payload positions in template".into()
            } else {
                format!("done: {} of {} requests", res.results.len(), res.total)
            };
            *out.lock().unwrap() = Some(res);
        });
    }

    fn do_active_scan(&mut self, txn_id: u64) {
        let state = self.state.clone();
        let status = self.scan_status.clone();
        *status.lock().unwrap() = "scanning…".into();
        self.rt.spawn(async move {
            if let Some(base) = state.transaction(txn_id) {
                let raw = dec_b64_bytes(&base.request_b64);
                let found = scanner::active_scan(&state, &base, &raw).await;
                for f in &found {
                    state.add_finding(f.clone());
                }
                *status.lock().unwrap() = format!("active scan done: {} issue(s)", found.len());
            } else {
                *status.lock().unwrap() = "transaction not found".into();
            }
        });
    }
}

fn mono_editor(ui: &mut egui::Ui, id: &str, text: &mut String, rows: usize) {
    egui::ScrollArea::both().id_salt(id).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(text)
                .font(egui::TextStyle::Monospace)
                .desired_rows(rows)
                .desired_width(f32::INFINITY),
        );
    });
}

fn mono_view(ui: &mut egui::Ui, id: &str, text: &str) {
    egui::ScrollArea::both().id_salt(id).show(ui, |ui| {
        ui.add(egui::Label::new(egui::RichText::new(text).monospace()).selectable(true));
    });
}

impl eframe::App for FreeBurpApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.refresh();
        let ctx = ui.ctx().clone();

        ui.horizontal(|ui| {
            ui.heading("FreeBurp");
            ui.separator();
            ui.selectable_value(&mut self.tab, Tab::Proxy, "Proxy");
            ui.selectable_value(&mut self.tab, Tab::Repeater, "Repeater");
            ui.selectable_value(&mut self.tab, Tab::Intruder, "Intruder");
            ui.selectable_value(&mut self.tab, Tab::Scanner, "Scanner");
            ui.selectable_value(&mut self.tab, Tab::Decoder, "Decoder");
            ui.selectable_value(&mut self.tab, Tab::Comparer, "Comparer");
            ui.selectable_value(&mut self.tab, Tab::Options, "Options");
        });

        let status = format!(
            "proxy :{}   ·   {} requests   ·   {} findings{}",
            self.state.proxy_port,
            self.history.len(),
            self.findings.len(),
            self.state
                .upstream()
                .map(|u| format!("   ·   upstream {}:{}", u.host, u.port))
                .unwrap_or_default()
        );
        ui.label(egui::RichText::new(status).weak());
        ui.separator();

        match self.tab {
            Tab::Proxy => self.ui_proxy(ui),
            Tab::Repeater => self.ui_repeater(ui),
            Tab::Intruder => self.ui_intruder(ui),
            Tab::Scanner => self.ui_scanner(ui),
            Tab::Decoder => self.ui_decoder(ui),
            Tab::Comparer => self.ui_comparer(ui),
            Tab::Options => self.ui_options(ui),
        }

        ctx.request_repaint_after(Duration::from_millis(400));
    }
}

impl FreeBurpApp {
    fn ui_proxy(&mut self, ui: &mut egui::Ui) {
        let mut toggle = false;
        let mut clear = false;
        ui.horizontal(|ui| {
            let label = if self.intercept_on { "Intercept: ON" } else { "Intercept: off" };
            if ui.button(label).clicked() {
                toggle = true;
            }
            ui.separator();
            ui.label("Filter:");
            ui.add(egui::TextEdit::singleline(&mut self.history_filter).desired_width(220.0));
            if ui.button("Clear history").clicked() {
                clear = true;
            }
        });
        if toggle {
            self.state.set_intercept(!self.intercept_on);
        }
        if clear {
            self.state.clear_history();
            self.history.clear();
            self.selected_txn = None;
        }

        self.ui_intercept(ui);

        // Detail action buttons (rendered above the split to avoid nested self borrows).
        let mut action: Option<u8> = None;
        let has_sel = self.selected_txn.is_some();
        let scan_status = self.scan_status.lock().unwrap().clone();
        ui.horizontal(|ui| {
            if ui.add_enabled(has_sel, egui::Button::new("→ Repeater")).clicked() {
                action = Some(0);
            }
            if ui.add_enabled(has_sel, egui::Button::new("→ Intruder")).clicked() {
                action = Some(1);
            }
            if ui.add_enabled(has_sel, egui::Button::new("Active scan")).clicked() {
                action = Some(2);
            }
            if !scan_status.is_empty() {
                ui.label(scan_status);
            }
        });
        match action {
            Some(0) => {
                self.rep_host = self.sel_host.clone();
                self.rep_port = self.sel_port.to_string();
                self.rep_tls = self.sel_scheme == "https";
                self.rep_req = self.detail_req.clone();
                self.rep_resp.clear();
                self.tab = Tab::Repeater;
            }
            Some(1) => {
                self.int_host = self.sel_host.clone();
                self.int_port = self.sel_port.to_string();
                self.int_tls = self.sel_scheme == "https";
                self.int_template = self.detail_req.clone();
                self.tab = Tab::Intruder;
            }
            Some(2) => {
                if let Some(id) = self.selected_txn {
                    self.do_active_scan(id);
                }
            }
            _ => {}
        }

        ui.separator();

        let mut clicked = None;
        {
            let history = &self.history;
            let filter = self.history_filter.to_lowercase();
            let selected = self.selected_txn;
            let dreq = &self.detail_req;
            let dresp = &self.detail_resp;
            ui.columns(2, |cols| {
                cols[0].label(egui::RichText::new("HTTP history").strong());
                egui::ScrollArea::both().id_salt("hist").show(&mut cols[0], |ui| {
                    for t in history.iter().rev() {
                        if !filter.is_empty()
                            && !t.host.to_lowercase().contains(&filter)
                            && !t.url.to_lowercase().contains(&filter)
                        {
                            continue;
                        }
                        let path = t.url.splitn(4, '/').nth(3).map(|p| format!("/{p}")).unwrap_or_else(|| "/".into());
                        let line = format!(
                            "{:>4}  {:6} {:<20} {:>3}  {:>7}b  {}",
                            t.id, t.method, truncate(&t.host, 20), t.status, t.resp_len, truncate(&path, 46)
                        );
                        if ui.selectable_label(selected == Some(t.id), egui::RichText::new(line).monospace()).clicked() {
                            clicked = Some(t.id);
                        }
                    }
                });
                cols[1].label(egui::RichText::new("Request / Response").strong());
                egui::ScrollArea::both().id_salt("detail").show(&mut cols[1], |ui| {
                    ui.label(egui::RichText::new("── REQUEST ──").weak());
                    ui.add(egui::Label::new(egui::RichText::new(dreq.as_str()).monospace()).selectable(true));
                    ui.separator();
                    ui.label(egui::RichText::new("── RESPONSE ──").weak());
                    ui.add(egui::Label::new(egui::RichText::new(dresp.as_str()).monospace()).selectable(true));
                });
            });
        }
        if let Some(id) = clicked {
            self.select_txn(id);
        }
    }

    fn ui_intercept(&mut self, ui: &mut egui::Ui) {
        if !self.intercept_on || self.held.is_empty() {
            return;
        }
        ui.separator();
        ui.label(egui::RichText::new(format!("Held requests: {}", self.held.len())).strong());

        let mut pick = None;
        {
            let held = &self.held;
            let selected_held = self.selected_held;
            egui::ScrollArea::vertical().id_salt("held_list").max_height(110.0).show(ui, |ui| {
                for h in held {
                    if ui
                        .selectable_label(selected_held == Some(h.id), format!("#{} {} {}", h.id, h.method, h.host))
                        .clicked()
                    {
                        pick = Some((h.id, h.raw_b64.clone()));
                    }
                }
            });
        }
        if let Some((id, raw_b64)) = pick {
            self.selected_held = Some(id);
            self.held_raw = dec_b64(&raw_b64);
        }

        if let Some(id) = self.selected_held {
            {
                let raw = &mut self.held_raw;
                egui::ScrollArea::both().id_salt("held_raw").max_height(160.0).show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(raw)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(8)
                            .desired_width(f32::INFINITY),
                    );
                });
            }
            let mut fwd = false;
            let mut drop = false;
            ui.horizontal(|ui| {
                if ui.button("Forward").clicked() {
                    fwd = true;
                }
                if ui.button("Drop").clicked() {
                    drop = true;
                }
            });
            if fwd {
                self.state
                    .resolve_intercept(id, InterceptDecision::Forward(self.held_raw.clone().into_bytes()));
                self.selected_held = None;
                self.held_raw.clear();
            }
            if drop {
                self.state.resolve_intercept(id, InterceptDecision::Drop);
                self.selected_held = None;
                self.held_raw.clear();
            }
        }
    }

    fn ui_repeater(&mut self, ui: &mut egui::Ui) {
        let mut send = false;
        {
            let host = &mut self.rep_host;
            let port = &mut self.rep_port;
            let tls = &mut self.rep_tls;
            let meta = &self.rep_meta;
            ui.horizontal(|ui| {
                ui.label("Host:");
                ui.add(egui::TextEdit::singleline(host).desired_width(180.0));
                ui.label("Port:");
                ui.add(egui::TextEdit::singleline(port).desired_width(60.0));
                ui.checkbox(tls, "HTTPS");
                if ui.button("Send").clicked() {
                    send = true;
                }
                if !meta.is_empty() {
                    ui.label(meta.as_str());
                }
            });
        }
        if send {
            self.do_repeater();
        }
        ui.separator();
        let req = &mut self.rep_req;
        let resp = &self.rep_resp;
        ui.columns(2, |cols| {
            cols[0].label("Request");
            mono_editor(&mut cols[0], "rep_req", req, 24);
            cols[1].label("Response");
            mono_view(&mut cols[1], "rep_resp", resp);
        });
    }

    fn ui_intruder(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        let status_txt = self.int_status.lock().unwrap().clone();
        {
            let host = &mut self.int_host;
            let port = &mut self.int_port;
            let tls = &mut self.int_tls;
            let attack = &mut self.int_attack;
            ui.horizontal(|ui| {
                ui.label("Host:");
                ui.add(egui::TextEdit::singleline(host).desired_width(160.0));
                ui.label("Port:");
                ui.add(egui::TextEdit::singleline(port).desired_width(55.0));
                ui.checkbox(tls, "HTTPS");
                egui::ComboBox::from_id_salt("attack")
                    .selected_text(attack.clone())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(attack, "sniper".to_string(), "Sniper");
                        ui.selectable_value(attack, "batteringram".to_string(), "Battering ram");
                        ui.selectable_value(attack, "pitchfork".to_string(), "Pitchfork");
                        ui.selectable_value(attack, "clusterbomb".to_string(), "Cluster bomb");
                    });
                if ui.button("Start attack").clicked() {
                    start = true;
                }
                if !status_txt.is_empty() {
                    ui.label(&status_txt);
                }
            });
        }
        if start {
            self.do_intruder();
        }
        ui.label("Wrap payload positions in § § (e.g. name=§value§). One payload per line per set.");
        ui.separator();

        let mut addset = false;
        let mut delset = false;
        ui.horizontal(|ui| {
            ui.label("Payload sets:");
            if ui.button("+ set").clicked() {
                addset = true;
            }
            if self.int_sets.len() > 1 && ui.button("- set").clicked() {
                delset = true;
            }
        });
        if addset {
            self.int_sets.push(String::new());
        }
        if delset {
            self.int_sets.pop();
        }

        {
            let template = &mut self.int_template;
            let sets = &mut self.int_sets;
            ui.columns(2, |cols| {
                cols[0].label("Request template");
                mono_editor(&mut cols[0], "int_tmpl", template, 10);
                cols[1].label("Payloads");
                egui::ScrollArea::vertical().id_salt("int_sets").max_height(220.0).show(&mut cols[1], |ui| {
                    for (i, set) in sets.iter_mut().enumerate() {
                        ui.label(format!("set {}", i + 1));
                        ui.add(
                            egui::TextEdit::multiline(set)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                    }
                });
            });
        }

        ui.separator();
        ui.label("Results (watch length/status to spot anomalies)");
        let mut pick = None;
        {
            let results = &self.int_results;
            let selected = self.int_selected;
            egui::ScrollArea::vertical().id_salt("int_results").max_height(180.0).show(ui, |ui| {
                for (i, r) in results.iter().enumerate() {
                    let status = if r.error.is_empty() { r.status.to_string() } else { "ERR".into() };
                    let line = format!(
                        "{:>4}  {:<26} {:>4}  {:>7}b  {:>5}ms",
                        r.index, truncate(&r.payloads.join(","), 26), status, r.length, r.time_ms
                    );
                    if ui.selectable_label(selected == Some(i), egui::RichText::new(line).monospace()).clicked() {
                        pick = Some(i);
                    }
                }
            });
        }
        if let Some(i) = pick {
            self.int_selected = Some(i);
            self.int_resp_view = if self.int_results[i].error.is_empty() {
                dec_b64(&self.int_results[i].response_b64)
            } else {
                format!("Error: {}", self.int_results[i].error)
            };
        }
        if self.int_selected.is_some() {
            ui.separator();
            let view = &self.int_resp_view;
            mono_view(ui, "int_resp", view);
        }
    }

    fn ui_scanner(&mut self, ui: &mut egui::Ui) {
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Scanner findings").strong());
            if ui.button("Clear findings").clicked() {
                clear = true;
            }
        });
        if clear {
            self.state.clear_findings();
            self.findings.clear();
            self.selected_finding = None;
        }
        ui.separator();

        let mut pick = None;
        {
            let findings = &self.findings;
            let selected = self.selected_finding;
            ui.columns(2, |cols| {
                egui::ScrollArea::both().id_salt("find_list").show(&mut cols[0], |ui| {
                    for (i, f) in findings.iter().enumerate().rev() {
                        let line = format!("{:<7} {:<9} {}", f.severity, f.confidence, f.name);
                        if ui
                            .selectable_label(selected == Some(i), egui::RichText::new(line).color(sev_colour(&f.severity)))
                            .clicked()
                        {
                            pick = Some(i);
                        }
                    }
                });
                egui::ScrollArea::both().id_salt("find_detail").show(&mut cols[1], |ui| {
                    if let Some(f) = selected.and_then(|i| findings.get(i)) {
                        ui.heading(egui::RichText::new(&f.name).color(sev_colour(&f.severity)));
                        ui.label(format!("Severity: {}   Confidence: {}   Type: {}", f.severity, f.confidence, f.kind));
                        ui.label(format!("URL: {}", f.url));
                        ui.separator();
                        ui.label(&f.detail);
                    } else {
                        ui.label("Select a finding. Passive findings appear automatically; run active scans from the Proxy tab.");
                    }
                });
            });
        }
        if pick.is_some() {
            self.selected_finding = pick;
        }
    }

    fn ui_decoder(&mut self, ui: &mut egui::Ui) {
        let mut op: Option<&str> = None;
        ui.horizontal_wrapped(|ui| {
            for (o, label) in [
                ("base64encode", "Base64 ▸"),
                ("base64decode", "◂ Base64"),
                ("urlencode", "URL ▸"),
                ("urldecode", "◂ URL"),
                ("urlencodeall", "URL-all ▸"),
                ("htmlencode", "HTML ▸"),
                ("htmldecode", "◂ HTML"),
                ("hexencode", "Hex ▸"),
                ("hexdecode", "◂ Hex"),
            ] {
                if ui.button(label).clicked() {
                    op = Some(o);
                }
            }
        });
        if let Some(o) = op {
            self.dec_output = match decoder::transform(&self.dec_input, o) {
                Ok(out) => out,
                Err(e) => format!("Error: {e}"),
            };
        }
        ui.separator();
        let input = &mut self.dec_input;
        let output = &self.dec_output;
        ui.columns(2, |cols| {
            cols[0].label("Input");
            mono_editor(&mut cols[0], "dec_in", input, 20);
            cols[1].label("Output");
            mono_view(&mut cols[1], "dec_out", output);
        });
    }

    fn ui_comparer(&mut self, ui: &mut egui::Ui) {
        let mut run = false;
        if ui.button("Compare").clicked() {
            run = true;
        }
        if run {
            self.cmp_diff = comparer::diff_lines(&self.cmp_a, &self.cmp_b);
        }
        ui.separator();
        {
            let a = &mut self.cmp_a;
            let b = &mut self.cmp_b;
            ui.columns(2, |cols| {
                cols[0].label("A");
                mono_editor(&mut cols[0], "cmp_a", a, 12);
                cols[1].label("B");
                mono_editor(&mut cols[1], "cmp_b", b, 12);
            });
        }
        ui.separator();
        ui.label("Diff");
        let diff = &self.cmp_diff;
        egui::ScrollArea::both().id_salt("cmp_diff").show(ui, |ui| {
            for d in diff {
                let (prefix, colour) = match d.op.as_str() {
                    "delete" => ("- ", egui::Color32::from_rgb(230, 120, 120)),
                    "insert" => ("+ ", egui::Color32::from_rgb(120, 200, 140)),
                    _ => ("  ", egui::Color32::GRAY),
                };
                ui.label(egui::RichText::new(format!("{prefix}{}", d.text)).monospace().color(colour));
            }
        });
    }

    fn ui_options(&mut self, ui: &mut egui::Ui) {
        if !self.options_loaded {
            self.rules = self.state.rules();
            self.scope_text = self.state.scope().join("\n");
            self.options_loaded = true;
        }

        ui.heading("Upstream proxy");
        ui.label("Route outbound traffic through another proxy (host:port). Blank = direct.");
        let mut apply_up = false;
        {
            let text = &mut self.upstream_text;
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(text).desired_width(240.0));
                if ui.button("Apply").clicked() {
                    apply_up = true;
                }
            });
        }
        if apply_up {
            let up = if self.upstream_text.trim().is_empty() {
                None
            } else {
                http_util::Upstream::parse(&self.upstream_text)
            };
            self.state.set_upstream(up);
        }

        ui.separator();
        ui.heading("Match & Replace rules (regex; click the type to cycle)");
        let mut remove = None;
        {
            let rules = &mut self.rules;
            egui::ScrollArea::vertical().id_salt("rules").max_height(240.0).show(ui, |ui| {
                for (i, r) in rules.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut r.enabled, "");
                        let kind_label = r.kind.clone();
                        if ui.button(kind_label).clicked() {
                            r.kind = next_kind(&r.kind).to_string();
                        }
                        ui.add(egui::TextEdit::singleline(&mut r.match_str).hint_text("match regex").desired_width(180.0));
                        ui.add(egui::TextEdit::singleline(&mut r.replace_str).hint_text("replace").desired_width(150.0));
                        if ui.button("✕").clicked() {
                            remove = Some(i);
                        }
                    });
                }
            });
        }
        if let Some(i) = remove {
            self.rules.remove(i);
        }
        let mut addrule = false;
        let mut saverules = false;
        ui.horizontal(|ui| {
            if ui.button("+ Add rule").clicked() {
                addrule = true;
            }
            if ui.button("Save rules").clicked() {
                saverules = true;
            }
        });
        if addrule {
            let id = self.state.next_rule_id();
            self.rules.push(MatchReplaceRule {
                id,
                enabled: true,
                kind: "request_header".into(),
                match_str: String::new(),
                replace_str: String::new(),
                comment: String::new(),
            });
        }
        if saverules {
            self.state.set_rules(self.rules.clone());
        }

        ui.separator();
        ui.heading("Target scope");
        ui.label("One host substring per line. Empty = intercept & scan everything.");
        let mut savescope = false;
        {
            let scope = &mut self.scope_text;
            ui.add(egui::TextEdit::multiline(scope).desired_rows(4).desired_width(340.0));
        }
        if ui.button("Save scope").clicked() {
            savescope = true;
        }
        if savescope {
            let hosts: Vec<String> = self
                .scope_text
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            self.state.set_scope(hosts);
        }
    }
}

fn next_kind(k: &str) -> &'static str {
    match k {
        "request_header" => "request_body",
        "request_body" => "response_header",
        "response_header" => "response_body",
        _ => "request_header",
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

fn sev_colour(sev: &str) -> egui::Color32 {
    match sev {
        "High" => egui::Color32::from_rgb(224, 83, 83),
        "Medium" => egui::Color32::from_rgb(255, 140, 66),
        "Low" => egui::Color32::from_rgb(255, 178, 122),
        _ => egui::Color32::GRAY,
    }
}

/// Launch the desktop GUI. Takes ownership of the tokio runtime so background
/// proxy tasks keep running for the lifetime of the window.
pub fn run(state: Arc<AppState>, rt: tokio::runtime::Runtime) -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 820.0])
            .with_title("FreeBurp"),
        ..Default::default()
    };
    eframe::run_native(
        "FreeBurp",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(FreeBurpApp::new(state, rt)))
        }),
    )
}
