//! The Validate screen: pick a certificate, choose purpose, time and trust, and read the chain and checks.

use super::cert_list;
use super::detail::{icon_button, primary_button, status_color};
use crate::app::RustyApp;
use crate::state::TrustPref;
use crate::theme::Palette;
use crate::workbench::save::write_file_atomic;
use crate::{fonts, icons};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use egui::{Align, Button, FontId, Image, Label, Layout, RichText, TextEdit, Ui, vec2};
use pki_core::cert::Certificate;
use pki_core::fetch::Fetched;
use pki_core::report::to_text;
use pki_core::source::{Extracted, PkiObject, extract_input};
use pki_core::store::{CertPool, CertSource, TrustAnchors};
use pki_core::trust::anchors_from_bytes;
use pki_core::validate::{
    CertBadge, CertReport, PolicyInput, Purpose, RevocationMode, Status, ValidationInput,
    ValidationResult, Verdict, validate,
};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

/// What a later task keeps while an online validation runs.
pub enum Pending {}

/// The certificate being validated: the leaf is an item of the extraction.
#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub extracted: Arc<Extracted>,
    /// An index into `extracted.items`.
    pub leaf: usize,
    pub tab_uid: Option<u64>,
}

type Finished = (ValidationResult, DateTime<Utc>, bool);

pub struct ValidateState {
    pub target: Option<Target>,
    pub hostname: String,
    pub at_now: bool,
    pub at_text: String,
    pub at_error: Option<String>,
    pub anchor_certs: Option<Result<Vec<Arc<Certificate>>, String>>,
    pub session_anchors: Vec<Arc<Certificate>>,
    pub os_roots: Option<Result<Arc<Vec<Arc<Certificate>>>, String>>,
    pub result: Option<ValidationResult>,
    pub fetched: Fetched,
    pub validated_at: Option<DateTime<Utc>>,
    pub pending: Option<Pending>,
    /// Whether `result` was made for the current time (not a chosen date).
    result_at_now: bool,
    /// The inputs `result` (or the running job) was made from; the result is dropped when they change.
    result_key: Option<InputsKey>,
    job: Option<super::Job<Finished>>,
}

impl Default for ValidateState {
    fn default() -> Self {
        Self {
            target: None,
            hostname: String::new(),
            at_now: true,
            at_text: String::new(),
            at_error: None,
            anchor_certs: None,
            session_anchors: Vec::new(),
            os_roots: None,
            result: None,
            fetched: Fetched::default(),
            validated_at: None,
            pending: None,
            result_at_now: true,
            result_key: None,
            job: None,
        }
    }
}

/// Everything a validation depends on that the user can change on this screen.
#[derive(Clone, PartialEq)]
struct InputsKey {
    target: Option<(String, usize, Option<u64>)>,
    purpose: String,
    trust: TrustPref,
    anchor_file: Option<std::path::PathBuf>,
    hostname: String,
    at_now: bool,
    at_text: String,
    session_anchors: usize,
    /// Every open tab and the generation of its document: their CRLs and certificates are inputs too.
    tabs: Vec<(u64, u64)>,
    /// How much has been fetched (certificates, CRLs, OCSP answers, log entries).
    fetched: (usize, usize, usize, usize),
}

fn inputs_key(
    st: &ValidateState,
    prefs: &crate::state::ValidatePrefs,
    tabs: &[crate::workbench::DocTab],
) -> InputsKey {
    InputsKey {
        target: st
            .target
            .as_ref()
            .map(|t| (t.name.clone(), t.leaf, t.tab_uid)),
        purpose: prefs.purpose.clone(),
        trust: prefs.trust,
        anchor_file: prefs.anchor_file.clone(),
        hostname: st.hostname.trim().to_string(),
        at_now: st.at_now,
        at_text: st.at_text.trim().to_string(),
        session_anchors: st.session_anchors.len(),
        tabs: tabs.iter().map(|t| (t.uid, t.doc_generation)).collect(),
        fetched: (
            st.fetched.certs.len(),
            st.fetched.crls.len(),
            st.fetched.ocsp.len(),
            st.fetched.log.len(),
        ),
    }
}

/// The first certificate that issued none of the others, preferring one that is not a CA; 0 when there is none.
pub fn choose_leaf(certs: &[Arc<Certificate>]) -> usize {
    let leaves: Vec<usize> = (0..certs.len())
        .filter(|&i| {
            !(0..certs.len()).any(|j| j != i && certs[j].issuer.matches(&certs[i].subject))
        })
        .collect();
    let is_ca = |i: usize| {
        matches!(
            certs[i].role(),
            pki_core::cert::CertRole::RootCa | pki_core::cert::CertRole::IntermediateCa
        )
    };
    leaves
        .iter()
        .copied()
        .find(|&i| !is_ca(i))
        .or_else(|| leaves.first().copied())
        .unwrap_or(0)
}

const AT_ERROR: &str = "Enter a date as YYYY-MM-DD, optionally followed by HH:MM (UTC).";

/// `YYYY-MM-DD` (midnight UTC) or `YYYY-MM-DD HH:MM`.
pub fn parse_at(text: &str) -> Result<DateTime<Utc>, String> {
    let text = text.trim();
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Ok(date
            .and_hms_opt(0, 0, 0)
            .expect("midnight exists")
            .and_utc());
    }
    NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M")
        .map(|t| t.and_utc())
        .map_err(|_| AT_ERROR.to_string())
}

fn certificates_of(extracted: &Extracted) -> Vec<(usize, Arc<Certificate>)> {
    extracted
        .items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| match &item.object {
            PkiObject::Certificate(c) => Some((i, c.clone())),
            _ => None,
        })
        .collect()
}

/// Make the certificates in `raw` the thing to validate (a file that is not open in a tab).
pub fn set_target_from_bytes(app: &mut RustyApp, name: String, raw: &[u8]) -> Result<(), String> {
    let extracted = extract_input(raw).map_err(|e| e.to_string())?;
    let certs = certificates_of(&extracted);
    if certs.is_empty() {
        return Err(format!(
            "\"{}\" has no certificates to validate.",
            shown(&name)
        ));
    }
    let only: Vec<Arc<Certificate>> = certs.iter().map(|(_, c)| c.clone()).collect();
    let leaf = certs[choose_leaf(&only)].0;
    set_target(
        app,
        Target {
            name,
            extracted: Arc::new(extracted),
            leaf,
            tab_uid: None,
        },
    );
    Ok(())
}

fn set_target(app: &mut RustyApp, target: Target) {
    let st = &mut app.pki.validate;
    st.target = Some(target);
    st.result = None;
    st.validated_at = None;
    st.at_error = None;
    st.fetched = Fetched::default();
    st.job = None;
}

/// Make the item of an open tab the thing to validate.
pub fn set_target_from_tab(app: &mut RustyApp, tab_uid: u64, item: usize) {
    let Some(index) = app.tabs.iter().position(|t| t.uid == tab_uid) else {
        return;
    };
    let Some(extracted) = super::extracted(app, index) else {
        return;
    };
    let certs = certificates_of(&extracted);
    let leaf = if certs.iter().any(|(i, _)| *i == item) {
        item
    } else if certs.is_empty() {
        return;
    } else {
        let only: Vec<Arc<Certificate>> = certs.iter().map(|(_, c)| c.clone()).collect();
        certs[choose_leaf(&only)].0
    };
    let name = app.tabs[index].name.clone();
    set_target(
        app,
        Target {
            name,
            extracted,
            leaf,
            tab_uid: Some(tab_uid),
        },
    );
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// A file name or tab name for display: escaped, so a name with bidi or control characters can't mislead.
fn shown(name: &str) -> String {
    pki_core::escape_text(name)
}

const NO_ANCHOR_FILE: &str = "Choose an anchor file first.";

/// The anchors of the chosen anchor file, read afresh each time: the file may have changed since.
fn anchor_file_certs(app: &mut RustyApp) -> Result<Vec<Arc<Certificate>>, String> {
    let loaded = match app.settings.validate.anchor_file.clone() {
        None => Err(NO_ANCHOR_FILE.to_string()),
        Some(path) => crate::app::read_capped(&path)
            .map_err(|e| format!("Couldn't read {}: {e}.", shown(&file_name(&path))))
            .and_then(|bytes| anchors_from_bytes(&bytes)),
    };
    app.pki.validate.anchor_certs = Some(loaded.clone());
    loaded
}

fn os_roots(app: &mut RustyApp) -> Result<Arc<Vec<Arc<Certificate>>>, String> {
    // A failed load is tried again each time.
    if !matches!(app.pki.validate.os_roots, Some(Ok(_))) {
        let loaded = app.pki.roots.load().map(Arc::new);
        app.pki.validate.os_roots = Some(loaded);
    }
    app.pki
        .validate
        .os_roots
        .clone()
        .unwrap_or_else(|| Err("The trust store couldn't be read.".to_string()))
}

/// The trust anchors the preferences ask for, plus the roots trusted for this session.
fn build_anchors(app: &mut RustyApp) -> Result<TrustAnchors, String> {
    let prefs = app.settings.validate.clone();
    let file_label = prefs
        .anchor_file
        .as_deref()
        .map_or_else(String::new, file_name);
    let (mut label, mut certs) = match prefs.trust {
        TrustPref::OsRoots => ("OS trust store".to_string(), os_roots(app)?.to_vec()),
        TrustPref::AnchorFile => (file_label, anchor_file_certs(app)?),
        TrustPref::Both => {
            let mut all = os_roots(app)?.to_vec();
            all.extend(anchor_file_certs(app)?);
            (format!("OS trust store and {file_label}"), all)
        }
    };
    if !app.pki.validate.session_anchors.is_empty() {
        certs.extend(app.pki.validate.session_anchors.iter().cloned());
        label.push_str(" and certificates you trusted for this session");
    }
    Ok(TrustAnchors::new(label, certs))
}

/// Validate the target with the screen's settings.
pub fn run(app: &mut RustyApp) {
    // Whatever happens next, the previous verdict is not on screen any more: a failed or running
    // validation must never sit next to an old "Valid".
    let key = inputs_key(&app.pki.validate, &app.settings.validate, &app.tabs);
    clear_result(&mut app.pki.validate);
    app.pki.validate.result_key = Some(key);
    let Some(target) = app.pki.validate.target.clone() else {
        return;
    };
    let PkiObject::Certificate(leaf) = &target.extracted.items[target.leaf].object else {
        return;
    };
    let leaf = leaf.clone();
    let at_now = app.pki.validate.at_now;
    let time = if at_now {
        app.pki.validate.at_error = None;
        app.now()
    } else {
        match parse_at(&app.pki.validate.at_text) {
            Ok(t) => {
                app.pki.validate.at_error = None;
                t
            }
            Err(e) => {
                app.pki.validate.at_error = Some(e);
                return;
            }
        }
    };
    let anchors = match build_anchors(app) {
        Ok(a) => a,
        Err(e) => {
            app.toast(e);
            return;
        }
    };
    let purpose = Purpose::from_id(&app.settings.validate.purpose).unwrap_or(Purpose::TlsServer);
    let hostname = {
        let h = app.pki.validate.hostname.trim();
        (purpose == Purpose::TlsServer && !h.is_empty()).then(|| h.to_string())
    };

    let own: Vec<Arc<Certificate>> = certificates_of(&target.extracted)
        .into_iter()
        .filter(|(i, _)| *i != target.leaf)
        .map(|(_, c)| c)
        .collect();
    let open_docs: Vec<Arc<Certificate>> = cert_list::collect(app)
        .into_iter()
        .filter(|l| Some(l.tab_uid) != target.tab_uid)
        .map(|l| l.cert)
        .collect();
    let pools = [
        CertPool::new(target.name.clone(), own),
        CertPool::new("open documents", open_docs),
        CertPool::new("fetched", app.pki.validate.fetched.certs.clone()),
    ];
    let mut crls: Vec<_> = target.extracted.crls().cloned().collect();
    for index in 0..app.tabs.len() {
        if let Some(extracted) = super::extracted(app, index) {
            crls.extend(extracted.crls().cloned());
        }
    }
    crls.extend(app.pki.validate.fetched.crls.iter().cloned());
    let mut seen = HashSet::new();
    crls.retain(|c| seen.insert(c.fingerprint_sha256()));
    let ocsp = app.pki.validate.fetched.ocsp.clone();
    let validated_at = app.now();

    let ctx = app.ctx.clone();
    app.pki.validate.job = Some(super::spawn(&app.pki.jobs, &ctx, move || {
        let input = ValidationInput {
            target: leaf,
            anchors: &anchors,
            sources: pools.iter().map(|p| p as &dyn CertSource).collect(),
            crls,
            ocsp,
            time,
            purpose,
            hostname,
            revocation: RevocationMode::BestEffort,
            policy: PolicyInput::default(),
        };
        (validate(&input), validated_at, at_now)
    }));
    poll(app);
}

fn clear_result(st: &mut ValidateState) {
    st.result = None;
    st.validated_at = None;
    st.result_key = None;
    st.job = None;
}

/// Take a finished validation, if there is one.
fn poll(app: &mut RustyApp) {
    let st = &mut app.pki.validate;
    let Some(job) = st.job.as_mut() else { return };
    if let Some((result, at, at_now)) = job.poll() {
        st.result = Some(result);
        st.validated_at = Some(at);
        st.result_at_now = at_now;
        st.job = None;
    }
}

pub fn has_result(app: &RustyApp) -> bool {
    app.pki.validate.result.is_some()
}

/// Write the plain-text report to `path`.
pub fn export_report_to(app: &RustyApp, path: &Path) -> std::io::Result<()> {
    let Some(result) = &app.pki.validate.result else {
        return Err(std::io::Error::other(
            "There is no validation result to export.",
        ));
    };
    write_file_atomic(path, to_text(result).as_bytes(), false)
}

/// Ask where to save the report, then write it.
pub fn export_dialog(app: &mut RustyApp) {
    let Some(path) = rfd::FileDialog::new()
        .set_file_name("validation-report.txt")
        .save_file()
    else {
        return;
    };
    match export_report_to(app, &path) {
        Ok(()) => app.toast(format!("Saved {}", shown(&file_name(&path)))),
        Err(e) => app.toast(format!("Couldn't save the report: {e}.")),
    }
}

/// Trust `cert` for the rest of this session (never saved) and validate again.
pub fn trust_root(app: &mut RustyApp, cert: Arc<Certificate>) {
    app.pki.validate.session_anchors.push(cert);
    run(app);
}

/// The status-bar text of the screen.
pub fn status_text(app: &RustyApp) -> Option<String> {
    let at = app.pki.validate.validated_at?;
    Some(format!(
        "Validated at {} UTC · no network used",
        at.format("%Y-%m-%d %H:%M")
    ))
}

enum Action {
    Run,
    OpenFile,
    FromTab(u64, usize),
    ChooseAnchorFile,
    TrustRoot(Arc<Certificate>),
    Export,
}

fn semibold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text.into()).font(FontId::new(size, fonts::semibold()))
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    poll(app);
    let mut st = std::mem::take(&mut app.pki.validate);
    let mut prefs = app.settings.validate.clone();
    let mut actions: Vec<Action> = Vec::new();
    egui::Panel::top("validate_bar").show(ui, |ui| {
        top_bar(ui, &mut st, &mut prefs, &mut actions);
    });
    // A result belongs to the inputs it was made from; once one changes, it is gone (not dimmed).
    if (st.result.is_some() || st.job.is_some())
        && st.result_key.as_ref() != Some(&inputs_key(&st, &prefs, &app.tabs))
    {
        clear_result(&mut st);
    }
    egui::CentralPanel::default().show(ui, |ui| match (&st.target, &st.result) {
        (Some(target), _) if st.job.is_some() => {
            ui.add_space(12.0);
            ui.label(semibold(shown(&target.name), 18.0));
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Validating…");
            });
        }
        (None, _) => ready_state(ui, app, &mut actions),
        (Some(target), None) => {
            ui.add_space(12.0);
            ui.label(semibold(shown(&target.name), 18.0));
            ui.label(target.extracted.items[target.leaf].object.display_name());
            ui.horizontal(|ui| {
                target_buttons(ui, app, "Change…", &mut actions);
            });
            ui.add_space(8.0);
            ui.label("Press Validate to check it.");
        }
        (Some(target), Some(result)) => {
            result_view(
                ui,
                result,
                &shown(&target.name),
                st.result_at_now,
                &mut actions,
            );
        }
    });
    if prefs != app.settings.validate {
        app.settings.validate = prefs;
        app.save_settings();
    }
    app.pki.validate = st;
    for action in actions {
        apply(app, action);
    }
}

fn apply(app: &mut RustyApp, action: Action) {
    match action {
        Action::Run => run(app),
        Action::OpenFile => {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                match crate::app::read_capped(&path) {
                    Ok(bytes) => {
                        if let Err(e) = set_target_from_bytes(app, file_name(&path), &bytes) {
                            app.toast(e);
                        }
                    }
                    Err(e) => {
                        app.toast(format!("Couldn't open {}: {e}.", shown(&file_name(&path))))
                    }
                }
            }
        }
        Action::FromTab(uid, item) => set_target_from_tab(app, uid, item),
        Action::ChooseAnchorFile => {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                let loaded = crate::app::read_capped(&path)
                    .map_err(|e| format!("Couldn't read {}: {e}.", shown(&file_name(&path))))
                    .and_then(|bytes| anchors_from_bytes(&bytes));
                if let Err(e) = &loaded {
                    app.toast(e.clone());
                }
                app.pki.validate.anchor_certs = Some(loaded);
                app.settings.validate.anchor_file = Some(path);
                app.save_settings();
            }
        }
        Action::TrustRoot(cert) => trust_root(app, cert),
        Action::Export => export_dialog(app),
    }
}

fn top_bar(
    ui: &mut Ui,
    st: &mut ValidateState,
    prefs: &mut crate::state::ValidatePrefs,
    actions: &mut Vec<Action>,
) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.set_min_height(44.0);
        let purpose = Purpose::from_id(&prefs.purpose).unwrap_or(Purpose::TlsServer);
        let name = ui.label("Purpose");
        combo(ui, "validate-purpose", name.id, purpose.label(), |ui| {
            for p in Purpose::ALL {
                if ui.selectable_label(p == purpose, p.label()).clicked() {
                    prefs.purpose = p.id().to_string();
                }
            }
        });
        if purpose == Purpose::TlsServer {
            ui.label("Hostname");
            ui.add(
                TextEdit::singleline(&mut st.hostname)
                    .hint_text("api.example.com")
                    .desired_width(160.0),
            );
        }
        let name = ui.label("At");
        combo(
            ui,
            "validate-at",
            name.id,
            if st.at_now { "Now" } else { "Date…" },
            |ui| {
                if ui.selectable_label(st.at_now, "Now").clicked() {
                    st.at_now = true;
                }
                if ui.selectable_label(!st.at_now, "Date…").clicked() {
                    st.at_now = false;
                }
            },
        );
        if !st.at_now {
            ui.vertical(|ui| {
                ui.add(
                    TextEdit::singleline(&mut st.at_text)
                        .hint_text("YYYY-MM-DD")
                        .desired_width(140.0),
                );
                if let Some(error) = &st.at_error {
                    ui.label(RichText::new(error).color(Palette::PATINA.crimson).small());
                }
            });
        }
        let trust_name = ui.label("Trust");
        let trust_label = |t: TrustPref| match t {
            TrustPref::OsRoots => "OS roots",
            TrustPref::AnchorFile => "Anchor file",
            TrustPref::Both => "OS roots + anchor file",
        };
        combo(
            ui,
            "validate-trust",
            trust_name.id,
            trust_label(prefs.trust),
            |ui| {
                for t in [TrustPref::OsRoots, TrustPref::AnchorFile, TrustPref::Both] {
                    if ui
                        .selectable_label(prefs.trust == t, trust_label(t))
                        .clicked()
                    {
                        prefs.trust = t;
                    }
                }
            },
        );
        if prefs.trust != TrustPref::OsRoots {
            let text = prefs.anchor_file.as_deref().map_or_else(
                || "Choose anchor file…".to_string(),
                |p| shown(&file_name(p)),
            );
            if ui.add(Button::new(text)).clicked() {
                actions.push(Action::ChooseAnchorFile);
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let needs_file = prefs.trust == TrustPref::AnchorFile && prefs.anchor_file.is_none();
            let hover = if st.target.is_none() {
                "Choose a certificate first."
            } else {
                NO_ANCHOR_FILE
            };
            let enabled = st.target.is_some() && !needs_file && st.job.is_none();
            let button = primary_button("nav-validate", "Validate");
            if ui
                .add_enabled(enabled, button)
                .on_disabled_hover_text(hover)
                .clicked()
            {
                actions.push(Action::Run);
            }
        });
    });
    ui.add_space(6.0);
}

/// A combo box named by the label before it.
fn combo(ui: &mut Ui, salt: &str, label: egui::Id, selected: &str, add: impl FnOnce(&mut Ui)) {
    let shown = egui::ComboBox::from_id_salt(salt)
        .selected_text(selected)
        .show_ui(ui, add);
    shown.response.labelled_by(label);
}

fn target_buttons(ui: &mut Ui, app: &mut RustyApp, open_label: &str, actions: &mut Vec<Action>) {
    if ui.add(Button::new(open_label)).clicked() {
        actions.push(Action::OpenFile);
    }
    ui.menu_button("Choose from open documents", |ui| {
        let listed = cert_list::cached_listed(app);
        if listed.is_empty() {
            ui.label("No certificates are open.");
        }
        for l in listed.iter() {
            let label = format!("{} — {}", l.cert.display_name(), shown(&l.tab_name));
            if ui.button(label).clicked() {
                actions.push(Action::FromTab(l.tab_uid, l.item));
                ui.close();
            }
        }
    });
}

fn ready_state(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let ctx = ui.ctx().clone();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 170.0).max(0.0));
        ui.add(
            Image::new(icons::illustration(&ctx, "validate-ready"))
                .fit_to_exact_size(vec2(240.0, 160.0)),
        );
        ui.add_space(12.0);
        ui.label(semibold("Validate a certificate", 20.0));
        ui.label("Drop a certificate or bundle here, or pick one you have open.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let width = 110.0 + 210.0 + ui.spacing().item_spacing.x;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            target_buttons(ui, app, "Open file…", actions);
        });
    });
}

fn border_color(badge: CertBadge) -> Option<egui::Color32> {
    let p = Palette::PATINA;
    match badge {
        CertBadge::Expired | CertBadge::NotYetValid | CertBadge::Untrusted => Some(p.brass),
        CertBadge::Revoked | CertBadge::Invalid => Some(p.crimson),
        _ => None,
    }
}

fn result_view(
    ui: &mut Ui,
    result: &ValidationResult,
    target_name: &str,
    at_now: bool,
    actions: &mut Vec<Action>,
) {
    ui.add_space(8.0);
    ui.columns(2, |cols| {
        chain_column(&mut cols[0], result, target_name, actions);
        checks_column(&mut cols[1], result, at_now);
    });
}

fn chain_column(
    ui: &mut Ui,
    result: &ValidationResult,
    target_name: &str,
    actions: &mut Vec<Action>,
) {
    let weak = ui.visuals().weak_text_color();
    let mut built = format!("built from {target_name}");
    if result.certs.iter().any(|r| r.source == "open documents") {
        built.push_str(" and open documents");
    }
    if result.certs.iter().any(|r| r.source == "fetched") {
        built.push_str(" and online sources");
    }
    ui.horizontal(|ui| {
        ui.label(semibold("Chain", 16.0));
        ui.label(RichText::new(built).color(weak));
    });
    ui.add_space(6.0);
    egui::ScrollArea::vertical()
        .id_salt("validate-chain")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (i, report) in result.certs.iter().enumerate() {
                cert_card(ui, result, report, i, actions);
                if let Some(link) = report.link {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.add(
                            Image::new(icons::ui(ui.ctx(), link.icon()))
                                .fit_to_exact_size(vec2(16.0, 16.0)),
                        );
                        ui.label(RichText::new(link.label()).color(weak));
                    });
                }
            }
            ui.add_space(12.0);
            verdict_block(ui, result, actions);
        });
}

fn cert_card(
    ui: &mut Ui,
    result: &ValidationResult,
    report: &CertReport,
    index: usize,
    actions: &mut Vec<Action>,
) {
    let badge = report.badge();
    let mut frame = egui::Frame::group(ui.style()).inner_margin(10.0);
    if let Some(color) = border_color(badge) {
        frame = frame.stroke(egui::Stroke::new(1.5, color));
    }
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.set_min_height(52.0);
        ui.horizontal(|ui| {
            ui.add(
                Image::new(icons::entity(ui.ctx(), report.cert.role().icon()))
                    .fit_to_exact_size(vec2(40.0, 40.0)),
            );
            ui.vertical(|ui| {
                let color = ui.visuals().strong_text_color();
                ui.add(
                    Label::new(semibold(report.cert.display_name(), 15.0).color(color)).truncate(),
                );
                let subtitle = if report.is_anchor {
                    format!("Trust anchor ({})", shown(&result.anchors_label))
                } else if index == 0 {
                    "Leaf".to_string()
                } else if report.cert.is_self_issued() {
                    "Self-issued CA (not trusted)".to_string()
                } else {
                    "Intermediate CA".to_string()
                };
                ui.label(RichText::new(subtitle).color(ui.visuals().weak_text_color()));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(badge.label())
                        .color(status_color(badge.icon()))
                        .strong(),
                );
                ui.add(Image::new(icons::status(badge.icon())).fit_to_exact_size(vec2(18.0, 18.0)));
                if badge == CertBadge::Untrusted
                    && ui
                        .add(icon_button(ui, "trust-anchor", "Trust this root"))
                        .clicked()
                {
                    actions.push(Action::TrustRoot(report.cert.clone()));
                }
            });
        });
    });
}

fn verdict_block(ui: &mut Ui, result: &ValidationResult, actions: &mut Vec<Action>) {
    let p = Palette::PATINA;
    let (illustration, color) = match result.verdict {
        Verdict::Valid => ("validate-pass", p.verdigris),
        Verdict::Invalid => ("validate-fail", p.crimson),
        Verdict::Unsupported => ("validate-fail", p.brass),
    };
    ui.horizontal(|ui| {
        ui.add(
            Image::new(icons::illustration(ui.ctx(), illustration))
                .fit_to_exact_size(vec2(140.0, 100.0)),
        );
        ui.vertical(|ui| {
            ui.label(semibold(result.heading(), 22.0).color(color));
            ui.add(Label::new(result.body()).wrap());
            if ui.add(icon_button(ui, "export", "Export report")).clicked() {
                actions.push(Action::Export);
            }
        });
    });
}

fn checks_column(ui: &mut Ui, result: &ValidationResult, at_now: bool) {
    let weak = ui.visuals().weak_text_color();
    let when = if at_now {
        "now".to_string()
    } else {
        result.time.format("%Y-%m-%d").to_string()
    };
    ui.horizontal(|ui| {
        ui.label(semibold("Checks", 16.0));
        ui.label(RichText::new(format!("for {}, at {when}", result.purpose.label())).color(weak));
    });
    ui.add_space(6.0);
    egui::ScrollArea::vertical()
        .id_salt("validate-checks")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for report in &result.certs {
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .inner_margin(vec2(8.0, 6.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_min_height(22.0);
                        let color = ui.visuals().strong_text_color();
                        ui.label(semibold(report.cert.display_name(), 15.0).color(color));
                    });
                for check in &report.checks {
                    let (icon, fail) = match check.status {
                        Status::Pass => ("valid", false),
                        Status::Fail => ("invalid", true),
                        Status::Unsupported => ("unsupported", false),
                        Status::NotChecked => ("info", false),
                    };
                    ui.horizontal_top(|ui| {
                        ui.add(Image::new(icons::status(icon)).fit_to_exact_size(vec2(16.0, 16.0)));
                        ui.allocate_ui_with_layout(
                            vec2(150.0, 20.0),
                            Layout::left_to_right(Align::Min),
                            |ui| {
                                ui.set_min_width(150.0);
                                let mut text = RichText::new(check.kind.label());
                                if fail {
                                    text = text.color(Palette::PATINA.crimson);
                                }
                                ui.label(text);
                            },
                        );
                        ui.add(Label::new(check.explanation.clone()).wrap());
                    });
                }
                ui.add_space(6.0);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certs(file: &str) -> Vec<Arc<Certificate>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/pki-core/tests/data/fixtures")
            .join(file);
        extract_input(&std::fs::read(path).unwrap())
            .unwrap()
            .certificates()
            .cloned()
            .collect()
    }

    #[test]
    fn parse_at_accepts_two_forms() {
        assert_eq!(
            parse_at("2026-12-19").unwrap().to_string(),
            "2026-12-19 00:00:00 UTC"
        );
        assert_eq!(
            parse_at("2026-12-19 10:42").unwrap().to_string(),
            "2026-12-19 10:42:00 UTC"
        );
        assert_eq!(parse_at("19/12/2026").unwrap_err(), AT_ERROR);
    }

    #[test]
    fn choose_leaf_from_unordered_bundle() {
        let bundle = certs("bundle.pem");
        // The file order is root, leaf, intermediate, leaf again.
        assert_eq!(choose_leaf(&bundle), 1);
        assert_eq!(choose_leaf(&bundle[..1]), 0);
    }

    fn fixture_bytes(file: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../crates/pki-core/tests/data/fixtures")
                .join(file),
        )
        .unwrap()
    }

    /// An app that has just validated bundle.pem against root.pem, with a Valid result on screen.
    fn validated_app(ctx: &egui::Context, dir: &std::path::Path) -> RustyApp {
        let anchor = dir.join("root.pem");
        std::fs::write(&anchor, fixture_bytes("root.pem")).unwrap();
        let mut app = RustyApp::new_for_test(ctx, dir.join("config"));
        app.settings.validate.trust = TrustPref::AnchorFile;
        app.settings.validate.anchor_file = Some(anchor);
        app.settings.validate.purpose = "tls-server".into();
        app.clock = Some(parse_at("2026-06-01").unwrap());
        set_target_from_bytes(&mut app, "bundle.pem".into(), &fixture_bytes("bundle.pem")).unwrap();
        app.pki.validate.hostname = "api.example.test".into();
        run(&mut app);
        assert_eq!(
            app.pki.validate.result.as_ref().map(|r| r.verdict),
            Some(Verdict::Valid)
        );
        app
    }

    #[test]
    fn an_unreadable_anchor_file_leaves_no_old_valid_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = validated_app(&egui::Context::default(), dir.path());
        app.settings.validate.anchor_file = Some(dir.path().join("gone.pem"));
        app.pki.validate.anchor_certs = None;
        run(&mut app);
        assert!(app.pki.validate.result.is_none());
        assert!(app.pki.validate.validated_at.is_none());
        assert!(!app.toasts.is_empty());
    }

    #[test]
    fn a_bad_date_leaves_no_old_valid_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = validated_app(&egui::Context::default(), dir.path());
        app.pki.validate.at_now = false;
        app.pki.validate.at_text = "19/12/2026".into();
        run(&mut app);
        assert!(app.pki.validate.result.is_none());
        assert_eq!(app.pki.validate.at_error.as_deref(), Some(AT_ERROR));
    }

    #[test]
    fn a_failed_read_is_tried_again_next_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = validated_app(&egui::Context::default(), dir.path());
        let anchor = dir.path().join("later.pem");
        app.settings.validate.anchor_file = Some(anchor.clone());
        app.pki.validate.anchor_certs = None;
        run(&mut app);
        assert!(app.pki.validate.result.is_none());
        std::fs::write(&anchor, fixture_bytes("root.pem")).unwrap();
        run(&mut app);
        assert_eq!(
            app.pki.validate.result.as_ref().map(|r| r.verdict),
            Some(Verdict::Valid)
        );
    }

    #[test]
    fn a_running_job_shows_validating_and_no_verdict() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let mut h = egui_kittest::Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_eframe(move |cc| validated_app(&cc.egui_ctx, &path));
        {
            let app = h.state_mut();
            app.screen = crate::app::Screen::Validate;
            // A job that never finishes, started as `run` does: the old result goes first.
            let key = inputs_key(&app.pki.validate, &app.settings.validate, &app.tabs);
            clear_result(&mut app.pki.validate);
            app.pki.validate.result_key = Some(key);
            let ctx = app.ctx.clone();
            app.pki.validate.job = Some(super::super::spawn(
                &super::super::JobRunner::Threaded,
                &ctx,
                || -> Finished {
                    loop {
                        std::thread::park();
                    }
                },
            ));
        }
        // The spinner repaints forever, so the harness is stepped, not run to rest.
        h.run_steps(3);
        assert!(h.query_all_by_label("Validating…").next().is_some());
        for old in ["Valid", "Validation failed", "Signature verified"] {
            assert!(h.query_all_by_label(old).next().is_none(), "{old} is shown");
        }
        // And the button is off while it runs.
        let button = h
            .query_all_by_role_and_label(egui::accesskit::Role::Button, "Validate")
            .last()
            .unwrap();
        assert!(button.accesskit_node().is_disabled());
    }

    #[test]
    fn changing_an_input_drops_the_result() {
        use egui_kittest::kittest::Queryable;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let mut h = egui_kittest::Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_eframe(move |cc| validated_app(&cc.egui_ctx, &path));
        h.state_mut().screen = crate::app::Screen::Validate;
        h.run();
        assert!(h.query_all_by_label("Signature verified").next().is_some());
        h.state_mut().pki.validate.hostname = "other.example.test".into();
        h.run();
        assert!(h.state().pki.validate.result.is_none());
        assert!(h.query_all_by_label("Signature verified").next().is_none());
    }

    fn valid_harness(dir: &std::path::Path) -> egui_kittest::Harness<'static, RustyApp> {
        let path = dir.to_path_buf();
        let mut h = egui_kittest::Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_eframe(move |cc| validated_app(&cc.egui_ctx, &path));
        h.state_mut().screen = crate::app::Screen::Validate;
        h.run();
        assert!(h.state().pki.validate.result.is_some());
        h
    }

    #[test]
    fn opening_a_crl_tab_drops_a_valid_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = valid_harness(dir.path());
        h.state_mut()
            .open_bytes("int.crl".into(), fixture_bytes("int.crl"), None);
        h.state_mut().screen = crate::app::Screen::Validate;
        h.run();
        assert!(h.state().pki.validate.result.is_none());
    }

    #[test]
    fn editing_another_tab_drops_the_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = valid_harness(dir.path());
        h.state_mut()
            .open_bytes("other.pem".into(), fixture_bytes("int.pem"), None);
        h.state_mut().screen = crate::app::Screen::Validate;
        h.run();
        run(h.state_mut());
        h.run();
        assert!(h.state().pki.validate.result.is_some());
        h.state_mut().tabs[0].doc_changed();
        h.run();
        assert!(h.state().pki.validate.result.is_none());
    }

    #[test]
    fn a_target_from_a_tab_loses_its_result_when_the_tab_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = valid_harness(dir.path());
        h.state_mut()
            .open_bytes("bundle.pem".into(), fixture_bytes("bundle.pem"), None);
        let uid = h.state().tabs[0].uid;
        set_target_from_tab(h.state_mut(), uid, 0);
        h.state_mut().screen = crate::app::Screen::Validate;
        h.state_mut().pki.validate.hostname = "api.example.test".into();
        run(h.state_mut());
        h.run();
        assert!(h.state().pki.validate.result.is_some());
        h.state_mut().tabs[0].doc_changed();
        h.run();
        assert!(h.state().pki.validate.result.is_none());
    }

    #[test]
    fn the_anchor_file_is_read_again_on_each_run() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = validated_app(&egui::Context::default(), dir.path());
        // The file now holds a different root: the old anchor must not be remembered.
        std::fs::write(
            app.settings.validate.anchor_file.clone().unwrap(),
            b"not a certificate",
        )
        .unwrap();
        run(&mut app);
        assert!(app.pki.validate.result.is_none());
        assert!(!app.toasts.is_empty());
    }
}
