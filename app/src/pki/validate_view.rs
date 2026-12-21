//! The Validate screen: pick a certificate, choose purpose, time and trust, and read the chain and checks.

use super::cert_list;
use super::detail::{icon_button, primary_button, status_color};
use super::{Job, spawn};
use crate::app::RustyApp;
use crate::state::TrustPref;
use crate::theme::Palette;
use crate::workbench::save::write_file_atomic;
use crate::{fonts, icons};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use egui::{Align, Button, FontId, Image, Label, Layout, RichText, TextEdit, Ui, vec2};
use pki_core::cert::Certificate;
use pki_core::fetch::{Fetched, validate_online};
use pki_core::report::to_text;
use pki_core::source::{Extracted, PkiObject, extract_input};
use pki_core::store::{CertPool, CertSource, TrustAnchors};
use pki_core::trust::anchors_from_bytes;
use pki_core::validate::{
    CertBadge, CertReport, CheckKind, LinkStatus, PolicyInput, Purpose, RevocationMode, Status,
    ValidationInput, ValidationResult, Verdict, validate,
};
use pki_core::workspace::Workspace;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

/// A validation or load that is running in the background; its result is dropped if an input changes.
pub enum Pending {
    /// The OS trust store is being read; validation goes on when it is.
    Roots(Job<Result<Vec<Arc<Certificate>>, String>>),
    Validation(Job<Finished>),
    Online(Job<OnlineFinished>),
}

/// The certificate being validated: the leaf is an item of the extraction.
#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub extracted: Arc<Extracted>,
    /// An index into `extracted.items`.
    pub leaf: usize,
    /// The tab the target was taken from, if any, and the generation of its document then. A tab
    /// edited since is read again before the next validation.
    pub tab_uid: Option<u64>,
    pub tab_generation: u64,
}

/// A validation and when it was made.
pub type Finished = (ValidationResult, DateTime<Utc>);
/// A validation after fetching, everything fetched so far, and when it was made.
pub type OnlineFinished = (ValidationResult, Fetched, DateTime<Utc>);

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
    /// Why the OS trust store couldn't be used; shown in place of a result.
    pub roots_error: Option<String>,
    /// Why the target couldn't be validated (its tab was closed or no longer holds a certificate);
    /// shown in place of a result.
    pub target_error: Option<String>,
    /// Counts every replacement of `fetched`, so a new fetch result always makes old results stale.
    fetch_generation: u64,
    /// The inputs `result` (or the running job) was made from; the result is dropped when they change.
    result_key: Option<InputsKey>,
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
            roots_error: None,
            target_error: None,
            fetch_generation: 0,
            result_key: None,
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
    /// Which fetch result `fetched` is: a replaced result is a changed input even if it looks the same.
    fetch_generation: u64,
    /// The open workspace's folder and generation, and which open of a workspace it is (a reopened
    /// workspace counts its generations again): its certificates, CRLs and trust are inputs too.
    workspace: (Option<(std::path::PathBuf, u64)>, u64),
}

fn inputs_key(
    st: &ValidateState,
    prefs: &crate::state::ValidatePrefs,
    tabs: &[crate::workbench::DocTab],
    ws: &crate::workspace::WsState,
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
        fetch_generation: st.fetch_generation,
        workspace: (
            ws.open.as_ref().map(|w| (w.root.clone(), w.generation)),
            ws.epoch,
        ),
    }
}

/// The inputs as they are now.
fn current_key(app: &RustyApp) -> InputsKey {
    inputs_key(
        &app.pki.validate,
        &app.settings.validate,
        &app.tabs,
        &app.ws,
    )
}

/// Replace what has been fetched. Every replacement is a new generation, which drops any verdict made before it.
pub fn set_fetched(st: &mut ValidateState, fetched: Fetched) {
    st.fetched = fetched;
    st.fetch_generation += 1;
}

/// The first certificate that issued none of the others, preferring one that is not a CA; 0 when there is none.
pub fn choose_leaf(certs: &[Arc<Certificate>]) -> usize {
    choose_leaf_counted(certs, &mut 0)
}

/// `choose_leaf`, also counting every name comparison in `work`.
///
/// Linear apart from hashing: the certificates are indexed by issuer name once, as `hierarchy`
/// indexes subjects, so finding whether a certificate issued another looks only at the few that
/// name it as issuer (at most `MAX_ISSUER_PROBES` of them).
fn choose_leaf_counted(certs: &[Arc<Certificate>], work: &mut usize) -> usize {
    let mut by_issuer: HashMap<String, Vec<usize>> = HashMap::new();
    for (j, cert) in certs.iter().enumerate() {
        by_issuer
            .entry(cert_list::name_bucket(&cert.issuer))
            .or_default()
            .push(j);
    }
    let issued_another = |i: usize, work: &mut usize| {
        let subject = &certs[i].subject;
        by_issuer
            .get(&cert_list::name_bucket(subject))
            .is_some_and(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .filter(|&j| j != i)
                    .take(cert_list::MAX_ISSUER_PROBES)
                    .any(|j| {
                        *work += 1;
                        certs[j].issuer.matches(subject)
                    })
            })
    };
    let is_ca = |i: usize| {
        matches!(
            certs[i].role(),
            pki_core::cert::CertRole::RootCa | pki_core::cert::CertRole::IntermediateCa
        )
    };
    let mut first_leaf = None;
    for i in 0..certs.len() {
        if issued_another(i, work) {
            continue;
        }
        if !is_ca(i) {
            return i;
        }
        first_leaf.get_or_insert(i);
    }
    first_leaf.unwrap_or(0)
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
        return Err(no_certificates(&name, &extracted));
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
            tab_generation: 0,
        },
    );
    Ok(())
}

/// Why `extracted`, read from `name`, gives nothing to validate, with the items that couldn't be read.
fn no_certificates(name: &str, extracted: &Extracted) -> String {
    let mut text = format!("\"{}\" has no certificates to validate.", shown(name));
    for problem in extracted.problems.iter().take(1) {
        text.push(' ');
        text.push_str(&pki_core::escape_text(problem));
    }
    text
}

fn set_target(app: &mut RustyApp, target: Target) {
    let st = &mut app.pki.validate;
    st.target = Some(target);
    st.result = None;
    st.validated_at = None;
    st.at_error = None;
    st.roots_error = None;
    st.target_error = None;
    set_fetched(st, Fetched::default());
    st.pending = None;
}

const TAB_GONE: &str = "That document is no longer open.";

/// Make the item of an open tab the thing to validate. When `item` isn't a certificate, the tab's
/// leaf is chosen. Nothing changes when the tab is gone or holds no certificate.
pub fn set_target_from_tab(app: &mut RustyApp, tab_uid: u64, item: usize) -> Result<(), String> {
    let Some(index) = app.tabs.iter().position(|t| t.uid == tab_uid) else {
        return Err(TAB_GONE.to_string());
    };
    let name = app.tabs[index].name.clone();
    let Some(extracted) = super::extracted(app, index) else {
        return Err(no_certificates(&name, &Extracted::default()));
    };
    let certs = certificates_of(&extracted);
    let leaf = if certs.iter().any(|(i, _)| *i == item) {
        item
    } else if certs.is_empty() {
        return Err(no_certificates(&name, &extracted));
    } else {
        let only: Vec<Arc<Certificate>> = certs.iter().map(|(_, c)| c.clone()).collect();
        certs[choose_leaf(&only)].0
    };
    let tab_generation = app.tabs[index].doc_generation;
    set_target(
        app,
        Target {
            name,
            extracted,
            leaf,
            tab_uid: Some(tab_uid),
            tab_generation,
        },
    );
    Ok(())
}

/// Read a target taken from a tab again when the tab was edited since, so what is validated is
/// what the tab holds now: the same certificate if it is still there, else the tab's leaf. Fails,
/// with the reason, when the tab was closed or no longer holds a certificate.
fn refresh_target(app: &mut RustyApp) -> Result<(), String> {
    let Some(target) = app.pki.validate.target.clone() else {
        return Ok(());
    };
    let Some(uid) = target.tab_uid else {
        return Ok(());
    };
    let Some(index) = app.tabs.iter().position(|t| t.uid == uid) else {
        return Err(format!(
            "\"{}\" is no longer open. Choose a certificate again.",
            shown(&target.name)
        ));
    };
    if app.tabs[index].doc_generation == target.tab_generation {
        return Ok(());
    }
    let name = app.tabs[index].name.clone();
    let certs = super::extracted(app, index)
        .map(|e| certificates_of(&e))
        .unwrap_or_default();
    if certs.is_empty() {
        return Err(format!(
            "\"{}\" no longer holds a certificate. Choose one again.",
            shown(&name)
        ));
    }
    let was = match &target.extracted.items[target.leaf].object {
        PkiObject::Certificate(c) => Some(c.fingerprint_sha256()),
        _ => None,
    };
    let same = certs
        .iter()
        .find(|(_, c)| Some(c.fingerprint_sha256()) == was)
        .map(|(i, _)| *i);
    let item = same.unwrap_or_else(|| {
        let only: Vec<Arc<Certificate>> = certs.iter().map(|(_, c)| c.clone()).collect();
        certs[choose_leaf(&only)].0
    });
    set_target_from_tab(app, uid, item)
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
const NO_WORKSPACE: &str = "Open a workspace, or choose other trust anchors.";
const NO_TRUSTED_CA: &str =
    "No workspace CA is trusted yet. Tick \"Trust this CA for validation\" on a CA certificate.";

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

/// Why anchors couldn't be built yet.
enum Missing {
    /// The OS trust store has to be read first.
    Roots,
    Message(String),
}

/// The OS trust store, once it has been read; a failed read is tried again next time.
fn loaded_os_roots(app: &RustyApp) -> Option<Arc<Vec<Arc<Certificate>>>> {
    match &app.pki.validate.os_roots {
        Some(Ok(roots)) => Some(roots.clone()),
        _ => None,
    }
}

/// The CAs the open workspace trusts, for every purpose: the user ticked each one.
fn workspace_cas(app: &RustyApp) -> Result<Vec<Arc<Certificate>>, Missing> {
    let ws = app
        .ws
        .open
        .as_ref()
        .ok_or_else(|| Missing::Message(NO_WORKSPACE.to_string()))?;
    let trusted = ws.trusted_cas();
    if trusted.is_empty() {
        return Err(Missing::Message(NO_TRUSTED_CA.to_string()));
    }
    Ok(trusted)
}

/// The trust anchors the preferences ask for, plus the roots trusted for this session.
fn build_anchors(app: &mut RustyApp) -> Result<TrustAnchors, Missing> {
    let prefs = app.settings.validate.clone();
    let file_label = prefs
        .anchor_file
        .as_deref()
        .map_or_else(String::new, file_name);
    let uses_os = matches!(prefs.trust, TrustPref::OsRoots | TrustPref::Both);
    let os = if uses_os {
        Some(loaded_os_roots(app).ok_or(Missing::Roots)?)
    } else {
        None
    };
    let os = || {
        os.iter()
            .flat_map(|r| r.iter().cloned())
            .collect::<Vec<_>>()
    };
    // The OS store's roots anchor TLS only (ruling F-c); roots the user chose are trusted for
    // every purpose.
    let (mut label, os_certs, mut chosen) = match prefs.trust {
        TrustPref::OsRoots => ("OS trust store".to_string(), os(), Vec::new()),
        TrustPref::AnchorFile => (
            file_label,
            Vec::new(),
            anchor_file_certs(app).map_err(Missing::Message)?,
        ),
        TrustPref::Both => (
            format!("OS trust store and {file_label}"),
            os(),
            anchor_file_certs(app).map_err(Missing::Message)?,
        ),
        TrustPref::Workspace => ("workspace CAs".to_string(), Vec::new(), workspace_cas(app)?),
    };
    if !app.pki.validate.session_anchors.is_empty() {
        chosen.extend(app.pki.validate.session_anchors.iter().cloned());
        label.push_str(" and certificates you trusted for this session");
    }
    let os_anchors = TrustAnchors::new_tls_only(String::new(), os_certs);
    Ok(os_anchors.merge(TrustAnchors::new(String::new(), chosen), label))
}

/// Everything a validation needs, owned, so it can move to a background thread.
struct Prepared {
    leaf: Arc<Certificate>,
    anchors: TrustAnchors,
    pools: Vec<CertPool>,
    crls: Vec<Arc<pki_core::crl::Crl>>,
    ocsp: Vec<pki_core::validate::OcspEvidence>,
    time: DateTime<Utc>,
    purpose: Purpose,
    hostname: Option<String>,
    validated_at: DateTime<Utc>,
}

impl Prepared {
    fn input(&self) -> ValidationInput<'_> {
        ValidationInput {
            target: self.leaf.clone(),
            anchors: &self.anchors,
            sources: self.pools.iter().map(|p| p as &dyn CertSource).collect(),
            crls: self.crls.clone(),
            ocsp: self.ocsp.clone(),
            time: self.time,
            purpose: self.purpose,
            hostname: self.hostname.clone(),
            revocation: RevocationMode::BestEffort,
            policy: PolicyInput::default(),
        }
    }
}

enum Prep {
    Ready(Box<Prepared>),
    NeedRoots,
    /// Nothing to validate, or an input is wrong (already reported).
    Stop,
}

/// Forget the verdict and note which inputs the next one is made from.
fn begin(app: &mut RustyApp) {
    // Whatever happens next, the previous verdict is not on screen any more: a failed or running
    // validation must never sit next to an old "Valid".
    let key = current_key(app);
    clear_result(&mut app.pki.validate);
    app.pki.validate.result_key = Some(key);
}

/// Gather the inputs. `with_fetched` adds what was fetched earlier; an online run adds it itself.
fn prepare(app: &mut RustyApp, with_fetched: bool) -> Prep {
    let Some(target) = app.pki.validate.target.clone() else {
        return Prep::Stop;
    };
    let PkiObject::Certificate(leaf) = &target.extracted.items[target.leaf].object else {
        return Prep::Stop;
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
                return Prep::Stop;
            }
        }
    };
    let anchors = match build_anchors(app) {
        Ok(a) => a,
        Err(Missing::Roots) => return Prep::NeedRoots,
        Err(Missing::Message(e)) => {
            app.toast(e);
            return Prep::Stop;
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
    let open_docs: Vec<Arc<Certificate>> = cert_list::collect_open_documents(app)
        .into_iter()
        .filter(|l| {
            matches!(l.origin, cert_list::CertOrigin::Tab { uid, .. } if Some(uid) != target.tab_uid)
        })
        .map(|l| l.cert)
        .collect();
    // The workspace comes first (spec C order: the workspace, the target's file, open documents, fetched).
    let mut pools: Vec<CertPool> = app.ws.open.iter().map(|ws| ws.cert_pool()).collect();
    pools.push(CertPool::new(target.name.clone(), own));
    pools.push(CertPool::new("open documents", open_docs));
    let mut crls: Vec<_> = target.extracted.crls().cloned().collect();
    if let Some(ws) = &app.ws.open {
        // Each workspace CA's newest CRL: a later CRL supersedes an earlier one.
        crls.extend(ws.current_crls());
    }
    for index in 0..app.tabs.len() {
        if let Some(extracted) = super::extracted(app, index) {
            crls.extend(extracted.crls().cloned());
        }
    }
    let mut ocsp = Vec::new();
    if with_fetched {
        pools.push(CertPool::new(
            "fetched",
            app.pki.validate.fetched.certs.clone(),
        ));
        crls.extend(app.pki.validate.fetched.crls.iter().cloned());
        ocsp = app.pki.validate.fetched.ocsp.clone();
    }
    let mut seen = HashSet::new();
    crls.retain(|c| seen.insert(c.fingerprint_sha256()));
    Prep::Ready(Box::new(Prepared {
        leaf,
        anchors,
        pools,
        crls,
        ocsp,
        time,
        purpose,
        hostname,
        validated_at: app.now(),
    }))
}

/// Validate the target with the screen's settings. Reading the OS trust store, if it is needed and
/// not yet read, happens first, in the background.
pub fn run(app: &mut RustyApp) {
    // The target is read again before the inputs are noted, so the key matches what is validated.
    let refreshed = refresh_target(app);
    begin(app);
    if let Err(e) = refreshed {
        app.pki.validate.target_error = Some(e);
        return;
    }
    match prepare(app, true) {
        Prep::Stop => {}
        Prep::NeedRoots => {
            let provider = app.pki.roots.clone();
            let ctx = app.ctx.clone();
            app.pki.validate.pending =
                Some(Pending::Roots(spawn(&app.pki.jobs, &ctx, move || {
                    provider.load()
                })));
            poll(app);
        }
        Prep::Ready(p) => {
            let ctx = app.ctx.clone();
            app.pki.validate.pending =
                Some(Pending::Validation(spawn(&app.pki.jobs, &ctx, move || {
                    (validate(&p.input()), p.validated_at)
                })));
            poll(app);
        }
    }
}

/// Validate again, fetching missing issuers, CRLs and OCSP answers over the network. Only the user
/// starts this (the "Fetch online…" button).
pub fn fetch_online(app: &mut RustyApp) {
    if app.pki.validate.pending.is_some() {
        return;
    }
    let refreshed = refresh_target(app);
    begin(app);
    if let Err(e) = refreshed {
        app.pki.validate.target_error = Some(e);
        return;
    }
    let Prep::Ready(p) = prepare(app, false) else {
        return;
    };
    let fetcher = app.pki.fetcher.clone();
    let already = app.pki.validate.fetched.clone();
    let ctx = app.ctx.clone();
    app.pki.validate.pending = Some(Pending::Online(spawn(&app.pki.jobs, &ctx, move || {
        let (result, fetched) = validate_online(&p.input(), fetcher.as_ref(), &already);
        (result, fetched, p.validated_at)
    })));
    poll(app);
}

fn clear_result(st: &mut ValidateState) {
    st.result = None;
    st.validated_at = None;
    st.result_key = None;
    st.roots_error = None;
    st.target_error = None;
    st.pending = None;
}

/// Whether the result (or the running work) was made from the inputs as they are now.
fn is_current(app: &RustyApp) -> bool {
    let key = current_key(app);
    app.pki.validate.result_key.as_ref() == Some(&key)
}

/// Drop finished or running work made from other inputs, and collect finished background work.
/// Called every frame, whatever the screen: an input changed on another screen (a CRL opened, a tab
/// edited or closed) must not leave a verdict behind for the status bar or an export.
pub fn poll(app: &mut RustyApp) {
    let st = &app.pki.validate;
    if (st.result.is_some() || st.pending.is_some()) && !is_current(app) {
        clear_result(&mut app.pki.validate);
        return;
    }
    let Some(mut pending) = app.pki.validate.pending.take() else {
        return;
    };
    match &mut pending {
        Pending::Roots(job) => match job.poll() {
            None => app.pki.validate.pending = Some(pending),
            Some(Ok(roots)) => {
                app.pki.validate.os_roots = Some(Ok(Arc::new(roots)));
                run(app);
            }
            Some(Err(text)) => {
                let st = &mut app.pki.validate;
                st.os_roots = Some(Err(text.clone()));
                st.roots_error = Some(text);
            }
        },
        Pending::Validation(job) => match job.poll() {
            None => app.pki.validate.pending = Some(pending),
            Some((result, at)) => {
                let st = &mut app.pki.validate;
                st.result = Some(result);
                st.validated_at = Some(at);
            }
        },
        Pending::Online(job) => match job.poll() {
            None => app.pki.validate.pending = Some(pending),
            Some((result, fetched, at)) => {
                let st = &mut app.pki.validate;
                set_fetched(st, fetched);
                st.result = Some(result);
                st.validated_at = Some(at);
                // The result belongs to the new generation of fetched data.
                let key = current_key(app);
                app.pki.validate.result_key = Some(key);
            }
        },
    }
}

/// Whether there is a result for the inputs as they are now. A result made before an input changed
/// is never offered, even in the frame of the change, before `poll` has dropped it.
pub fn has_result(app: &RustyApp) -> bool {
    app.pki.validate.result.is_some() && is_current(app)
}

/// Write the plain-text report to `path`.
pub fn export_report_to(app: &RustyApp, path: &Path) -> std::io::Result<()> {
    let Some(result) = app.pki.validate.result.as_ref().filter(|_| is_current(app)) else {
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
    let st = &app.pki.validate;
    if st.result.is_none() || !is_current(app) {
        return None;
    }
    let at = st.validated_at?;
    // "No network used" only while nothing has been fetched: a fetch that
    // sent nothing (all still current, or network off) may leave a verdict
    // that rests on earlier fetched data. The count is the latest fetch's
    // requests actually sent (ruling P5).
    let network = if st.fetched.log.is_empty() {
        "no network used".to_string()
    } else {
        match st.fetched.requests() {
            0 => "no network requests in the last fetch".to_string(),
            1 => "1 network request in the last fetch".to_string(),
            n => format!("{n} network requests in the last fetch"),
        }
    };
    Some(format!(
        "Validated at {} UTC · {network}",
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
    FetchOnline,
}

fn semibold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text.into())
        .font(FontId::new(size, fonts::semibold()))
        .strong()
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    let mut st = std::mem::take(&mut app.pki.validate);
    let mut prefs = app.settings.validate.clone();
    let mut actions: Vec<Action> = Vec::new();
    egui::Panel::top("validate_bar").show(ui, |ui| {
        top_bar(ui, &mut st, &mut prefs, &mut actions);
    });
    // A result belongs to the inputs it was made from; once one changes, it is gone (not dimmed).
    if (st.result.is_some() || st.pending.is_some())
        && st.result_key.as_ref() != Some(&inputs_key(&st, &prefs, &app.tabs, &app.ws))
    {
        clear_result(&mut st);
    }
    // A target taken from a tab that changed since: the header says so until it is validated again.
    let tab_note = st
        .target
        .as_ref()
        .and_then(|t| Some((t.tab_uid?, t.tab_generation)))
        .and_then(
            |(uid, generation)| match app.tabs.iter().find(|t| t.uid == uid) {
                None => Some("Its document is no longer open."),
                Some(tab) if tab.doc_generation != generation => {
                    Some("Its document has changed; Validate checks it as it is now.")
                }
                Some(_) => None,
            },
        );
    let workspace_source = app.ws.open.as_ref().map(workspace_pool_label);
    egui::CentralPanel::default().show(ui, |ui| match (&st.target, &st.result) {
        (Some(target), _) if st.pending.is_some() => {
            ui.add_space(12.0);
            ui.label(semibold(shown(&target.name), 18.0));
            let text = match &st.pending {
                Some(Pending::Roots(_)) => "Loading the OS trust store…",
                Some(Pending::Online(_)) => "Fetching from the network…",
                _ => "Validating…",
            };
            ui.horizontal(|ui| {
                ui.add(Image::new(icons::status("pending")).fit_to_exact_size(vec2(18.0, 18.0)));
                ui.label(text);
            });
        }
        (None, _) => ready_state(ui, app, &mut actions),
        (Some(target), None) => {
            ui.add_space(12.0);
            ui.label(semibold(shown(&target.name), 18.0));
            ui.label(target.extracted.items[target.leaf].object.display_name());
            super::show_problem_lines(
                ui,
                &super::problem_lines(&target.name, &target.extracted.problems),
            );
            if let Some(note) = tab_note {
                ui.label(RichText::new(note).color(ui.visuals().weak_text_color()));
            }
            ui.horizontal(|ui| {
                target_buttons(ui, app, "Change…", &mut actions);
            });
            ui.add_space(8.0);
            match st.target_error.as_ref().or(st.roots_error.as_ref()) {
                Some(text) => {
                    ui.label(RichText::new(text).color(Palette::PATINA.crimson));
                }
                None => {
                    ui.label("Press Validate to check it.");
                }
            }
        }
        (Some(target), Some(result)) => {
            // Items of the target's file that couldn't be read stay in view next to the verdict.
            if !target.extracted.problems.is_empty() {
                ui.add_space(8.0);
                super::show_problem_lines(
                    ui,
                    &super::problem_lines(&target.name, &target.extracted.problems),
                );
            }
            let sources = Sources {
                target: &shown(&target.name),
                workspace: workspace_source.as_deref(),
            };
            result_view(ui, result, &st.fetched, &sources, &mut actions);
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
        Action::FromTab(uid, item) => {
            if let Err(e) = set_target_from_tab(app, uid, item) {
                app.toast(e);
            }
        }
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
        Action::FetchOnline => fetch_online(app),
    }
}

fn top_bar(
    ui: &mut Ui,
    st: &mut ValidateState,
    prefs: &mut crate::state::ValidatePrefs,
    actions: &mut Vec<Action>,
) {
    ui.add_space(6.0);
    // While work runs in the background no setting can change under it.
    let idle = st.pending.is_none();
    ui.add_enabled_ui(idle, |ui| top_bar_row(ui, st, prefs, actions));
    ui.add_space(6.0);
}

fn top_bar_row(
    ui: &mut Ui,
    st: &mut ValidateState,
    prefs: &mut crate::state::ValidatePrefs,
    actions: &mut Vec<Action>,
) {
    ui.horizontal(|ui| {
        ui.set_min_height(44.0);
        // Validate first, at the right end, so that the settings wrap beside it rather than run
        // under it when the window is narrow.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let needs_file = prefs.trust == TrustPref::AnchorFile && prefs.anchor_file.is_none();
            let hover = if st.target.is_none() {
                "Choose a certificate first."
            } else {
                NO_ANCHOR_FILE
            };
            let enabled = st.target.is_some() && !needs_file && st.pending.is_none();
            let button = primary_button("nav-validate", "Validate");
            if ui
                .add_enabled(enabled, button)
                .on_disabled_hover_text(hover)
                .clicked()
            {
                actions.push(Action::Run);
            }
            ui.with_layout(
                Layout::left_to_right(Align::Center).with_main_wrap(true),
                |ui| {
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
                                ui.label(
                                    RichText::new(error).color(Palette::PATINA.crimson).small(),
                                );
                            }
                        });
                    }
                    let trust_name = ui.label("Trust");
                    let trust_label = |t: TrustPref| match t {
                        TrustPref::OsRoots => "OS roots",
                        TrustPref::AnchorFile => "Anchor file",
                        TrustPref::Both => "OS roots + anchor file",
                        TrustPref::Workspace => "Workspace CAs",
                    };
                    combo(
                        ui,
                        "validate-trust",
                        trust_name.id,
                        trust_label(prefs.trust),
                        |ui| {
                            for t in [
                                TrustPref::OsRoots,
                                TrustPref::AnchorFile,
                                TrustPref::Both,
                                TrustPref::Workspace,
                            ] {
                                if ui
                                    .selectable_label(prefs.trust == t, trust_label(t))
                                    .clicked()
                                {
                                    prefs.trust = t;
                                }
                            }
                        },
                    );
                    if matches!(prefs.trust, TrustPref::AnchorFile | TrustPref::Both) {
                        let text = prefs.anchor_file.as_deref().map_or_else(
                            || "Choose anchor file…".to_string(),
                            |p| shown(&file_name(p)),
                        );
                        if ui.add(Button::new(text)).clicked() {
                            actions.push(Action::ChooseAnchorFile);
                        }
                    }
                },
            );
        });
    });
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
        let listed = cert_list::cached_open_documents(app);
        if listed.is_empty() {
            ui.label("No certificates are open.");
        }
        for l in listed.iter() {
            let cert_list::CertOrigin::Tab {
                uid, name, item, ..
            } = &l.origin
            else {
                continue;
            };
            let label = format!("{} — {}", l.cert.display_name(), shown(name));
            if ui.button(label).clicked() {
                actions.push(Action::FromTab(*uid, *item));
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

/// The label of `Workspace::cert_pool`, without gathering the pool.
fn workspace_pool_label(ws: &Workspace) -> String {
    format!("workspace {}", ws.name())
}

/// The names of the pools a chain can be built from, as the result labels them: the target's file (shown
/// escaped) and the open workspace (raw).
struct Sources<'a> {
    target: &'a str,
    workspace: Option<&'a str>,
}

fn result_view(
    ui: &mut Ui,
    result: &ValidationResult,
    fetched: &Fetched,
    sources: &Sources,
    actions: &mut Vec<Action>,
) {
    ui.add_space(8.0);
    ui.columns(2, |cols| {
        chain_column(&mut cols[0], result, fetched, sources, actions);
        checks_column(&mut cols[1], result);
    });
}

fn chain_column(
    ui: &mut Ui,
    result: &ValidationResult,
    fetched: &Fetched,
    sources: &Sources,
    actions: &mut Vec<Action>,
) {
    let weak = ui.visuals().weak_text_color();
    let mut built = format!("built from {}", sources.target);
    if let Some(ws) = sources.workspace
        && result.certs.iter().any(|r| r.source == ws)
    {
        built.push_str(&format!(" and {}", shown(ws)));
    }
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
            network_log(ui, fetched);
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
                // A root whose own signature fails is not offered for trust: it is damaged or forged.
                let self_signature_fails = report
                    .checks
                    .iter()
                    .any(|c| c.kind == CheckKind::Signature && c.status == Status::Fail);
                if badge == CertBadge::Untrusted
                    && !self_signature_fails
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
            ui.horizontal_wrapped(|ui| {
                if ui.add(icon_button(ui, "export", "Export report")).clicked() {
                    actions.push(Action::Export);
                }
                if could_use_the_network(result)
                    && ui
                        .add(icon_button(ui, "fetch-online", "Fetch online…"))
                        .clicked()
                {
                    actions.push(Action::FetchOnline);
                }
            });
        });
    });
}

/// Whether fetching could add something: an issuer is missing, revocation wasn't checked, or a
/// revocation check lacks usable evidence (no CRL, or one that is out of date), whatever its status.
fn could_use_the_network(result: &ValidationResult) -> bool {
    result.certs.iter().any(|r| {
        r.link == Some(LinkStatus::IssuerNotFound)
            || r.checks.iter().any(|c| {
                c.kind == CheckKind::Revocation
                    && (c.status == Status::NotChecked || c.missing_evidence)
            })
    })
}

/// What was fetched, entry by entry. The URLs and messages come escaped from pki-core.
fn network_log(ui: &mut Ui, fetched: &Fetched) {
    if fetched.log.is_empty() {
        return;
    }
    ui.add_space(8.0);
    egui::CollapsingHeader::new("Network log").show(ui, |ui| {
        for entry in &fetched.log {
            ui.add(Label::new(RichText::new(&entry.url).monospace()).wrap());
            let text = match &entry.outcome {
                Ok(text) => RichText::new(text).color(ui.visuals().weak_text_color()),
                Err(text) => RichText::new(text).color(Palette::PATINA.crimson),
            };
            ui.add(Label::new(text).wrap());
            ui.add_space(4.0);
        }
    });
}

fn checks_column(ui: &mut Ui, result: &ValidationResult) {
    let weak = ui.visuals().weak_text_color();
    // The time the checks used, never "now": the result can stay on screen for hours.
    let when = result.time.format("%Y-%m-%d %H:%M UTC");
    ui.horizontal(|ui| {
        ui.label(semibold("Checks", 16.0));
        ui.label(RichText::new(format!("for {}, at {when}", result.purpose.label())).color(weak));
    });
    ui.add_space(6.0);
    // The checks sit in one card, like the chain beside them.
    egui::Frame::group(ui.style())
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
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
                                ui.add(
                                    Image::new(icons::status(icon))
                                        .fit_to_exact_size(vec2(16.0, 16.0)),
                                );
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
        });
}

#[cfg(test)]
mod tests {
    use super::super::{JobRunner, spawn};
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
    fn os_roots_are_anchors_for_tls_only() {
        // Ruling F-c: the OS trust store lists roots trusted for websites.
        let dir = tempfile::tempdir().unwrap();
        let mut app = RustyApp::new_for_test(&egui::Context::default(), dir.path().join("config"));
        let root = certs("root.pem").remove(0);
        let other = certs("other-root.pem").remove(0);
        app.pki.validate.os_roots = Some(Ok(Arc::new(vec![root.clone(), other.clone()])));
        let anchors = |app: &mut RustyApp| match build_anchors(app) {
            Ok(a) => a,
            Err(_) => panic!("no anchors"),
        };
        app.settings.validate.trust = TrustPref::OsRoots;
        let a = anchors(&mut app);
        assert!(a.is_tls_only(&root) && a.is_tls_only(&other));
        // Roots the user chose, in a file or for this session, are trusted
        // for every purpose.
        let file = dir.path().join("anchors.pem");
        std::fs::write(&file, fixture_bytes("root.pem")).unwrap();
        app.settings.validate.trust = TrustPref::Both;
        app.settings.validate.anchor_file = Some(file);
        let a = anchors(&mut app);
        assert!(!a.is_tls_only(&root) && a.is_tls_only(&other));
        assert_eq!(a.label(), "OS trust store and anchors.pem");
        app.pki.validate.session_anchors.push(other.clone());
        let a = anchors(&mut app);
        assert!(!a.is_tls_only(&root) && !a.is_tls_only(&other));
        app.settings.validate.trust = TrustPref::AnchorFile;
        assert!(!anchors(&mut app).is_tls_only(&root));
    }

    #[test]
    fn choose_leaf_from_unordered_bundle() {
        let bundle = certs("bundle.pem");
        // The file order is root, leaf, intermediate, leaf again.
        assert_eq!(choose_leaf(&bundle), 1);
        assert_eq!(choose_leaf(&bundle[..1]), 0);
    }

    #[test]
    fn choosing_a_leaf_in_a_big_bundle_is_linear_work() {
        // 4,000 copies of the intermediate, then 4,000 copies of the leaf it issued.
        let n = 4_000;
        let (int, leaf) = (certs("int.pem")[0].clone(), certs("leaf.pem")[0].clone());
        let mut bundle = vec![int; n];
        bundle.extend(vec![leaf; n]);
        let mut work = 0;
        assert_eq!(choose_leaf_counted(&bundle, &mut work), n);
        assert!(
            work <= 4 * bundle.len(),
            "{work} comparisons for {} certificates",
            bundle.len()
        );
    }

    #[test]
    fn choose_leaf_skips_issuers_and_prefers_a_non_ca() {
        let (root, int, leaf) = (
            certs("root.pem")[0].clone(),
            certs("int.pem")[0].clone(),
            certs("leaf.pem")[0].clone(),
        );
        assert_eq!(choose_leaf(&[root.clone(), int.clone(), leaf]), 2);
        // Without a leaf, the intermediate (it issued nothing here) is chosen over the root.
        assert_eq!(choose_leaf(&[root.clone(), int]), 1);
        // A self-signed root alone, or twice, is its own leaf.
        assert_eq!(choose_leaf(&[root.clone(), root]), 0);
        assert_eq!(choose_leaf(&[]), 0);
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
            let key = current_key(app);
            clear_result(&mut app.pki.validate);
            app.pki.validate.result_key = Some(key);
            let ctx = app.ctx.clone();
            app.pki.validate.pending = Some(Pending::Validation(super::super::spawn(
                &super::super::JobRunner::Threaded,
                &ctx,
                || -> Finished {
                    loop {
                        std::thread::park();
                    }
                },
            )));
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
        set_target_from_tab(h.state_mut(), uid, 0).unwrap();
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
    fn a_replaced_fetch_clears_the_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = valid_harness(dir.path());
        // Same sizes as before (nothing fetched), but a new fetch result: it still clears the verdict.
        set_fetched(&mut h.state_mut().pki.validate, Fetched::default());
        h.run();
        assert!(h.state().pki.validate.result.is_none());
    }

    /// `app` as `run` leaves it while `pending` works in the background: no verdict, the key noted.
    fn start_pending(app: &mut RustyApp, pending: Pending) {
        let key = current_key(app);
        clear_result(&mut app.pki.validate);
        app.pki.validate.result_key = Some(key);
        app.pki.validate.pending = Some(pending);
    }

    #[test]
    fn online_work_finishing_after_an_input_changed_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = validated_app(&ctx, dir.path());
        let valid = app.pki.validate.result.clone().unwrap();
        let generation = app.pki.validate.fetch_generation;
        // Finished already (inline), but only collected after the CRL tab is opened.
        let job = spawn(&JobRunner::Inline, &ctx, move || -> OnlineFinished {
            (valid, Fetched::default(), parse_at("2026-06-01").unwrap())
        });
        start_pending(&mut app, Pending::Online(job));
        app.open_bytes("int.crl".into(), fixture_bytes("int.crl"), None);
        poll(&mut app);
        assert!(app.pki.validate.result.is_none());
        assert!(app.pki.validate.pending.is_none());
        assert!(app.pki.validate.validated_at.is_none());
        assert_eq!(app.pki.validate.fetch_generation, generation);
        assert!(!has_result(&app));
    }

    #[test]
    fn a_trust_store_load_finishing_after_an_input_changed_validates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = validated_app(&ctx, dir.path());
        let root = certs("root.pem");
        app.settings.validate.trust = TrustPref::OsRoots;
        let job = spawn(&JobRunner::Inline, &ctx, move || Ok(root));
        start_pending(&mut app, Pending::Roots(job));
        app.pki.validate.hostname = "other.example.test".into();
        poll(&mut app);
        assert!(app.pki.validate.result.is_none());
        assert!(app.pki.validate.pending.is_none());
        assert!(!has_result(&app));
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
