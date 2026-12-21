//! Certificates in the app: what each open tab holds, background jobs and the status-bar text.

pub mod cert_list;
pub mod detail;
pub mod validate_view;

use crate::app::RustyApp;
use pki_core::fetch::Fetcher;
use pki_core::source::{Extracted, Item, PkiObject, extract};
use pki_core::trust::RootsProvider;
use pki_core::workspace::{ItemId, KeyState, SignedData, Workspace, WsKey};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};

/// Everything the certificate screens remember between frames.
pub struct PkiState {
    /// Per tab (by `DocTab::uid`): the document generation it was extracted at, and what it holds.
    pub cache: HashMap<u64, (u64, Arc<Extracted>)>,
    pub roots: Arc<dyn RootsProvider>,
    pub fetcher: Arc<dyn Fetcher>,
    pub jobs: JobRunner,
    pub certs: cert_list::CertListState,
    pub validate: validate_view::ValidateState,
    /// The tab (by `DocTab::uid`) whose "Re-sign with workspace key" popup is open.
    pub resign: Option<u64>,
}

impl PkiState {
    pub fn new(roots: Arc<dyn RootsProvider>, fetcher: Arc<dyn Fetcher>, jobs: JobRunner) -> Self {
        Self {
            cache: HashMap::new(),
            roots,
            fetcher,
            jobs,
            certs: Default::default(),
            validate: Default::default(),
            resign: None,
        }
    }
}

/// The certificates, CRLs and requests in the tab at `tab_index`, extracted once per document generation.
/// `None` when the tab has no document. Entries of closed tabs are dropped here.
pub fn extracted(app: &mut RustyApp, tab_index: usize) -> Option<Arc<Extracted>> {
    let live: Vec<u64> = app.tabs.iter().map(|t| t.uid).collect();
    app.pki.cache.retain(|uid, _| live.contains(uid));
    let tab = app.tabs.get(tab_index)?;
    let doc = tab.doc.as_ref()?;
    if let Some((generation, found)) = app.pki.cache.get(&tab.uid)
        && *generation == tab.doc_generation
    {
        return Some(found.clone());
    }
    let found = Arc::new(extract(doc.bytes()));
    app.pki
        .cache
        .insert(tab.uid, (tab.doc_generation, found.clone()));
    Some(found)
}

/// The label of a document's certificate view, if it gets one. A document whose only certificate
/// can't be read gets one too, so the reason is shown.
pub fn segment_label(extracted: &Extracted) -> Option<&'static str> {
    extracted
        .segment_label()
        .or_else(|| (!extracted.problems.is_empty()).then_some("Certificates"))
}

/// At most this many problems are listed; the rest are counted.
const MAX_PROBLEMS_SHOWN: usize = 3;

/// The lines that say which items of `source` couldn't be read, escaped once, at most a few.
/// `source` is a file or tab name, as the user knows it.
pub fn problem_lines(source: &str, problems: &[String]) -> Vec<String> {
    let source = pki_core::escape_text(source);
    let mut lines: Vec<String> = problems
        .iter()
        .take(MAX_PROBLEMS_SHOWN)
        .map(|p| format!("{source}: {}", pki_core::escape_text(p)))
        .collect();
    match problems.len().saturating_sub(MAX_PROBLEMS_SHOWN) {
        0 => {}
        1 => lines.push(format!("{source}: 1 more item can't be read.")),
        n => lines.push(format!("{source}: {n} more items can't be read.")),
    }
    lines
}

/// The problem lines, in crimson.
pub fn show_problem_lines(ui: &mut egui::Ui, lines: &[String]) {
    for line in lines {
        ui.add(
            egui::Label::new(
                egui::RichText::new(line).color(crate::theme::Palette::PATINA.crimson),
            )
            .wrap(),
        );
    }
}

/// How background work runs: at once on the calling thread (tests), or on its own thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobRunner {
    Inline,
    Threaded,
}

/// Work started by `spawn`, collected with `poll`.
pub struct Job<T> {
    ready: Option<T>,
    receiver: Option<Receiver<T>>,
}

/// Run `f` as `runner` says. A threaded job asks `ctx` for a repaint when it is done.
pub fn spawn<T: Send + 'static>(
    runner: &JobRunner,
    ctx: &egui::Context,
    f: impl FnOnce() -> T + Send + 'static,
) -> Job<T> {
    match runner {
        JobRunner::Inline => Job {
            ready: Some(f()),
            receiver: None,
        },
        JobRunner::Threaded => {
            let (tx, rx) = channel();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                // The receiver is gone when the job was dropped: nobody wants the result.
                let _ = tx.send(f());
                ctx.request_repaint();
            });
            Job {
                ready: None,
                receiver: Some(rx),
            }
        }
    }
}

impl<T> Job<T> {
    /// The result, once, when the job has finished.
    pub fn poll(&mut self) -> Option<T> {
        if let Some(v) = self.ready.take() {
            return Some(v);
        }
        let got = self.receiver.as_ref()?.try_recv().ok();
        if got.is_some() {
            self.receiver = None;
        }
        got
    }
}

/// The Certificate view of a workbench tab: a list of the items when there are several, and the selected one.
pub fn show_document(
    ui: &mut egui::Ui,
    tab: &mut crate::workbench::DocTab,
    extracted: &Extracted,
    ctx: &detail::DetailCtx,
) -> Vec<detail::DetailAction> {
    if !extracted.problems.is_empty() {
        let lines = problem_lines(&tab.name, &extracted.problems);
        egui::Panel::top("pki_problems").show(ui, |ui| {
            ui.add_space(4.0);
            show_problem_lines(ui, &lines);
            ui.add_space(4.0);
        });
    }
    if extracted.items.is_empty() {
        if extracted.pkcs12 {
            return detail::show_pkcs12(ui, ctx);
        }
        return Vec::new();
    }
    let selected = tab.pki_selected.min(extracted.items.len() - 1);
    tab.pki_selected = selected;
    if extracted.items.len() > 1 {
        egui::Panel::left("pki_items")
            .exact_size(260.0)
            .resizable(false)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, item) in extracted.items.iter().enumerate() {
                        let entity = match &item.object {
                            PkiObject::Certificate(c) => c.role().icon(),
                            PkiObject::Crl(_) => "crl",
                            PkiObject::Csr(_) => "csr",
                        };
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::Image::new(crate::icons::entity(ui.ctx(), entity))
                                    .fit_to_exact_size(egui::vec2(18.0, 18.0)),
                            );
                            let name = item.object.display_name();
                            if ui.selectable_label(i == selected, name).clicked() {
                                tab.pki_selected = i;
                            }
                            ui.label(
                                egui::RichText::new(item.object.kind_label())
                                    .small()
                                    .color(ui.visuals().weak_text_color()),
                            );
                        });
                    }
                });
            });
    }
    let mut actions = Vec::new();
    egui::CentralPanel::default().show(ui, |ui| {
        let item = &extracted.items[tab.pki_selected.min(extracted.items.len() - 1)];
        actions = detail::show_item(ui, item, tab.pki_selected, ctx);
    });
    actions
}

/// Carry out a click in a detail view of the tab with `tab_uid`.
pub fn handle_action(app: &mut RustyApp, tab_uid: u64, action: detail::DetailAction) {
    match action {
        detail::DetailAction::OpenInWorkbench { offset } => {
            detail::open_in_workbench(app, tab_uid, offset);
        }
        detail::DetailAction::Validate { item } => {
            let set = validate_view::set_target_from_tab(app, tab_uid, item);
            validate_target(app, set);
        }
        detail::DetailAction::Resign => open_resign(app, tab_uid),
        // Only the workspace Requests and CRLs screens show these buttons.
        detail::DetailAction::File(_) => {}
        detail::DetailAction::ImportIntoWorkspace => {
            let tab = app.tabs.iter().find(|t| t.uid == tab_uid);
            if let Some((name, bytes)) =
                tab.and_then(|t| Some((t.name.clone(), t.doc.as_ref()?.bytes().to_vec())))
            {
                crate::workspace::transfer::import_bytes(app, name, bytes);
            }
        }
        detail::DetailAction::Workspace { id, action } => {
            cert_list::workspace_action(app, id, action);
        }
    }
}

/// Validate the target just set; when nothing could be set, the previous target must not be validated in
/// its place.
fn validate_target(app: &mut RustyApp, set: Result<(), String>) {
    match set {
        Ok(()) => {
            app.screen = crate::app::Screen::Validate;
            validate_view::run(app);
        }
        Err(e) => app.toast(e),
    }
}

/// Carry out a click in the detail of the workspace certificate `id` on the Certificates screen.
pub fn handle_workspace_action(app: &mut RustyApp, id: ItemId, action: detail::DetailAction) {
    match action {
        detail::DetailAction::OpenInWorkbench { .. } => cert_list::open_in_workbench_ws(app, id),
        detail::DetailAction::Validate { .. } => {
            let found = app
                .ws
                .open
                .as_ref()
                .and_then(|ws| Some((ws.display_name(&id), ws.cert(&id)?.cert.der.clone())));
            if let Some((name, der)) = found {
                let set = validate_view::set_target_from_bytes(app, name, &der);
                validate_target(app, set);
            }
        }
        detail::DetailAction::ImportIntoWorkspace
        | detail::DetailAction::Resign
        | detail::DetailAction::File(_) => {}
        detail::DetailAction::Workspace { id, action } => {
            cert_list::workspace_action(app, id, action);
        }
    }
}

/// The item a re-sign replaces: the document's only certificate, CRL or request, at its top level (not inside
/// a PKCS#7 bundle).
pub fn resign_item(extracted: &Extracted) -> Option<&Item> {
    match extracted.items.as_slice() {
        [item] if !item.in_pkcs7 => Some(item),
        _ => None,
    }
}

/// The workspace keys that can sign now: unlocked, and not verify-only.
pub fn signing_keys(ws: &Workspace) -> Vec<&WsKey> {
    ws.keys
        .iter()
        .filter(|k| matches!(&k.state, KeyState::Ready(key) if key.can_sign()))
        .collect()
}

/// Whether "Re-sign with workspace key…" is offered for a document holding `extracted`.
pub fn can_resign(ws: Option<&Workspace>, extracted: &Extracted) -> bool {
    ws.is_some_and(|ws| !signing_keys(ws).is_empty()) && resign_item(extracted).is_some()
}

/// Whether the tab at `index` can be re-signed now (the `resign` command). Uses the tab's extraction when
/// it is current, else reads the document.
pub fn can_resign_tab(app: &RustyApp, index: usize) -> bool {
    let Some(tab) = app.tabs.get(index) else {
        return false;
    };
    let Some(doc) = tab.doc.as_ref() else {
        return false;
    };
    let ws = app.ws.open.as_ref();
    // No key, no need to read the document.
    if !ws.is_some_and(|ws| !signing_keys(ws).is_empty()) {
        return false;
    }
    match app.pki.cache.get(&tab.uid) {
        Some((generation, found)) if *generation == tab.doc_generation => can_resign(ws, found),
        _ => can_resign(ws, &extract(doc.bytes())),
    }
}

/// Open the "Re-sign with workspace key" popup for the tab with `tab_uid`.
pub fn open_resign(app: &mut RustyApp, tab_uid: u64) {
    app.pki.resign = Some(tab_uid);
}

/// The public keys of the keys that most likely signed `object`: its own when it signs itself (a request,
/// a self-issued certificate), and those of the workspace certificates named as its issuer. Issuers whose
/// key verifies the signature come first; when none does (the object was edited), those with the name.
fn likely_signers(ws: &Workspace, object: &PkiObject) -> Vec<Vec<u8>> {
    let issuers = |name: &pki_core::name::Name, signed: SignedData<'_>| {
        let mut ids = ws.issuer_candidates(name, signed);
        if ids.is_empty() {
            ids = ws
                .certs
                .iter()
                .filter(|c| c.cert.subject.matches(name))
                .take(16)
                .map(|c| c.id)
                .collect();
        }
        ids.into_iter()
            .filter_map(|id| Some(ws.cert(&id)?.cert.spki.der.clone()))
            .collect::<Vec<_>>()
    };
    match object {
        PkiObject::Certificate(c) => {
            let mut spkis = Vec::new();
            if c.is_self_issued() {
                spkis.push(c.spki.der.clone());
            }
            spkis.extend(issuers(&c.issuer, SignedData::of_cert(c)));
            spkis
        }
        PkiObject::Crl(c) => issuers(&c.issuer, SignedData::of_crl(c)),
        PkiObject::Csr(c) => vec![c.spki.der.clone()],
    }
}

/// The signing keys offered for `object`: the likely signers first, then the others in workspace order.
fn resign_choices<'a>(ws: &'a Workspace, object: &PkiObject) -> Vec<&'a WsKey> {
    let likely = likely_signers(ws, object);
    let (mut first, rest): (Vec<_>, Vec<_>) = signing_keys(ws)
        .into_iter()
        .partition(|k| k.spki.as_ref().is_some_and(|s| likely.contains(&s.der)));
    first.extend(rest);
    first
}

const NOT_RESIGNABLE: &str =
    "Only a document holding exactly one certificate, CRL or request can be re-signed.";

/// Sign the tab's only certificate, CRL or request again with the workspace key `key`, keeping its TBS bytes.
/// The new element replaces the old one as an edit (undoable); the tab is then unsaved.
pub fn resign_with(app: &mut RustyApp, tab_uid: u64, key: ItemId) -> Result<(), String> {
    let index = app
        .tabs
        .iter()
        .position(|t| t.uid == tab_uid)
        .ok_or("That document is no longer open.")?;
    let extracted = extracted(app, index).ok_or(NOT_RESIGNABLE)?;
    let item = resign_item(&extracted).ok_or(NOT_RESIGNABLE)?;
    let ws = app.ws.open.as_ref().ok_or("Open a workspace first.")?;
    let ws_key = ws
        .key(&key)
        .ok_or("That key isn't in the workspace any more.")?;
    let KeyState::Ready(private) = &ws_key.state else {
        return Err("That key is locked. Unlock it on the Keys screen first.".into());
    };
    let private = private.clone();
    let key_name = pki_core::escape_text(&ws.display_name(&key));
    let tab = &mut app.tabs[index];
    let doc = tab.doc.as_mut().ok_or(NOT_RESIGNABLE)?;
    let tree = doc.tree();
    let element = tree
        .roots
        .iter()
        .copied()
        .find(|&id| tree.node(id).start == item.offset && tree.node(id).len() == item.len)
        .ok_or(NOT_RESIGNABLE)?;
    let signed = pki_core::create::resign(doc.element_bytes(element), &private)
        .map_err(|e| e.to_string())?;
    doc.replace_element(element, signed)
        .map_err(|e| e.to_string())?;
    crate::workbench::actions::finish_edit(tab, &app.schemas, None);
    app.mark_session_changed();
    app.toast(format!("Re-signed with {key_name}."));
    Ok(())
}

/// The "Re-sign with workspace key" popup: the signing keys, likely signers first. Choosing one re-signs;
/// nothing happens by itself. Closes when its tab, its object or the keys are gone.
pub fn show_resign(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(uid) = app.pki.resign else {
        return;
    };
    let index = app.tabs.iter().position(|t| t.uid == uid);
    let found = index.and_then(|i| extracted(app, i));
    let object = found
        .as_deref()
        .and_then(resign_item)
        .map(|item| item.object.clone());
    let (Some(index), Some(object), Some(ws)) = (index, object, app.ws.open.as_ref()) else {
        app.pki.resign = None;
        return;
    };
    let choices: Vec<(ItemId, String)> = resign_choices(ws, &object)
        .into_iter()
        .filter_map(|k| {
            let KeyState::Ready(private) = &k.state else {
                return None;
            };
            let name = pki_core::escape_text(&ws.display_name(&k.id));
            Some((k.id, format!("{name} ({})", private.describe())))
        })
        .collect();
    if choices.is_empty() {
        app.pki.resign = None;
        return;
    }
    let title = format!("Re-sign {}", pki_core::escape_text(&app.tabs[index].name));
    let kind = match object {
        PkiObject::Certificate(_) => "certificate",
        PkiObject::Crl(_) => "CRL",
        PkiObject::Csr(_) => "request",
    };
    let (mut chosen, mut cancel) = (None, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("resign")).show(ctx, |ui| {
        ui.set_width(420.0);
        detail::dialog_title(ui, title);
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(format!(
                "Signs the {kind} again with the key you choose. Its contents stay as they are; \
                 Undo puts the old signature back."
            ))
            .wrap(),
        );
        ui.add_space(8.0);
        for (id, label) in &choices {
            let button = egui::Button::image_and_text(
                detail::icon(crate::icons::entity(ui.ctx(), "key-private"), 16.0),
                label.as_str(),
            )
            .min_size(egui::vec2(ui.available_width(), 28.0));
            if ui.add(button).clicked() {
                chosen = Some(*id);
            }
        }
        ui.add_space(12.0);
        if ui.button("Cancel").clicked() {
            cancel = true;
        }
    });
    if let Some(key) = chosen {
        app.pki.resign = None;
        if let Err(e) = resign_with(app, uid, key) {
            app.toast(e);
        }
    } else if cancel || modal.should_close() {
        app.pki.resign = None;
    }
}

/// The status-bar text on the Certificates and Validate screens; the screens fill it in.
pub fn status_text(app: &mut RustyApp) -> Option<String> {
    match app.screen {
        // With a workspace open, the workspace's text, as on the other workspace screens.
        crate::app::Screen::Certificates => {
            crate::workspace::status_text(app).or_else(|| Some(cert_list::status_text(app)))
        }
        crate::app::Screen::Validate => validate_view::status_text(app),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problem_lines_are_escaped_once_and_capped() {
        let problems: Vec<String> = ["a\\b", "c\u{7}", "3", "4", "5"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let lines = problem_lines("x\u{202E}y.der", &problems);
        assert_eq!(
            lines,
            [
                r"x\E2\80\AEy.der: a\\b",
                r"x\E2\80\AEy.der: c\07",
                r"x\E2\80\AEy.der: 3",
                r"x\E2\80\AEy.der: 2 more items can't be read.",
            ]
        );
        assert!(problem_lines("f", &[]).is_empty());
    }

    #[test]
    fn threaded_job_delivers() {
        let ctx = egui::Context::default();
        let mut job = spawn(&JobRunner::Threaded, &ctx, || 42);
        // No wall-clock bound: a loaded machine may be slow, and a hang is caught by the harness.
        let got = loop {
            if let Some(v) = job.poll() {
                break v;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(got, 42);
        assert_eq!(job.poll(), None);
    }
}
