//! Certificates in the app: what each open tab holds, background jobs and the status-bar text.

pub mod cert_list;
pub mod detail;
pub mod validate_view;

use crate::app::RustyApp;
use pki_core::fetch::Fetcher;
use pki_core::source::{Extracted, PkiObject, extract};
use pki_core::trust::RootsProvider;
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
    now: chrono::DateTime<chrono::Utc>,
    oids: &asn1_core::oid::OidRegistry,
) -> Vec<detail::DetailAction> {
    if extracted.items.is_empty() {
        detail::show_pkcs12(ui);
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
        actions = detail::show_item(ui, item, tab.pki_selected, now, oids);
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
            // When nothing could be set, the previous target must not be validated in its place.
            match validate_view::set_target_from_tab(app, tab_uid, item) {
                Ok(()) => {
                    app.screen = crate::app::Screen::Validate;
                    validate_view::run(app);
                }
                Err(e) => app.toast(e),
            }
        }
    }
}

/// The status-bar text on the Certificates and Validate screens; the screens fill it in.
pub fn status_text(app: &mut RustyApp) -> Option<String> {
    match app.screen {
        crate::app::Screen::Certificates => Some(cert_list::status_text(app)),
        crate::app::Screen::Validate => validate_view::status_text(app),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threaded_job_delivers() {
        let ctx = egui::Context::default();
        let mut job = spawn(&JobRunner::Threaded, &ctx, || 42);
        let start = std::time::Instant::now();
        let got = loop {
            if let Some(v) = job.poll() {
                break Some(v);
            }
            if start.elapsed() > std::time::Duration::from_secs(2) {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(got, Some(42));
    }
}
