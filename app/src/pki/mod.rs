//! Certificates in the app: what each open tab holds, background jobs and the status-bar text.

pub mod cert_list;
pub mod validate_view;

use crate::app::RustyApp;
use pki_core::fetch::Fetcher;
use pki_core::source::{Extracted, extract};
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

/// The status-bar text on the Certificates and Validate screens; the screens fill it in.
pub fn status_text(_app: &mut RustyApp) -> Option<String> {
    None
}
