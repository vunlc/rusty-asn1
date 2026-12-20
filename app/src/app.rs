//! Application state and the `eframe::App` implementation.

use crate::state::{self, Settings};
use crate::theme::ThemePref;
use crate::workbench::DocTab;
use crate::{Args, fonts, shell, theme};
use asn1_core::input::{InputError, InputFormat, MAX_INPUT_BYTES};
use asn1_core::oid::OidRegistry;
use asn1_core::schema::SchemaSet;
use asn1_core::tree::NodePath;
use base64ct::{Base64, Encoding};
use std::path::{Path, PathBuf};

/// Seconds a session change waits before it is autosaved.
const AUTOSAVE_DELAY: f64 = 2.0;
/// Seconds a toast stays on screen.
pub const TOAST_SECONDS: f64 = 6.0;
/// Minimum seconds between repeated save-failure toasts.
const SAVE_ERROR_INTERVAL: f64 = 60.0;

#[derive(Debug, Clone)]
pub struct Toast {
    pub text: String,
    /// Set the first time the toast is drawn.
    pub shown_at: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Workbench,
    Tool(ToolKind),
    Keys,
    Certificates,
    Requests,
    Crls,
    Templates,
    Validate,
    Settings,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Dump,
    Converter,
    Hashes,
    OidDictionary,
    Modules,
    Compare,
}

impl ToolKind {
    pub fn title(self) -> &'static str {
        match self {
            ToolKind::Dump => "Text dump",
            ToolKind::Converter => "Converter",
            ToolKind::Hashes => "Hashes",
            ToolKind::OidDictionary => "OID dictionary",
            ToolKind::Modules => "Schema modules",
            ToolKind::Compare => "Compare",
        }
    }
}

pub struct RustyApp {
    pub screen: Screen,
    pub tabs: Vec<DocTab>,
    pub active: Option<usize>,
    pub oids: OidRegistry,
    pub schemas: SchemaSet,
    pub settings: Settings,
    pub toasts: Vec<Toast>,
    /// Files from the command line or the open dialog, opened by the tree view task.
    pub pending_files: Vec<PathBuf>,
    pub config_dir: PathBuf,
    /// Element bytes from Copy element or Cut, pasted by the Paste items.
    pub clipboard: Option<Vec<u8>>,
    /// The clipboard's element came from a tab holding a private key; a tab it is pasted into becomes one too.
    pub clipboard_private: bool,
    /// Where Paste and Paste text read text from.
    pub text_clipboard: crate::workbench::actions::TextClipboard,
    /// What the Hide command hides.
    pub hider: crate::commands::AppHider,
    /// Input for a tool opened from the workbench: a title and the bytes (View hashes).
    pub tool_input: Option<(String, Vec<u8>)>,
    /// Bumped by `set_tool_input`, so the tools can tell a new input apart without comparing bytes.
    pub tool_input_seq: u64,
    /// What the tools remember between frames.
    pub tools: crate::tools::ToolsState,
    /// Certificates, trust and validation.
    pub pki: crate::pki::PkiState,
    /// The open workspace and what its screens remember.
    pub ws: crate::workspace::WsState,
    /// The time validation and the certificate views use; `None` means now. Tests set it.
    pub clock: Option<chrono::DateTime<chrono::Utc>>,
    /// The open command palette.
    pub palette: Option<crate::commands::PaletteState>,
    /// The egui context, for commands that need it (theme).
    pub(crate) ctx: egui::Context,
    /// The open Save As dialog.
    pub(crate) save_dialog: Option<crate::workbench::actions::SaveDialog>,
    /// The tab (by `DocTab::uid`) whose close is waiting for "Save changes?".
    pub close_prompt: Option<u64>,
    pub(crate) untitled_counter: usize,
    /// A quit waiting on "Save changes?" for each unsaved private-key tab.
    quit: Option<QuitState>,
    /// The quit was agreed: the next close request goes through.
    quit_approved: bool,
    session_pending: bool,
    session_since: Option<f64>,
    last_save_error: Option<std::time::Instant>,
}

/// A quit in progress: the tab (by `DocTab::uid`) whose "Save changes?" prompt was shown last.
#[derive(Debug, Default)]
struct QuitState {
    prompted: Option<u64>,
}

/// Unsaved private-key content, which the session never keeps: quitting would lose it without asking.
fn lost_on_quit(tab: &DocTab) -> bool {
    tab.holds_private_key()
        && tab.restore_failed.is_none()
        && (tab.is_dirty() || (tab.path.is_none() && tab.doc.is_some()))
}

pub(crate) enum ReadFailure {
    /// Over the input cap; the size in bytes, as far as it is known.
    TooLarge(usize),
    Io(std::io::Error),
}

impl std::fmt::Display for ReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadFailure::TooLarge(size) => write!(f, "{}", InputError::TooLarge(*size)),
            ReadFailure::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Read a file, never more than `MAX_INPUT_BYTES` (also safe for files that report a length of 0).
pub(crate) fn read_capped(path: &Path) -> Result<Vec<u8>, ReadFailure> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(ReadFailure::Io)?;
    // The size the file reports, when it does; what was read otherwise.
    let reported = file.metadata().map_or(0, |m| m.len());
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(ReadFailure::Io)?;
    if bytes.len() > MAX_INPUT_BYTES {
        let size = usize::try_from(reported).unwrap_or(usize::MAX);
        Err(ReadFailure::TooLarge(size.max(bytes.len())))
    } else {
        Ok(bytes)
    }
}

fn decode_unsaved(b64: &str) -> Result<Vec<u8>, ReadFailure> {
    if b64.len() > MAX_INPUT_BYTES * 4 / 3 + 4 {
        return Err(ReadFailure::TooLarge(b64.len() / 4 * 3));
    }
    let bytes = Base64::decode_vec(b64).map_err(|_| {
        ReadFailure::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the stored data is damaged",
        ))
    })?;
    if bytes.len() > MAX_INPUT_BYTES {
        Err(ReadFailure::TooLarge(bytes.len()))
    } else {
        Ok(bytes)
    }
}

/// Whether two paths name the same file: equal, or equal once links and `.`/`..` are resolved.
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// An empty input tab standing in for a session entry that couldn't be restored.
fn failed_tab(st: &state::SessionTab, reason: &ReadFailure) -> DocTab {
    let mut tab = DocTab::new_input(st.name.clone());
    tab.path = st.path.clone();
    tab.input_error = Some(format!(
        "\"{}\" couldn't be restored: {}.",
        st.name,
        reason.to_string().trim_end_matches('.')
    ));
    tab.restore_failed = Some(st.clone());
    tab
}

impl RustyApp {
    pub fn new(cc: &eframe::CreationContext, args: Args) -> Self {
        let config_dir = directories::ProjectDirs::from("dev", "rusty-asn1", "Rusty ASN.1")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_default();
        let mut app = Self::new_for_test(&cc.egui_ctx, config_dir);
        app.text_clipboard = crate::workbench::actions::TextClipboard::System;
        app.hider = crate::commands::AppHider::System;
        app.pki.roots = std::sync::Arc::new(pki_core::trust::OsRoots);
        app.pki.fetcher = std::sync::Arc::new(pki_core::fetch::HttpFetcher::default());
        app.pki.jobs = crate::pki::JobRunner::Threaded;
        app.pending_files = args.files;
        for path in std::mem::take(&mut app.pending_files) {
            app.open_path(&path);
        }
        if let Some(last) = app.settings.workspaces.last.clone().filter(|p| p.is_dir()) {
            crate::workspace::open_at(&mut app, &last);
        }
        app
    }

    pub fn new_for_test(ctx: &egui::Context, config_dir: PathBuf) -> Self {
        egui_extras::install_image_loaders(ctx);
        fonts::install(ctx);
        // ⌘Q is the Quit command (commands.rs), which waits while a dialog is open; egui's own would not.
        ctx.options_mut(|o| o.quit_shortcuts.clear());
        let settings = Settings::load(&config_dir);
        theme::apply(ctx, settings.theme);
        let mut app = Self {
            screen: Screen::Workbench,
            tabs: Vec::new(),
            active: None,
            oids: OidRegistry::builtin(),
            schemas: SchemaSet::bundled(),
            settings,
            toasts: Vec::new(),
            pending_files: Vec::new(),
            config_dir,
            clipboard: None,
            clipboard_private: false,
            text_clipboard: crate::workbench::actions::TextClipboard::Fake(None),
            hider: crate::commands::AppHider::Fake(0),
            tool_input: None,
            tool_input_seq: 0,
            tools: Default::default(),
            pki: crate::pki::PkiState::new(
                std::sync::Arc::new(pki_core::trust::FixedRoots(Vec::new())),
                std::sync::Arc::new(pki_core::fetch::OfflineFetcher),
                crate::pki::JobRunner::Inline,
            ),
            ws: Default::default(),
            clock: None,
            palette: None,
            ctx: ctx.clone(),
            save_dialog: None,
            close_prompt: None,
            untitled_counter: 0,
            quit: None,
            quit_approved: false,
            session_pending: false,
            session_since: None,
            last_save_error: None,
        };
        app.load_user_oids();
        app.restore_session();
        app
    }

    fn load_user_oids(&mut self) {
        if self
            .oids
            .load_user(&self.config_dir.join("oids.user.json"))
            .is_err()
        {
            self.toast("Your saved OID names couldn't be read and were not loaded.");
        }
    }

    fn restore_session(&mut self) {
        for st in state::load_session(&self.config_dir) {
            let selected = st.selected.clone().map(NodePath);
            let text_size = st.unsaved_text.as_ref().map_or(0, String::len);
            let mut tab = if text_size > MAX_INPUT_BYTES {
                // Text over the input cap is dropped, so it is never written back either.
                let kept = state::SessionTab {
                    unsaved_text: None,
                    ..st.clone()
                };
                failed_tab(&kept, &ReadFailure::TooLarge(text_size))
            } else if let Some(b64) = &st.unsaved_b64 {
                match decode_unsaved(b64) {
                    Ok(bytes) => {
                        let mut tab = self.restore_unsaved(&st, bytes);
                        tab.dirty_outside_history = true;
                        tab
                    }
                    Err(reason) => failed_tab(&st, &reason),
                }
            } else if let Some(b64) = &st.unparsed_b64 {
                // Opened again from the same bytes, so the tab is as it was.
                match decode_unsaved(b64) {
                    Ok(bytes) => {
                        DocTab::from_bytes(st.name.clone(), bytes, st.path.clone(), &self.schemas)
                    }
                    Err(reason) => failed_tab(&st, &reason),
                }
            } else if let Some(path) = st.path.clone().filter(|p| p.is_file()) {
                match read_capped(&path) {
                    Ok(bytes) => {
                        DocTab::from_bytes(st.name.clone(), bytes, Some(path), &self.schemas)
                    }
                    Err(reason) => failed_tab(&st, &reason),
                }
            } else if st.unsaved_text.is_some() {
                let mut tab = DocTab::new_input(st.name.clone());
                tab.path = st.path.clone();
                tab
            } else {
                let location = st
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                self.toast(format!(
                    "\"{}\" is no longer at {location} and was not restored.",
                    st.name
                ));
                continue;
            };
            if let Some(text) = &st.unsaved_text
                && tab.restore_failed.is_none()
            {
                // Parsing again brings back the error the text was saved with.
                tab.input_text = text.clone();
                tab.input_unapplied = true;
                // The text is the content now, not the bytes the tab was opened from.
                tab.unparsed_bytes = None;
                tab.view = crate::workbench::TabView::Input;
                crate::workbench::input_panel::apply_input(&mut tab, &self.schemas);
            }
            tab.selected = selected.filter(|p| {
                tab.doc
                    .as_ref()
                    .is_some_and(|d| d.tree().by_path(p).is_some())
            });
            self.tabs.push(tab);
        }
        if !self.tabs.is_empty() {
            self.active = Some(0);
        }
    }

    /// A tab for unsaved bytes from the session. They are the document's DER, so they are parsed as they are,
    /// never sniffed for text, and Save keeps writing the stored format. Sessions from before the bytes were
    /// always DER may hold input text instead: that is decoded as on open.
    fn restore_unsaved(&self, st: &state::SessionTab, bytes: Vec<u8>) -> DocTab {
        match asn1_core::document::Document::from_bytes(bytes.clone()) {
            Ok(doc) => DocTab::from_document(
                st.name.clone(),
                doc,
                st.path.clone(),
                st.format.map_or(InputFormat::Der, Into::into),
                st.pem_labels.clone(),
                &self.schemas,
            ),
            Err(_) => DocTab::from_bytes(st.name.clone(), bytes, st.path.clone(), &self.schemas),
        }
    }

    /// The current time for certificate checks: the test clock, else the real one.
    pub fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.clock.unwrap_or_else(chrono::Utc::now)
    }

    /// Hand element bytes to the tools (View hashes).
    pub fn set_tool_input(&mut self, title: String, bytes: Vec<u8>) {
        self.tool_input = Some((title, bytes));
        self.tool_input_seq += 1;
    }

    /// Add a toast; it is shown for a few seconds at the bottom right.
    pub fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast {
            text: text.into(),
            shown_at: None,
        });
    }

    /// Record that the open tabs changed, so the session is autosaved shortly.
    pub fn mark_session_changed(&mut self) {
        self.session_pending = true;
        self.session_since = None;
    }

    fn session_tabs(&self) -> Vec<state::SessionTab> {
        self.tabs
            .iter()
            .filter_map(|tab| {
                if let Some(original) = &tab.restore_failed {
                    let restorable = original.path.is_some()
                        || original.unsaved_b64.is_some()
                        || original.unsaved_text.is_some()
                        || original.unparsed_b64.is_some();
                    return restorable.then(|| original.clone());
                }
                let selected = tab.selected.as_ref().map(|p| p.0.clone());
                let unsaved = tab.path.is_none() || tab.is_dirty();
                let doc_unsaved = tab.path.is_none() || tab.doc_is_dirty();
                if tab.holds_private_key() {
                    // Private keys never go into the session file: keep only a clean, saved file's path.
                    if unsaved {
                        return None;
                    }
                    return Some(state::SessionTab {
                        name: tab.name.clone(),
                        path: tab.path.clone(),
                        selected,
                        ..Default::default()
                    });
                }
                let mut stored = state::SessionTab {
                    name: tab.name.clone(),
                    path: tab.path.clone(),
                    selected,
                    ..Default::default()
                };
                if let Some(doc) = tab.doc.as_ref().filter(|_| doc_unsaved) {
                    stored.unsaved_b64 = Some(Base64::encode_string(doc.bytes()));
                    stored.format = Some(tab.format.into());
                    stored.pem_labels = tab.pem_labels.clone();
                }
                // Text the document doesn't hold: typed and not parsing, or all an untitled tab has.
                let text_only = tab.doc.is_none() && tab.path.is_none();
                // Text over the input cap could never be restored: it is not kept.
                let fits = tab.input_text.len() <= MAX_INPUT_BYTES;
                let unparsed = tab
                    .unparsed_bytes
                    .as_ref()
                    .filter(|b| text_only && !b.is_empty() && b.len() <= MAX_INPUT_BYTES);
                if let Some(bytes) = unparsed {
                    // Untouched bytes that didn't parse: kept as they are, not as lossy text.
                    stored.unparsed_b64 = Some(Base64::encode_string(bytes));
                } else if !tab.input_text.is_empty()
                    && fits
                    && (tab.has_unapplied_input() || text_only)
                {
                    stored.unsaved_text = Some(tab.input_text.clone());
                }
                let restorable = stored.path.is_some()
                    || stored.unsaved_b64.is_some()
                    || stored.unsaved_text.is_some()
                    || stored.unparsed_b64.is_some();
                restorable.then_some(stored)
            })
            .collect()
    }

    /// Parse text typed in the input view whose debounced re-parse hasn't run yet, so what the text holds (a
    /// private key, say) is known before the session is written.
    fn apply_pending_input(&mut self) {
        for tab in &mut self.tabs {
            if tab.input_edited_at.is_some() {
                crate::workbench::input_panel::reparse(tab, &self.schemas);
            }
        }
    }

    pub fn save_session_now(&mut self) {
        self.apply_pending_input();
        self.session_pending = false;
        self.session_since = None;
        if let Err(e) = state::save_session(&self.config_dir, &self.session_tabs()) {
            self.toast_save_error(format!("Couldn't save your session: {e}."));
        }
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.settings.save(&self.config_dir) {
            self.toast_save_error(format!("Couldn't save settings: {e}."));
        }
    }

    /// Save failures toast at most once a minute, so a read-only disk doesn't spam.
    fn toast_save_error(&mut self, text: String) {
        let due = self
            .last_save_error
            .is_none_or(|t| t.elapsed().as_secs_f64() >= SAVE_ERROR_INTERVAL);
        if due {
            self.last_save_error = Some(std::time::Instant::now());
            self.toast(text);
        }
    }

    /// Whether a modal dialog is open; the document behind it then ignores the keyboard.
    pub fn modal_open(&self) -> bool {
        self.close_prompt.is_some()
            || self.save_dialog.is_some()
            || self.palette.is_some()
            || self.ws.transfer.modal_open()
            || self.ws.keys.modal_open()
            || self.ws.templates.modal_open()
            || self.pki.certs.modal_open()
            || self.pki.resign.is_some()
    }

    /// Open decoded-or-not bytes as a new tab and activate it.
    pub fn open_bytes(&mut self, name: String, bytes: Vec<u8>, path: Option<PathBuf>) {
        self.tabs
            .push(DocTab::from_bytes(name, bytes, path, &self.schemas));
        self.active = Some(self.tabs.len() - 1);
        self.screen = Screen::Workbench;
        self.mark_session_changed();
    }

    /// Read a file and open it, or explain with a toast why it can't be opened.
    pub fn open_path(&mut self, path: &Path) {
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        // A second tab on the same file would let each overwrite the other's saves: focus the open one. A tab
        // that failed to restore holds nothing of the file, so the file is read into it instead, unless a
        // healthy tab has the file too.
        let on_file = |t: &DocTab| t.path.as_deref().is_some_and(|p| same_file(p, &path));
        let healthy = self
            .tabs
            .iter()
            .position(|t| on_file(t) && t.restore_failed.is_none());
        let open = self.tabs.iter().position(on_file);
        if let Some(index) = healthy {
            self.active = Some(index);
            self.screen = Screen::Workbench;
            self.settings.push_recent(path);
            self.save_settings();
            return;
        }
        match read_capped(&path) {
            Ok(bytes) => {
                self.settings.push_recent(path.clone());
                self.save_settings();
                match open {
                    Some(index) => {
                        self.tabs[index] =
                            DocTab::from_bytes(name, bytes, Some(path), &self.schemas);
                        self.active = Some(index);
                        self.screen = Screen::Workbench;
                        self.mark_session_changed();
                    }
                    None => self.open_bytes(name, bytes, Some(path)),
                }
            }
            Err(reason @ ReadFailure::TooLarge(_)) => self.toast(reason.to_string()),
            Err(ReadFailure::Io(e)) => self.toast(format!("Couldn't open {name}: {e}.")),
        }
    }

    /// Autosave once the session has been quiet for a moment.
    fn autosave(&mut self, ctx: &egui::Context) {
        if !self.session_pending {
            return;
        }
        let now = ctx.input(|i| i.time);
        let since = *self.session_since.get_or_insert(now);
        if now - since >= AUTOSAVE_DELAY {
            self.save_session_now();
        } else {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(
                AUTOSAVE_DELAY - (now - since),
            ));
        }
    }

    /// Open a new empty input-text document and make it active.
    pub fn new_input_tab(&mut self) {
        self.untitled_counter += 1;
        self.tabs.push(DocTab::new_input(format!(
            "Untitled {}",
            self.untitled_counter
        )));
        self.active = Some(self.tabs.len() - 1);
        self.screen = Screen::Workbench;
    }

    /// Open a new input-text document named "Pasted text", with the editor focused.
    pub fn new_pasted_tab(&mut self) {
        let mut tab = DocTab::new_input("Pasted text");
        tab.focus_input = true;
        self.tabs.push(tab);
        self.active = Some(self.tabs.len() - 1);
        self.screen = Screen::Workbench;
        self.mark_session_changed();
    }

    /// Close a tab and keep `active` pointing at a sensible neighbour.
    pub fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs.remove(index);
        self.mark_session_changed();
        self.active = match self.active {
            _ if self.tabs.is_empty() => None,
            Some(a) if a > index => Some(a - 1),
            Some(a) if a == index => Some(index.min(self.tabs.len() - 1)),
            other => other,
        };
    }

    pub fn set_theme(&mut self, ctx: &egui::Context, pref: ThemePref) {
        self.settings.theme = pref;
        theme::apply(ctx, pref);
        self.save_settings();
    }
}

impl RustyApp {
    /// The window was asked to close. Unsaved private keys are never kept in the session, so each one is
    /// offered for saving first; everything else is recovered from the session.
    fn close_requested(&mut self, ctx: &egui::Context) {
        if self.quit_approved {
            return;
        }
        self.apply_pending_input();
        // Unsaved template edits first; the close is asked for again once they are dealt with.
        if self.ws.templates.dirty() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::workspace::templates_view::ask_before(
                self,
                crate::workspace::templates_view::Pending::Quit,
            );
            return;
        }
        if !self.tabs.iter().any(lost_on_quit) {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        self.palette = None;
        self.screen = Screen::Workbench;
        self.quit.get_or_insert_with(QuitState::default);
    }

    /// Ask about the next unsaved private-key tab, or close the window once none is left. A tab still there
    /// after its prompt (Cancel, or a save that didn't happen) stops the quit.
    fn continue_quit(&mut self, ctx: &egui::Context) {
        if self.quit.is_none() || self.modal_open() {
            return;
        }
        let next = self.tabs.iter().find(|t| lost_on_quit(t)).map(|t| t.uid);
        let Some(quit) = self.quit.as_mut() else {
            return;
        };
        match next {
            None => {
                self.quit = None;
                self.quit_approved = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Some(uid) if quit.prompted == Some(uid) => self.quit = None,
            Some(uid) => {
                quit.prompted = Some(uid);
                if let Some(index) = self.tabs.iter().position(|t| t.uid == uid) {
                    self.active = Some(index);
                }
                self.close_prompt = Some(uid);
                ctx.request_repaint();
            }
        }
    }
}

impl eframe::App for RustyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if ctx.input(|i| i.viewport().close_requested()) {
            self.close_requested(&ctx);
        }
        self.continue_quit(&ctx);
        shell::show(self, ui);
        self.continue_quit(&ctx);
        self.autosave(&ctx);
    }

    fn on_exit(&mut self) {
        self.save_session_now();
    }
}
