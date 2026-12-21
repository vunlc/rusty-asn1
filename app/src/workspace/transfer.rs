//! Moving items in and out of the workspace: Import… (with the password prompt), the Export panel, and the
//! Delete confirmation. Passwords and file contents that can hold private keys live in `Zeroizing` buffers,
//! and neither ever reaches a toast.
//!
//! Item and file names are raw data and escaped once here; messages from pki-core are display-ready and
//! shown as they are (ruling ESC).

use crate::app::{RustyApp, Screen, read_capped};
use crate::pki::{Job, spawn};
use crate::theme::Palette;
use crate::workbench::save::{file_name, write_file_atomic};
use egui::text::LayoutJob;
use egui::{Align, FontSelection, Key, RichText, TextEdit, Ui};
use pki_core::escape_text;
use pki_core::import::{self, ImportOutcome};
use pki_core::privkey::KeyError;
use pki_core::workspace::{ExportFormat, ItemId, KeyState, Workspace, WsFile, slug};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

const OPEN_FIRST: &str = "Open a workspace first, then import.";
const WRONG_PASSWORD: &str = "The password is wrong, or the file is damaged.";
const ENTER_PASSWORD: &str = "Enter a password.";
const MISMATCH: &str = "The passwords don't match.";
const KEY_LOCKED_NOTE: &str = "The key is locked. Unlock it on the Keys screen to include it.";
const CERTS_ONLY_NOTE: &str = "This file will hold certificates only.";
const LEGACY_NOTE: &str = "Uses 3DES and SHA-1, which older Windows and macOS versions need. Prefer \
                           the standard PKCS#12 when you can.";
const PANEL_WIDTH: f32 = 380.0;
/// Password fields hold at most this many characters…
const PASSWORD_CHARS: usize = 256;

/// …in a buffer allocated once, big enough for them in any UTF-8, so typing never reallocates it and leaves
/// no unwiped copy of a password behind.
fn secret_field() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(PASSWORD_CHARS * 4))
}

/// A file's bytes, which may hold private keys: wiped when the last copy is dropped.
type Raw = Arc<Zeroizing<Vec<u8>>>;
type ImportJob = Job<Result<ImportOutcome, KeyError>>;
type ExportBytes = Result<Zeroizing<Vec<u8>>, String>;

/// Imports, exports and deletions in progress.
#[derive(Default)]
pub struct TransferState {
    /// Files waiting for the import in progress to finish, by file name.
    queue: VecDeque<(String, Raw)>,
    import: Option<ImportRun>,
    /// The open Export panel.
    pub export: Option<ExportPanel>,
    /// The screen the Export panel was opened on; it closes when another screen is shown.
    export_screen: Option<Screen>,
    exporting: Option<ExportRun>,
    /// The item the Delete confirmation asks about.
    delete: Option<ItemId>,
}

impl TransferState {
    /// Whether an import or an export is running or waiting; switching workspaces cancels it.
    pub fn busy(&self) -> bool {
        self.exporting.is_some() || self.import.is_some() || !self.queue.is_empty()
    }

    /// Whether the password prompt or the Delete confirmation is open.
    pub fn modal_open(&self) -> bool {
        self.delete.is_some() || self.import.as_ref().is_some_and(|r| r.prompt.is_some())
    }
}

/// One file being imported.
struct ImportRun {
    /// The file name, as read (escaped when shown).
    file: String,
    raw: Raw,
    /// Reading the file; `None` while the password prompt waits for the user.
    job: Option<ImportJob>,
    prompt: Option<PasswordPrompt>,
}

struct PasswordPrompt {
    /// "PKCS#12 file" or "encrypted key".
    what: &'static str,
    field: Zeroizing<String>,
    /// The last password was wrong.
    wrong: bool,
    focus: bool,
}

/// The Export panel's choices.
pub struct ExportPanel {
    pub id: ItemId,
    pub format: ExportFormat,
    pub password: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub error: Option<String>,
}

/// An export that encrypts, running on a job.
struct ExportRun {
    job: Job<ExportBytes>,
    /// The item's name, as read.
    name: String,
    path: PathBuf,
    private: bool,
    /// What the file holds, for the toast: `held` of the export.
    held: &'static str,
}

/// Whether a PKCS#12 export of a certificate carries its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum P12Key {
    Included,
    Locked,
    Absent,
}

/// What a PKCS#12 export of `id` will hold besides certificates: the key when it is here and unlocked. An
/// encrypted key shows its public key only once unlocked, so with a locked key in the workspace and none
/// linked, the key may be that one.
fn p12_key(ws: &Workspace, id: &ItemId) -> P12Key {
    let linked = ws.cert(id).and_then(|c| c.key).and_then(|k| ws.key(&k));
    match linked {
        Some(k) if matches!(k.state, KeyState::Ready(_)) => P12Key::Included,
        Some(_) => P12Key::Locked,
        None if ws.keys.iter().any(|k| matches!(k.state, KeyState::Locked)) => P12Key::Locked,
        None => P12Key::Absent,
    }
}

/// The end of the export toast saying what the file holds; empty for formats that hold one thing.
fn held(ws: &Workspace, id: &ItemId, format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Pkcs12 { .. } if p12_key(ws, id) == P12Key::Included => {
            ", with its private key"
        }
        ExportFormat::Pkcs12 { .. } => ", certificates only",
        _ => "",
    }
}

/// Ask for a file with the system dialog and import it.
pub fn import_dialog(app: &mut RustyApp) {
    if app.ws.open.is_none() {
        app.toast(OPEN_FIRST);
        return;
    }
    let picked = rfd::FileDialog::new()
        .set_title("Import into workspace")
        .add_filter(
            "Keys, certificates, requests, CRLs, PKCS#7 and PKCS#12",
            &[
                "pem", "der", "crt", "cer", "key", "pub", "csr", "req", "crl", "p7b", "p7c", "p12",
                "pfx",
            ],
        )
        .add_filter("All files", &["*"])
        .pick_file();
    if let Some(path) = picked {
        import_path(app, &path);
    }
}

/// Read a file (at most 16 MiB) and import what it holds. The file isn't changed.
pub fn import_path(app: &mut RustyApp, path: &Path) {
    if app.ws.open.is_none() {
        app.toast(OPEN_FIRST);
        return;
    }
    let name = file_name(path);
    match read_capped(path) {
        Ok(bytes) => import_bytes(app, name, bytes),
        Err(crate::app::ReadFailure::TooLarge(_)) => app.toast(format!(
            "{} is larger than 16 MiB, so it can't be imported.",
            escape_text(&name)
        )),
        Err(crate::app::ReadFailure::Io(e)) => {
            app.toast(format!("Couldn't read {}: {e}.", escape_text(&name)))
        }
    }
}

/// Import a file's bytes: shared by the dialog, drops and the workbench's PKCS#12 view. Files are imported
/// one after the other; a protected one asks for its password first.
pub fn import_bytes(app: &mut RustyApp, name: String, raw: Vec<u8>) {
    let raw = Arc::new(Zeroizing::new(raw));
    if app.ws.open.is_none() {
        app.toast(OPEN_FIRST);
        return;
    }
    app.ws.transfer.queue.push_back((name, raw));
    pump(app);
}

/// Import the files dropped on a workspace screen.
pub fn import_dropped(app: &mut RustyApp, ctx: &egui::Context) {
    let dropped = ctx.input(|i| i.raw.dropped_files.clone());
    for file in dropped {
        let path = file.path();
        if path.is_file() {
            import_path(app, path);
            continue;
        }
        let name = path.file_name().map_or_else(
            || "Dropped file".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        match file.bytes() {
            Ok(bytes) => import_bytes(app, name, bytes),
            Err(e) => app.toast(format!("Couldn't read {}: {e}.", escape_text(&name))),
        }
    }
}

/// Collect a finished import and start the next queued one, as far as nothing waits for the user.
fn pump(app: &mut RustyApp) {
    loop {
        if let Some(run) = app.ws.transfer.import.as_mut() {
            let Some(job) = run.job.as_mut() else {
                return; // The password prompt is waiting.
            };
            let Some(result) = job.poll() else {
                return;
            };
            run.job = None;
            finish_import(app, result);
            continue;
        }
        let Some((file, raw)) = app.ws.transfer.queue.pop_front() else {
            return;
        };
        let job = read_job(app, &raw, None);
        app.ws.transfer.import = Some(ImportRun {
            file,
            raw,
            job: Some(job),
            prompt: None,
        });
    }
}

fn read_job(app: &RustyApp, raw: &Raw, password: Option<Zeroizing<String>>) -> ImportJob {
    let raw = raw.clone();
    spawn(&app.pki.jobs, &app.ctx, move || {
        import::import_bytes(&raw, password.as_ref().map(|p| p.as_str()))
    })
}

fn items(n: usize) -> String {
    if n == 1 {
        "1 item".to_owned()
    } else {
        format!("{n} items")
    }
}

fn finish_import(app: &mut RustyApp, result: Result<ImportOutcome, KeyError>) {
    let Some(run) = app.ws.transfer.import.as_mut() else {
        return;
    };
    let file = escape_text(&run.file);
    match result {
        Ok(ImportOutcome::NeedsPassword { what }) => {
            run.prompt = Some(PasswordPrompt {
                what,
                field: secret_field(),
                wrong: false,
                focus: true,
            });
        }
        Err(KeyError::WrongPassword) if run.prompt.is_some() => {
            if let Some(prompt) = run.prompt.as_mut() {
                prompt.wrong = true;
                // Replaced, so the old buffer is wiped as it is dropped.
                prompt.field = secret_field();
                prompt.focus = true;
            }
        }
        Err(e) => {
            app.ws.transfer.import = None;
            app.toast(format!("Couldn't import {file}. {e}"));
        }
        Ok(ImportOutcome::Done(imported)) => {
            app.ws.transfer.import = None;
            let now = app.now();
            let Some(ws) = app.ws.open.as_mut() else {
                app.toast(OPEN_FIRST);
                return;
            };
            match ws.import(imported, now) {
                Ok(summary) => {
                    let mut text = format!("Imported {} from {file}.", items(summary.added));
                    match summary.duplicates {
                        0 => {}
                        1 => text.push_str(" 1 was already in the workspace."),
                        d => text.push_str(&format!(" {d} were already in the workspace.")),
                    }
                    app.toast(text);
                    super::toast_notices(app, &summary.notices);
                }
                Err(e) => app.toast(format!("Couldn't import {file}. {e}")),
            }
            super::drain_notices(app);
        }
    }
}

/// Try the password for the file the prompt asks about.
pub fn submit_password(app: &mut RustyApp, password: &str) {
    let password = Zeroizing::new(password.to_owned());
    let Some(run) = app.ws.transfer.import.as_ref() else {
        return;
    };
    if run.prompt.is_none() || run.job.is_some() {
        return;
    }
    let job = read_job(app, &run.raw, Some(password));
    if let Some(run) = app.ws.transfer.import.as_mut() {
        run.job = Some(job);
    }
    pump(app);
}

/// Give up on the file the prompt asks about, and go on with the next.
fn cancel_import(app: &mut RustyApp) {
    app.ws.transfer.import = None;
    pump(app);
}

/// The export formats that apply to an item, in the order the panel lists them.
pub fn formats_for(ws: &Workspace, id: &ItemId) -> Vec<ExportFormat> {
    use ExportFormat::*;
    if ws.key(id).is_some() {
        vec![KeyPem, KeyDer, KeyEncrypted, PublicKeyPem, PublicKeyDer]
    } else if ws.cert(id).is_some() {
        vec![
            Pem,
            Der,
            PemChain,
            Pkcs7,
            Pkcs12 { legacy: false },
            Pkcs12 { legacy: true },
        ]
    } else if ws.csr(id).is_some() || ws.crl(id).is_some() {
        vec![Pem, Der]
    } else {
        Vec::new()
    }
}

/// Open the Export panel for an item, with `preset` chosen when it applies (else the first format).
pub fn open_export(app: &mut RustyApp, id: ItemId, preset: Option<ExportFormat>) {
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let formats = formats_for(ws, &id);
    let Some(&first) = formats.first() else {
        return;
    };
    let format = preset.filter(|f| formats.contains(f)).unwrap_or(first);
    app.ws.transfer.export = Some(ExportPanel {
        id,
        format,
        password: secret_field(),
        confirm: secret_field(),
        error: None,
    });
    app.ws.transfer.export_screen = Some(app.screen);
}

/// Export an item to `path`, and toast how it went. `Workspace::prepare_export` takes what the export needs
/// out of the workspace; the formats that encrypt then run on a job: with a threaded runner `Ok` means it
/// started, and the toast comes when it ends. A target inside the workspace folder is refused, so an export
/// can never replace a file the workspace keeps (a private key above all). Files that can hold a private key
/// are owner-only (0600) on Unix, also when they replace an existing file (`write_file_atomic`).
pub fn export_to(
    app: &mut RustyApp,
    id: ItemId,
    format: ExportFormat,
    password: Option<&str>,
    path: &Path,
) -> Result<(), String> {
    let Some(ws) = app.ws.open.as_ref() else {
        let e = "Open a workspace first, then export.".to_owned();
        app.toast(e.clone());
        return Err(e);
    };
    let name = ws.display_name(&id);
    let private = format.is_private();
    let held = held(ws, &id, format);
    if let Some(refusal) = inside_workspace(&ws.root, path) {
        return finish_export(app, &name, path, private, held, Err(refusal));
    }
    let task = match ws.prepare_export(&id, format) {
        Ok(task) => task,
        Err(e) => return finish_export(app, &name, path, private, held, Err(e.to_string())),
    };
    let run = |task: pki_core::workspace::ExportTask, password: Option<&str>| {
        task.run(password).map_err(|e| e.to_string())
    };
    if !format.needs_password() {
        let bytes = run(task, None);
        return finish_export(app, &name, path, private, held, bytes);
    }
    let password = password.map(|p| Zeroizing::new(p.to_owned()));
    let job = spawn(&app.pki.jobs, &app.ctx, move || {
        run(task, password.as_ref().map(|p| p.as_str()))
    });
    app.ws.transfer.exporting = Some(ExportRun {
        job,
        name,
        path: path.to_path_buf(),
        private,
        held,
    });
    poll_export(app).unwrap_or(Ok(()))
}

/// Where a path really points: links and `..` resolved as far as the folders exist.
fn resolved(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    match (abs.parent(), abs.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or(abs),
        _ => abs,
    }
}

/// The refusal for an export target inside the workspace folder, whose files the workspace manages.
fn inside_workspace(root: &Path, target: &Path) -> Option<String> {
    let root = resolved(root);
    resolved(target).starts_with(&root).then(|| {
        format!(
            "{} is in the workspace folder, where exporting could replace a file the workspace keeps. \
             Choose a folder outside the workspace.",
            escape_text(&file_name(target))
        )
    })
}

/// Collect a finished encrypting export.
fn poll_export(app: &mut RustyApp) -> Option<Result<(), String>> {
    let bytes = app.ws.transfer.exporting.as_mut()?.job.poll()?;
    let run = app.ws.transfer.exporting.take()?;
    Some(finish_export(
        app,
        &run.name,
        &run.path,
        run.private,
        run.held,
        bytes,
    ))
}

/// Write what an export made, toast how it went, and close the panel when it worked.
fn finish_export(
    app: &mut RustyApp,
    name: &str,
    path: &Path,
    private: bool,
    held: &str,
    bytes: ExportBytes,
) -> Result<(), String> {
    let result =
        bytes.and_then(|b| write_file_atomic(path, &b, private).map_err(|e| e.to_string()));
    let name = escape_text(name);
    match &result {
        Ok(()) => {
            app.toast(format!(
                "Exported {name} to {}{held}.",
                escape_text(&file_name(path))
            ));
            app.ws.transfer.export = None;
        }
        Err(e) => {
            app.toast(format!(
                "Couldn't export {name}: {}.",
                e.trim_end_matches('.')
            ));
            if let Some(panel) = app.ws.transfer.export.as_mut() {
                panel.error = Some(e.clone());
            }
        }
    }
    result
}

/// Open the Delete confirmation for an item. Nothing is deleted until `Delete` is clicked.
pub fn confirm_delete(app: &mut RustyApp, id: ItemId) {
    if app
        .ws
        .open
        .as_ref()
        .is_some_and(|ws| item_file(ws, &id).is_some())
    {
        app.ws.transfer.delete = Some(id);
    }
}

/// The file an item is in, and whether it is a key.
fn item_file<'a>(ws: &'a Workspace, id: &ItemId) -> Option<(&'a WsFile, bool)> {
    if let Some(k) = ws.key(id) {
        return Some((&k.file, true));
    }
    ws.cert(id)
        .map(|c| &c.file)
        .or_else(|| ws.csr(id).map(|c| &c.file))
        .or_else(|| ws.crl(id).map(|c| &c.file))
        .map(|f| (f, false))
}

/// Delete the item the confirmation asked about. It is permanent: there is no undo (ruling PF30).
pub fn delete_confirmed(app: &mut RustyApp) {
    let Some(id) = app.ws.transfer.delete.take() else {
        return;
    };
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let name = escape_text(&ws.display_name(&id));
    let result = ws.delete(&id);
    match result {
        Ok(()) => {
            app.toast(format!("Deleted {name}."));
            let ws = &mut app.ws;
            for selected in [
                &mut ws.keys.selected,
                &mut ws.requests.selected,
                &mut ws.crls.selected,
            ] {
                if *selected == Some(id) {
                    *selected = None;
                }
            }
            if ws.transfer.export.as_ref().is_some_and(|p| p.id == id) {
                ws.transfer.export = None;
            }
        }
        Err(e) => app.toast(format!(
            "Couldn't delete {name}: {}.",
            e.to_string().trim_end_matches('.')
        )),
    }
    super::drain_notices(app);
}

/// The password prompt, the Export panel and the Delete confirmation, while open. Also collects finished
/// imports and exports.
pub fn show_dialogs(ctx: &egui::Context, app: &mut RustyApp) {
    pump(app);
    poll_export(app);
    if app.ws.open.is_none() {
        return;
    }
    // A panel belongs to the screen it was opened on.
    if app.ws.transfer.export.is_some() && app.ws.transfer.export_screen != Some(app.screen) {
        app.ws.transfer.export = None;
    }
    export_panel(ctx, app);
    if app
        .ws
        .transfer
        .import
        .as_ref()
        .is_some_and(|r| r.prompt.is_some())
    {
        password_modal(ctx, app);
    } else if app.ws.transfer.delete.is_some() {
        delete_modal(ctx, app);
    }
}

fn crimson(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(Palette::PATINA.crimson)
}

fn title(ui: &mut Ui, text: String) {
    let color = ui.visuals().strong_text_color();
    ui.label(
        RichText::new(text)
            .font(egui::FontId::new(16.0, crate::fonts::semibold()))
            .color(color),
    );
}

fn password_modal(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(run) = app.ws.transfer.import.as_mut() else {
        return;
    };
    let running = run.job.is_some();
    let file = escape_text(&run.file);
    let Some(prompt) = run.prompt.as_mut() else {
        return;
    };
    let (mut submit, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("import_password")).show(ctx, |ui| {
        ui.set_width(380.0);
        title(ui, format!("Password for {file}"));
        ui.add_space(4.0);
        ui.label(format!("This {} is protected by a password.", prompt.what));
        ui.add_space(8.0);
        let field = ui
            .add(
                TextEdit::singleline(&mut *prompt.field)
                    .password(true)
                    .char_limit(PASSWORD_CHARS)
                    .desired_width(f32::INFINITY),
            )
            .accessible_name("Password");
        if prompt.focus {
            field.request_focus();
            prompt.focus = false;
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submit = true;
        }
        if prompt.wrong {
            ui.label(crimson(WRONG_PASSWORD));
        }
        if running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Importing…");
            });
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let import = crate::pki::detail::primary_button("import", "Import");
            if ui.add_enabled(!running, import).clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if modal.should_close() && !submit {
        cancel = true;
    }
    if cancel {
        cancel_import(app);
    } else if submit && !running {
        let password = Zeroizing::new(prompt.field.as_str().to_owned());
        submit_password(app, &password);
    }
}

fn delete_modal(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(id) = app.ws.transfer.delete else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let Some((file, is_key)) = item_file(ws, &id) else {
        app.ws.transfer.delete = None;
        return;
    };
    let name = escape_text(&ws.display_name(&id));
    let file = escape_text(&file.path.to_string_lossy());
    let (mut delete, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("delete_item")).show(ctx, |ui| {
        ui.set_width(420.0);
        title(ui, format!("Delete {name}?"));
        ui.add_space(4.0);
        let (before, after) = if is_key {
            (
                "The key file ",
                " will be deleted. This can't be undone, and anything signed with this key can no \
                 longer be renewed or re-signed here.",
            )
        } else {
            ("The file ", " will be deleted. This can't be undone.")
        };
        let mut job = LayoutJob::default();
        let color = ui.visuals().text_color();
        for (text, mono) in [(before, false), (file.as_str(), true), (after, false)] {
            let mut part = RichText::new(text).color(color);
            if mono {
                part = part.font(egui::FontId::monospace(13.0));
            }
            part.append_to(&mut job, ui.style(), FontSelection::Default, Align::Min);
        }
        ui.add(egui::Label::new(job).wrap());
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui
                .add(crate::pki::detail::danger_button("Delete"))
                .clicked()
            {
                delete = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if delete {
        delete_confirmed(app);
    } else if cancel || modal.should_close() {
        app.ws.transfer.delete = None;
    }
}

fn export_panel(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(mut panel) = app.ws.transfer.export.take() else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let formats = formats_for(ws, &panel.id);
    if formats.is_empty() {
        return; // The item is gone: the panel closes.
    }
    let name = ws.display_name(&panel.id);
    let key_note = p12_key(ws, &panel.id);
    let running = app.ws.transfer.exporting.is_some();
    let (mut save, mut close) = (false, false);
    super::side_panel(ctx, app, "export", PANEL_WIDTH, |ui| {
        close = super::panel_header(ui, &format!("Export {}", escape_text(&name)));
        for format in &formats {
            ui.radio_value(&mut panel.format, *format, format.label());
        }
        if panel.format == (ExportFormat::Pkcs12 { legacy: true }) {
            let weak = ui.visuals().weak_text_color();
            ui.add(egui::Label::new(RichText::new(LEGACY_NOTE).color(weak)).wrap());
        }
        // The main reason for a .p12 is the key: say when it won't be in the file.
        if matches!(panel.format, ExportFormat::Pkcs12 { .. }) {
            let note = match key_note {
                P12Key::Included => None,
                P12Key::Locked => Some(KEY_LOCKED_NOTE),
                P12Key::Absent => Some(CERTS_ONLY_NOTE),
            };
            if let Some(note) = note {
                ui.add_space(4.0);
                ui.add(egui::Label::new(note).wrap());
            }
        }
        if panel.format.needs_password() {
            ui.add_space(8.0);
            super::forms::field_label(ui, "Password");
            ui.add(
                TextEdit::singleline(&mut *panel.password)
                    .password(true)
                    .char_limit(PASSWORD_CHARS)
                    .desired_width(f32::INFINITY),
            )
            .accessible_name("Password");
            super::forms::field_label(ui, "Confirm password");
            ui.add(
                TextEdit::singleline(&mut *panel.confirm)
                    .password(true)
                    .char_limit(PASSWORD_CHARS)
                    .desired_width(f32::INFINITY),
            )
            .accessible_name("Confirm password");
        }
        if let Some(error) = &panel.error {
            ui.add_space(4.0);
            ui.add(egui::Label::new(crimson(error.as_str())).wrap());
        }
        if running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Exporting…");
            });
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let primary = crate::pki::detail::primary_button("export", "Save…");
            if ui.add_enabled(!running, primary).clicked() {
                save = true;
            }
            if ui.button("Cancel").clicked() {
                close = true;
            }
        });
    });
    if close {
        return;
    }
    if save {
        panel.error = check_passwords(&panel).err();
    }
    let ready = save && panel.error.is_none();
    let (id, format) = (panel.id, panel.format);
    let password = format.needs_password().then(|| panel.password.clone());
    app.ws.transfer.export = Some(panel);
    if ready {
        let picked = rfd::FileDialog::new()
            .set_title("Export")
            .set_file_name(format!("{}{}", slug(&name), format.extension()))
            .save_file();
        if let Some(path) = picked {
            // The result is toasted, and the panel closes or shows the error.
            let _ = export_to(
                app,
                id,
                format,
                password.as_ref().map(|p| p.as_str()),
                &path,
            );
        }
    }
}

/// The panel's passwords, when its format needs them.
fn check_passwords(panel: &ExportPanel) -> Result<(), String> {
    if !panel.format.needs_password() {
        return Ok(());
    }
    if panel.password.is_empty() {
        return Err(ENTER_PASSWORD.into());
    }
    if *panel.password != *panel.confirm {
        return Err(MISMATCH.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(password: &str, confirm: &str, format: ExportFormat) -> ExportPanel {
        ExportPanel {
            id: ItemId([0; 32]),
            format,
            password: Zeroizing::new(password.into()),
            confirm: Zeroizing::new(confirm.into()),
            error: None,
        }
    }

    #[test]
    fn passwords_are_checked_for_the_formats_that_encrypt() {
        let p12 = ExportFormat::Pkcs12 { legacy: false };
        assert_eq!(
            check_passwords(&panel("", "", p12)),
            Err(ENTER_PASSWORD.into())
        );
        assert_eq!(check_passwords(&panel("a", "b", p12)), Err(MISMATCH.into()));
        assert_eq!(check_passwords(&panel("a", "a", p12)), Ok(()));
        assert_eq!(
            check_passwords(&panel("", "", ExportFormat::KeyPem)),
            Ok(())
        );
    }
}
