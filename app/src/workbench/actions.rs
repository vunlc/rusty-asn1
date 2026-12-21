//! Everything the tree's context menu, the toolbar and the details pane ask for, handled in one place with
//! access to the whole app: edits, clipboard, new tabs, saving and the dialogs that go with them.
//!
//! Actions name elements by path. Node ids are resolved when an action runs and never kept across an edit.

use super::details::{AddForm, node_title};
use super::input_panel;
use super::save::{self, SaveFormat, file_name, original_format, save_element, save_tab};
use super::tab::{DocTab, LoadFailure};
use crate::app::{RustyApp, Screen, ToolKind, same_file};
use asn1_core::convert::{BinaryFormat, encode_as};
use asn1_core::document::{Document, EditError, InsertPos};
use asn1_core::encode::encode_tlv;
use asn1_core::input::{InputFormat, decode_text};
use asn1_core::schema::SchemaSet;
use asn1_core::tag::Tag;
use asn1_core::tree::{NodeId, NodePath};
use egui::{Key, RichText, TextEdit};
use std::path::Path;

/// Why Save refuses while the input view shows text that doesn't parse.
const INPUT_HAS_ERROR: &str = "The input text has an error. Fix it or undo it before saving.";

/// Where an inserted or pasted element goes, relative to the target element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Before,
    After,
    LastChild,
}

#[derive(Debug, Clone, PartialEq)]
pub enum NodeAction {
    Expand(NodePath),
    Collapse(NodePath),
    CopyHex(NodePath),
    CopyBase64(NodePath),
    CopyElement(NodePath),
    Cut(NodePath),
    Paste(Place, NodePath),
    /// Open the add-element form for this element.
    AddElement(NodePath),
    Insert(Place, NodePath, Vec<u8>),
    Delete(NodePath),
    ParseNested(NodePath),
    SaveElementAs(NodePath),
    ViewHashes(NodePath),
    /// Set a primitive element's content; with a different `tag`, the element is retagged too.
    Apply {
        path: NodePath,
        tag: Option<Tag>,
        content: Vec<u8>,
    },
    Undo,
    Redo,
    Save,
    SaveAs,
}

/// The format choices of the Save As dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChoice {
    Der,
    Pem,
    Hex,
    Base64,
}

impl FormatChoice {
    fn name(self) -> &'static str {
        match self {
            FormatChoice::Der => "DER",
            FormatChoice::Pem => "PEM",
            FormatChoice::Hex => "Hex",
            FormatChoice::Base64 => "Base64",
        }
    }

    fn of(format: InputFormat) -> Self {
        match format {
            InputFormat::Der => FormatChoice::Der,
            InputFormat::Pem => FormatChoice::Pem,
            InputFormat::Hex => FormatChoice::Hex,
            InputFormat::Base64 => FormatChoice::Base64,
        }
    }
}

pub enum SaveTarget {
    /// The whole document of the tab with this `DocTab::uid`; the tab is closed after a successful save when
    /// `close_after`. If the tab has gone by then, nothing is written.
    Tab { uid: u64, close_after: bool },
    /// One element's bytes. The tab is not changed.
    Element {
        name: String,
        bytes: Vec<u8>,
        private: bool,
    },
}

/// The Save As dialog: a format, then the system file dialog.
pub struct SaveDialog {
    pub target: SaveTarget,
    pub choice: FormatChoice,
    pub label: String,
    /// The file name the system dialog suggests, without extension.
    stem: String,
}

impl SaveDialog {
    fn format(&self) -> SaveFormat {
        match self.choice {
            FormatChoice::Der => SaveFormat::Der,
            FormatChoice::Pem => SaveFormat::Pem(self.label.trim().to_owned()),
            FormatChoice::Hex => SaveFormat::Hex,
            FormatChoice::Base64 => SaveFormat::Base64,
        }
    }

    fn label_ok(&self) -> bool {
        let label = self.label.trim();
        self.choice != FormatChoice::Pem
            || (!label.is_empty()
                && !label.contains('-')
                && label.chars().all(|c| c.is_ascii_graphic() || c == ' '))
    }
}

/// Where pasted text comes from: the system clipboard, or an in-memory stand-in so tests never touch the real one.
#[derive(Debug, Clone)]
pub enum TextClipboard {
    System,
    Fake(Option<String>),
}

impl TextClipboard {
    /// Text on the clipboard, if any. Without a system clipboard (as in CI) there is none.
    pub fn text(&self) -> Option<String> {
        match self {
            Self::System => {
                // The system clipboard isn't safe to use from several threads at once.
                static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let _guard = LOCK
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                arboard::Clipboard::new()
                    .ok()?
                    .get_text()
                    .ok()
                    .filter(|t| !t.trim().is_empty())
            }
            Self::Fake(text) => text.clone().filter(|t| !t.trim().is_empty()),
        }
    }

    /// Whether the clipboard holds text; the system clipboard is asked at most once a second.
    pub fn has_text(&self, ctx: &egui::Context) -> bool {
        if matches!(self, Self::Fake(_)) {
            return self.text().is_some();
        }
        let id = egui::Id::NULL.with("system_clipboard_has_text");
        let now = ctx.input(|i| i.time);
        if let Some((at, has)) = ctx.data(|d| d.get_temp::<(f64, bool)>(id))
            && now - at < 1.0
        {
            return has;
        }
        let has = self.text().is_some();
        ctx.data_mut(|d| d.insert_temp(id, (now, has)));
        has
    }
}

fn hex_text(bytes: &[u8]) -> Option<String> {
    encode_as(bytes, &BinaryFormat::HexSpaced).ok()
}

/// `{error}` in sentence case, without a trailing full stop.
fn error_text(e: &std::io::Error) -> String {
    let text = e.to_string();
    let mut chars = text.chars();
    let lowered = match (chars.next(), chars.clone().next()) {
        (Some(first), Some(second)) if first.is_uppercase() && !second.is_uppercase() => {
            first.to_lowercase().chain(chars).collect()
        }
        _ => text.clone(),
    };
    lowered.trim_end_matches('.').to_owned()
}

/// Everything derived from the old tree is dropped; the selection follows `select` when given.
pub fn finish_edit(tab: &mut DocTab, schemas: &SchemaSet, select: Option<NodeId>) {
    tab.doc_changed();
    tab.prune_expansion();
    tab.relabel(schemas);
    if let Some(id) = select {
        tab.select(id);
    }
}

/// Run an edit on a tab's document. The closure returns whether anything changed and what to select.
/// Returns whether the document changed.
fn edit(
    app: &mut RustyApp,
    index: usize,
    f: impl FnOnce(&mut Document) -> Result<(bool, Option<NodeId>), EditError>,
) -> bool {
    let Some(tab) = app.tabs.get_mut(index) else {
        return false;
    };
    let Some(doc) = tab.doc.as_mut() else {
        return false;
    };
    match f(doc) {
        Ok((true, select)) => {
            finish_edit(tab, &app.schemas, select);
            app.mark_session_changed();
            true
        }
        Ok((false, _)) => false,
        Err(e) => {
            app.toast(e.to_string());
            false
        }
    }
}

fn insert(app: &mut RustyApp, index: usize, place: Place, path: &NodePath, bytes: Vec<u8>) -> bool {
    edit(app, index, |doc| {
        let Some(id) = doc.tree().by_path(path) else {
            return Ok((false, None));
        };
        let pos = match place {
            Place::Before => InsertPos::Before(id),
            Place::After => InsertPos::After(id),
            Place::LastChild => InsertPos::LastChild(id),
        };
        doc.insert(pos, bytes).map(|id| (true, Some(id)))
    })
}

fn delete(app: &mut RustyApp, index: usize, path: &NodePath) -> bool {
    edit(app, index, |doc| {
        let Some(id) = doc.tree().by_path(path) else {
            return Ok((false, None));
        };
        doc.delete(id)?;
        // Select what took its place: the next sibling, else the previous one, else the parent.
        let tree = doc.tree();
        let mut before = path.clone();
        let select = tree.by_path(path).or_else(|| {
            let last = before.0.last_mut()?;
            if *last > 0 {
                *last -= 1;
                tree.by_path(&before)
            } else {
                before.0.pop();
                tree.by_path(&before)
            }
        });
        Ok((true, select))
    })
}

/// The element's bytes and its title (`{tab} › {label or type}`).
fn element(app: &RustyApp, index: usize, path: &NodePath) -> Option<(Vec<u8>, String, NodeId)> {
    let tab = app.tabs.get(index)?;
    let doc = tab.doc.as_ref()?;
    let id = doc.tree().by_path(path)?;
    let title = format!("{} › {}", tab.name, node_title(tab, doc.tree(), id));
    Some((doc.element_bytes(id).to_vec(), title, id))
}

pub fn handle(app: &mut RustyApp, index: usize, action: NodeAction, ctx: &egui::Context) {
    if index >= app.tabs.len() {
        return;
    }
    match action {
        NodeAction::Undo | NodeAction::Redo => undo_redo(app, index, action == NodeAction::Undo),
        NodeAction::Save => save(app, index, false, false),
        NodeAction::SaveAs => save(app, index, true, false),
        NodeAction::Apply { path, tag, content } => {
            edit(app, index, |doc| {
                let Some(id) = doc.tree().by_path(&path) else {
                    return Ok((false, None));
                };
                match tag.filter(|t| *t != doc.tree().node(id).tag) {
                    Some(tag) => doc
                        .replace_element(id, encode_tlv(&tag, &content))
                        .map(|id| (true, Some(id))),
                    None => doc.set_content(id, content).map(|changed| (changed, None)),
                }
            });
        }
        NodeAction::Insert(place, path, bytes) => {
            insert(app, index, place, &path, bytes);
        }
        NodeAction::Delete(path) => {
            delete(app, index, &path);
        }
        NodeAction::Paste(place, path) => {
            let (bytes, private) = match app.clipboard.clone() {
                Some(bytes) => (bytes, app.clipboard_private),
                None => {
                    let Some(text) = app.text_clipboard.text() else {
                        return;
                    };
                    match decode_text(&text) {
                        Ok(decoded) => (decoded.bytes, text.contains("PRIVATE KEY")),
                        Err(e) => return app.toast(LoadFailure::Decode(e).message()),
                    }
                }
            };
            // Key material pasted into a tab makes it a private-key tab, so it stays out of the session file.
            if insert(app, index, place, &path, bytes) && private {
                app.tabs[index].derived_private = true;
            }
        }
        NodeAction::Cut(path) => {
            let Some((bytes, ..)) = element(app, index, &path) else {
                return;
            };
            let private = app.tabs[index].holds_private_key();
            // The clipboards change only once the element is really gone.
            if delete(app, index, &path) {
                set_clipboard(app, ctx, bytes, private);
            }
        }
        NodeAction::CopyElement(path) => {
            if let Some((bytes, ..)) = element(app, index, &path) {
                let private = app.tabs[index].holds_private_key();
                set_clipboard(app, ctx, bytes, private);
            }
        }
        NodeAction::CopyHex(path) => {
            if let Some(text) = element(app, index, &path).and_then(|(bytes, ..)| hex_text(&bytes))
            {
                ctx.copy_text(text);
            }
        }
        NodeAction::CopyBase64(path) => {
            if let Some(text) = element(app, index, &path)
                .and_then(|(b, ..)| encode_as(&b, &BinaryFormat::Base64).ok())
            {
                ctx.copy_text(text);
            }
        }
        NodeAction::Expand(ref path) | NodeAction::Collapse(ref path) => {
            let tab = &mut app.tabs[index];
            let Some(id) = tab.doc.as_ref().and_then(|d| d.tree().by_path(path)) else {
                return;
            };
            if matches!(action, NodeAction::Expand(_)) {
                tab.expand_subtree(id);
            } else {
                tab.collapse_subtree(id);
            }
        }
        NodeAction::AddElement(path) => {
            let tab = &mut app.tabs[index];
            tab.selected = Some(path.clone());
            tab.add_form = Some(AddForm::new(path, tab.doc_generation));
        }
        NodeAction::ParseNested(path) => {
            let Some((_, title, id)) = element(app, index, &path) else {
                return;
            };
            let tab = &app.tabs[index];
            let Some(doc) = &tab.doc else { return };
            if !super::details::can_parse_nested(doc.tree(), id) {
                return;
            }
            let node = doc.tree().node(id);
            let skip = usize::from(node.tag.number == 3);
            let content = doc.content_bytes(id)[skip..].to_vec();
            let private = tab.holds_private_key();
            app.open_bytes(title, content, None);
            if let Some(new) = app.tabs.last_mut() {
                new.derived_private = private;
            }
        }
        NodeAction::SaveElementAs(path) => {
            let Some((bytes, _, id)) = element(app, index, &path) else {
                return;
            };
            let tab = &app.tabs[index];
            let Some(doc) = &tab.doc else { return };
            let stem = node_title(tab, doc.tree(), id);
            app.save_dialog = Some(SaveDialog {
                target: SaveTarget::Element {
                    name: stem.clone(),
                    bytes,
                    private: tab.holds_private_key(),
                },
                choice: FormatChoice::Der,
                label: save::default_pem_label(tab),
                stem: file_stem(&stem),
            });
        }
        NodeAction::ViewHashes(path) => {
            if let Some((bytes, title, _)) = element(app, index, &path) {
                app.set_tool_input(title, bytes);
                app.screen = Screen::Tool(ToolKind::Hashes);
            }
        }
    }
}

/// Put an element on the internal clipboard, and its hex on the system clipboard.
fn set_clipboard(app: &mut RustyApp, ctx: &egui::Context, bytes: Vec<u8>, private: bool) {
    if let Some(text) = hex_text(&bytes) {
        ctx.copy_text(text);
    }
    app.clipboard = Some(bytes);
    app.clipboard_private = private;
}

fn undo_redo(app: &mut RustyApp, index: usize, undo: bool) {
    let Some(tab) = app.tabs.get_mut(index) else {
        return;
    };
    let Some(doc) = tab.doc.as_mut() else { return };
    let (possible, done) = if undo {
        (doc.can_undo(), doc.undo())
    } else {
        (doc.can_redo(), doc.redo())
    };
    if done {
        finish_edit(tab, &app.schemas, None);
        if let Some(id) = tab.selected_id() {
            tab.select(id);
        }
        app.mark_session_changed();
    } else if possible {
        app.toast(if undo {
            "Couldn't undo the last edit."
        } else {
            "Couldn't redo the edit."
        });
    }
}

/// A file name made from an element or tab name.
fn file_stem(name: &str) -> String {
    let mut stem = String::new();
    for c in name.chars() {
        let c = if c.is_alphanumeric() || "-.".contains(c) {
            c
        } else {
            '_'
        };
        if !(c == '_' && stem.ends_with('_')) {
            stem.push(c);
        }
    }
    let stem = stem.trim_matches('_').to_owned();
    if stem.is_empty() {
        "element".into()
    } else {
        stem
    }
}

/// Save a tab: in its original format to its file, or through the Save As dialog when it has no file, its
/// format can't be kept, or `save_as`. With `close_after`, the tab closes once it is saved.
pub fn save(app: &mut RustyApp, index: usize, save_as: bool, close_after: bool) {
    let Some(tab) = app.tabs.get_mut(index) else {
        return;
    };
    if tab.input_edited_at.is_some() {
        input_panel::reparse(tab, &app.schemas);
    }
    if tab.has_unapplied_input() {
        app.toast(INPUT_HAS_ERROR);
        return;
    }
    if tab.doc.is_none() {
        app.toast("There is nothing to save yet: the input text isn't valid ASN.1.");
        return;
    }
    if !save_as && !tab.is_dirty() && tab.path.is_some() {
        // Already saved. Writing again would only normalise the file (line endings, wrapping, text around PEM).
        if close_after {
            app.close_tab(index);
        }
        return;
    }
    let quick = if save_as {
        None
    } else {
        tab.path.clone().zip(original_format(tab))
    };
    match quick {
        Some((path, format)) => {
            if write_tab(app, index, &path, format) && close_after {
                app.close_tab(index);
            }
        }
        None => {
            let stem = match &tab.path {
                Some(p) => p
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                None => file_stem(&tab.name),
            };
            app.save_dialog = Some(SaveDialog {
                target: SaveTarget::Tab {
                    uid: tab.uid,
                    close_after,
                },
                choice: FormatChoice::of(tab.format),
                label: save::default_pem_label(tab),
                stem,
            });
        }
    }
}

/// Write a tab to `path`. Returns whether it was saved; failures are reported with a toast.
pub fn write_tab(app: &mut RustyApp, index: usize, path: &Path, format: SaveFormat) -> bool {
    let Some(tab) = app.tabs.get_mut(index) else {
        return false;
    };
    if tab.has_unapplied_input() {
        app.toast(INPUT_HAS_ERROR);
        return false;
    }
    match save_tab(tab, path, format) {
        Ok(()) => {
            let (name, saved) = (tab.name.clone(), tab.path.clone());
            if let Some(saved) = saved {
                app.settings.push_recent(saved);
                app.save_settings();
            }
            app.mark_session_changed();
            app.toast(format!("Saved {name}"));
            true
        }
        Err(e) => {
            app.toast(format!(
                "Couldn't save {}: {}.",
                file_name(path),
                error_text(&e)
            ));
            false
        }
    }
}

/// Ask to close a tab; a tab with unsaved changes asks whether to save them first.
pub fn request_close(app: &mut RustyApp, index: usize) {
    if app.modal_open() {
        return;
    }
    if let Some(tab) = app.tabs.get_mut(index)
        && tab.input_edited_at.is_some()
    {
        input_panel::reparse(tab, &app.schemas);
    }
    match app.tabs.get(index) {
        Some(tab) if tab.is_dirty() => app.close_prompt = Some(tab.uid),
        Some(_) => app.close_tab(index),
        None => {}
    }
}

/// The current position of the tab with this uid, if it is still open.
fn tab_index(app: &RustyApp, uid: u64) -> Option<usize> {
    app.tabs.iter().position(|t| t.uid == uid)
}

/// The modal dialogs: "Save changes?" and Save As.
pub fn show_dialogs(app: &mut RustyApp, ctx: &egui::Context) {
    if let Some(uid) = app.close_prompt {
        close_prompt(app, ctx, uid);
    } else if app.save_dialog.is_some() {
        save_dialog(app, ctx);
    }
}

fn close_prompt(app: &mut RustyApp, ctx: &egui::Context, uid: u64) {
    let Some(index) = tab_index(app, uid) else {
        app.close_prompt = None;
        return;
    };
    let tab = &app.tabs[index];
    let name = tab.name.clone();
    #[derive(PartialEq)]
    enum Choice {
        Save,
        Discard,
        Cancel,
    }
    let mut choice = None;
    let modal = egui::Modal::new(egui::Id::NULL.with("close_prompt")).show(ctx, |ui| {
        ui.set_width(360.0);
        crate::pki::detail::dialog_title(ui, format!("Save changes to {name}?"));
        ui.add_space(4.0);
        ui.label("Your changes will be lost if you don't save them.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui
                .add(crate::pki::detail::primary_button("save", "Save"))
                .clicked()
            {
                choice = Some(Choice::Save);
            }
            if ui.button("Don't save").clicked() {
                choice = Some(Choice::Discard);
            }
            if ui.button("Cancel").clicked() {
                choice = Some(Choice::Cancel);
            }
        });
    });
    if choice.is_none() && modal.should_close() {
        choice = Some(Choice::Cancel);
    }
    let Some(choice) = choice else { return };
    app.close_prompt = None;
    match choice {
        Choice::Save => save(app, index, false, true),
        Choice::Discard => app.close_tab(index),
        Choice::Cancel => {}
    }
}

fn save_dialog(app: &mut RustyApp, ctx: &egui::Context) {
    let Some(dialog) = &mut app.save_dialog else {
        return;
    };
    let title = match &dialog.target {
        SaveTarget::Tab { .. } => "Save as".to_owned(),
        SaveTarget::Element { name, .. } => format!("Save {name} as"),
    };
    let (mut go, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("save_dialog")).show(ctx, |ui| {
        ui.set_width(360.0);
        crate::pki::detail::dialog_title(ui, title);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Format");
            for choice in [
                FormatChoice::Der,
                FormatChoice::Pem,
                FormatChoice::Hex,
                FormatChoice::Base64,
            ] {
                ui.radio_value(&mut dialog.choice, choice, choice.name());
            }
        });
        if dialog.choice == FormatChoice::Pem {
            ui.horizontal(|ui| {
                ui.label("Label");
                ui.add(TextEdit::singleline(&mut dialog.label).desired_width(220.0))
                    .accessible_name("PEM label");
            });
            if !dialog.label_ok() {
                ui.label(
                    RichText::new("Enter a label such as CERTIFICATE, without dashes.")
                        .color(ui.visuals().error_fg_color),
                );
            }
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            go = ui
                .add_enabled(
                    dialog.label_ok(),
                    crate::pki::detail::primary_button("save-as", "Save…"),
                )
                .clicked()
                || (dialog.label_ok() && ui.input(|i| i.key_pressed(Key::Enter)));
            cancel = ui.button("Cancel").clicked();
        });
    });
    if cancel || (!go && modal.should_close()) {
        app.save_dialog = None;
        return;
    }
    if !go {
        return;
    }
    let Some(dialog) = app.save_dialog.take() else {
        return;
    };
    let format = dialog.format();
    let picked = rfd::FileDialog::new()
        .set_file_name(format!("{}.{}", dialog.stem, format.extension()))
        .save_file();
    let Some(path) = picked else { return };
    complete_save(app, dialog.target, &path, format);
}

/// Write what the Save As dialog was opened for to the chosen `path`. A tab that has closed meanwhile is
/// never replaced by another: nothing is written.
pub fn complete_save(app: &mut RustyApp, target: SaveTarget, path: &Path, format: SaveFormat) {
    match target {
        SaveTarget::Tab { uid, close_after } => {
            let Some(index) = tab_index(app, uid) else {
                return;
            };
            if !write_tab(app, index, path, format) {
                return;
            }
            let saved = app.tabs[index].path.clone();
            if close_after {
                app.close_tab(index);
            }
            if let Some(saved) = saved {
                settle_other_tabs_on(app, uid, &saved);
            }
        }
        SaveTarget::Element { bytes, private, .. } => {
            match save_element(&bytes, path, &format, private) {
                Ok(()) => app.toast(format!("Saved {}", file_name(path))),
                Err(e) => app.toast(format!(
                    "Couldn't save {}: {}.",
                    file_name(path),
                    error_text(&e)
                )),
            }
        }
    }
}

/// After Save as onto `path`, a tab that already had the file open shows what was there before. A clean one is
/// closed, so the file is open once; one with unsaved changes is kept, and a toast says so.
fn settle_other_tabs_on(app: &mut RustyApp, uid: u64, path: &Path) {
    let mut kept = false;
    let mut i = 0;
    while i < app.tabs.len() {
        let tab = &mut app.tabs[i];
        if tab.uid != uid && tab.path.as_deref().is_some_and(|p| same_file(p, path)) {
            if tab.input_edited_at.is_some() {
                input_panel::reparse(tab, &app.schemas);
            }
            if !tab.is_dirty() {
                app.close_tab(i);
                continue;
            }
            kept = true;
        }
        i += 1;
    }
    if kept {
        app.toast(format!(
            "\"{}\" is also open in another tab with unsaved changes.",
            file_name(path)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: [u8; 5] = [0x30, 3, 2, 1, 1];

    fn app() -> (RustyApp, egui::Context, tempfile::TempDir) {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        app.open_bytes("t".into(), GOOD.to_vec(), None);
        (app, ctx, dir)
    }

    fn bytes(app: &RustyApp) -> Vec<u8> {
        app.tabs[0].doc.as_ref().unwrap().bytes().to_vec()
    }

    #[test]
    fn undo_after_set_content_restores_bytes_and_bumps_generation() {
        let (mut app, ctx, _dir) = app();
        let path = NodePath(vec![0, 0]);
        app.tabs[0].selected = Some(path.clone());
        let g0 = app.tabs[0].doc_generation;
        handle(
            &mut app,
            0,
            NodeAction::Apply {
                path: path.clone(),
                tag: None,
                content: vec![0x01, 0x00],
            },
            &ctx,
        );
        assert_eq!(bytes(&app), vec![0x30, 4, 2, 2, 1, 0]);
        let g1 = app.tabs[0].doc_generation;
        assert!(g1 > g0);
        assert_eq!(app.tabs[0].selected, Some(path.clone()));
        handle(&mut app, 0, NodeAction::Undo, &ctx);
        assert_eq!(bytes(&app), GOOD);
        assert!(app.tabs[0].doc_generation > g1);
        assert!(!app.tabs[0].is_dirty());
        handle(&mut app, 0, NodeAction::Redo, &ctx);
        assert_eq!(bytes(&app), vec![0x30, 4, 2, 2, 1, 0]);
    }

    #[test]
    fn unchanged_value_is_not_an_edit() {
        let (mut app, ctx, _dir) = app();
        let g0 = app.tabs[0].doc_generation;
        handle(
            &mut app,
            0,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: None,
                content: vec![0x01],
            },
            &ctx,
        );
        assert_eq!(app.tabs[0].doc_generation, g0);
        assert!(!app.tabs[0].is_dirty());
    }

    #[test]
    fn apply_with_new_tag_retags() {
        let (mut app, ctx, _dir) = app();
        let tag = Tag {
            class: asn1_core::tag::TagClass::Universal,
            constructed: false,
            number: 12,
        };
        handle(
            &mut app,
            0,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: Some(tag),
                content: b"A".to_vec(),
            },
            &ctx,
        );
        assert_eq!(bytes(&app), vec![0x30, 3, 0x0C, 1, b'A']);
        assert_eq!(app.tabs[0].selected, Some(NodePath(vec![0, 0])));
    }

    #[test]
    fn edit_errors_toast() {
        let (mut app, ctx, _dir) = app();
        handle(&mut app, 0, NodeAction::Delete(NodePath(vec![0])), &ctx);
        assert_eq!(
            app.toasts.last().unwrap().text,
            "Can't delete the only top-level element."
        );
        app.clipboard = Some(vec![0x02, 0x01]);
        handle(
            &mut app,
            0,
            NodeAction::Paste(Place::After, NodePath(vec![0, 0])),
            &ctx,
        );
        assert_eq!(
            app.toasts.last().unwrap().text,
            "The pasted data must be exactly one complete ASN.1 element."
        );
        assert_eq!(bytes(&app), GOOD);
    }

    #[test]
    fn delete_selects_the_neighbour_and_stale_paths_do_nothing() {
        let (mut app, ctx, _dir) = app();
        app.clipboard = Some(vec![0x05, 0x00]);
        handle(
            &mut app,
            0,
            NodeAction::Paste(Place::LastChild, NodePath(vec![0])),
            &ctx,
        );
        assert_eq!(bytes(&app), vec![0x30, 5, 2, 1, 1, 5, 0]);
        assert_eq!(app.tabs[0].selected, Some(NodePath(vec![0, 1])));
        handle(&mut app, 0, NodeAction::Delete(NodePath(vec![0, 1])), &ctx);
        assert_eq!(app.tabs[0].selected, Some(NodePath(vec![0, 0])));
        handle(&mut app, 0, NodeAction::Delete(NodePath(vec![0, 7])), &ctx);
        handle(&mut app, 3, NodeAction::Undo, &ctx);
        assert_eq!(bytes(&app), GOOD);
    }

    #[test]
    fn cut_copies_then_deletes() {
        let (mut app, ctx, _dir) = app();
        app.clipboard = Some(vec![0x05, 0x00]);
        handle(
            &mut app,
            0,
            NodeAction::Paste(Place::After, NodePath(vec![0, 0])),
            &ctx,
        );
        handle(&mut app, 0, NodeAction::Cut(NodePath(vec![0, 0])), &ctx);
        assert_eq!(app.clipboard, Some(vec![0x02, 0x01, 0x01]));
        assert_eq!(bytes(&app), vec![0x30, 2, 5, 0]);
    }

    #[test]
    fn save_writes_the_original_format_and_reports() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.pem");
        std::fs::write(
            &path,
            "-----BEGIN THING-----\nMAMCAQE=\n-----END THING-----\n",
        )
        .unwrap();
        app.open_path(&path);
        handle(
            &mut app,
            1,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: None,
                content: vec![5],
            },
            &ctx,
        );
        assert!(app.tabs[1].is_dirty());
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "-----BEGIN THING-----\nMAMCAQU=\n-----END THING-----\n"
        );
        assert!(!app.tabs[1].is_dirty());
        assert_eq!(app.toasts.last().unwrap().text, "Saved x.pem");
        // An untitled tab has nowhere to go: Save asks like Save As.
        handle(&mut app, 0, NodeAction::Save, &ctx);
        let uid = app.tabs[0].uid;
        assert!(
            matches!(app.save_dialog, Some(SaveDialog { target: SaveTarget::Tab { uid: u, close_after: false }, .. }) if u == uid)
        );
    }

    #[test]
    fn save_failure_toasts_and_keeps_the_tab_dirty() {
        let (mut app, ctx, dir) = app();
        handle(
            &mut app,
            0,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: None,
                content: vec![5],
            },
            &ctx,
        );
        let missing = dir.path().join("gone/x.der");
        assert!(!write_tab(&mut app, 0, &missing, SaveFormat::Der));
        let text = &app.toasts.last().unwrap().text;
        assert!(
            text.starts_with("Couldn't save x.der: ") && text.ends_with('.'),
            "{text}"
        );
        assert!(app.tabs[0].is_dirty());
    }

    #[test]
    fn parse_nested_from_a_private_key_stays_private() {
        let (mut app, ctx, _dir) = app();
        app.open_bytes(
            "k".into(),
            vec![0x30, 0x06, 0x04, 0x04, 0x05, 0x00, 0x05, 0x00],
            None,
        );
        app.tabs[1].pem_labels = vec!["PRIVATE KEY".into()];
        handle(
            &mut app,
            1,
            NodeAction::ParseNested(NodePath(vec![0, 0])),
            &ctx,
        );
        assert_eq!(app.tabs.len(), 3);
        assert!(app.tabs[2].holds_private_key());
    }

    #[test]
    fn a_closed_tab_never_redirects_its_save_to_another_tab() {
        let (mut app, ctx, dir) = app();
        app.open_bytes("other".into(), vec![0x05, 0x00], None);
        handle(
            &mut app,
            0,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: None,
                content: vec![5],
            },
            &ctx,
        );
        handle(&mut app, 0, NodeAction::Save, &ctx);
        let target = app.save_dialog.take().unwrap().target;
        // The tab goes ("Don't save" on another prompt, say) and "other" moves into its place.
        app.close_tab(0);
        assert_eq!(app.tabs[0].name, "other");
        let path = dir.path().join("chosen.der");
        complete_save(&mut app, target, &path, SaveFormat::Der);
        assert!(!path.exists());
        assert_eq!(app.tabs[0].name, "other");
        assert!(app.tabs[0].path.is_none());
    }

    /// Save as the untitled tab 0 onto `path`, which tab 1 already has open.
    fn save_as_onto_an_open_file(dirty: bool) -> (RustyApp, std::path::PathBuf, tempfile::TempDir) {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, [0x05, 0x00]).unwrap();
        app.open_path(&path);
        app.tabs[1].dirty_outside_history = dirty;
        handle(&mut app, 0, NodeAction::SaveAs, &ctx);
        let target = app.save_dialog.take().unwrap().target;
        complete_save(&mut app, target, &path, SaveFormat::Der);
        assert_eq!(std::fs::read(&path).unwrap(), GOOD);
        (app, path, dir)
    }

    #[test]
    fn save_as_onto_a_file_open_in_a_clean_tab_closes_that_tab() {
        let (app, path, _dir) = save_as_onto_an_open_file(false);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].path.as_deref(), Some(path.as_path()));
        assert_eq!(bytes(&app), GOOD);
        assert_eq!(app.active, Some(0));
        assert_eq!(app.toasts.last().unwrap().text, "Saved x.der");
    }

    #[test]
    fn save_as_onto_a_file_open_in_a_dirty_tab_keeps_both_and_says_so() {
        let (app, _path, _dir) = save_as_onto_an_open_file(true);
        assert_eq!(app.tabs.len(), 2);
        assert!(app.tabs[1].is_dirty());
        assert_eq!(
            app.toasts.last().unwrap().text,
            "\"x.der\" is also open in another tab with unsaved changes."
        );
    }

    #[test]
    fn close_prompt_follows_the_tab_not_its_position() {
        let (mut app, ctx, _dir) = app();
        app.open_bytes("other".into(), vec![0x05, 0x00], None);
        handle(
            &mut app,
            1,
            NodeAction::Apply {
                path: NodePath(vec![0]),
                tag: None,
                content: vec![],
            },
            &ctx,
        );
        app.tabs[1].dirty_outside_history = true;
        request_close(&mut app, 1);
        assert_eq!(app.close_prompt, Some(app.tabs[1].uid));
        // A second request while the prompt is open does nothing.
        request_close(&mut app, 0);
        assert_eq!(app.tabs.len(), 2);
    }

    #[test]
    fn pasting_a_private_key_element_makes_the_tab_private() {
        let (mut app, ctx, dir) = app();
        app.open_bytes("key".into(), vec![0x30, 0x03, 0x02, 0x01, 0x07], None);
        app.tabs[1].pem_labels = vec!["PRIVATE KEY".into()];
        handle(
            &mut app,
            1,
            NodeAction::CopyElement(NodePath(vec![0, 0])),
            &ctx,
        );
        assert!(app.clipboard_private);
        assert!(!app.tabs[0].holds_private_key());
        handle(
            &mut app,
            0,
            NodeAction::Paste(Place::After, NodePath(vec![0, 0])),
            &ctx,
        );
        assert_eq!(bytes(&app), vec![0x30, 6, 2, 1, 1, 2, 1, 7]);
        assert!(app.tabs[0].holds_private_key());
        app.save_session_now();
        let stored = crate::state::load_session(dir.path());
        assert!(stored.iter().all(|t| t.unsaved_b64.is_none()), "{stored:?}");
        // Copies out of the pasted-into tab stay private; copies from a plain tab don't.
        handle(
            &mut app,
            0,
            NodeAction::CopyElement(NodePath(vec![0, 0])),
            &ctx,
        );
        assert!(app.clipboard_private);
        app.open_bytes("plain".into(), GOOD.to_vec(), None);
        handle(
            &mut app,
            2,
            NodeAction::CopyElement(NodePath(vec![0, 0])),
            &ctx,
        );
        assert!(!app.clipboard_private);
    }

    #[test]
    fn saving_a_clean_file_leaves_it_untouched() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.pem");
        let original = "Some notes\r\n-----BEGIN THING-----\r\nMAMCAQE=\r\n-----END THING-----\r\n";
        std::fs::write(&path, original).unwrap();
        app.open_path(&path);
        let toasts = app.toasts.len();
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(app.toasts.len(), toasts);
        assert!(app.save_dialog.is_none());
        // Save As is still offered.
        handle(&mut app, 1, NodeAction::SaveAs, &ctx);
        assert!(app.save_dialog.is_some());
    }

    /// Replace a tab's input text as if typed, and re-parse it.
    fn type_input(app: &mut RustyApp, index: usize, text: &str) {
        let tab = &mut app.tabs[index];
        tab.input_text = text.into();
        input_panel::text_edited(tab, 0.0);
        input_panel::reparse(tab, &app.schemas);
    }

    #[test]
    fn editing_a_der_file_as_hex_still_saves_der() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, GOOD).unwrap();
        app.open_path(&path);
        input_panel::sync_input_text(&mut app.tabs[1]);
        assert_eq!(app.tabs[1].input_text, "30 03 02 01 01");
        type_input(&mut app, 1, "30 03 02 01 05");
        assert!(app.tabs[1].is_dirty());
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(std::fs::read(&path).unwrap(), vec![0x30, 3, 2, 1, 5]);
    }

    #[test]
    fn editing_a_pem_chain_as_text_keeps_its_blocks() {
        let (mut app, ctx, dir) = app();
        let pem = "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n-----BEGIN B-----\nMAMCAQI=\n-----END B-----\n";
        let path = dir.path().join("chain.pem");
        std::fs::write(&path, pem).unwrap();
        app.open_path(&path);
        input_panel::sync_input_text(&mut app.tabs[1]);
        assert_eq!(app.tabs[1].input_text, pem, "the text shows every block");
        // A whitespace-only edit changes nothing.
        type_input(&mut app, 1, &format!("{pem}\n"));
        assert!(!app.tabs[1].is_dirty());
        assert_eq!(app.tabs[1].pem_labels, vec!["A".to_owned(), "B".to_owned()]);
        // A real edit in the text saves as two blocks with the original labels.
        type_input(&mut app, 1, &pem.replace("MAMCAQI=", "MAMCAQU="));
        assert!(app.tabs[1].is_dirty());
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            pem.replace("MAMCAQI=", "MAMCAQU=")
        );
        // Text that no longer lines up with the labels makes Save ask.
        type_input(
            &mut app,
            1,
            "-----BEGIN A-----\nMAMCAQE=\n-----END A-----\n",
        );
        assert_eq!(original_format(&app.tabs[1]), None);
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert!(app.save_dialog.is_some());
    }

    const BAD_TEXT: &str = "30 03 02 01 zz";
    const INPUT_ERROR: &str = "The input text has an error. Fix it or undo it before saving.";

    #[test]
    fn unparseable_input_text_asks_before_closing() {
        let (mut app, _ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, GOOD).unwrap();
        app.open_path(&path);
        type_input(&mut app, 1, BAD_TEXT);
        assert!(app.tabs[1].input_error.is_some());
        assert!(app.tabs[1].is_dirty());
        request_close(&mut app, 1);
        assert_eq!(app.close_prompt, Some(app.tabs[1].uid));
        // Typed but not yet parsed: closing parses it first.
        app.close_prompt = None;
        app.new_input_tab();
        app.tabs[2].input_text = BAD_TEXT.into();
        input_panel::text_edited(&mut app.tabs[2], 0.0);
        request_close(&mut app, 2);
        assert_eq!(app.close_prompt, Some(app.tabs[2].uid));
    }

    #[test]
    fn unparseable_input_text_is_never_saved() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, GOOD).unwrap();
        app.open_path(&path);
        // Clean tab with a file: Save must not silently do nothing.
        type_input(&mut app, 1, BAD_TEXT);
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(app.toasts.last().unwrap().text, INPUT_ERROR);
        assert!(app.save_dialog.is_none());
        // Dirty tab: the last good document is not written while the text shows an error.
        type_input(&mut app, 1, "30 03 02 01 05");
        type_input(&mut app, 1, BAD_TEXT);
        handle(&mut app, 1, NodeAction::Save, &ctx);
        assert_eq!(app.toasts.last().unwrap().text, INPUT_ERROR);
        handle(&mut app, 1, NodeAction::SaveAs, &ctx);
        assert_eq!(app.toasts.last().unwrap().text, INPUT_ERROR);
        assert!(app.save_dialog.is_none());
        assert_eq!(std::fs::read(&path).unwrap(), GOOD);
        assert!(!app.toasts.iter().any(|t| t.text.starts_with("Saved")));
    }

    #[test]
    fn unparseable_input_text_survives_a_restart() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, GOOD).unwrap();
        app.open_path(&path);
        type_input(&mut app, 1, BAD_TEXT);
        app.save_session_now();
        let stored = crate::state::load_session(dir.path());
        let entry = stored.iter().find(|t| t.name == "x.der").unwrap();
        assert_eq!(entry.unsaved_text.as_deref(), Some(BAD_TEXT));
        assert_eq!(entry.unsaved_b64, None, "the document itself is unchanged");
        let again = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        let tab = again.tabs.iter().find(|t| t.name == "x.der").unwrap();
        assert_eq!(tab.input_text, BAD_TEXT);
        assert!(tab.input_error.is_some());
        assert!(tab.is_dirty());
        assert_eq!(tab.view, super::super::TabView::Input);
        assert_eq!(tab.doc.as_ref().unwrap().bytes(), &GOOD);
    }

    #[test]
    fn opening_an_open_file_focuses_its_tab() {
        let (mut app, ctx, dir) = app();
        let path = dir.path().join("x.der");
        std::fs::write(&path, GOOD).unwrap();
        app.open_path(&path);
        handle(
            &mut app,
            1,
            NodeAction::Apply {
                path: NodePath(vec![0, 0]),
                tag: None,
                content: vec![5],
            },
            &ctx,
        );
        app.active = Some(0);
        // The same file by another spelling of its path.
        app.open_path(&dir.path().join(".").join("x.der"));
        assert_eq!(app.tabs.len(), 2, "no second tab for the same file");
        assert_eq!(app.active, Some(1));
        assert!(
            app.tabs[1].is_dirty(),
            "the open tab and its edits are kept"
        );
    }

    #[test]
    fn untitled_text_adopts_the_typed_format() {
        let (mut app, _ctx, _dir) = app();
        app.new_input_tab();
        type_input(
            &mut app,
            1,
            "-----BEGIN THING-----\nMAMCAQE=\n-----END THING-----\n",
        );
        assert_eq!(app.tabs[1].format, InputFormat::Pem);
        assert_eq!(app.tabs[1].pem_labels, vec!["THING".to_owned()]);
    }

    #[test]
    fn failed_cut_keeps_the_clipboard() {
        let (mut app, ctx, _dir) = app();
        app.clipboard = Some(vec![0x05, 0x00]);
        handle(&mut app, 0, NodeAction::Cut(NodePath(vec![0])), &ctx);
        assert_eq!(
            app.toasts.last().unwrap().text,
            "Can't delete the only top-level element."
        );
        assert_eq!(app.clipboard, Some(vec![0x05, 0x00]));
        assert_eq!(bytes(&app), GOOD);
    }

    #[test]
    fn io_errors_read_as_sentences() {
        let e = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Permission denied (os error 13)",
        );
        assert_eq!(error_text(&e), "permission denied (os error 13)");
        let e = std::io::Error::other("PEM block too long.");
        assert_eq!(error_text(&e), "PEM block too long");
    }

    #[test]
    fn file_stems_are_safe() {
        assert_eq!(file_stem("x.pem › [0]"), "x.pem_0");
        assert_eq!(file_stem("tbsCertificate"), "tbsCertificate");
        assert_eq!(file_stem("[1]"), "1");
        assert_eq!(file_stem("›"), "element");
    }
}
