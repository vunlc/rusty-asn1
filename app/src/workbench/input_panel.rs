//! The input-text view: edit PEM, Base64 or hex and watch the structure follow.

use super::tab::LoadFailure;
use super::{DocTab, TabView, save};
use asn1_core::convert::{BinaryFormat, encode_as};
use asn1_core::document::Document;
use asn1_core::input::{InputFormat, decode_text};
use asn1_core::schema::SchemaSet;
use egui::{Button, FontId, TextEdit, Ui};

/// Re-parse this long after the last keystroke.
const DEBOUNCE_SECONDS: f64 = 0.3;
/// Documents above this size are inspected in the structure view only.
const MAX_EDITABLE_BYTES: usize = 1024 * 1024;
const TOO_LARGE: &str =
    "This document is too large to edit as text. Use the Structure view to inspect it.";

/// Note that the user typed: restart the debounce, and stop preserving a session entry that couldn't be restored.
pub(crate) fn text_edited(tab: &mut DocTab, now: f64) {
    tab.input_edited_at = Some(now);
    tab.input_unapplied = true;
    tab.restore_failed = None;
    tab.unparsed_bytes = None;
}

/// Parse the input text. On success the document is replaced (an edit of the bytes leaves the tab dirty) and
/// its schema labels recomputed, so a pasted key is known to be one at once; on failure the last good document
/// stays and `input_error` says why. Blank text changes nothing. Returns whether the document was replaced.
pub fn apply_input(tab: &mut DocTab, schemas: &SchemaSet) -> bool {
    if tab.input_text.trim().is_empty() {
        tab.input_error = None;
        tab.input_unapplied = false;
        return false;
    }
    let parsed = decode_text(&tab.input_text)
        .map_err(LoadFailure::Decode)
        .and_then(|decoded| {
            let doc =
                Document::from_bytes(decoded.bytes).map_err(|e| LoadFailure::Parse(e.message))?;
            Ok((doc, decoded.format, decoded.pem_labels))
        });
    let (doc, format, pem_labels) = match parsed {
        Ok(ok) => ok,
        Err(failure) => {
            tab.input_error = Some(failure.message());
            return false;
        }
    };
    let was_dirty = tab.doc_is_dirty();
    let changed = tab
        .doc
        .as_ref()
        .is_some_and(|old| old.bytes() != doc.bytes());
    let first = tab.doc.is_none();
    // The format Save writes belongs to the file: text typed for a file's document changes its bytes only.
    // Untitled documents (and files that didn't open) take the format of what was typed.
    if first || tab.path.is_none() {
        tab.format = format;
        tab.pem_labels = pem_labels;
    }
    tab.doc = Some(doc);
    tab.dirty_outside_history = if changed { true } else { was_dirty };
    tab.input_error = None;
    tab.input_unapplied = false;
    tab.doc_changed();
    if first {
        tab.expand_default();
    } else {
        tab.prune_expansion();
    }
    tab.input_generation = Some(tab.doc_generation);
    tab.relabel(schemas);
    true
}

/// Re-parse now, without waiting for the debounce. Returns whether the document was replaced.
pub fn reparse(tab: &mut DocTab, schemas: &SchemaSet) -> bool {
    tab.input_edited_at = None;
    apply_input(tab, schemas)
}

/// Regenerate the text from the document when the document changed since the text was made.
/// Text the user typed that doesn't parse (or hasn't been parsed yet) is never overwritten.
pub(crate) fn sync_input_text(tab: &mut DocTab) {
    let Some(doc) = &tab.doc else { return };
    if doc.bytes().len() > MAX_EDITABLE_BYTES || tab.input_edited_at.is_some() {
        return;
    }
    let stale = tab.input_generation != Some(tab.doc_generation);
    if !(tab.input_text.is_empty() || (stale && tab.input_error.is_none())) {
        return;
    }
    if let Some(text) = input_text_for(tab, doc) {
        tab.input_text = text;
        tab.input_generation = Some(tab.doc_generation);
    }
}

/// The document as text: what Save would write for a text format (every PEM block), spaced hex for DER.
fn input_text_for(tab: &DocTab, doc: &Document) -> Option<String> {
    let format = match (tab.format, save::original_format(tab)) {
        (InputFormat::Der, _) => return encode_as(doc.bytes(), &BinaryFormat::HexSpaced).ok(),
        (_, Some(format)) => format,
        // PEM blocks that no longer line up with the elements: one block under the first label.
        (_, None) => save::SaveFormat::Pem(save::default_pem_label(tab)),
    };
    let bytes = save::encode_for_save(doc.bytes(), Some(doc.tree()), &format).ok()?;
    String::from_utf8(bytes).ok()
}

/// The "Structure" / "Input text" switch at the top of a document. Leaving the input view applies a pending edit.
/// `pki` is the label of the third segment, shown when the document holds certificates, requests or CRLs.
pub fn view_switch(
    ui: &mut Ui,
    tab: &mut DocTab,
    schemas: &SchemaSet,
    pki: Option<&'static str>,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let has_doc = tab.doc.is_some();
        let tree = ui.add_enabled(
            has_doc,
            Button::new("Structure")
                .selected(tab.view == TabView::Tree)
                .frame_when_inactive(tab.view == TabView::Tree),
        );
        let input = ui.add(
            Button::new("Input text")
                .selected(tab.view == TabView::Input)
                .frame_when_inactive(tab.view == TabView::Input),
        );
        if let Some(label) = pki {
            let button = ui.add_enabled(
                has_doc,
                Button::new(label)
                    .selected(tab.view == TabView::Pki)
                    .frame_when_inactive(tab.view == TabView::Pki),
            );
            if button.clicked() && tab.view != TabView::Pki {
                if tab.input_edited_at.is_some() {
                    reparse(tab, schemas);
                }
                tab.view = TabView::Pki;
                changed = true;
            }
        }
        if tree.clicked() && tab.view != TabView::Tree {
            if tab.input_edited_at.is_some() {
                reparse(tab, schemas);
            }
            tab.view = TabView::Tree;
            changed = true;
        }
        if input.clicked() && tab.view != TabView::Input {
            tab.view = TabView::Input;
            sync_input_text(tab);
            changed = true;
        }
    });
    changed
}

/// The editor and, under it, the parse error. Returns whether the tab changed in a way the session should record.
pub fn show_input(ui: &mut Ui, tab: &mut DocTab, now: f64, schemas: &SchemaSet) -> bool {
    let mut changed = false;
    if tab
        .doc
        .as_ref()
        .is_some_and(|d| d.bytes().len() > MAX_EDITABLE_BYTES)
    {
        ui.label(TOO_LARGE);
        return false;
    }
    if tab
        .input_edited_at
        .is_some_and(|t| now - t >= DEBOUNCE_SECONDS)
    {
        changed |= reparse(tab, schemas);
    }

    if let Some(error) = &tab.input_error {
        // Above the text, where it is seen first, as a banner like the other errors.
        egui::Panel::top("input_error")
            .show_separator_line(false)
            .show(ui, |ui| {
                crate::shell::error_banner(ui, error);
                ui.add_space(4.0);
            });
    }
    let rows = ((ui.available_height() / 17.0) as usize).max(4);
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let editor = TextEdit::multiline(&mut tab.input_text)
                .font(FontId::monospace(13.0))
                .desired_width(f32::INFINITY)
                .desired_rows(rows)
                .lock_focus(true);
            let response = ui.add(editor);
            response.widget_info(|| {
                egui::WidgetInfo::text_edit(true, "", &tab.input_text, "Input text")
            });
            if std::mem::take(&mut tab.focus_input) {
                response.request_focus();
            }
            if response.changed() {
                text_edited(tab, now);
                changed = true;
            }
        });
    if let Some(t) = tab.input_edited_at {
        let remaining = (DEBOUNCE_SECONDS - (now - t)).max(0.01);
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs_f64(remaining));
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workbench::DocTab;

    const GOOD: [u8; 5] = [0x30, 3, 2, 1, 1];

    fn schemas() -> SchemaSet {
        SchemaSet::bundled()
    }

    fn apply(tab: &mut DocTab) -> bool {
        apply_input(tab, &schemas())
    }

    fn parsed(text: &str) -> DocTab {
        let mut tab = DocTab::new_input("t");
        tab.input_text = text.into();
        apply(&mut tab);
        tab
    }

    #[test]
    fn apply_input_parses_and_keeps_last_good_doc() {
        let mut tab = DocTab::new_input("t");
        tab.input_text = "MAMCAQE=".into();
        apply(&mut tab);
        assert_eq!(tab.doc.as_ref().unwrap().bytes(), &GOOD);
        tab.input_text = "%%".into();
        apply(&mut tab);
        assert_eq!(
            tab.input_error.as_deref(),
            Some(
                "This doesn't look like DER, PEM, Base64 or hex. Check the input format, or paste the data as hex."
            )
        );
        assert_eq!(tab.doc.as_ref().unwrap().bytes(), &GOOD);
    }

    #[test]
    fn parse_failure_after_decode_keeps_the_asn1_prefix() {
        let tab = parsed("1F");
        let msg = tab.input_error.unwrap();
        assert!(msg.starts_with("This doesn't look like ASN.1: "), "{msg}");
        assert!(
            msg.ends_with(". Check the input format, or paste the data as hex."),
            "{msg}"
        );
    }

    #[test]
    fn decode_failures_use_the_core_message() {
        use asn1_core::input::InputError;
        assert_eq!(
            LoadFailure::Decode(InputError::Empty).message(),
            "There is nothing to decode."
        );
        let large = LoadFailure::Decode(InputError::TooLarge(20 << 20)).message();
        assert_eq!(large, InputError::TooLarge(20 << 20).to_string());
        assert!(!large.contains("paste the data"));
    }

    #[test]
    fn reparse_with_different_bytes_leaves_tab_dirty() {
        let mut tab = parsed("MAMCAQE=");
        assert!(!tab.is_dirty(), "the first parse is not an edit");
        tab.input_text = "30 03 02 01 02".into();
        apply(&mut tab);
        assert!(tab.is_dirty());
    }

    #[test]
    fn reparse_with_identical_bytes_keeps_dirtiness() {
        let mut tab = parsed("MAMCAQE=");
        tab.input_text = "30 03 02 01 01".into();
        apply(&mut tab);
        assert!(!tab.is_dirty());
        tab.dirty_outside_history = true;
        tab.input_text = "MAMCAQE=".into();
        apply(&mut tab);
        assert!(tab.is_dirty());
    }

    #[test]
    fn editing_clears_restore_failed() {
        let mut tab = DocTab::new_input("t");
        tab.restore_failed = Some(crate::state::SessionTab {
            name: "t".into(),
            ..Default::default()
        });
        text_edited(&mut tab, 1.0);
        assert!(tab.restore_failed.is_none());
        assert_eq!(tab.input_edited_at, Some(1.0));
    }

    #[test]
    fn empty_text_clears_error_and_keeps_doc() {
        let mut tab = parsed("MAMCAQE=");
        tab.input_text = "%%".into();
        apply(&mut tab);
        assert!(tab.input_error.is_some());
        tab.input_text = "  \n".into();
        apply(&mut tab);
        assert!(tab.input_error.is_none());
        assert_eq!(tab.doc.as_ref().unwrap().bytes(), &GOOD);
    }

    #[test]
    fn der_document_regenerates_as_spaced_hex() {
        let schemas = asn1_core::schema::SchemaSet::bundled();
        let mut tab = DocTab::from_bytes("f", GOOD.to_vec(), None, &schemas);
        assert!(tab.input_text.is_empty());
        sync_input_text(&mut tab);
        assert_eq!(tab.input_text, "30 03 02 01 01");
    }

    #[test]
    fn pem_document_regenerates_as_pem() {
        let schemas = asn1_core::schema::SchemaSet::bundled();
        let pem = "-----BEGIN THING-----\nMAMCAQE=\n-----END THING-----\n";
        let mut tab = DocTab::from_bytes("f", pem.as_bytes().to_vec(), None, &schemas);
        sync_input_text(&mut tab);
        assert_eq!(tab.input_text, pem);
    }

    #[test]
    fn regeneration_never_overwrites_failing_text() {
        let mut tab = parsed("MAMCAQE=");
        tab.input_text = "%%".into();
        apply(&mut tab);
        tab.doc_changed(); // as if edited in the tree
        sync_input_text(&mut tab);
        assert_eq!(tab.input_text, "%%");
    }

    #[test]
    fn cleared_text_stays_empty_after_reparse() {
        let schemas = asn1_core::schema::SchemaSet::bundled();
        let mut tab = parsed("MAMCAQE=");
        tab.input_text.clear();
        text_edited(&mut tab, 0.0);
        reparse(&mut tab, &schemas);
        assert!(tab.input_text.is_empty());
        assert!(tab.input_edited_at.is_none());
    }

    #[test]
    fn regenerates_after_tree_edit() {
        let mut tab = parsed("MAMCAQE=");
        let id = tab.doc.as_ref().unwrap().tree().roots[0];
        let child = tab.doc.as_ref().unwrap().tree().node(id).children[0];
        tab.doc
            .as_mut()
            .unwrap()
            .set_content(child, vec![5])
            .unwrap();
        tab.doc_changed();
        sync_input_text(&mut tab);
        assert_eq!(tab.input_text, "MAMCAQU=\n", "keeps the Base64 format");
    }
}
