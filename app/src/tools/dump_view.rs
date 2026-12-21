//! Text dump: the active document as OpenSSL-style or certutil-style text.

use super::{empty_state, icon_button};
use crate::app::RustyApp;
use crate::workbench::save::{file_name, write_file_atomic};
use asn1_core::dump::{dump_certutil, dump_openssl};
use egui::{RichText, TextStyle, Ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DumpFormat {
    #[default]
    OpenSsl,
    Certutil,
}

#[derive(Default)]
pub struct DumpState {
    pub format: DumpFormat,
    cache: Option<DumpCache>,
}

/// The dump text of one document generation, with the start of each line.
struct DumpCache {
    key: (u64, u64, DumpFormat),
    text: String,
    lines: Vec<usize>,
}

impl DumpCache {
    fn line(&self, i: usize) -> &str {
        let start = self.lines[i];
        let end = self.lines.get(i + 1).copied().unwrap_or(self.text.len());
        self.text[start..end].trim_end_matches(['\n', '\r'])
    }
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend(
        text.match_indices('\n')
            .map(|(i, _)| i + 1)
            .filter(|&i| i < text.len()),
    );
    if text.is_empty() {
        starts.clear();
    }
    starts
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut DumpState) {
    let key = app
        .active
        .and_then(|i| app.tabs.get(i))
        .filter(|t| t.doc.is_some())
        .map(|t| (t.uid, t.doc_generation, st.format));
    let mut save = false;
    let mut copy = false;
    let subtitle = key
        .and(app.active.and_then(|i| app.tabs.get(i)))
        .map(|t| format!("of {}", t.name));
    super::header_with(ui, "Text dump", subtitle.as_deref(), |ui| {
        if key.is_some() {
            save = ui.add(icon_button(ui, "save-as", "Save as…")).clicked();
            copy = ui.add(icon_button(ui, "copy", "Copy")).clicked();
        }
    });
    let Some(key) = key else {
        empty_state(ui, "Open a file in the workbench to see its text dump.");
        return;
    };
    ui.horizontal(|ui| {
        ui.selectable_value(&mut st.format, DumpFormat::OpenSsl, "OpenSSL");
        ui.selectable_value(&mut st.format, DumpFormat::Certutil, "certutil");
    });
    let key = (key.0, key.1, st.format);
    if st.cache.as_ref().is_none_or(|c| c.key != key) {
        let Some(doc) = app
            .active
            .and_then(|i| app.tabs.get(i))
            .and_then(|t| t.doc.as_ref())
        else {
            return;
        };
        let text = match st.format {
            DumpFormat::OpenSsl => dump_openssl(doc.tree(), doc.bytes(), &app.oids),
            DumpFormat::Certutil => dump_certutil(doc.tree(), doc.bytes(), &app.oids),
        };
        st.cache = Some(DumpCache {
            key,
            lines: line_starts(&text),
            text,
        });
    }
    let Some(cache) = &st.cache else { return };
    if copy {
        ui.ctx().copy_text(cache.text.clone());
        app.toast("Copied");
    }
    if save {
        save_dump(app, &cache.text);
    }
    let row_height = ui.text_style_height(&TextStyle::Monospace);
    egui::ScrollArea::both()
        .auto_shrink([false, false])
        .show_rows(ui, row_height, cache.lines.len(), |ui, rows| {
            for i in rows {
                ui.add(egui::Label::new(RichText::new(cache.line(i)).monospace()).extend());
            }
        });
}

fn save_dump(app: &mut RustyApp, text: &str) {
    let Some(tab) = app.active.and_then(|i| app.tabs.get(i)) else {
        return;
    };
    let stem = std::path::Path::new(&tab.name)
        .file_stem()
        .map_or_else(|| "dump".to_owned(), |s| s.to_string_lossy().into_owned());
    let private = tab.holds_private_key();
    let Some(path) = rfd::FileDialog::new()
        .add_filter("Text", &["txt"])
        .set_file_name(format!("{stem}.txt"))
        .save_file()
    else {
        return;
    };
    let name = file_name(&path);
    match write_file_atomic(&path, text.as_bytes(), private) {
        Ok(()) => app.toast(format!("Saved {name}")),
        Err(e) => app.toast(format!("Couldn't save {name}: {e}.")),
    }
}
