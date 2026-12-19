//! Hashes of the selected element: the whole element and its value only.

use super::{copy_icon, empty_state, header};
use crate::app::RustyApp;
use asn1_core::document::Document;
use asn1_core::hash::{HashAlg, digest_hex};
use asn1_core::tree::NodePath;
use egui::{Grid, Label, RichText, Ui};

#[derive(Default)]
pub struct HashesState {
    pub(super) cache: Option<HashCache>,
}

#[derive(PartialEq)]
struct HashKey {
    /// The tab's uid; 0 for an element handed over by "View hashes".
    uid: u64,
    generation: u64,
    path: Option<NodePath>,
    title: String,
}

pub(super) struct HashCache {
    key: HashKey,
    title: String,
    /// Per algorithm: (name, whole element, value only).
    rows: Vec<(&'static str, String, Option<String>)>,
}

/// The bytes after the header of the element at the start of `element`; `None` if it can't be parsed.
fn value_of(element: &[u8]) -> Option<Vec<u8>> {
    Document::from_bytes(element.to_vec()).ok().and_then(|doc| {
        doc.tree()
            .roots
            .first()
            .map(|&r| doc.content_bytes(r).to_vec())
    })
}

/// A key, a title, the whole element and (if it can be found) its value.
type Source = (HashKey, String, Vec<u8>, Option<Vec<u8>>);

/// The element to hash: its title, whole bytes and value bytes, with the key they were taken under.
fn source(app: &RustyApp) -> Option<Source> {
    if let Some((title, bytes)) = &app.tool_input {
        let key = HashKey {
            uid: 0,
            generation: 0,
            path: None,
            title: title.clone(),
        };
        return Some((key, title.clone(), bytes.clone(), value_of(bytes)));
    }
    let tab = app.active.and_then(|i| app.tabs.get(i))?;
    let doc = tab.doc.as_ref()?;
    let id = tab.selected_id()?;
    let title = format!("{} › {}", tab.name, doc.tree().node(id).tag.display_name());
    let key = HashKey {
        uid: tab.uid,
        generation: tab.doc_generation,
        path: tab.selected.clone(),
        title: String::new(),
    };
    Some((
        key,
        title,
        doc.element_bytes(id).to_vec(),
        Some(doc.content_bytes(id).to_vec()),
    ))
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut HashesState) {
    header(ui, "Hashes", |_| {});
    // Cheap check first: only build the element bytes when the cache can't answer.
    let wanted = wanted_key(app);
    let Some(wanted) = wanted else {
        empty_state(ui, "Select an element in the workbench to see its hashes.");
        return;
    };
    if st.cache.as_ref().is_none_or(|c| c.key != wanted) {
        let Some((key, title, whole, value)) = source(app) else {
            empty_state(ui, "Select an element in the workbench to see its hashes.");
            return;
        };
        let rows = HashAlg::ALL
            .iter()
            .map(|&a| {
                (
                    a.name(),
                    digest_hex(a, &whole),
                    value.as_ref().map(|v| digest_hex(a, v)),
                )
            })
            .collect();
        st.cache = Some(HashCache { key, title, rows });
    }
    let Some(cache) = &st.cache else { return };
    ui.label(RichText::new(&cache.title).strong());
    ui.add_space(8.0);
    let cell_width = ((ui.available_width() - 110.0) / 2.0 - 40.0).max(160.0);
    let mut copied = None;
    Grid::new("hash_table").num_columns(3).spacing([16.0, 10.0]).show(ui, |ui| {
        ui.label(RichText::new("Algorithm").weak());
        ui.label(RichText::new("Whole element").weak());
        ui.label(RichText::new("Value only").weak());
        ui.end_row();
        for (name, whole, value) in &cache.rows {
            ui.label(*name);
            for (which, hex) in [("whole element", Some(whole)), ("value only", value.as_ref())] {
                ui.horizontal(|ui| {
                    ui.set_max_width(cell_width);
                    match hex {
                        Some(hex) => {
                            if copy_icon(ui, &format!("Copy {name} {which}")) {
                                copied = Some(hex.clone());
                            }
                            ui.add(Label::new(RichText::new(hex).monospace().size(12.0)).wrap());
                        }
                        None => {
                            ui.label("—")
                                .on_hover_text("This element couldn't be parsed, so its value can't be hashed.");
                        }
                    }
                });
            }
            ui.end_row();
        }
    });
    if let Some(text) = copied {
        ui.ctx().copy_text(text);
        app.toast("Copied");
    }
}

/// What the cache key would be for the current source, without hashing anything.
fn wanted_key(app: &RustyApp) -> Option<HashKey> {
    if let Some((title, _)) = &app.tool_input {
        return Some(HashKey {
            uid: 0,
            generation: 0,
            path: None,
            title: title.clone(),
        });
    }
    let tab = app.active.and_then(|i| app.tabs.get(i))?;
    tab.selected_id()?;
    Some(HashKey {
        uid: tab.uid,
        generation: tab.doc_generation,
        path: tab.selected.clone(),
        title: String::new(),
    })
}
