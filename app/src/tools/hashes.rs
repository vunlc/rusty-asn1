//! Hashes of the selected element: the whole element and its value only.

use super::{copy_icon, empty_state};
use crate::app::RustyApp;
use asn1_core::document::Document;
use asn1_core::hash::{HashAlg, digest_hex};
use asn1_core::tree::NodePath;
use egui::{Label, RichText, Ui};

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
    super::header_with(ui, "Hashes", Some("of the selected element"), |_| {});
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
    // The two digest columns share the width. A digest too long for its column is cut short with "…"
    // (never wrapped mid-digest) and shows in full on hover; Copy puts the full digest on the clipboard.
    const NAME_WIDTH: f32 = 80.0;
    const GAP: f32 = 16.0;
    let cell_width = ((ui.available_width() - NAME_WIDTH - 2.0 * GAP) / 2.0).max(160.0);
    let row_height = 26.0;
    let cell = |ui: &mut Ui, width: f32, add: &mut dyn FnMut(&mut Ui)| {
        ui.allocate_ui_with_layout(
            egui::vec2(width, row_height),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_width(width);
                add(ui);
            },
        );
    };
    let mut copied = None;
    ui.spacing_mut().item_spacing.x = GAP;
    ui.horizontal(|ui| {
        cell(ui, NAME_WIDTH, &mut |ui| {
            ui.label(RichText::new("Algorithm").weak());
        });
        for title in ["Whole element", "Value only"] {
            cell(ui, cell_width, &mut |ui| {
                ui.label(RichText::new(title).weak());
            });
        }
    });
    ui.separator();
    for (name, whole, value) in &cache.rows {
        ui.horizontal(|ui| {
            cell(ui, NAME_WIDTH, &mut |ui| {
                ui.label(RichText::new(*name).strong());
            });
            for (which, hex) in [
                ("whole element", Some(whole)),
                ("value only", value.as_ref()),
            ] {
                cell(ui, cell_width, &mut |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    match hex {
                        Some(hex) => {
                            if copy_icon(ui, &format!("Copy {name} {which}")) {
                                copied = Some(hex.clone());
                            }
                            ui.add(
                                Label::new(RichText::new(hex).monospace().size(12.0)).truncate(),
                            )
                            .on_hover_text(hex);
                        }
                        None => {
                            ui.label("—").on_hover_text(
                                "This element couldn't be parsed, so its value can't be hashed.",
                            );
                        }
                    }
                });
            }
        });
    }
    ui.add_space(8.0);
    ui.label(
        RichText::new("Hex digests are lowercase. Copy puts the full digest on the clipboard.")
            .weak(),
    );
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
