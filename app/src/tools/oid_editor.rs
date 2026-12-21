//! OID dictionary: search, add, edit and delete names. Built-in entries are read-only.

use super::header;
use crate::app::RustyApp;
use crate::icons;
use asn1_core::oid::{OidSource, encode_oid};
use egui::{Button, Image, Label, RichText, TextEdit, Ui, vec2};

const FILE: &str = "oids.user.json";

#[derive(Default)]
pub struct OidState {
    pub query: String,
    /// The "Add OID" row is open: OID and name being typed.
    pub adding: Option<(String, String)>,
    /// A user entry being renamed: its OID and the new name.
    editing: Option<(String, String)>,
    error: Option<String>,
    /// Matching entries; rebuilt when the query or the dictionary changes.
    rows: Vec<(String, String, OidSource)>,
    rows_for: Option<String>,
    stale: bool,
}

/// The source of an entry as a pill: `built-in` in grey, `yours` in verdigris.
fn badge(ui: &mut Ui, source: OidSource) {
    let verdigris = crate::theme::Palette::PATINA.verdigris;
    let (text, color, fill) = match source {
        OidSource::Builtin => (
            "built-in",
            ui.visuals().weak_text_color(),
            ui.visuals().widgets.inactive.weak_bg_fill,
        ),
        OidSource::User => ("yours", verdigris, verdigris.gamma_multiply(0.15)),
    };
    egui::Frame::new()
        .fill(fill)
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(8, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(12.0).color(color));
        });
}

/// The widths of the table's columns: OID, Name (what the others leave), Source, and the edit and delete
/// buttons.
const OID_WIDTH: f32 = 220.0;
const SOURCE_WIDTH: f32 = 80.0;
const TOOLS_WIDTH: f32 = 140.0;

/// A table cell `width` wide, its contents left-aligned and centred vertically.
fn cell<R>(ui: &mut Ui, width: f32, height: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(width);
            add(ui)
        },
    )
    .inner
}

/// Write the user entries; open tabs redraw their previews.
fn persist(app: &mut RustyApp, st: &mut OidState) {
    st.stale = true;
    for tab in &mut app.tabs {
        tab.invalidate_rows();
    }
    let saved = serde_json::to_string_pretty(app.oids.user_entries())
        .map_err(std::io::Error::other)
        .and_then(|json| crate::state::write_atomic(&app.config_dir, FILE, json.as_bytes()));
    if let Err(e) = saved {
        app.toast(format!("Couldn't save your OIDs: {e}."));
    }
}

fn add(app: &mut RustyApp, st: &mut OidState, oid: &str, name: &str) -> bool {
    let (oid, name) = (oid.trim(), name.trim());
    if name.is_empty() {
        st.error = Some("Enter a name.".into());
    } else if encode_oid(oid).is_err() || app.oids.set_user(oid, name).is_err() {
        st.error = Some("Enter an OID such as 1.2.840.113549.1.1.11.".into());
    } else {
        st.error = None;
        persist(app, st);
        return true;
    }
    false
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut OidState) {
    let mut open_add = false;
    header(ui, "OID dictionary", |ui| {
        open_add = ui
            .add(crate::pki::detail::primary_button("plus", "Add OID"))
            .clicked();
    });
    if open_add && st.adding.is_none() {
        st.adding = Some((String::new(), String::new()));
        st.error = None;
    }
    ui.horizontal(|ui| {
        ui.add(Image::new(icons::ui(ui.ctx(), "search")).fit_to_exact_size(vec2(16.0, 16.0)));
        let search = TextEdit::singleline(&mut st.query)
            .hint_text("Search OIDs or names")
            .desired_width(320.0);
        ui.add(search).accessible_name("Search OIDs");
    });
    if let Some((oid, name)) = st.adding.clone() {
        let (mut oid, mut name) = (oid, name);
        let (mut go, mut cancel) = (false, false);
        ui.horizontal(|ui| {
            let a = ui
                .add(
                    TextEdit::singleline(&mut oid)
                        .hint_text("1.2.3.4")
                        .desired_width(200.0),
                )
                .accessible_name("New OID");
            let b = ui
                .add(
                    TextEdit::singleline(&mut name)
                        .hint_text("Name")
                        .desired_width(240.0),
                )
                .accessible_name("New OID name");
            go = ui.button("Add").clicked()
                || ((a.lost_focus() || b.lost_focus())
                    && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            cancel = ui.button("Cancel").clicked();
        });
        if go && add(app, st, &oid, &name) {
            st.adding = None;
        } else if cancel {
            st.adding = None;
            st.error = None;
        } else {
            st.adding = Some((oid, name));
        }
    }
    if let Some(e) = &st.error {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    ui.add_space(6.0);

    if st.stale || st.rows_for.as_deref() != Some(st.query.as_str()) {
        st.rows = app.oids.search(&st.query, usize::MAX);
        st.rows_for = Some(st.query.clone());
        st.stale = false;
    }
    // The OID column gives up some room first when the window is narrow, so the four columns fit.
    let oid_width = (ui.available_width() * 0.3).clamp(150.0, OID_WIDTH);
    let name_width = (ui.available_width()
        - oid_width
        - SOURCE_WIDTH
        - TOOLS_WIDTH
        - 3.0 * ui.spacing().item_spacing.x)
        .max(120.0);
    ui.horizontal(|ui| {
        cell(ui, oid_width, 18.0, |ui| {
            ui.label(RichText::new("OID").weak())
        });
        cell(ui, name_width, 18.0, |ui| {
            ui.label(RichText::new("Name").weak())
        });
        cell(ui, SOURCE_WIDTH, 18.0, |ui| {
            ui.label(RichText::new("Source").weak())
        });
        let count = match st.rows.len() {
            1 => "1 OID".to_owned(),
            n => format!("{n} OIDs"),
        };
        cell(ui, TOOLS_WIDTH, 18.0, |ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(count).weak());
            });
        });
    });
    ui.separator();
    if st.rows.is_empty() {
        ui.label(RichText::new("No OIDs match your search.").weak());
        return;
    }
    let mut delete = None;
    let mut start_edit = None;
    let mut commit = false;
    let mut cancel_edit = false;
    let row_height = 26.0;
    let rows = std::mem::take(&mut st.rows);
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(ui, row_height, rows.len(), |ui, range| {
            for (oid, name, source) in &rows[range] {
                ui.horizontal(|ui| {
                    cell(ui, oid_width, row_height, |ui| {
                        ui.add(Label::new(RichText::new(oid).monospace()).truncate());
                    });
                    let editing = st.editing.as_mut().filter(|(o, _)| o == oid);
                    if let Some((_, text)) = editing {
                        let edit = cell(ui, name_width, row_height, |ui| {
                            ui.add(TextEdit::singleline(text).desired_width(f32::INFINITY))
                                .accessible_name("OID name")
                        });
                        commit |=
                            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        cell(ui, SOURCE_WIDTH, row_height, |ui| badge(ui, *source));
                        commit |= ui
                            .add(crate::pki::detail::primary_button("save", "Save"))
                            .clicked();
                        cancel_edit |= ui.button("Cancel").clicked();
                    } else {
                        cell(ui, name_width, row_height, |ui| {
                            ui.add(Label::new(name).truncate());
                        });
                        cell(ui, SOURCE_WIDTH, row_height, |ui| badge(ui, *source));
                        if *source == OidSource::User {
                            let tool = |ui: &mut Ui, icon: &str, alt: String| {
                                let image = Image::new(icons::ui(ui.ctx(), icon))
                                    .fit_to_exact_size(vec2(14.0, 14.0))
                                    .alt_text(alt.clone());
                                ui.add(Button::image(image).frame(false))
                                    .on_hover_text(alt)
                                    .clicked()
                            };
                            if tool(ui, "edit", format!("Edit {oid}")) {
                                start_edit = Some((oid.clone(), name.clone()));
                            }
                            if tool(ui, "delete", format!("Delete {oid}")) {
                                delete = Some(oid.clone());
                            }
                        }
                    }
                });
            }
        });
    st.rows = rows;
    if let Some(entry) = start_edit {
        st.editing = Some(entry);
    }
    if cancel_edit {
        st.editing = None;
    }
    if commit && let Some((oid, name)) = st.editing.take() {
        if add(app, st, &oid, &name) {
            st.editing = None;
        } else {
            st.editing = Some((oid, name));
        }
    }
    if let Some(oid) = delete {
        app.oids.remove_user(&oid);
        persist(app, st);
    }
}
