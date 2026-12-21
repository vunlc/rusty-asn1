//! Schema modules: browse the bundled ASN.1 modules and apply a type's field names to the selection.

use super::{empty_state, header};
use crate::app::RustyApp;
use asn1_core::schema::{Field, Type};
use egui::{RichText, Ui};

#[derive(Default)]
pub struct ModulesState {
    /// Index of the chosen module.
    pub module: Option<usize>,
    /// Index of the chosen type within that module.
    pub ty: Option<usize>,
}

/// How a type reads in the field tree.
fn type_text(ty: &Type) -> String {
    match ty {
        Type::Sequence(_) => "SEQUENCE".into(),
        Type::Set(_) => "SET".into(),
        Type::Choice(_) => "CHOICE".into(),
        Type::SequenceOf(inner) => format!("SEQUENCE OF {}", type_text(inner)),
        Type::SetOf(inner) => format!("SET OF {}", type_text(inner)),
        Type::Tagged {
            class,
            number,
            inner,
            ..
        } => {
            let tag = asn1_core::tag::Tag {
                class: *class,
                constructed: false,
                number: *number,
            };
            format!("{} {}", tag.display_name(), type_text(inner))
        }
        Type::Builtin(tag) => tag.display_name(),
        Type::Reference(name) => name.clone(),
        Type::Any => "ANY".into(),
    }
}

/// The fields shown under a type.
fn children(ty: &Type) -> &[Field] {
    match ty {
        Type::Sequence(f) | Type::Set(f) | Type::Choice(f) => f,
        Type::SequenceOf(inner) | Type::SetOf(inner) => children(inner),
        Type::Tagged { inner, .. } => children(inner),
        _ => &[],
    }
}

/// One entry of the Modules or Types list. A name too long for the column is cut short with "…" rather
/// than wrapped mid-word, and shows in full on hover.
fn list_entry(ui: &mut Ui, selected: bool, name: &str) -> egui::Response {
    let full_width = egui::WidgetText::from(name)
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Button,
        )
        .size()
        .x
        + 2.0 * ui.spacing().button_padding.x;
    let response = ui.add(egui::Button::selectable(selected, name).truncate());
    if full_width > ui.available_width() {
        response.on_hover_text(name)
    } else {
        response
    }
}

fn field_rows(ui: &mut Ui, field: &Field, depth: usize) {
    ui.horizontal(|ui| {
        ui.add_space(depth as f32 * 16.0);
        ui.label(RichText::new(&field.name).strong());
        ui.label(RichText::new(type_text(&field.ty)).monospace());
        if field.optional {
            ui.label(RichText::new("OPTIONAL").small().weak());
        }
        if field.has_default {
            ui.label(RichText::new("DEFAULT").small().weak());
        }
    });
    for child in children(&field.ty) {
        field_rows(ui, child, depth + 1);
    }
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut ModulesState) {
    let selection = app
        .active
        .and_then(|i| app.tabs.get(i))
        .and_then(|t| t.doc.as_ref().map(|d| (d, t.selected_id())))
        .and_then(|(_, id)| id)
        .is_some();
    let chosen = st.module.zip(st.ty).and_then(|(m, t)| {
        app.schemas
            .modules
            .get(m)
            .and_then(|m| m.types.get(t))
            .map(|(name, _)| name.clone())
    });
    let mut apply = false;
    header(ui, "Schema modules", |ui| {
        apply = ui
            .add_enabled(
                selection && chosen.is_some(),
                super::icon_button(ui, "schema-modules", "Apply to selection"),
            )
            .clicked();
    });
    if app.schemas.modules.is_empty() {
        empty_state(ui, "No schema modules are available.");
        return;
    }
    let height = ui.available_height();
    let column = egui::Layout::top_down(egui::Align::Min);
    ui.horizontal_top(|ui| {
        // A child of horizontal_top would inherit its left-to-right layout, so each column says top-down.
        // Wide enough for every bundled module name on one line.
        ui.allocate_ui_with_layout(egui::vec2(250.0, height), column, |ui| {
            ui.label(RichText::new("Modules").weak());
            egui::ScrollArea::vertical()
                .id_salt("modules_list")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (i, module) in app.schemas.modules.iter().enumerate() {
                        if list_entry(ui, st.module == Some(i), &module.name).clicked()
                            && st.module != Some(i)
                        {
                            st.module = Some(i);
                            st.ty = None;
                        }
                    }
                });
        });
        ui.separator();
        ui.allocate_ui_with_layout(egui::vec2(260.0, height), column, |ui| {
            ui.label(RichText::new("Types").weak());
            egui::ScrollArea::vertical()
                .id_salt("types_list")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if let Some(module) = st.module.and_then(|m| app.schemas.modules.get(m)) {
                        if module.types.is_empty() {
                            // Some modules, such as NIST-SHA2, only declare values like object identifiers.
                            ui.label(RichText::new("This module defines no types.").weak());
                        }
                        for (i, (name, _)) in module.types.iter().enumerate() {
                            if list_entry(ui, st.ty == Some(i), name).clicked() {
                                st.ty = Some(i);
                            }
                        }
                    } else {
                        ui.label(RichText::new("Choose a module.").weak());
                    }
                });
        });
        ui.separator();
        ui.vertical(|ui| {
            ui.label(RichText::new("Fields").weak());
            egui::ScrollArea::both()
                .id_salt("fields_tree")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let ty = st
                        .module
                        .zip(st.ty)
                        .and_then(|(m, t)| app.schemas.modules.get(m)?.types.get(t));
                    match ty {
                        Some((name, ty)) => {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(name).strong());
                                ui.label(RichText::new(type_text(ty)).monospace());
                            });
                            for field in children(ty) {
                                field_rows(ui, field, 1);
                            }
                        }
                        None => {
                            ui.label(RichText::new("Choose a type to see its fields.").weak());
                        }
                    }
                });
        });
    });
    if apply && let Some(type_name) = chosen {
        apply_type(app, &type_name);
    }
}

fn apply_type(app: &mut RustyApp, type_name: &str) {
    let Some(tab) = app.active.and_then(|i| app.tabs.get_mut(i)) else {
        return;
    };
    let Some(doc) = &tab.doc else { return };
    let Some(id) = tab.selected_id() else { return };
    match app
        .schemas
        .match_type(type_name, doc.tree(), doc.bytes(), id)
    {
        Some(labels) => {
            // A private key stays one, even if the labels that said so are replaced.
            if tab.holds_private_key() {
                tab.derived_private = true;
            }
            tab.set_labels(Some(labels));
            tab.invalidate_rows();
            app.toast(format!("Applied {type_name}"));
        }
        None => app.toast(format!("This element doesn't match {type_name}.")),
    }
}
