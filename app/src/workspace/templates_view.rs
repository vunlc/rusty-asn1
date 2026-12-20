//! The Templates screen: the built-in templates and the workspace's own, a read-only summary of a built-in
//! one (with Duplicate), and the editor of a template of the workspace.
//!
//! Template names are raw data (they come from files) and are escaped once when listed; text the user types
//! is shown as typed, and messages from pki-core are display-ready.

use super::forms::{
    ExtText, extensions_editor, field_label, key_usage_label, subject_rows, validity_editor,
};
use crate::app::RustyApp;
use crate::fonts;
use crate::icons;
use crate::pki::detail::{card, icon, icon_button, primary_button, row, semibold, weak};
use egui::{Align, Button, Label, Layout, RichText, TextEdit, Ui, vec2};
use pki_core::escape_text;
use pki_core::spec::extensions::BasicConstraintsSpec;
use pki_core::spec::template::{
    TEMPLATE_FORMAT, Template, ValiditySpec, ValidityUnit, builtin_templates,
};
use std::path::PathBuf;

const DETAIL_WIDTH: f32 = 480.0;

/// A template in the list: one of the built-ins, by name, or one of the workspace's, by its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateRef {
    BuiltIn(String),
    /// The path relative to the workspace folder, as `Workspace::templates` has it.
    User(PathBuf),
}

#[derive(Default)]
pub struct TemplatesState {
    /// The template highlighted in the list.
    pub selected: Option<TemplateRef>,
    /// The template in the editor: its content, the extension text fields and the file it was read from
    /// (`None` for a template not saved yet).
    pub editing: Option<(Template, ExtText, Option<PathBuf>)>,
    /// What went wrong with the last Save (display-ready), shown above the form.
    pub error: Option<String>,
    /// The template file the Delete confirmation asks about.
    pub delete: Option<PathBuf>,
}

impl TemplatesState {
    /// Whether the Delete confirmation is open.
    pub fn modal_open(&self) -> bool {
        self.delete.is_some()
    }
}

/// What the user chose this frame; applied after drawing, when nothing is borrowed.
enum Action {
    Select(TemplateRef),
    New,
    Duplicate(TemplateRef),
    Save,
    Delete(PathBuf),
}

/// The template a list entry stands for.
fn find(app: &RustyApp, which: &TemplateRef) -> Option<Template> {
    match which {
        TemplateRef::BuiltIn(name) => builtin_templates().into_iter().find(|t| &t.name == name),
        TemplateRef::User(path) => app
            .ws
            .open
            .as_ref()?
            .templates
            .iter()
            .find(|t| &t.path == path)
            .map(|t| t.template.clone()),
    }
}

fn editor_of(template: Template, path: Option<PathBuf>) -> (Template, ExtText, Option<PathBuf>) {
    let text = ExtText::from_spec(&template.extensions);
    (template, text, path)
}

/// Select a template in the list: one of the workspace's opens in the editor, a built-in shows its summary.
fn select(app: &mut RustyApp, which: TemplateRef) {
    let state = &mut app.ws.templates;
    state.error = None;
    state.editing = None;
    if let TemplateRef::User(path) = &which {
        let template = find(app, &which);
        app.ws.templates.editing = template.map(|t| editor_of(t, Some(path.clone())));
    }
    app.ws.templates.selected = Some(which);
}

/// Start a template of the workspace's own, with nothing in it but defaults.
pub fn new_template(app: &mut RustyApp) {
    let template = Template {
        format: TEMPLATE_FORMAT.to_owned(),
        ..Default::default()
    };
    let state = &mut app.ws.templates;
    state.selected = None;
    state.error = None;
    state.editing = Some(editor_of(template, None));
}

/// Copy a template as `{name} copy` into the editor; it is saved with Save.
pub fn duplicate(app: &mut RustyApp, from: TemplateRef) {
    let Some(mut template) = find(app, &from) else {
        return;
    };
    template.name = format!("{} copy", template.name);
    template.format = TEMPLATE_FORMAT.to_owned();
    let state = &mut app.ws.templates;
    state.selected = None;
    state.error = None;
    state.editing = Some(editor_of(template, None));
}

/// Save the template in the editor. The text fields are checked as the New certificate panel checks them;
/// a problem is shown above the form and nothing is written.
pub fn save_editing(app: &mut RustyApp) {
    let Some((mut template, text, existing)) = app.ws.templates.editing.clone() else {
        return;
    };
    let name = template.name.trim().to_owned();
    let result = text
        .apply_to(&mut template.extensions)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            if builtin_templates().iter().any(|t| t.name == name) {
                Err(format!(
                    "{name} is a built-in template. Choose another name."
                ))
            } else {
                Ok(())
            }
        })
        .and_then(|()| {
            let ws = app.ws.open.as_mut().ok_or("No workspace is open.")?;
            ws.save_template(&template, existing.as_deref())
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(path) => {
            let saved = app
                .ws
                .open
                .as_ref()
                .and_then(|ws| ws.templates.iter().find(|t| t.path == path))
                .map(|t| t.template.clone());
            let state = &mut app.ws.templates;
            state.error = None;
            state.selected = Some(TemplateRef::User(path.clone()));
            state.editing = Some(editor_of(saved.unwrap_or(template), Some(path)));
            app.toast(format!("Saved template {name}."));
        }
        Err(e) => app.ws.templates.error = Some(e),
    }
    super::drain_notices(app);
}

/// Delete the template file the confirmation asked about. It is permanent.
pub fn delete_confirmed(app: &mut RustyApp) {
    let Some(path) = app.ws.templates.delete.take() else {
        return;
    };
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let name = ws
        .templates
        .iter()
        .find(|t| t.path == path)
        .map(|t| escape_text(&t.template.name))
        .unwrap_or_default();
    match ws.delete_template(&path) {
        Ok(()) => {
            let state = &mut app.ws.templates;
            if state.selected == Some(TemplateRef::User(path.clone())) {
                state.selected = None;
            }
            if state.editing.as_ref().and_then(|e| e.2.as_ref()) == Some(&path) {
                state.editing = None;
            }
            app.toast(format!("Deleted {name}."));
        }
        Err(e) => app.toast(e.to_string()),
    }
    super::drain_notices(app);
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    // A template that is gone from the folder (renamed, deleted or replaced outside the app) is dropped.
    if let Some(ws) = app.ws.open.as_ref() {
        let gone = |path: &PathBuf| !ws.templates.iter().any(|t| &t.path == path);
        let state = &mut app.ws.templates;
        if matches!(&state.selected, Some(TemplateRef::User(p)) if gone(p)) {
            state.selected = None;
        }
        if state
            .editing
            .as_ref()
            .and_then(|e| e.2.as_ref())
            .is_some_and(gone)
        {
            state.editing = None;
        }
        if state.delete.as_ref().is_some_and(gone) {
            state.delete = None;
        }
    }
    let ctx = ui.ctx().clone();
    let mut actions = Vec::new();
    if app.ws.templates.selected.is_some() || app.ws.templates.editing.is_some() {
        egui::Panel::right("templates_detail")
            .exact_size(DETAIL_WIDTH)
            .resizable(false)
            .show(ui, |ui| detail(ui, app, &mut actions));
    }
    egui::CentralPanel::default().show(ui, |ui| list(ui, app, &mut actions));
    delete_modal(&ctx, app);
    for action in actions {
        match action {
            Action::Select(which) => select(app, which),
            Action::New => new_template(app),
            Action::Duplicate(from) => duplicate(app, from),
            Action::Save => save_editing(app),
            Action::Delete(path) => app.ws.templates.delete = Some(path),
        }
    }
}

fn list(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let subtitle = format!("{} in {}", ws.templates.len(), escape_text(&ws.name()));
    super::screen_header(ui, "Templates", &subtitle, |ui| {
        if ui.add(primary_button("plus", "New template")).clicked() {
            actions.push(Action::New);
        }
    });
    ui.add_space(8.0);
    let selected = app.ws.templates.selected.clone();
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.label(weak(ui, "Built-in"));
            for t in builtin_templates() {
                let which = TemplateRef::BuiltIn(t.name.clone());
                entry(ui, &t.name, true, selected.as_ref() == Some(&which), || {
                    actions.push(Action::Select(which.clone()));
                });
            }
            ui.add_space(12.0);
            ui.label(weak(ui, "Your templates"));
            if ws.templates.is_empty() {
                ui.label(weak(
                    ui,
                    "None yet. New template starts one, or duplicate a built-in.",
                ));
            }
            for t in &ws.templates {
                let which = TemplateRef::User(t.path.clone());
                let name = escape_text(&t.template.name);
                entry(ui, &name, false, selected.as_ref() == Some(&which), || {
                    actions.push(Action::Select(which.clone()));
                });
            }
        });
}

/// One row of the list: the template icon, the name and, for a built-in, a `built-in` pill.
fn entry(ui: &mut Ui, name: &str, built_in: bool, selected: bool, on_click: impl FnOnce()) {
    ui.horizontal(|ui| {
        ui.add(icon(icons::entity(ui.ctx(), "template"), 18.0));
        if ui.selectable_label(selected, name).clicked() {
            on_click();
        }
        if built_in {
            let fill = ui.visuals().widgets.inactive.weak_bg_fill;
            egui::Frame::new()
                .fill(fill)
                .corner_radius(10.0)
                .inner_margin(egui::Margin::symmetric(8, 1))
                .show(ui, |ui| {
                    ui.label(weak(ui, "built-in"));
                });
        }
    });
}

fn detail(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    egui::ScrollArea::vertical()
        .id_salt("template_detail")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(8.0);
            if app.ws.templates.editing.is_some() {
                editor(ui, app, actions);
            } else if let Some(which @ TemplateRef::BuiltIn(_)) = app.ws.templates.selected.clone()
                && let Some(template) = find(app, &which)
            {
                summary(ui, &template, &which, actions);
            }
        });
}

fn heading(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.add(icon(icons::entity(ui.ctx(), "template"), 48.0));
        ui.vertical(|ui| {
            let color = ui.visuals().strong_text_color();
            ui.add(Label::new(semibold(title, 22.0).color(color)).truncate());
            ui.label(weak(ui, subtitle));
        });
    });
}

fn validity_text(v: &ValiditySpec) -> String {
    if v.no_expiry {
        return "No well-defined expiry".to_owned();
    }
    let unit = match (v.unit, v.amount) {
        (ValidityUnit::Days, 1) => "day",
        (ValidityUnit::Days, _) => "days",
        (ValidityUnit::Months, 1) => "month",
        (ValidityUnit::Months, _) => "months",
        (ValidityUnit::Years, 1) => "year",
        (ValidityUnit::Years, _) => "years",
    };
    let text = format!("{} {unit}", v.amount);
    if v.midnight {
        format!("{text}, from midnight to midnight UTC")
    } else {
        text
    }
}

/// The read-only view of a built-in template.
fn summary(ui: &mut Ui, t: &Template, which: &TemplateRef, actions: &mut Vec<Action>) {
    heading(ui, &t.name, "Built-in template");
    ui.add_space(8.0);
    if ui.add(icon_button(ui, "copy", "Duplicate")).clicked() {
        actions.push(Action::Duplicate(which.clone()));
    }
    ui.add_space(8.0);
    let e = &t.extensions;
    let basic = match e.basic_constraints {
        BasicConstraintsSpec::Omit => "Not included".to_owned(),
        BasicConstraintsSpec::NotCa => "Not a CA".to_owned(),
        BasicConstraintsSpec::Ca { path_len: None } => "CA".to_owned(),
        BasicConstraintsSpec::Ca { path_len: Some(n) } => format!("CA, path length {n}"),
    };
    let usage: Vec<&str> = e.key_usage.iter().map(|b| key_usage_label(*b)).collect();
    card(ui, |ui| {
        let line = |ui: &mut Ui, label: &str, text: String| {
            row(ui, label, |ui| {
                ui.add(Label::new(text).wrap());
            });
        };
        line(ui, "Comment", t.comment.clone());
        line(ui, "Validity", validity_text(&t.validity));
        line(ui, "Basic constraints", basic);
        if !usage.is_empty() {
            line(ui, "Key usage", usage.join(", "));
        }
        if !e.extended_key_usage.is_empty() {
            line(ui, "Key purposes", e.extended_key_usage.join(", "));
        }
        if !e.subject_alt_names.is_empty() {
            line(ui, "Alt names", e.subject_alt_names.join(", "));
        }
    });
}

/// The editor of a template of the workspace.
fn editor(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let state = &mut app.ws.templates;
    let error = state.error.clone();
    let Some((template, text, existing)) = state.editing.as_mut() else {
        return;
    };
    let saved = existing.is_some();
    let title = if saved {
        "Edit template"
    } else {
        "New template"
    };
    heading(ui, title, "Template of this workspace");
    ui.add_space(8.0);
    if let Some(error) = &error {
        ui.add(Label::new(super::crimson(error)).wrap());
        ui.add_space(4.0);
    }
    ui.horizontal(|ui| {
        if ui.add(primary_button("save", "Save")).clicked() {
            actions.push(Action::Save);
        }
        if let Some(path) = existing
            && ui.add(super::delete_button("Delete…")).clicked()
        {
            actions.push(Action::Delete(path.clone()));
        }
    });
    ui.add_space(10.0);
    let label = field_label(ui, "Name");
    ui.add(TextEdit::singleline(&mut template.name).desired_width(f32::INFINITY))
        .labelled_by(label.id);
    ui.add_space(6.0);
    let label = field_label(ui, "Comment");
    ui.add(
        TextEdit::multiline(&mut template.comment)
            .desired_rows(2)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label.id);
    ui.add_space(8.0);
    ui.label(RichText::new("Subject").strong());
    subject_rows(ui, &mut template.subject);
    ui.add_space(8.0);
    validity_editor(ui, &mut template.validity, None);
    extensions_editor(ui, &mut template.extensions, text);
}

fn delete_modal(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(path) = app.ws.templates.delete.clone() else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let Some(t) = ws.templates.iter().find(|t| t.path == path) else {
        app.ws.templates.delete = None;
        return;
    };
    let name = escape_text(&t.template.name);
    let file = escape_text(&path.to_string_lossy());
    let (mut delete, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("delete_template")).show(ctx, |ui| {
        ui.set_width(420.0);
        let color = ui.visuals().strong_text_color();
        ui.label(
            RichText::new(format!("Delete {name}?"))
                .font(egui::FontId::new(16.0, fonts::semibold()))
                .color(color),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.label("The file ");
            ui.label(crate::pki::detail::mono(file));
            ui.label(" will be deleted. This can't be undone.");
        });
        ui.add_space(12.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let crimson = crate::theme::Palette::PATINA.crimson;
            let button = Button::new(RichText::new("Delete").color(crimson))
                .stroke(egui::Stroke::new(1.0, crimson))
                .min_size(vec2(80.0, 0.0));
            if ui.add(button).clicked() {
                delete = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if modal.should_close() && !delete {
        cancel = true;
    }
    if delete {
        delete_confirmed(app);
    } else if cancel {
        app.ws.templates.delete = None;
    }
}
