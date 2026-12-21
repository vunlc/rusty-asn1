//! The Templates screen: the built-in templates and the workspace's own, a read-only summary of a built-in
//! one (with Duplicate), and the editor of a template of the workspace.
//!
//! Template names are raw data (they come from files) and are escaped once when listed; text the user types
//! is shown as typed, and messages from pki-core are display-ready.

use super::forms::{
    ExtText, extensions_editor, field_label, key_usage_label, subject_rows, validity_editor,
};
use crate::app::RustyApp;
use crate::icons;
use crate::pki::detail::{card, icon, icon_button, primary_button, row, semibold, weak};
use egui::{Align, Label, Layout, RichText, TextEdit, Ui, vec2};
use pki_core::escape_text;
use pki_core::spec::extensions::BasicConstraintsSpec;
use pki_core::spec::template::{
    TEMPLATE_FORMAT, Template, ValiditySpec, ValidityUnit, builtin_templates,
};
use std::path::PathBuf;

const DETAIL_WIDTH: f32 = 480.0;
/// The height of a list row, as in the other workspace tables.
const ROW_HEIGHT: f32 = 30.0;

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
    /// What the editor held when it was opened or last saved, to tell unsaved changes.
    saved: Option<(Template, ExtText)>,
    /// A change of template waiting for the answer to "Save changes?".
    pub pending: Option<Pending>,
}

/// What replaces the editor's template, once the unsaved changes are dealt with: another template, or
/// leaving the workspace (switching, closing, quitting the app), which drops the editor (FW-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    Select(TemplateRef),
    New,
    Duplicate(TemplateRef),
    /// Open the workspace in `dir` (`announce`: toast when the folder becomes one).
    OpenWorkspace {
        dir: PathBuf,
        announce: bool,
    },
    CloseWorkspace,
    Quit,
}

impl TemplatesState {
    /// Whether the Delete confirmation is open.
    pub fn modal_open(&self) -> bool {
        self.delete.is_some() || self.pending.is_some()
    }

    /// Whether the editor holds changes that aren't saved.
    pub fn dirty(&self) -> bool {
        match (&self.editing, &self.saved) {
            (Some((t, x, _)), Some((st, sx))) => t != st || x != sx,
            _ => false,
        }
    }

    fn open_editor(&mut self, template: Template, path: Option<PathBuf>) {
        let text = ExtText::from_spec(&template.extensions);
        self.saved = Some((template.clone(), text.clone()));
        self.editing = Some((template, text, path));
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

/// Select a template in the list: one of the workspace's opens in the editor, a built-in shows its summary.
fn select(app: &mut RustyApp, which: TemplateRef) {
    let template = find(app, &which);
    let state = &mut app.ws.templates;
    state.error = None;
    state.editing = None;
    state.saved = None;
    if let (TemplateRef::User(path), Some(t)) = (&which, template) {
        state.open_editor(t, Some(path.clone()));
    }
    state.selected = Some(which);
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
    state.open_editor(template, None);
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
    state.open_editor(template, None);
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
            state.open_editor(saved.unwrap_or(template), Some(path));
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
                state.saved = None;
            }
            app.toast(format!("Deleted {name}."));
        }
        Err(e) => app.toast(e.to_string()),
    }
    super::drain_notices(app);
}

/// Replace the editor's template; with unsaved changes in the editor, ask first.
pub fn change(app: &mut RustyApp, to: Pending) {
    if app.ws.templates.dirty() {
        app.ws.templates.pending = Some(to);
    } else {
        run(app, to);
    }
}

fn run(app: &mut RustyApp, to: Pending) {
    match to {
        Pending::Select(which) => select(app, which),
        Pending::New => new_template(app),
        Pending::Duplicate(from) => duplicate(app, from),
        Pending::OpenWorkspace { dir, announce } => {
            super::open_inner(app, &dir, announce);
        }
        Pending::CloseWorkspace => super::close(app),
        // The window is asked to close again, and goes on with the other questions it asks.
        Pending::Quit => app.ctx.send_viewport_cmd(egui::ViewportCommand::Close),
    }
}

/// With unsaved changes in the template editor, ask Save / Discard / Cancel on the Templates screen before
/// `then`, and return true: `then` runs once they are saved or discarded. Without, return false.
pub fn ask_before(app: &mut RustyApp, then: Pending) -> bool {
    if !app.ws.templates.dirty() {
        return false;
    }
    app.ws.templates.pending = Some(then);
    app.palette = None;
    app.screen = crate::app::Screen::Templates;
    true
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
    pending_modal(&ctx, app);
    for action in actions {
        match action {
            Action::Select(which) => change(app, Pending::Select(which)),
            Action::New => change(app, Pending::New),
            Action::Duplicate(from) => change(app, Pending::Duplicate(from)),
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

/// One row of the list: the template icon, the name and, for a built-in, a `built-in` pill. The whole row
/// is clickable and the selected one has the light steel tint of the other workspace tables.
fn entry(ui: &mut Ui, name: &str, built_in: bool, selected: bool, on_click: impl FnOnce()) {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), egui::Sense::click());
    let steel = crate::theme::Palette::PATINA.steel;
    if selected {
        ui.painter()
            .rect_filled(rect, 4.0, steel.gamma_multiply(0.18));
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, 4.0, ui.visuals().widgets.hovered.weak_bg_fill);
    }
    let inner = rect.shrink2(vec2(4.0, 0.0));
    let mut row = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::left_to_right(Align::Center)),
    );
    row.add(icon(icons::entity(row.ctx(), "template"), 18.0));
    // The name is painted, not a label: the row itself is the one widget named by it, a selectable
    // button as before.
    let room = (row.available_width() - if built_in { 80.0 } else { 0.0 }).max(20.0);
    let galley = egui::WidgetText::from(name).into_galley(
        &row,
        Some(egui::TextWrapMode::Truncate),
        room,
        egui::TextStyle::Body,
    );
    let (text_rect, _) = row.allocate_exact_size(galley.size(), egui::Sense::hover());
    let color = row.visuals().text_color();
    row.painter().galley(text_rect.min, galley, color);
    if built_in {
        let fill = row.visuals().widgets.inactive.weak_bg_fill;
        egui::Frame::new()
            .fill(fill)
            .corner_radius(10.0)
            .inner_margin(egui::Margin::symmetric(8, 1))
            .show(&mut row, |ui| {
                ui.add(Label::new(weak(ui, "built-in")).selectable(false));
            });
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, name));
    if response.clicked() {
        on_click();
    }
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
        crate::pki::detail::dialog_title(ui, format!("Delete {name}?"));
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.label("The file ");
            ui.label(crate::pki::detail::mono(file));
            ui.label(" will be deleted. This can't be undone.");
        });
        ui.add_space(12.0);
        // The confirm button first, then Cancel, as in every dialog.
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
    if modal.should_close() && !delete {
        cancel = true;
    }
    if delete {
        delete_confirmed(app);
    } else if cancel {
        app.ws.templates.delete = None;
    }
}

/// "Save changes?" before another template replaces the one in the editor.
fn pending_modal(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(to) = app.ws.templates.pending.clone() else {
        return;
    };
    let name = app
        .ws
        .templates
        .editing
        .as_ref()
        .map(|e| escape_text(e.0.name.trim()))
        .filter(|n| !n.is_empty())
        .map_or_else(|| "this template".to_owned(), |n| format!("\"{n}\""));
    let (mut save, mut discard, mut cancel) = (false, false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("template_unsaved")).show(ctx, |ui| {
        ui.set_width(420.0);
        crate::pki::detail::dialog_title(ui, format!("Save changes to {name}?"));
        ui.add_space(4.0);
        ui.label("Your changes will be lost if you don't save them.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.add(primary_button("save", "Save")).clicked() {
                save = true;
            }
            if ui.button("Discard").clicked() {
                discard = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if modal.should_close() && !save && !discard {
        cancel = true;
    }
    if save {
        app.ws.templates.pending = None;
        save_editing(app);
        // Only a saved template is replaced; a problem stays in the editor.
        if !app.ws.templates.dirty() && app.ws.templates.error.is_none() {
            run(app, to);
        }
    } else if discard {
        let state = &mut app.ws.templates;
        state.pending = None;
        state.editing = None;
        state.saved = None;
        run(app, to);
    } else if cancel {
        app.ws.templates.pending = None;
    }
}
