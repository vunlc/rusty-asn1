//! The New certificate / New request side panel, over the Certificates and Requests screens: three steps
//! (Subject, Extensions, Sign or Create), templates applied only on request, and nothing written until
//! Create succeeds.
//!
//! Names and subjects read from the workspace are raw and escaped here, once; pki-core's messages are
//! shown as they are; text the user typed is shown as typed (ruling ESC).

use super::forms::{self, ExtText, field_label};
use crate::app::{RustyApp, Screen};
use crate::pki::Job;
use crate::pki::validate_view::parse_at;
use crate::theme::Palette;
use crate::{fonts, icons};
use chrono::{DateTime, Utc};
use egui::{
    Align, Align2, Button, Color32, ComboBox, Image, Layout, RichText, Sense, TextEdit, Ui, vec2,
};
use pki_core::alg::SigHash;
use pki_core::create::parse_serial;
use pki_core::escape_text;
use pki_core::name::Name;
use pki_core::privkey::{KeyAlgorithm, KeyError, PrivateKey};
use pki_core::spec::extensions::{BasicConstraintsSpec, ExtContext, encode_extensions};
use pki_core::spec::subject::{
    SubjectInput, SubjectRow, common_name, encode_subject, rows_from_name, subject_der,
};
use pki_core::spec::template::{
    Draft, Template, apply_all, apply_extensions, apply_subject, builtin_templates,
};
use pki_core::workspace::{IssueInput, IssueSubjectKey, ItemId, KeyState, RequestInput, Workspace};
use std::path::PathBuf;
use std::sync::Arc;

const PANEL_WIDTH: f32 = 440.0;
/// The separator and the button row under the step.
const BUTTONS_HEIGHT: f32 = 48.0;
const DEFAULT_TEMPLATE: &str = "TLS server";
const FIXED_SUBJECT: &str =
    "This subject can't be edited as fields; it is kept exactly as requested.";
const CHOOSE_KEY: &str = "Key: Choose a key, or generate one.";
const CHOOSE_REQUEST: &str = "Start from: Choose a request, or start from scratch.";
const TEMPLATE_GONE: &str =
    "This template isn't in the workspace any more. Choose another template.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewItemMode {
    Certificate,
    Request,
}

/// What `apply_template` copies from the chosen template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyHow {
    Subject,
    Extensions,
    All,
}

pub struct NewItemState {
    pub mode: NewItemMode,
    /// 0 Subject, 1 Extensions, 2 Sign (Create for a request).
    pub step: u8,
    /// The chosen template's name; built-ins first, by name.
    pub template: Option<String>,
    /// Start from this request (certificate mode, when `start_from_request`).
    pub from_csr: Option<ItemId>,
    pub use_request_extensions: bool,
    pub key: Option<ItemId>,
    pub draft: Draft,
    pub ext_text: ExtText,
    /// The chosen request's subject, kept byte for byte unless `edit_subject`.
    pub subject_der: Option<Vec<u8>>,
    pub start_text: String,
    /// `None`: self-signed.
    pub signer: Option<ItemId>,
    /// `None`: the signing key's default hash.
    pub hash: Option<SigHash>,
    /// Empty: a random serial.
    pub serial_text: String,
    /// Empty: the common name, else `certificate` or `request`.
    pub name: String,
    pub error: Option<String>,
    pub generating: Option<Job<Result<PrivateKey, KeyError>>>,
    /// The folder of the workspace `generating` makes a key for; a result for another one is dropped.
    pub generating_for: Option<PathBuf>,
    /// `Start from`: Certificate request (true) or Scratch.
    pub start_from_request: bool,
    /// The request's subject is edited as rows instead of kept as requested.
    pub edit_subject: bool,
    /// The key type the Generate… popup makes.
    pub generate_alg: KeyAlgorithm,
}

impl NewItemState {
    /// Whether a key is being generated; switching workspaces drops it (`super::set_open` says so).
    pub fn busy(&self) -> bool {
        self.generating.is_some()
    }

    fn new(mode: NewItemMode, now: DateTime<Utc>) -> NewItemState {
        let mut draft = Draft {
            subject: vec![SubjectRow::new("CN", "")],
            ..Default::default()
        };
        // The form starts as the default template describes it; choosing another applies nothing.
        let template = match mode {
            NewItemMode::Certificate => builtin_templates()
                .into_iter()
                .find(|t| t.name == DEFAULT_TEMPLATE)
                .map(|t| {
                    apply_all(&mut draft, &t);
                    t.name
                }),
            NewItemMode::Request => None,
        };
        NewItemState {
            mode,
            step: 0,
            template,
            from_csr: None,
            use_request_extensions: true,
            key: None,
            ext_text: ExtText::from_spec(&draft.extensions),
            draft,
            subject_der: None,
            start_text: now.format("%Y-%m-%d").to_string(),
            signer: None,
            hash: None,
            serial_text: String::new(),
            name: String::new(),
            error: None,
            generating: None,
            generating_for: None,
            start_from_request: false,
            edit_subject: false,
            generate_alg: KeyAlgorithm::P256,
        }
    }

    /// The request the certificate starts from, in certificate mode.
    fn request(&self) -> Option<ItemId> {
        (self.mode == NewItemMode::Certificate && self.start_from_request)
            .then_some(self.from_csr)
            .flatten()
    }

    /// The request's subject as requested, while it isn't edited as rows.
    fn fixed_subject(&self) -> Option<&[u8]> {
        self.request()
            .and(self.subject_der.as_deref())
            .filter(|_| !self.edit_subject)
    }

    fn subject_input(&self) -> SubjectInput {
        match self.fixed_subject() {
            Some(der) => SubjectInput::Der(der.to_vec()),
            None => SubjectInput::Rows(self.draft.subject.clone()),
        }
    }

    fn last_step(&self) -> &'static str {
        match self.mode {
            NewItemMode::Certificate => "Sign",
            NewItemMode::Request => "Create",
        }
    }
}

/// Open the panel in `mode`, on the Certificates or the Requests screen.
pub fn open(app: &mut RustyApp, mode: NewItemMode) {
    app.screen = match mode {
        NewItemMode::Certificate => Screen::Certificates,
        NewItemMode::Request => Screen::Requests,
    };
    if app.ws.open.is_none() {
        return;
    }
    app.ws.new_item = Some(NewItemState::new(mode, app.now()));
}

/// Open the New certificate panel starting from the request `csr`.
pub fn open_from_request(app: &mut RustyApp, csr: ItemId) {
    open(app, NewItemMode::Certificate);
    let (Some(st), Some(ws)) = (app.ws.new_item.as_mut(), app.ws.open.as_ref()) else {
        return;
    };
    choose_request(st, ws, csr);
}

fn choose_request(st: &mut NewItemState, ws: &Workspace, csr: ItemId) {
    let Some(w) = ws.csr(&csr) else {
        return;
    };
    st.start_from_request = true;
    st.from_csr = Some(csr);
    st.subject_der = Some(w.csr.subject.der.clone());
    st.edit_subject = false;
    st.use_request_extensions = true;
    if let Some(rows) = rows_from_name(&w.csr.subject) {
        st.draft.subject = rows;
    }
}

/// Built-ins first, then the workspace's templates.
fn find_template(ws: Option<&Workspace>, name: &str) -> Option<Template> {
    builtin_templates()
        .into_iter()
        .find(|t| t.name == name)
        .or_else(|| {
            ws?.templates
                .iter()
                .find(|t| t.template.name == name)
                .map(|t| t.template.clone())
        })
}

/// Copy the chosen template into the form; the toast says what was applied.
pub fn apply_template(app: &mut RustyApp, how: ApplyHow) {
    let Some(st) = app.ws.new_item.as_mut() else {
        return;
    };
    let Some(name) = st.template.clone() else {
        return;
    };
    let Some(t) = find_template(app.ws.open.as_ref(), &name) else {
        st.error = Some(TEMPLATE_GONE.to_string());
        return;
    };
    match how {
        ApplyHow::Subject => apply_subject(&mut st.draft, &t),
        ApplyHow::Extensions => apply_extensions(&mut st.draft, &t),
        ApplyHow::All => apply_all(&mut st.draft, &t),
    }
    if how != ApplyHow::Extensions && !t.subject.is_empty() {
        // The user asked for the template's subject instead of the request's.
        st.edit_subject = true;
    }
    if how != ApplyHow::Subject {
        st.ext_text = ExtText::from_spec(&st.draft.extensions);
    }
    st.error = None;
    let name = escape_text(&name);
    let what = match how {
        // Nothing changed: say so rather than claim it was applied.
        ApplyHow::Subject if t.subject.is_empty() => {
            app.toast(format!("{name} has no subject to apply."));
            return;
        }
        ApplyHow::Subject => "the subject",
        // XCA's extensions tab holds the validity too.
        ApplyHow::Extensions => "the extensions and validity",
        ApplyHow::All => "all",
    };
    app.toast(format!("Applied {what} from {name}."));
}

/// Step 1's checks: a key or request, the subject and the validity.
fn check_subject(st: &NewItemState) -> Result<(), String> {
    if st.mode == NewItemMode::Certificate && st.start_from_request {
        if st.from_csr.is_none() {
            return Err(CHOOSE_REQUEST.to_string());
        }
    } else if st.key.is_none() {
        return Err(CHOOSE_KEY.to_string());
    }
    if let SubjectInput::Rows(rows) = st.subject_input() {
        encode_subject(&rows).map_err(|e| e.to_string())?;
    }
    if st.mode == NewItemMode::Certificate {
        validity_range(st)?;
    }
    Ok(())
}

fn validity_range(st: &NewItemState) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let start = parse_at(&st.start_text).map_err(|e| format!("Validity: {e}"))?;
    st.draft.validity.range(start).map_err(|e| e.to_string())
}

/// Go to the next step when this one's input is valid; otherwise explain and stay.
pub fn next(app: &mut RustyApp) {
    let Some(st) = app.ws.new_item.as_mut() else {
        return;
    };
    let checked = match st.step {
        0 => check_subject(st),
        1 => st
            .ext_text
            .apply_to(&mut st.draft.extensions)
            .map_err(|e| e.to_string()),
        _ => return,
    };
    match checked {
        Ok(()) => {
            st.error = None;
            st.step += 1;
        }
        Err(e) => st.error = Some(e),
    }
}

pub fn back(app: &mut RustyApp) {
    if let Some(st) = app.ws.new_item.as_mut() {
        st.error = None;
        st.step = st.step.saturating_sub(1);
    }
}

/// The item's name when the Name field is empty, and whether it came from a file (and must be escaped).
fn default_name(st: &NewItemState) -> (String, bool) {
    let subject = st.subject_input();
    let from_file = matches!(subject, SubjectInput::Der(_));
    match common_name(&subject).filter(|cn| !cn.trim().is_empty()) {
        Some(cn) => (cn, from_file),
        None => match st.mode {
            NewItemMode::Certificate => ("certificate".to_string(), false),
            NewItemMode::Request => ("request".to_string(), false),
        },
    }
}

/// Check everything, then make the certificate or request. On success the panel closes, the new item is
/// selected and a toast names it; on failure the panel shows why and nothing is written.
pub fn create(app: &mut RustyApp) -> Option<ItemId> {
    let mut st = app.ws.new_item.take()?;
    let now = app.now();
    let made = app
        .ws
        .open
        .as_mut()
        .ok_or_else(|| "Open a workspace first.".to_string())
        .and_then(|ws| create_in(ws, &mut st, now));
    match made {
        Ok((id, shown)) => {
            match st.mode {
                NewItemMode::Certificate => {
                    app.screen = Screen::Certificates;
                    app.pki.certs.selected = Some(id.0);
                }
                NewItemMode::Request => {
                    app.screen = Screen::Requests;
                    app.ws.requests.selected = Some(id);
                }
            }
            app.toast(format!("Created {shown}."));
            super::drain_notices(app);
            Some(id)
        }
        Err(e) => {
            st.error = Some(e);
            app.ws.new_item = Some(st);
            None
        }
    }
}

/// Make the item; returns its id and its name as shown.
fn create_in(
    ws: &mut Workspace,
    st: &mut NewItemState,
    now: DateTime<Utc>,
) -> Result<(ItemId, String), String> {
    check_subject(st)?;
    st.ext_text
        .apply_to(&mut st.draft.extensions)
        .map_err(|e| e.to_string())?;
    let (name, shown) = if st.name.trim().is_empty() {
        let (name, from_file) = default_name(st);
        let shown = if from_file {
            escape_text(&name)
        } else {
            name.clone()
        };
        (name, shown)
    } else {
        (st.name.trim().to_string(), st.name.trim().to_string())
    };
    let id = match st.mode {
        NewItemMode::Certificate => {
            let serial = if st.serial_text.trim().is_empty() {
                None
            } else {
                Some(parse_serial(&st.serial_text).map_err(|e| format!("Serial: {e}"))?)
            };
            let from = match st.request() {
                Some(csr) => IssueSubjectKey::Request {
                    csr,
                    use_request_extensions: st.use_request_extensions,
                },
                None => IssueSubjectKey::Key(st.key.ok_or(CHOOSE_KEY)?),
            };
            let start = parse_at(&st.start_text).map_err(|e| format!("Validity: {e}"))?;
            let input = IssueInput {
                name,
                from,
                subject: st.subject_input(),
                extensions: st.draft.extensions.clone(),
                validity: st.draft.validity.clone(),
                start,
                signer: st.signer,
                hash: st.hash,
                serial,
            };
            ws.issue(&input, now)
        }
        NewItemMode::Request => {
            let input = RequestInput {
                name,
                key: st.key.ok_or(CHOOSE_KEY)?,
                subject: st.subject_input(),
                extensions: st.draft.extensions.clone(),
                hash: st.hash,
            };
            ws.create_request(&input, now)
        }
    }
    .map_err(|e| e.to_string())?;
    Ok((id, shown))
}

/// A generated key is added to the workspace, named after the common name, and selected.
fn poll_generation(app: &mut RustyApp) {
    let now = app.now();
    let Some(st) = app.ws.new_item.as_mut() else {
        return;
    };
    let Some(result) = st.generating.as_mut().and_then(Job::poll) else {
        return;
    };
    st.generating = None;
    let made_for = st.generating_for.take();
    // Only into the workspace the key was generated for (switching workspaces drops the panel anyway).
    let Some(ws) = app
        .ws
        .open
        .as_mut()
        .filter(|ws| made_for.is_some_and(|dir| crate::app::same_file(&ws.root, &dir)))
    else {
        return;
    };
    let name = st
        .draft
        .subject
        .iter()
        .find(|r| r.attr.trim().eq_ignore_ascii_case("CN") && !r.value.trim().is_empty())
        .map_or_else(|| "key".to_string(), |r| r.value.trim().to_string());
    match result
        .map_err(|e| e.to_string())
        .and_then(|key| ws.add_key(&name, key, now).map_err(|e| e.to_string()))
    {
        Ok(id) => {
            st.key = Some(id);
            st.error = None;
        }
        Err(e) => st.error = Some(e),
    }
    super::drain_notices(app);
}

/// What the panel asks for, run once it is drawn.
enum Action {
    Close,
    Next,
    Back,
    Create,
    Apply(ApplyHow),
    Generate,
}

/// The panel, while it is open, on its screen; drawn over the screen with `super::side_panel`.
pub fn show(ctx: &egui::Context, app: &mut RustyApp) {
    poll_generation(app);
    let Some(mut st) = app.ws.new_item.take() else {
        return;
    };
    let on_screen = match st.mode {
        NewItemMode::Certificate => app.screen == Screen::Certificates,
        NewItemMode::Request => app.screen == Screen::Requests,
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let mut actions = Vec::new();
    if on_screen {
        super::side_panel(ctx, app, "new_item", PANEL_WIDTH, |ui| {
            panel(ui, ws, &mut st, &mut actions);
        });
    }
    app.ws.new_item = Some(st);
    for action in actions {
        match action {
            Action::Close => app.ws.new_item = None,
            Action::Next => next(app),
            Action::Back => back(app),
            Action::Create => {
                create(app);
            }
            Action::Apply(how) => apply_template(app, how),
            Action::Generate => {
                let alg = app.ws.new_item.as_ref().map(|s| s.generate_alg);
                let root = app.ws.open.as_ref().map(|ws| ws.root.clone());
                if let (Some(alg), Some(root)) = (alg, root) {
                    let job = super::spawn_key_generation(app, alg);
                    if let Some(st) = app.ws.new_item.as_mut() {
                        st.generating = Some(job);
                        st.generating_for = Some(root);
                    }
                    poll_generation(app);
                }
            }
        }
    }
}

fn panel(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        let title = match st.mode {
            NewItemMode::Certificate => "New certificate",
            NewItemMode::Request => "New request",
        };
        let strong = ui.visuals().strong_text_color();
        ui.label(
            RichText::new(title)
                .font(egui::FontId::new(20.0, fonts::semibold()))
                .color(strong),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let close =
                Image::new(icons::ui(ui.ctx(), "close")).fit_to_exact_size(vec2(16.0, 16.0));
            if ui
                .add(Button::image(close).frame(false))
                .on_hover_text("Close")
                .accessible_name("Close")
                .clicked()
            {
                actions.push(Action::Close);
            }
        });
    });
    ui.add_space(10.0);
    steps(ui, st.step, st.last_step());
    ui.add_space(12.0);
    // The step scrolls; the error and the buttons stay at the bottom.
    let error_height = if st.error.is_some() { 48.0 } else { 0.0 };
    let body_height = (ui.available_height() - BUTTONS_HEIGHT - error_height).max(120.0);
    egui::ScrollArea::vertical()
        .id_salt(("new_item_step", st.step))
        .max_height(body_height)
        .min_scrolled_height(body_height)
        .auto_shrink([false, false])
        .show(ui, |ui| match st.step {
            0 => subject_step(ui, ws, st, actions),
            1 => {
                forms::extensions_editor(ui, &mut st.draft.extensions, &mut st.ext_text);
            }
            _ => sign_step(ui, ws, st),
        });
    if let Some(error) = &st.error {
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(error).color(Palette::PATINA.crimson)).wrap());
    }
    buttons(ui, st, actions);
}

/// `1 Subject — 2 Extensions — 3 Sign`, the current step in a rust circle.
fn steps(ui: &mut Ui, step: u8, last: &str) {
    ui.horizontal(|ui| {
        let weak = ui.visuals().weak_text_color();
        let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
        for (i, name) in ["Subject", "Extensions", last].into_iter().enumerate() {
            if i > 0 {
                let (line, _) = ui.allocate_exact_size(vec2(28.0, 12.0), Sense::hover());
                ui.painter().hline(line.x_range(), line.center().y, stroke);
            }
            let current = i == usize::from(step);
            let (rect, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
            let painter = ui.painter();
            let number_color = if current {
                painter.circle_filled(rect.center(), 11.0, Palette::PATINA.rust);
                Color32::WHITE
            } else {
                painter.circle_stroke(rect.center(), 10.5, stroke);
                weak
            };
            painter.text(
                rect.center(),
                Align2::CENTER_CENTER,
                (i + 1).to_string(),
                egui::FontId::proportional(12.0),
                number_color,
            );
            let text = if current {
                RichText::new(name)
                    .font(egui::FontId::new(14.0, fonts::semibold()))
                    .color(ui.visuals().strong_text_color())
            } else {
                RichText::new(name).color(weak)
            };
            ui.label(text);
        }
    });
}

fn key_label(ws: &Workspace, id: &ItemId) -> Option<String> {
    let k = ws.key(id)?;
    match &k.state {
        KeyState::Ready(key) => Some(format!(
            "{} ({})",
            escape_text(&ws.display_name(id)),
            key.describe()
        )),
        KeyState::Locked => None,
    }
}

fn subject_step(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState, actions: &mut Vec<Action>) {
    template_row(ui, ws, st, actions);
    if st.mode == NewItemMode::Certificate {
        ui.add_space(8.0);
        start_from(ui, ws, st);
    }
    if st.request().is_none() {
        ui.add_space(8.0);
        key_row(ui, ws, st, actions);
    }
    ui.add_space(8.0);
    subject(ui, st);
    if st.mode == NewItemMode::Certificate {
        ui.add_space(8.0);
        forms::validity_editor(ui, &mut st.draft.validity, Some(&mut st.start_text));
        ui.add_space(8.0);
        signed_by(ui, ws, st);
    } else {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let label = field_label(ui, "Hash");
            hash_combo(ui, ws, st).labelled_by(label.id);
        });
    }
}

fn template_row(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState, actions: &mut Vec<Action>) {
    let label = field_label(ui, "Template");
    let mut names: Vec<(String, String)> = builtin_templates()
        .into_iter()
        .map(|t| (t.name.clone(), t.name))
        .collect();
    names.extend(
        ws.templates
            .iter()
            .map(|t| (t.template.name.clone(), escape_text(&t.template.name))),
    );
    ui.horizontal(|ui| {
        let selected = st
            .template
            .as_deref()
            .map_or_else(|| "None".to_string(), escape_text);
        let combo = ComboBox::from_id_salt("new_item_template")
            .width(200.0)
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut st.template, None, "None");
                for (name, shown) in &names {
                    ui.selectable_value(&mut st.template, Some(name.clone()), shown);
                }
            });
        combo.response.labelled_by(label.id);
        let has = st.template.is_some();
        if ui.add_enabled(has, Button::new("Apply all")).clicked() {
            actions.push(Action::Apply(ApplyHow::All));
        }
        let more = Image::new(icons::ui(ui.ctx(), "more")).fit_to_exact_size(vec2(16.0, 16.0));
        let (response, _) = egui::containers::menu::MenuButton::from_button(
            Button::image(more).frame(false),
        )
        .ui(ui, |ui| {
            if ui.add_enabled(has, Button::new("Apply subject")).clicked() {
                actions.push(Action::Apply(ApplyHow::Subject));
            }
            if ui
                .add_enabled(has, Button::new("Apply extensions"))
                .clicked()
            {
                actions.push(Action::Apply(ApplyHow::Extensions));
            }
        });
        response
            .on_hover_text("More template actions")
            .accessible_name("More template actions");
    });
}

fn start_from(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState) {
    field_label(ui, "Start from");
    ui.horizontal(|ui| {
        ui.radio_value(&mut st.start_from_request, true, "Certificate request");
        ui.radio_value(&mut st.start_from_request, false, "Scratch");
    });
    if !st.start_from_request {
        return;
    }
    let label = field_label(ui, "Request");
    let selected = st.from_csr.map_or_else(
        || "Choose a request".to_string(),
        |id| escape_text(&ws.display_name(&id)),
    );
    let mut chosen = None;
    let combo = ComboBox::from_id_salt("new_item_request")
        .width(ui.available_width() - 8.0)
        .selected_text(selected)
        .show_ui(ui, |ui| {
            if ws.requests.is_empty() {
                ui.label("No requests in this workspace.");
            }
            for r in &ws.requests {
                let shown = escape_text(&ws.display_name(&r.id));
                if ui
                    .selectable_label(st.from_csr == Some(r.id), shown)
                    .clicked()
                {
                    chosen = Some(r.id);
                }
            }
        });
    combo.response.labelled_by(label.id);
    if let Some(id) = chosen {
        choose_request(st, ws, id);
    }
    if st.from_csr.is_some() {
        ui.checkbox(
            &mut st.use_request_extensions,
            "Use the extensions in the request",
        );
    }
}

fn key_row(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState, actions: &mut Vec<Action>) {
    let label = field_label(ui, "Key");
    ui.horizontal(|ui| {
        let selected = st
            .key
            .and_then(|id| key_label(ws, &id))
            .unwrap_or_else(|| "Choose a key".to_string());
        let combo = ComboBox::from_id_salt("new_item_key")
            .width(240.0)
            .selected_text(selected)
            .show_ui(ui, |ui| {
                let ready: Vec<_> = ws
                    .keys
                    .iter()
                    .filter_map(|k| key_label(ws, &k.id).map(|l| (k.id, l)))
                    .collect();
                if ready.is_empty() {
                    ui.label("No keys ready. Generate one, or unlock a key on the Keys screen.");
                }
                for (id, shown) in ready {
                    ui.selectable_value(&mut st.key, Some(id), shown);
                }
            });
        combo.response.labelled_by(label.id);
        generate_popup(ui, st, actions);
    });
}

fn generate_popup(ui: &mut Ui, st: &mut NewItemState, actions: &mut Vec<Action>) {
    let running = st.generating.is_some();
    let icon = Image::new(icons::ui(ui.ctx(), "generate-key")).fit_to_exact_size(vec2(16.0, 16.0));
    let response = ui.add_enabled(!running, Button::new((icon, "Generate…")));
    egui::Popup::from_toggle_button_response(&response)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(200.0);
            // Radios, not a combo: egui closes this popup when a combo inside it opens its list.
            field_label(ui, "Key type");
            for alg in KeyAlgorithm::CHOICES {
                ui.radio_value(&mut st.generate_alg, alg, alg.label());
            }
            ui.add_space(6.0);
            if ui.button("Generate").clicked() {
                actions.push(Action::Generate);
                ui.close();
            }
        });
    if running {
        ui.spinner();
    }
}

fn subject(ui: &mut Ui, st: &mut NewItemState) {
    field_label(ui, "Subject");
    let Some(der) = st.fixed_subject().map(<[u8]>::to_vec) else {
        forms::subject_rows(ui, &mut st.draft.subject);
        return;
    };
    let name = Name::from_der(&der).ok();
    match name.as_ref().and_then(rows_from_name) {
        Some(rows) => {
            egui::Grid::new("fixed_subject")
                .num_columns(2)
                .spacing(vec2(16.0, 4.0))
                .show(ui, |ui| {
                    for row in rows {
                        let weak = ui.visuals().weak_text_color();
                        ui.label(RichText::new(&row.attr).monospace().color(weak));
                        ui.label(escape_text(&row.value));
                        ui.end_row();
                    }
                });
            if ui.button("Edit subject").clicked() {
                st.edit_subject = true;
            }
        }
        None => {
            let dn = name.map_or_else(|| "—".to_string(), |n| n.display());
            ui.add(egui::Label::new(dn).wrap());
            let weak = ui.visuals().weak_text_color();
            ui.add(egui::Label::new(RichText::new(FIXED_SUBJECT).color(weak)).wrap());
        }
    }
}

/// The key that signs: the request mode's key, the self-signed certificate's own key, or the CA's.
fn signing_key(ws: &Workspace, st: &NewItemState) -> Option<Arc<PrivateKey>> {
    let key = match (st.mode, st.signer) {
        (NewItemMode::Certificate, Some(ca)) => ws.cert(&ca)?.key,
        _ => match st.request() {
            Some(csr) => ws.csr(&csr)?.key,
            None => st.key,
        },
    }?;
    match &ws.key(&key)?.state {
        KeyState::Ready(k) => Some(k.clone()),
        KeyState::Locked => None,
    }
}

fn hash_combo(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState) -> egui::Response {
    let key = signing_key(ws, st);
    let hashes = key.as_ref().map_or(&[][..], |k| k.hashes());
    if st.hash.is_some_and(|h| !hashes.contains(&h)) {
        st.hash = None;
    }
    let shown = st
        .hash
        .or_else(|| key.as_ref().and_then(|k| k.default_hash()))
        .map_or("—", SigHash::label);
    ui.add_enabled_ui(!hashes.is_empty(), |ui| {
        ComboBox::from_id_salt("new_item_hash")
            .width(110.0)
            .selected_text(shown)
            .show_ui(ui, |ui| {
                for h in hashes {
                    ui.selectable_value(&mut st.hash, Some(*h), h.label());
                }
            })
            .response
    })
    .inner
}

fn signed_by(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState) {
    let label = field_label(ui, "Signed by");
    let cas = ws.signing_cas();
    if st.signer.is_some_and(|s| !cas.contains(&s)) {
        st.signer = None;
    }
    ui.horizontal(|ui| {
        let selected = st.signer.map_or_else(
            || "Self-signed".to_string(),
            |id| escape_text(&ws.display_name(&id)),
        );
        let combo = ComboBox::from_id_salt("new_item_signer")
            .width(240.0)
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut st.signer, None, "Self-signed");
                for ca in &cas {
                    ui.selectable_value(
                        &mut st.signer,
                        Some(*ca),
                        escape_text(&ws.display_name(ca)),
                    );
                }
            });
        combo.response.labelled_by(label.id);
        hash_combo(ui, ws, st).accessible_name("Hash");
    });
}

fn summary_row(ui: &mut Ui, label: &str, value: String) {
    let weak = ui.visuals().weak_text_color();
    ui.label(RichText::new(label).color(weak));
    ui.add(egui::Label::new(value).wrap());
    ui.end_row();
}

fn sign_step(ui: &mut Ui, ws: &Workspace, st: &mut NewItemState) {
    let (default, from_file) = default_name(st);
    let hint = if from_file {
        escape_text(&default)
    } else {
        default
    };
    let label = field_label(ui, "Name");
    ui.add(
        TextEdit::singleline(&mut st.name)
            .desired_width(f32::INFINITY)
            .hint_text(hint),
    )
    .labelled_by(label.id);
    if st.mode == NewItemMode::Certificate {
        ui.add_space(6.0);
        let label = field_label(ui, "Serial");
        ui.add(
            TextEdit::singleline(&mut st.serial_text)
                .desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace)
                .hint_text("Random"),
        )
        .labelled_by(label.id);
    }
    ui.add_space(12.0);
    egui::Grid::new("new_item_summary")
        .num_columns(2)
        .spacing(vec2(16.0, 6.0))
        .show(ui, |ui| summary(ui, ws, st));
}

fn summary(ui: &mut Ui, ws: &Workspace, st: &NewItemState) {
    let subject = st.subject_input();
    let dn = subject_der(&subject)
        .ok()
        .and_then(|der| Name::from_der(&der).ok())
        .map_or_else(|| "—".to_string(), |n| n.display());
    summary_row(ui, "Subject", dn);
    let issuer = match st.mode {
        NewItemMode::Certificate => Some(match st.signer {
            Some(ca) => escape_text(&ws.display_name(&ca)),
            None => "Self-signed".to_string(),
        }),
        NewItemMode::Request => None,
    };
    if let Some(issuer) = issuer {
        summary_row(ui, "Issuer", issuer);
        let validity = validity_range(st).map_or_else(
            |e| e,
            |(from, to)| {
                format!(
                    "{} – {}",
                    from.format("%Y-%m-%d %H:%M:%S UTC"),
                    to.format("%Y-%m-%d %H:%M:%S UTC")
                )
            },
        );
        summary_row(ui, "Validity", validity);
    }
    let (key, spki) = match st.request() {
        Some(csr) => match ws.csr(&csr) {
            Some(w) => (
                format!("From the request ({})", w.csr.spki.describe()),
                Some(w.csr.spki.clone()),
            ),
            None => ("—".to_string(), None),
        },
        None => match st.key.and_then(|id| ws.key(&id).map(|k| (id, k))) {
            Some((id, k)) => (
                key_label(ws, &id).unwrap_or_else(|| escape_text(&ws.display_name(&id))),
                k.spki.clone(),
            ),
            None => ("—".to_string(), None),
        },
    };
    summary_row(ui, "Key", key);
    let hash = signing_key(ws, st)
        .and_then(|k| st.hash.or_else(|| k.default_hash()))
        .map_or("—", SigHash::label);
    summary_row(ui, "Hash", hash.to_string());
    summary_row(ui, "Extensions", extension_count(ws, st, spki.as_ref()));
}

/// How many extensions the new item will carry, as pki-core will write them.
fn extension_count(
    ws: &Workspace,
    st: &NewItemState,
    spki: Option<&pki_core::key::Spki>,
) -> String {
    let Some(spki) = spki else {
        return "—".to_string();
    };
    let mut spec = st.draft.extensions.clone();
    let from_request = st.request().is_some();
    if st.mode == NewItemMode::Request {
        spec.authority_key_id = false;
    }
    if from_request && spec.basic_constraints == BasicConstraintsSpec::Omit {
        spec.basic_constraints = BasicConstraintsSpec::NotCa;
    }
    let issuer = st
        .signer
        .and_then(|ca| ws.cert(&ca))
        .map(|w| w.cert.clone());
    let ctx = ExtContext {
        subject_cn: common_name(&st.subject_input()),
        subject_spki: spki,
        issuer: issuer.as_deref(),
    };
    match encode_extensions(&spec, &ctx) {
        Ok(exts) if from_request && st.use_request_extensions => format!(
            "{}, plus subject alternative names and extended key usage from the request when the \
             form sets none",
            exts.len()
        ),
        Ok(exts) => exts.len().to_string(),
        Err(e) => e.to_string(),
    }
}

fn buttons(ui: &mut Ui, st: &NewItemState, actions: &mut Vec<Action>) {
    ui.separator();
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let primary = match (st.step, st.mode) {
            (0, _) => "Next: extensions",
            (1, NewItemMode::Certificate) => "Next: sign",
            (1, NewItemMode::Request) => "Next: create",
            (_, NewItemMode::Certificate) => "Create certificate",
            (_, NewItemMode::Request) => "Create request",
        };
        let size = vec2(0.0, 30.0);
        let button = Button::new(RichText::new(primary).color(Color32::WHITE))
            .fill(Palette::PATINA.rust)
            .min_size(size);
        if ui.add_enabled(st.generating.is_none(), button).clicked() {
            actions.push(if st.step >= 2 {
                Action::Create
            } else {
                Action::Next
            });
        }
        if st.step > 0 && ui.add(Button::new("Back").min_size(size)).clicked() {
            actions.push(Action::Back);
        }
        if ui.add(Button::new("Cancel").min_size(size)).clicked() {
            actions.push(Action::Close);
        }
    });
}
