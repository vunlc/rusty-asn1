//! The Keys screen: the table of keys, the detail of the selected one, the New key panel and the unlock
//! prompt.
//!
//! Item names, file names and paths are raw data and escaped once when shown; messages from pki-core are
//! display-ready and shown as they are (ruling ESC). Text the user typed is shown as typed.

use super::transfer;
use crate::app::{RustyApp, Screen};
use crate::pki::detail::{
    card, copy_row, icon, icon_button, mono, primary_button, row, semibold, weak,
};
use crate::pki::{Job, spawn};
use crate::theme::Palette;
use crate::{fonts, icons};
use egui::{
    Align, Button, Color32, FontId, Key, Label, Layout, RichText, Sense, TextEdit, Ui, vec2,
};
use egui_extras::{Column, TableBuilder};
use pki_core::cert::colon_hex;
use pki_core::escape_text;
use pki_core::key::KeyKind;
use pki_core::privkey::{KeyAlgorithm, KeyError, KeyFormat, PrivateKey};
use pki_core::workspace::{
    ExportFormat, ItemId, KeyState, Unlocked, Workspace, WorkspaceError, WsKey,
};
use std::path::PathBuf;
use zeroize::Zeroizing;

const DETAIL_WIDTH: f32 = 400.0;
const PANEL_WIDTH: f32 = 380.0;
const ROW_HEIGHT: f32 = 30.0;
const NAME_REQUIRED: &str = "Enter a name.";
const GONE: &str = "This key isn't in the workspace any more.";

#[derive(Default)]
pub struct KeysState {
    pub filter: String,
    pub sort: super::SortState,
    /// The key whose detail is shown.
    pub selected: Option<ItemId>,
    /// The New key panel, while open.
    pub new_key: Option<NewKeyForm>,
    /// A key being generated for the New key panel.
    pub generating: Option<Job<Result<PrivateKey, KeyError>>>,
    /// The folder of the workspace the key is being generated for; a result is dropped if it isn't open.
    generating_for: Option<PathBuf>,
    /// The name being edited in the detail (double-click), with the key it belongs to.
    renaming: Option<(ItemId, String)>,
    /// The comment being edited in the detail, with the key it belongs to.
    comment: Option<(ItemId, String)>,
    /// The unlock prompt.
    unlock: Option<UnlockPrompt>,
}

impl KeysState {
    /// Whether the unlock prompt is open.
    pub fn modal_open(&self) -> bool {
        self.unlock.is_some()
    }
}

pub struct NewKeyForm {
    pub name: String,
    pub algorithm: KeyAlgorithm,
    /// What went wrong with the last Generate, shown under the buttons.
    pub error: Option<String>,
}

struct UnlockPrompt {
    id: ItemId,
    password: Zeroizing<String>,
    /// Why the last attempt failed (display-ready).
    error: Option<String>,
    focus: bool,
    /// The key derivation, running as a job (it can take seconds); the prompt waits for it.
    job: Option<Job<Result<Unlocked, WorkspaceError>>>,
}

/// What the user chose this frame; applied after drawing, when nothing is borrowed.
enum Action {
    Select(ItemId),
    NewKey,
    Import,
    Generate,
    CancelNewKey,
    Open(Screen, ItemId),
    Export(ItemId, Option<ExportFormat>),
    Unlock(ItemId),
    Delete(ItemId),
    SaveName(ItemId, String),
    SaveComment(ItemId, String),
}

/// Show the Keys screen with the New key panel open.
pub fn open_new_key(app: &mut RustyApp) {
    app.screen = Screen::Keys;
    if app.ws.keys.new_key.is_none() {
        app.ws.keys.new_key = Some(NewKeyForm {
            name: String::new(),
            algorithm: KeyAlgorithm::Rsa(2048),
            error: None,
        });
    }
}

/// Start generating the key the panel describes. The name is required.
pub fn generate(app: &mut RustyApp) {
    if app.ws.keys.generating.is_some() {
        return;
    }
    let Some(form) = app.ws.keys.new_key.as_mut() else {
        return;
    };
    if form.name.trim().is_empty() {
        form.error = Some(NAME_REQUIRED.into());
        return;
    }
    form.error = None;
    let algorithm = form.algorithm;
    app.ws.keys.generating_for = app.ws.open.as_ref().map(|ws| ws.root.clone());
    app.ws.keys.generating = Some(super::spawn_key_generation(app, algorithm));
}

/// Collect a finished key: add it to the workspace and select it.
fn poll_generation(app: &mut RustyApp) {
    let Some(job) = app.ws.keys.generating.as_mut() else {
        return;
    };
    let Some(result) = job.poll() else {
        return;
    };
    app.ws.keys.generating = None;
    let target = app.ws.keys.generating_for.take();
    if app.ws.open.as_ref().map(|ws| &ws.root) != target.as_ref() {
        return; // The workspace changed meanwhile: nothing is written.
    }
    let now = app.now();
    let Some(name) = app
        .ws
        .keys
        .new_key
        .as_ref()
        .map(|f| f.name.trim().to_owned())
    else {
        return;
    };
    let added = match (result, app.ws.open.as_mut()) {
        (Ok(key), Some(ws)) => ws.add_key(&name, key, now).map_err(|e| e.to_string()),
        (Err(e), _) => Err(e.to_string()),
        (_, None) => Err(GONE.to_owned()),
    };
    match added {
        Ok(id) => {
            app.ws.keys.selected = Some(id);
            app.ws.keys.new_key = None;
            app.toast(format!("Generated {name}."));
        }
        Err(e) => {
            if let Some(form) = app.ws.keys.new_key.as_mut() {
                form.error = Some(e);
            }
        }
    }
    super::drain_notices(app);
}

/// The keys to list: those the filter matches (name, type and comment, ignoring case), sorted by name.
pub fn rows(ws: &Workspace, filter: &str) -> Vec<ItemId> {
    rows_sorted(ws, filter, super::SortState::default())
}

/// Like [`rows`], in the order `sort` asks for.
pub fn rows_sorted(ws: &Workspace, filter: &str, sort: super::SortState) -> Vec<ItemId> {
    let query = filter.trim().to_lowercase();
    let mut rows: Vec<ItemId> = ws
        .keys
        .iter()
        .filter(|k| {
            query.is_empty()
                || [
                    ws.display_name(&k.id),
                    k.kind_label.clone(),
                    ws.comment(&k.id).to_owned(),
                ]
                .iter()
                .any(|s| s.to_lowercase().contains(&query))
        })
        .map(|k| k.id)
        .collect();
    sort.apply(
        &mut rows,
        |id| ws.display_name(id),
        |id| {
            let key = ws.key(id)?;
            ws.created(id).or(key.file.modified)
        },
    );
    rows
}

/// "RSA" and "4096", "EC" and "P-384", "Ed25519" and "–": the Type and Size cells, from the key's data.
fn type_and_size(key: &WsKey) -> (String, String) {
    const NONE: &str = "–";
    let kind = key
        .spki
        .as_ref()
        .map(|s| s.kind())
        .or_else(|| match &key.state {
            KeyState::Ready(k) => match &**k {
                PrivateKey::VerifyOnly { kind, .. } => Some(kind.clone()),
                _ => None,
            },
            KeyState::Locked => None,
        });
    let (kind, size) = match kind {
        Some(KeyKind::Rsa { bits }) => ("RSA".to_owned(), bits.to_string()),
        Some(KeyKind::Ec { curve }) => ("EC".to_owned(), curve.name()),
        Some(KeyKind::Dsa { bits }) => (
            "DSA".to_owned(),
            bits.map_or(NONE.into(), |b| b.to_string()),
        ),
        Some(KeyKind::Ed25519) => ("Ed25519".to_owned(), NONE.into()),
        Some(KeyKind::Ed448) => ("Ed448".to_owned(), NONE.into()),
        Some(KeyKind::X25519) => ("X25519".to_owned(), NONE.into()),
        Some(KeyKind::X448) => ("X448".to_owned(), NONE.into()),
        Some(KeyKind::Unknown { .. }) => ("Unknown".to_owned(), NONE.into()),
        None => (NONE.to_owned(), NONE.to_owned()),
    };
    (kind, size)
}

fn count(n: usize, one: &str, many: &str) -> Option<String> {
    match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    }
}

/// "2 certificates", "1 certificate, 1 request", or `None` when nothing uses the key.
fn used_text(ws: &Workspace, id: &ItemId) -> Option<String> {
    let (certs, requests, crls) = ws.used_by(id);
    let parts: Vec<String> = [
        count(certs.len(), "certificate", "certificates"),
        count(requests.len(), "request", "requests"),
        count(crls.len(), "CRL", "CRLs"),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn is_verify_only(key: &WsKey) -> bool {
    matches!(&key.state, KeyState::Ready(k) if !k.can_sign())
}

/// The key's creation date: from the workspace's metadata, else the file's modification date.
fn created_text(ws: &Workspace, key: &WsKey) -> String {
    ws.created(&key.id)
        .or(key.file.modified)
        .map_or_else(|| "–".into(), |t| t.format("%Y-%m-%d").to_string())
}

/// One table row, read out of the workspace before drawing.
struct RowData {
    id: ItemId,
    name: String,
    kind: String,
    size: String,
    used: Option<String>,
    locked: bool,
    verify_only: bool,
    created: String,
}

fn row_data(ws: &Workspace, id: &ItemId) -> Option<RowData> {
    let key = ws.key(id)?;
    let (kind, size) = type_and_size(key);
    Some(RowData {
        id: *id,
        name: escape_text(&ws.display_name(id)),
        kind,
        size,
        used: used_text(ws, id),
        locked: matches!(key.state, KeyState::Locked),
        verify_only: is_verify_only(key),
        created: created_text(ws, key),
    })
}

fn crimson(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(Palette::PATINA.crimson)
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    poll_generation(app);
    let ctx = ui.ctx().clone();
    let state = &mut app.ws.keys;
    if let Some(ws) = app.ws.open.as_ref()
        && state.selected.is_some_and(|id| ws.key(&id).is_none())
    {
        state.selected = None;
    }
    let panel_open = app.ws.keys.new_key.is_some();
    let mut actions = Vec::new();
    if panel_open || app.ws.keys.selected.is_some() {
        let width = if panel_open {
            PANEL_WIDTH
        } else {
            DETAIL_WIDTH
        };
        if panel_open {
            super::reserve_side_panel(ui, app, "new_key", width);
        } else {
            egui::Panel::right("keys_detail")
                .exact_size(width)
                .resizable(false)
                .show(ui, |ui| detail(ui, app, &mut actions));
        }
    }
    egui::CentralPanel::default().show(ui, |ui| list(ui, app, &mut actions));
    if panel_open {
        new_key_panel(&ctx, app, &mut actions);
    }
    unlock_modal(&ctx, app);
    apply(app, actions);
}

fn apply(app: &mut RustyApp, actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::Select(id) => {
                app.ws.keys.selected = Some(id);
                app.ws.keys.renaming = None;
            }
            Action::NewKey => open_new_key(app),
            Action::Import => transfer::import_dialog(app),
            Action::Generate => generate(app),
            Action::CancelNewKey => {
                app.ws.keys.new_key = None;
                app.ws.keys.generating = None;
            }
            Action::Open(screen, id) => open_used_by(app, screen, id),
            Action::Export(id, preset) => transfer::open_export(app, id, preset),
            Action::Unlock(id) => {
                app.ws.keys.unlock = Some(UnlockPrompt {
                    id,
                    password: Zeroizing::default(),
                    error: None,
                    focus: true,
                    job: None,
                });
            }
            Action::Delete(id) => transfer::confirm_delete(app, id),
            Action::SaveName(id, name) => save(app, |ws| ws.set_name(&id, &name)),
            Action::SaveComment(id, comment) => save(app, |ws| ws.set_comment(&id, &comment)),
        }
    }
}

/// Run a change of the workspace's metadata; a failure is toasted as pki-core words it.
fn save(
    app: &mut RustyApp,
    change: impl FnOnce(&mut Workspace) -> Result<(), pki_core::workspace::WorkspaceError>,
) {
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    if let Err(e) = change(ws) {
        app.toast(e.to_string());
    }
    super::drain_notices(app);
}

/// Switch to the screen of an item that uses the key, with the item selected.
fn open_used_by(app: &mut RustyApp, screen: Screen, id: ItemId) {
    match screen {
        Screen::Requests => app.ws.requests.selected = Some(id),
        Screen::Crls => app.ws.crls.selected = Some(id),
        Screen::Certificates => {
            let fingerprint = app
                .ws
                .open
                .as_ref()
                .and_then(|ws| ws.cert(&id))
                .map(|c| c.cert.fingerprint_sha256());
            app.pki.certs.selected = fingerprint;
        }
        _ => {}
    }
    app.screen = screen;
}

fn list(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let total = ws.keys.len();
    let subtitle = format!("{total} in {}", escape_text(&ws.name()));
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            super::heading(ui, "Keys");
            ui.label(weak(ui, &subtitle));
        });
        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
            if ui.add(primary_button("generate-key", "New key")).clicked() {
                actions.push(Action::NewKey);
            }
            if ui.add(icon_button(ui, "import", "Import")).clicked() {
                actions.push(Action::Import);
            }
        });
    });
    ui.add_space(8.0);
    super::key_notice(ui, app);
    if total == 0 {
        empty_list(ui, actions);
        return;
    }
    super::filter_field(ui, &mut app.ws.keys.filter, "Filter keys");
    ui.add_space(6.0);
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let shown: Vec<RowData> = rows_sorted(ws, &app.ws.keys.filter, app.ws.keys.sort)
        .iter()
        .filter_map(|id| row_data(ws, id))
        .collect();
    table(
        ui,
        &shown,
        app.ws.keys.selected,
        &mut app.ws.keys.sort,
        actions,
    );
}

fn empty_list(ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 100.0).max(0.0));
        super::empty_title(ui, "No keys yet");
        ui.add_space(4.0);
        ui.label("Generate a key, or import one from a PEM, DER or PKCS#12 file.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let width = 2.0 * 110.0 + ui.spacing().item_spacing.x;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            let size = vec2(110.0, 30.0);
            if ui
                .add(primary_button("generate-key", "New key").min_size(size))
                .clicked()
            {
                actions.push(Action::NewKey);
            }
            if ui
                .add(icon_button(ui, "import", "Import…").min_size(size))
                .clicked()
            {
                actions.push(Action::Import);
            }
        });
    });
}

fn table(
    ui: &mut Ui,
    shown: &[RowData],
    selected: Option<ItemId>,
    sort: &mut super::SortState,
    actions: &mut Vec<Action>,
) {
    super::tint_selection(ui);
    super::table_scroll(ui, "keys", |ui| {
        TableBuilder::new(ui)
            .striped(false)
            .cell_layout(super::cell_layout())
            .sense(Sense::click())
            .column(Column::remainder().at_least(160.0).clip(true))
            .column(Column::exact(70.0))
            .column(Column::exact(70.0))
            .column(Column::exact(190.0))
            .column(Column::exact(90.0))
            .header(24.0, |mut header| {
                for (title, key) in [
                    ("Name", Some(super::SortKey::Name)),
                    ("Type", None),
                    ("Size", None),
                    ("Used by", None),
                    ("Created", Some(super::SortKey::Date)),
                ] {
                    header.col(|ui| super::sort_header(ui, title, sort, key));
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, shown.len(), |mut row| {
                    let data = &shown[row.index()];
                    row.set_selected(selected == Some(data.id));
                    row.col(|ui| {
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(icon(icons::entity(ui.ctx(), "key-private"), 18.0));
                            ui.add(Label::new(&data.name).truncate());
                        });
                    });
                    row.col(|ui| {
                        ui.label(&data.kind);
                    });
                    row.col(|ui| {
                        ui.label(mono(&data.size));
                    });
                    row.col(|ui| used_cell(ui, data));
                    row.col(|ui| {
                        ui.label(mono(&data.created));
                    });
                    if row.response().clicked() {
                        actions.push(Action::Select(data.id));
                    }
                });
            });
    });
}

fn used_cell(ui: &mut Ui, data: &RowData) {
    if data.locked {
        pill(ui, "locked", Some("lock"));
    } else if data.verify_only {
        pill(ui, "verify only", None);
    } else if let Some(text) = &data.used {
        ui.label(weak(ui, text.as_str()));
    } else {
        ui.label(weak(ui, "–"));
    }
}

fn pill(ui: &mut Ui, text: &str, icon_name: Option<&str>) {
    let fill = ui.visuals().widgets.inactive.weak_bg_fill;
    egui::Frame::new()
        .fill(fill)
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(8, 1))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            if let Some(name) = icon_name {
                ui.add(icon(icons::ui(ui.ctx(), name), 12.0));
            }
            ui.label(weak(ui, text));
        });
}

/// "PKCS#8 PEM", "Encrypted PKCS#8", …: the container, and PEM or DER where the name doesn't say.
fn format_text(key: &WsKey) -> String {
    let label = key.format.label();
    match key.format {
        KeyFormat::Pkcs8 | KeyFormat::Pkcs1 | KeyFormat::Sec1 | KeyFormat::DsaTraditional => {
            format!("{label} {}", if key.pem { "PEM" } else { "DER" })
        }
        _ => label.to_owned(),
    }
}

/// "0600", or "–" where files have no permission bits.
fn permissions(key: &WsKey) -> (String, bool) {
    match key.mode {
        Some(mode) => (format!("{:04o}", mode & 0o7777), mode & 0o077 != 0),
        None => ("–".into(), false),
    }
}

/// The entity icon of a certificate by its role.
fn cert_icon(ws: &Workspace, id: &ItemId) -> &'static str {
    let Some(c) = ws.cert(id) else {
        return "cert-end-entity";
    };
    let ca = matches!(c.cert.basic_constraints(), Ok(Some(bc)) if bc.ca);
    match (c.cert.is_self_issued(), ca) {
        (true, true) => "cert-root-ca",
        (false, true) => "cert-intermediate-ca",
        (true, false) => "cert-self-signed",
        (false, false) => "cert-end-entity",
    }
}

fn detail(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(id) = app.ws.keys.selected else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let Some(key) = ws.key(&id) else {
        return;
    };
    let name = ws.display_name(&id);
    let locked = matches!(key.state, KeyState::Locked);
    let subtitle = if locked {
        "Encrypted private key".to_owned()
    } else {
        format!("{} private key", escape_text(&key.kind_label))
    };
    let comment_now = ws.comment(&id).to_owned();
    let file = escape_text(&key.file.path.to_string_lossy());
    let (perm, perm_warn) = permissions(key);
    let format = format_text(key);
    let fingerprint = key.spki.as_ref().map(|s| colon_hex(&s.sha256()));
    let (certs, requests, crls) = ws.used_by(&id);
    let users: Vec<(Screen, ItemId, &'static str, String)> = certs
        .iter()
        .map(|c| (Screen::Certificates, *c, cert_icon(ws, c)))
        .chain(requests.iter().map(|r| (Screen::Requests, *r, "csr")))
        .chain(crls.iter().map(|c| (Screen::Crls, *c, "crl")))
        .map(|(screen, uid, icon_name)| {
            (screen, uid, icon_name, escape_text(&ws.display_name(&uid)))
        })
        .collect();

    let state = &mut app.ws.keys;
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(icon(icons::entity(ui.ctx(), "key-private"), 48.0));
                ui.vertical(|ui| {
                    name_editor(ui, state, id, &name, actions);
                    ui.label(weak(ui, &subtitle));
                });
            });
            ui.add_space(12.0);
            card(ui, |ui| {
                row(ui, "File", |ui| {
                    ui.add(Label::new(mono(file)).wrap());
                });
                row(ui, "Permissions", |ui| {
                    let text = if perm_warn {
                        mono(perm).color(Palette::PATINA.crimson)
                    } else {
                        mono(perm)
                    };
                    ui.label(text);
                });
                row(ui, "Format", |ui| {
                    ui.label(format);
                });
                match &fingerprint {
                    Some(fp) => copy_row(ui, "SHA-256", fp, "Copy SHA-256"),
                    None => row(ui, "SHA-256", |ui| {
                        ui.label(mono("–"));
                    }),
                }
                row(ui, "Comment", |ui| {
                    comment_editor(ui, state, id, &comment_now, actions);
                });
            });
            if !users.is_empty() {
                ui.add_space(12.0);
                ui.label(semibold("Used by", 15.0));
                for (screen, uid, icon_name, text) in &users {
                    used_by_card(ui, *screen, *uid, icon_name, text, actions);
                }
            }
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let unlock_first = "Unlock this key first.";
                let export = ui.add_enabled(!locked, icon_button(ui, "export", "Export…"));
                if export.clicked() {
                    actions.push(Action::Export(id, None));
                }
                if locked {
                    export.on_disabled_hover_text(unlock_first);
                }
                let public =
                    ui.add_enabled(!locked, icon_button(ui, "export", "Export public key"));
                if public.clicked() {
                    actions.push(Action::Export(id, Some(ExportFormat::PublicKeyPem)));
                }
                if locked {
                    public.on_disabled_hover_text(unlock_first);
                }
                if locked && ui.add(icon_button(ui, "unlock", "Unlock…")).clicked() {
                    actions.push(Action::Unlock(id));
                }
            });
            ui.add_space(8.0);
            let delete = Button::image_and_text(
                icon(icons::ui_colored("delete", Palette::PATINA.crimson), 16.0),
                crimson("Delete key…"),
            )
            .fill(Color32::TRANSPARENT)
            .stroke(egui::Stroke::new(1.0, Palette::PATINA.crimson));
            if ui.add(delete).clicked() {
                actions.push(Action::Delete(id));
            }
        });
}

fn used_by_card(
    ui: &mut Ui,
    screen: Screen,
    id: ItemId,
    icon_name: &str,
    text: &str,
    actions: &mut Vec<Action>,
) {
    let response = egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(icon(icons::entity(ui.ctx(), icon_name), 20.0));
                ui.add(Label::new(text).truncate().sense(Sense::click()));
            });
        })
        .response
        .interact(Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.clicked() {
        actions.push(Action::Open(screen, id));
    }
}

/// The key's name; a double-click turns it into a field, Enter saves and Escape cancels.
fn name_editor(
    ui: &mut Ui,
    state: &mut KeysState,
    id: ItemId,
    name: &str,
    actions: &mut Vec<Action>,
) {
    let color = ui.visuals().strong_text_color();
    if let Some((rid, text)) = state.renaming.as_mut()
        && *rid == id
    {
        let field = ui
            .add(TextEdit::singleline(text).font(FontId::new(20.0, fonts::semibold())))
            .accessible_name("Key name");
        if !field.has_focus() && !field.lost_focus() {
            field.request_focus();
        }
        // Enter saves, and so does clicking elsewhere; Escape cancels. An unchanged name isn't saved.
        let escape = ui.input(|i| i.key_pressed(Key::Escape));
        if field.lost_focus() && !escape && text.trim() != name {
            actions.push(Action::SaveName(id, text.clone()));
        }
        if escape || field.lost_focus() {
            state.renaming = None;
        }
        return;
    }
    let label = Label::new(semibold(escape_text(name), 22.0).color(color))
        .truncate()
        .sense(Sense::click());
    if ui
        .add(label)
        .on_hover_text("Double-click to rename")
        .double_clicked()
    {
        state.renaming = Some((id, name.to_owned()));
    }
}

/// The comment field, saved when it loses the focus.
fn comment_editor(
    ui: &mut Ui,
    state: &mut KeysState,
    id: ItemId,
    current: &str,
    actions: &mut Vec<Action>,
) {
    if state.comment.as_ref().is_none_or(|(cid, _)| *cid != id) {
        state.comment = Some((id, current.to_owned()));
    }
    let Some((_, text)) = state.comment.as_mut() else {
        return;
    };
    let field = ui
        .add(TextEdit::singleline(text).desired_width(f32::INFINITY))
        .accessible_name("Comment");
    if field.lost_focus() && text.as_str() != current {
        actions.push(Action::SaveComment(id, text.clone()));
    }
}

/// The New key panel: replaces the detail while open.
fn new_key_panel(ctx: &egui::Context, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(mut form) = app.ws.keys.new_key.take() else {
        return;
    };
    let running = app.ws.keys.generating.is_some();
    super::side_panel(ctx, app, "new_key", PANEL_WIDTH, |ui| {
        if super::panel_header(ui, "New key") {
            actions.push(Action::CancelNewKey);
        }
        let label = super::forms::field_label(ui, "Name");
        let field = ui
            .add_enabled(
                !running,
                TextEdit::singleline(&mut form.name)
                    .hint_text("api.example.com")
                    .desired_width(f32::INFINITY),
            )
            .labelled_by(label.id);
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            actions.push(Action::Generate);
        }
        ui.add_space(8.0);
        let label = super::forms::field_label(ui, "Type");
        ui.add_enabled_ui(!running, |ui| {
            egui::ComboBox::from_id_salt("new_key_type")
                .selected_text(form.algorithm.label())
                .width(ui.available_width() - 8.0)
                .show_ui(ui, |ui| {
                    for alg in KeyAlgorithm::CHOICES {
                        ui.selectable_value(&mut form.algorithm, alg, alg.label());
                    }
                })
                .response
                .labelled_by(label.id);
        });
        if form.algorithm == KeyAlgorithm::Rsa(4096) {
            ui.add_space(4.0);
            ui.add(Label::new(weak(ui, "RSA 4096 can take several seconds to generate.")).wrap());
        }
        ui.add_space(16.0);
        // The primary action first, then Cancel, as in the other side panels and the dialogs.
        ui.horizontal(|ui| {
            let generate = primary_button("generate-key", "Generate");
            if ui.add_enabled(!running, generate).clicked() {
                actions.push(Action::Generate);
            }
            if ui.button("Cancel").clicked() {
                actions.push(Action::CancelNewKey);
            }
        });
        if running {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Generating…");
            });
        }
        if let Some(error) = &form.error {
            ui.add_space(8.0);
            ui.add(Label::new(crimson(error.as_str())).wrap());
        }
    });
    if !actions.iter().any(|a| matches!(a, Action::CancelNewKey)) {
        app.ws.keys.new_key = Some(form);
    }
}

/// The password prompt of a locked key. The unlock lasts for the session; the file is not changed.
fn unlock_modal(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(mut prompt) = app.ws.keys.unlock.take() else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let name = ws.display_name(&prompt.id);
    let shown = escape_text(&name);
    let running = prompt.job.is_some();
    let (mut submit, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("unlock_key")).show(ctx, |ui| {
        ui.set_width(380.0);
        crate::pki::detail::dialog_title(ui, format!("Unlock {shown}"));
        ui.add_space(4.0);
        ui.label(
            "Enter the password of this key. It stays unlocked until you close the workspace.",
        );
        ui.add_space(8.0);
        let field = ui
            .add(
                TextEdit::singleline(&mut *prompt.password)
                    .password(true)
                    .desired_width(f32::INFINITY),
            )
            .accessible_name("Password");
        if prompt.focus {
            field.request_focus();
            prompt.focus = false;
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            submit = true;
        }
        if let Some(error) = &prompt.error {
            ui.add(Label::new(crimson(error.as_str())).wrap());
        }
        if running {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Unlocking…");
            });
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!running, primary_button("unlock", "Unlock"))
                .clicked()
            {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    // Cancel drops a running job and its result.
    if cancel || (modal.should_close() && !submit) {
        return;
    }
    if submit && !running {
        let Some(ws) = app.ws.open.as_ref() else {
            return;
        };
        match ws.prepare_unlock(&prompt.id) {
            Ok(Some(task)) => {
                // The job holds its own copy of the password, wiped when it ends.
                let password = prompt.password.clone();
                prompt.error = None;
                prompt.job = Some(spawn(&app.pki.jobs, &app.ctx, move || task.run(&password)));
            }
            Ok(None) => {
                app.toast(format!("Unlocked {shown} for this session."));
                return;
            }
            Err(e) => prompt.error = Some(e.to_string()),
        }
    }
    let finished = prompt.job.as_mut().and_then(Job::poll);
    if let Some(result) = finished {
        prompt.job = None;
        let kept = match (result, app.ws.open.as_mut()) {
            (Ok(unlocked), Some(ws)) => ws.finish_unlock(unlocked),
            (Err(e), _) => Err(e),
            (Ok(_), None) => return,
        };
        match kept {
            Ok(()) => {
                app.toast(format!("Unlocked {shown} for this session."));
                super::drain_notices(app);
                return;
            }
            Err(e) => prompt.error = Some(e.to_string()),
        }
    }
    app.ws.keys.unlock = Some(prompt);
}
