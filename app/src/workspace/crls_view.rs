//! The CRLs screen: the table of CRLs, the detail of the selected one (M2's CRL view, with Export… and
//! Delete…) and the Generate CRL panel.
//!
//! Item names are raw data and escaped once when shown; messages from pki-core are display-ready.

use super::forms::field_label;
use super::transfer;
use crate::app::{RustyApp, Screen};
use crate::fonts;
use crate::icons;
use crate::pki::detail::{
    DetailAction, DetailCtx, icon, icon_button, mono, primary_button, show_item, weak,
};
use egui::{Align, ComboBox, Label, Layout, RichText, Sense, TextEdit, Ui, vec2};
use egui_extras::{Column, TableBuilder};
use pki_core::alg::SigHash;
use pki_core::cert::Certificate;
use pki_core::crl::RevocationReason;
use pki_core::escape_text;
use pki_core::source::{Item, PkiObject};
use pki_core::workspace::{ItemId, KeyState, Workspace, WsCrl};

const DETAIL_WIDTH: f32 = 480.0;
const PANEL_WIDTH: f32 = 440.0;
const ROW_HEIGHT: f32 = 30.0;
const DEFAULT_DAYS: &str = "30";
const BAD_DAYS: &str = "Choose a next update between 1 and 3650 days.";
const DATE_FORMAT: &str = "%Y-%m-%d";

#[derive(Default)]
pub struct CrlsState {
    pub filter: String,
    pub sort: super::SortState,
    /// The CRL whose detail is shown.
    pub selected: Option<ItemId>,
    /// The Generate CRL panel, while open.
    pub generate: Option<GenerateForm>,
}

/// The Generate CRL panel's choices.
pub struct GenerateForm {
    /// The CA certificate that signs the CRL.
    pub ca: Option<ItemId>,
    /// Days until the next update, as typed.
    pub days: String,
    /// `None`: the CA key's default hash.
    pub hash: Option<SigHash>,
    /// What went wrong with the last Generate (display-ready), shown under the buttons.
    pub error: Option<String>,
}

/// What the user chose this frame; applied after drawing, when nothing is borrowed.
enum Action {
    Select(ItemId),
    OpenGenerate,
    CloseGenerate,
    Generate,
    Import,
    Export(ItemId),
    Delete(ItemId),
    Detail(ItemId, DetailAction),
}

/// The CAs that can sign a CRL: a key that signs here, and a key usage that allows CRL signing (none
/// listed allows everything).
pub fn crl_cas(ws: &Workspace) -> Vec<ItemId> {
    ws.signing_cas()
        .into_iter()
        .filter(|id| {
            ws.cert(id).is_some_and(|c| match c.cert.key_usage() {
                Ok(None) => true,
                Ok(Some(ku)) => ku.has(6),
                Err(_) => false,
            })
        })
        .collect()
}

/// Show the CRLs screen with the Generate CRL panel open, the first CA that can sign chosen.
pub fn open_generate(app: &mut RustyApp) {
    app.screen = Screen::Crls;
    if app.ws.crls.generate.is_some() {
        return;
    }
    let ca = app
        .ws
        .open
        .as_ref()
        .and_then(|ws| crl_cas(ws).first().copied());
    app.ws.crls.generate = Some(GenerateForm {
        ca,
        days: DEFAULT_DAYS.to_owned(),
        hash: None,
        error: None,
    });
}

/// Generate the CRL the panel describes. The panel closes and the CRL is selected; a problem is shown in
/// the panel and nothing is written.
pub fn generate_confirmed(app: &mut RustyApp) {
    let Some(form) = app.ws.crls.generate.as_mut() else {
        return;
    };
    let Ok(days) = form.days.trim().parse::<u32>() else {
        form.error = Some(BAD_DAYS.to_owned());
        return;
    };
    let (ca, hash) = (form.ca, form.hash);
    let now = app.now();
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let result = match ca {
        Some(ca) => ws
            .generate_crl(&ca, days, hash, now)
            .map(|id| (id, ca))
            .map_err(|e| e.to_string()),
        None => Err("Choose the CA that signs the CRL.".to_owned()),
    };
    match result {
        Ok((id, ca)) => {
            let number = ws
                .crl(&id)
                .and_then(|c| c.crl.crl_number())
                .unwrap_or_default();
            let name = escape_text(&ws.display_name(&ca));
            app.ws.crls.selected = Some(id);
            app.ws.crls.generate = None;
            app.toast(format!("Generated CRL {number} for {name}."));
        }
        Err(e) => {
            if let Some(form) = app.ws.crls.generate.as_mut() {
                form.error = Some(e);
            }
        }
    }
    super::drain_notices(app);
}

/// One table row, read out of the workspace before drawing.
struct RowData {
    id: ItemId,
    /// Escaped, for showing.
    name: String,
    /// As read, for sorting (as on the Keys screen).
    raw_name: String,
    number: String,
    this_update: String,
    next_update: String,
    entries: usize,
    issuer: String,
    next: Option<chrono::DateTime<chrono::Utc>>,
}

fn rows(ws: &Workspace, filter: &str, sort: super::SortState) -> Vec<RowData> {
    let query = filter.trim().to_lowercase();
    let mut rows: Vec<RowData> = ws
        .crls
        .iter()
        .map(|w| RowData {
            id: w.id,
            name: escape_text(&ws.display_name(&w.id)),
            raw_name: ws.display_name(&w.id),
            number: w.crl.crl_number().unwrap_or_else(|| "–".to_owned()),
            this_update: w.crl.this_update.format(DATE_FORMAT).to_string(),
            next_update: w
                .crl
                .next_update
                .map_or_else(|| "–".to_owned(), |t| t.format(DATE_FORMAT).to_string()),
            entries: w.crl.entries.len(),
            issuer: w.crl.issuer.display(),
            next: w.crl.next_update,
        })
        .filter(|r| {
            query.is_empty()
                || r.name.to_lowercase().contains(&query)
                || r.issuer.to_lowercase().contains(&query)
        })
        .collect();
    sort.apply(&mut rows, |r| r.raw_name.clone(), |r| r.next);
    rows
}

/// The CRL as an item of M2's detail view.
fn item_of(w: &WsCrl) -> Item {
    Item {
        object: PkiObject::Crl(w.crl.clone()),
        offset: 0,
        len: w.crl.der.len(),
        in_pkcs7: false,
    }
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    if let Some(ws) = app.ws.open.as_ref()
        && app.ws.crls.selected.is_some_and(|id| ws.crl(&id).is_none())
    {
        app.ws.crls.selected = None;
    }
    let ctx = ui.ctx().clone();
    let panel_open = app.ws.crls.generate.is_some();
    let mut actions = Vec::new();
    if app.ws.crls.selected.is_some() && !panel_open {
        egui::Panel::right("crls_detail")
            .exact_size(DETAIL_WIDTH)
            .resizable(false)
            .show(ui, |ui| detail(ui, app, &mut actions));
    }
    egui::CentralPanel::default().show(ui, |ui| list(ui, app, &mut actions));
    if panel_open {
        generate_panel(&ctx, app, &mut actions);
    }
    apply(app, actions);
}

fn apply(app: &mut RustyApp, actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::Select(id) => app.ws.crls.selected = Some(id),
            Action::OpenGenerate => open_generate(app),
            Action::CloseGenerate => app.ws.crls.generate = None,
            Action::Generate => generate_confirmed(app),
            Action::Import => transfer::import_dialog(app),
            Action::Export(id) => transfer::open_export(app, id, None),
            Action::Delete(id) => transfer::confirm_delete(app, id),
            Action::Detail(id, DetailAction::OpenInWorkbench { .. }) => {
                let found = app
                    .ws
                    .open
                    .as_ref()
                    .and_then(|ws| ws.crl(&id))
                    .map(|w| (w.file.path.clone(), w.crl.der.clone()));
                if let Some((path, der)) = found {
                    super::open_in_workbench(app, &path, &der);
                }
            }
            Action::Detail(..) => {}
        }
    }
}

fn list(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let total = ws.crls.len();
    let subtitle = format!("{total} in {}", escape_text(&ws.name()));
    super::screen_header(ui, "CRLs", &subtitle, |ui| {
        if ui.add(primary_button("revoke", "Generate CRL…")).clicked() {
            actions.push(Action::OpenGenerate);
        }
        if ui.add(icon_button(ui, "import", "Import")).clicked() {
            actions.push(Action::Import);
        }
    });
    ui.add_space(8.0);
    if total == 0 {
        super::empty_list(
            ui,
            "No CRLs yet",
            "Revoke certificates on the Certificates screen, then generate a CRL here.",
            0,
            |_| {},
        );
        return;
    }
    super::filter_field(ui, &mut app.ws.crls.filter, "Filter CRLs");
    ui.add_space(6.0);
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let shown = rows(ws, &app.ws.crls.filter, app.ws.crls.sort);
    table(
        ui,
        &shown,
        app.ws.crls.selected,
        &mut app.ws.crls.sort,
        actions,
    );
}

fn table(
    ui: &mut Ui,
    shown: &[RowData],
    selected: Option<ItemId>,
    sort: &mut super::SortState,
    actions: &mut Vec<Action>,
) {
    super::tint_selection(ui);
    TableBuilder::new(ui)
        .striped(false)
        .sense(Sense::click())
        .column(Column::remainder().at_least(140.0).clip(true))
        .column(Column::exact(90.0))
        .column(Column::exact(90.0))
        .column(Column::exact(90.0))
        .column(Column::exact(60.0))
        .header(24.0, |mut header| {
            for (title, key) in [
                ("Name", Some(super::SortKey::Name)),
                ("CRL number", None),
                ("This update", None),
                ("Next update", Some(super::SortKey::Date)),
                ("Entries", None),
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
                        ui.add(icon(icons::entity(ui.ctx(), "crl"), 18.0));
                        ui.add(Label::new(&data.name).truncate());
                    });
                });
                row.col(|ui| {
                    ui.label(mono(&data.number));
                });
                row.col(|ui| {
                    ui.label(mono(&data.this_update));
                });
                row.col(|ui| {
                    ui.label(mono(&data.next_update));
                });
                row.col(|ui| {
                    ui.label(mono(data.entries.to_string()));
                });
                if row.response().clicked() {
                    actions.push(Action::Select(data.id));
                }
            });
        });
}

fn detail(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(id) = app.ws.crls.selected else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let Some(w) = ws.crl(&id) else {
        return;
    };
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.add(icon_button(ui, "export", "Export…")).clicked() {
            actions.push(Action::Export(id));
        }
        if ui.add(super::delete_button("Delete…")).clicked() {
            actions.push(Action::Delete(id));
        }
    });
    ui.add_space(4.0);
    let item = item_of(w);
    let mut ctx = DetailCtx::new(app.now(), &app.oids);
    ctx.workspace = Some(ws);
    ctx.workspace_item = Some(id);
    for action in show_item(ui, &item, 0, &ctx) {
        actions.push(Action::Detail(id, action));
    }
}

/// The panel, drawn over the screen's right edge with `super::side_panel`.
fn generate_panel(ctx: &egui::Context, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(mut form) = app.ws.crls.generate.take() else {
        return;
    };
    if let Some(ws) = app.ws.open.as_ref() {
        super::side_panel(ctx, app, "generate_crl", PANEL_WIDTH, |ui| {
            panel(ui, ws, &mut form, actions);
        });
    }
    app.ws.crls.generate = Some(form);
}

fn panel(ui: &mut Ui, ws: &Workspace, form: &mut GenerateForm, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        let strong = ui.visuals().strong_text_color();
        ui.label(
            RichText::new("Generate CRL")
                .font(egui::FontId::new(20.0, fonts::semibold()))
                .color(strong),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let close =
                egui::Image::new(icons::ui(ui.ctx(), "close")).fit_to_exact_size(vec2(16.0, 16.0));
            if ui
                .add(egui::Button::image(close).frame(false))
                .on_hover_text("Close")
                .accessible_name("Close")
                .clicked()
            {
                actions.push(Action::CloseGenerate);
            }
        });
    });
    ui.add_space(10.0);
    let cas = crl_cas(ws);
    if form.ca.is_some_and(|c| !cas.contains(&c)) {
        form.ca = None;
    }
    if cas.is_empty() {
        ui.add(
            Label::new(
                "No CA in this workspace has a key that can sign CRLs. Create a CA certificate \
                 first, or import one with its key.",
            )
            .wrap(),
        );
    } else {
        fields(ui, ws, form, &cas);
    }
    if let Some(error) = &form.error {
        ui.add_space(4.0);
        ui.add(Label::new(super::crimson(error)).wrap());
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!cas.is_empty(), primary_button("revoke", "Generate"))
            .clicked()
        {
            actions.push(Action::Generate);
        }
        if ui.button("Cancel").clicked() {
            actions.push(Action::CloseGenerate);
        }
    });
    if let Some(ca) = form.ca.and_then(|c| ws.cert(&c)) {
        ui.add_space(14.0);
        records(ui, ws, &ca.cert);
    }
}

fn fields(ui: &mut Ui, ws: &Workspace, form: &mut GenerateForm, cas: &[ItemId]) {
    let label = field_label(ui, "CA");
    let selected = form.ca.map_or_else(
        || "Choose a CA".to_owned(),
        |c| escape_text(&ws.display_name(&c)),
    );
    let combo = ComboBox::from_id_salt("crl_ca")
        .width(260.0)
        .selected_text(selected)
        .show_ui(ui, |ui| {
            for ca in cas {
                ui.selectable_value(&mut form.ca, Some(*ca), escape_text(&ws.display_name(ca)));
            }
        });
    combo.response.labelled_by(label.id);
    ui.add_space(8.0);
    let label = field_label(ui, "Next update in");
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut form.days)
                .desired_width(60.0)
                .font(egui::TextStyle::Monospace),
        )
        .labelled_by(label.id);
        ui.label("days");
    });
    ui.add_space(8.0);
    let label = field_label(ui, "Hash");
    hash_combo(ui, ws, form).labelled_by(label.id);
}

fn hash_combo(ui: &mut Ui, ws: &Workspace, form: &mut GenerateForm) -> egui::Response {
    let key = form
        .ca
        .and_then(|c| ws.cert(&c))
        .and_then(|c| c.key)
        .and_then(|k| ws.key(&k))
        .and_then(|k| match &k.state {
            KeyState::Ready(key) => Some(key.clone()),
            KeyState::Locked => None,
        });
    let hashes = key.as_ref().map_or(&[][..], |k| k.hashes());
    if form.hash.is_some_and(|h| !hashes.contains(&h)) {
        form.hash = None;
    }
    let shown = form
        .hash
        .or_else(|| key.as_ref().and_then(|k| k.default_hash()))
        .map_or("—", SigHash::label);
    ui.add_enabled_ui(!hashes.is_empty(), |ui| {
        ComboBox::from_id_salt("crl_hash")
            .width(110.0)
            .selected_text(shown)
            .show_ui(ui, |ui| {
                for h in hashes {
                    ui.selectable_value(&mut form.hash, Some(*h), h.label());
                }
            })
            .response
    })
    .inner
}

/// A reason as the Certificates screen words it: the label with its first letter capitalised.
fn reason_text(name: &str) -> String {
    match RevocationReason::from_rfc_name(name) {
        Some(reason) => {
            let label = reason.label();
            let mut chars = label.chars();
            chars
                .next()
                .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
        }
        None => escape_text(name),
    }
}

/// Serial bytes as hex without leading zero bytes, so `00 80` and `80` compare equal.
fn trimmed(serial: &str) -> &str {
    serial.trim_start_matches('0')
}

/// The CA's revocation records, with the certificate's name where it is in the workspace. They include
/// those of every CA with the same key and a matching name (pki-core's `revocations_by`): its CRLs list
/// them all.
fn records(ui: &mut Ui, ws: &Workspace, ca: &Certificate) {
    ui.label(crate::pki::detail::semibold("Revoked certificates", 15.0));
    ui.add_space(4.0);
    let revoked = ws.revocations_by(ca);
    if revoked.is_empty() {
        ui.label(weak(ui, "Nothing is revoked by this CA yet."));
        return;
    }
    TableBuilder::new(ui)
        .id_salt("crl_records")
        .striped(true)
        .max_scroll_height(280.0)
        .column(Column::exact(120.0).clip(true))
        .column(Column::exact(110.0).clip(true))
        .column(Column::exact(80.0))
        .column(Column::remainder().clip(true))
        .header(22.0, |mut header| {
            for title in ["Serial", "Certificate", "Revoked on", "Reason"] {
                header.col(|ui| {
                    ui.label(weak(ui, title));
                });
            }
        })
        .body(|body| {
            body.rows(24.0, revoked.len(), |mut row| {
                let record = &revoked[row.index()];
                let name = ws
                    .certs
                    .iter()
                    .find(|c| {
                        let serial: String =
                            c.cert.serial.iter().map(|b| format!("{b:02x}")).collect();
                        trimmed(&serial) == trimmed(&record.serial)
                            && c.cert.issuer.matches(&ca.subject)
                    })
                    .map(|c| escape_text(&ws.display_name(&c.id)));
                row.col(|ui| {
                    ui.add(Label::new(mono(escape_text(&record.serial))).truncate());
                });
                row.col(|ui| match &name {
                    Some(name) => {
                        ui.add(Label::new(name).truncate());
                    }
                    None => {
                        ui.label(weak(ui, "–"));
                    }
                });
                row.col(|ui| {
                    ui.label(mono(record.date.format(DATE_FORMAT).to_string()));
                });
                row.col(|ui| {
                    ui.add(Label::new(reason_text(&record.reason)).truncate());
                });
            });
        });
}
