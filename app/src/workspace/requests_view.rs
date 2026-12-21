//! The Requests screen: the table of certificate requests, and the detail of the selected one (M2's
//! request view, with Sign…, Export… and Delete…).
//!
//! Item names are raw data and escaped once when shown; subjects come escaped from pki-core.

use super::new_item::{self, NewItemMode};
use super::transfer;
use crate::app::RustyApp;
use crate::icons;
use crate::pki::detail::{
    DetailAction, DetailCtx, FileAction, icon, icon_button, primary_button, show_item, weak,
};
use egui::{Align, Label, Layout, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use pki_core::escape_text;
use pki_core::source::{Item, PkiObject};
use pki_core::workspace::{ItemId, Workspace, WsCsr};

const DETAIL_WIDTH: f32 = 480.0;
const ROW_HEIGHT: f32 = 30.0;
const NONE: &str = "–";

#[derive(Default)]
pub struct RequestsState {
    pub filter: String,
    pub sort: super::SortState,
    /// The request whose detail is shown.
    pub selected: Option<ItemId>,
}

/// What the user chose this frame; applied after drawing, when nothing is borrowed.
enum Action {
    Select(ItemId),
    NewRequest,
    Import,
    Sign(ItemId),
    Export(ItemId),
    Delete(ItemId),
    Detail(ItemId, DetailAction),
}

/// One table row, read out of the workspace before drawing.
struct RowData {
    id: ItemId,
    /// Escaped, for showing.
    name: String,
    /// As read, for sorting (as on the Keys screen).
    raw_name: String,
    subject: String,
    has_key: bool,
    signed: bool,
}

/// A workspace certificate has the request's key and subject.
fn is_signed(ws: &Workspace, w: &WsCsr) -> bool {
    ws.certs
        .iter()
        .any(|c| c.cert.spki.der == w.csr.spki.der && c.cert.subject.matches(&w.csr.subject))
}

fn rows(ws: &Workspace, filter: &str, sort: super::SortState) -> Vec<RowData> {
    let query = filter.trim().to_lowercase();
    let mut rows: Vec<RowData> = ws
        .requests
        .iter()
        .map(|w| RowData {
            id: w.id,
            name: escape_text(&ws.display_name(&w.id)),
            raw_name: ws.display_name(&w.id),
            subject: w.csr.subject.display(),
            has_key: w.key.is_some(),
            signed: is_signed(ws, w),
        })
        .filter(|r| {
            query.is_empty()
                || r.name.to_lowercase().contains(&query)
                || r.subject.to_lowercase().contains(&query)
        })
        .collect();
    sort.apply(&mut rows, |r| r.raw_name.clone(), |_| None);
    rows
}

/// The request as an item of M2's detail view.
fn item_of(w: &WsCsr) -> Item {
    Item {
        object: PkiObject::Csr(w.csr.clone()),
        offset: 0,
        len: w.csr.der.len(),
        in_pkcs7: false,
    }
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    if let Some(ws) = app.ws.open.as_ref()
        && app
            .ws
            .requests
            .selected
            .is_some_and(|id| ws.csr(&id).is_none())
    {
        app.ws.requests.selected = None;
    }
    let mut actions = Vec::new();
    // The New request panel is drawn over the screen's right edge, in place of the detail.
    if app.ws.requests.selected.is_some() && app.ws.new_item.is_none() {
        egui::Panel::right("requests_detail")
            .exact_size(DETAIL_WIDTH)
            .resizable(false)
            .show(ui, |ui| detail(ui, app, &mut actions));
    }
    egui::CentralPanel::default().show(ui, |ui| list(ui, app, &mut actions));
    apply(app, actions);
}

fn apply(app: &mut RustyApp, actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::Select(id) => app.ws.requests.selected = Some(id),
            Action::NewRequest => new_item::open(app, NewItemMode::Request),
            Action::Import => transfer::import_dialog(app),
            Action::Sign(id) => new_item::open_from_request(app, id),
            Action::Export(id) => transfer::open_export(app, id, None),
            Action::Delete(id) => transfer::confirm_delete(app, id),
            Action::Detail(id, DetailAction::OpenInWorkbench { .. }) => {
                let found = app
                    .ws
                    .open
                    .as_ref()
                    .and_then(|ws| ws.csr(&id))
                    .map(|w| (w.file.path.clone(), w.csr.der.clone()));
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
    let total = ws.requests.len();
    let subtitle = format!("{total} in {}", escape_text(&ws.name()));
    super::screen_header(ui, "Requests", &subtitle, |ui| {
        if ui
            .add(primary_button("generate-key", "New request"))
            .clicked()
        {
            actions.push(Action::NewRequest);
        }
        if ui.add(icon_button(ui, "import", "Import")).clicked() {
            actions.push(Action::Import);
        }
    });
    ui.add_space(8.0);
    if total == 0 {
        super::empty_list(
            ui,
            "No requests yet",
            "Create a request from a key, or import one.",
            2,
            |ui| {
                let size = super::EMPTY_BUTTON;
                if ui
                    .add(primary_button("generate-key", "New request").min_size(size))
                    .clicked()
                {
                    actions.push(Action::NewRequest);
                }
                if ui
                    .add(icon_button(ui, "import", "Import…").min_size(size))
                    .clicked()
                {
                    actions.push(Action::Import);
                }
            },
        );
        return;
    }
    super::filter_field(ui, &mut app.ws.requests.filter, "Filter requests");
    ui.add_space(6.0);
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let shown = rows(ws, &app.ws.requests.filter, app.ws.requests.sort);
    table(
        ui,
        &shown,
        app.ws.requests.selected,
        &mut app.ws.requests.sort,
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
    super::table_scroll(ui, "requests", |ui| {
        TableBuilder::new(ui)
            .striped(false)
            .cell_layout(super::cell_layout())
            .sense(Sense::click())
            .column(Column::exact(180.0).clip(true))
            .column(Column::remainder().at_least(120.0).clip(true))
            .column(Column::exact(50.0))
            .column(Column::exact(60.0))
            .header(24.0, |mut header| {
                for (title, key) in [
                    ("Name", Some(super::SortKey::Name)),
                    ("Subject", None),
                    ("Key", None),
                    ("Signed", None),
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
                            ui.add(icon(icons::entity(ui.ctx(), "csr"), 18.0));
                            ui.add(Label::new(&data.name).truncate());
                        });
                    });
                    row.col(|ui| {
                        ui.add(Label::new(&data.subject).truncate());
                    });
                    for yes in [data.has_key, data.signed] {
                        row.col(|ui| {
                            if yes {
                                ui.label("yes");
                            } else {
                                ui.label(weak(ui, NONE));
                            }
                        });
                    }
                    if row.response().clicked() {
                        actions.push(Action::Select(data.id));
                    }
                });
            });
    });
}

fn detail(ui: &mut Ui, app: &mut RustyApp, actions: &mut Vec<Action>) {
    let Some(id) = app.ws.requests.selected else {
        return;
    };
    let Some(ws) = app.ws.open.as_ref() else {
        return;
    };
    let Some(w) = ws.csr(&id) else {
        return;
    };
    let item = item_of(w);
    let mut ctx = DetailCtx::new(app.now(), &app.oids);
    ctx.workspace = Some(ws);
    ctx.workspace_item = Some(id);
    ctx.file_buttons = Some(true);
    ui.add_space(8.0);
    for action in show_item(ui, &item, 0, &ctx) {
        actions.push(match action {
            DetailAction::File(FileAction::Sign) => Action::Sign(id),
            DetailAction::File(FileAction::Export) => Action::Export(id),
            DetailAction::File(FileAction::Delete) => Action::Delete(id),
            action => Action::Detail(id, action),
        });
    }
}
