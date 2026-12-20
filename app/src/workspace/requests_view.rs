//! The Requests screen. Task 14 fills in the list and the detail.

use crate::app::RustyApp;
use egui::Ui;
use pki_core::workspace::ItemId;

#[derive(Default)]
pub struct RequestsState {
    pub filter: String,
    /// The request whose detail is shown.
    pub selected: Option<ItemId>,
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    super::heading(ui, "Requests");
}
