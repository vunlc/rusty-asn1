//! The Keys screen. Task 11 fills in the table, the detail and the New key panel.

use crate::app::{RustyApp, Screen};
use egui::Ui;
use pki_core::workspace::ItemId;

#[derive(Default)]
pub struct KeysState {
    /// The key whose detail is shown.
    pub selected: Option<ItemId>,
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    super::heading(ui, "Keys");
    ui.add_space(8.0);
    super::key_notice(ui, app);
}

/// Show the Keys screen with the New key panel open.
pub fn open_new_key(app: &mut RustyApp) {
    app.screen = Screen::Keys;
}
