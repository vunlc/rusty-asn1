//! The CRLs screen. Task 14 fills in the list, the detail and the Generate CRL panel.

use crate::app::{RustyApp, Screen};
use egui::Ui;
use pki_core::workspace::ItemId;

#[derive(Default)]
pub struct CrlsState {
    /// The CRL whose detail is shown.
    pub selected: Option<ItemId>,
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    super::heading(ui, "CRLs");
}

/// Show the CRLs screen with the Generate CRL panel open.
pub fn open_generate(app: &mut RustyApp) {
    app.screen = Screen::Crls;
}
