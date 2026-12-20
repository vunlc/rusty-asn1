//! The New certificate / New request side panel, over the Certificates and Requests screens. Task 12 fills
//! it in.

use crate::app::{RustyApp, Screen};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewItemMode {
    Certificate,
    Request,
}

pub struct NewItemState {}

/// Open the panel in `mode`, on the Certificates or the Requests screen.
pub fn open(app: &mut RustyApp, mode: NewItemMode) {
    app.screen = match mode {
        NewItemMode::Certificate => Screen::Certificates,
        NewItemMode::Request => Screen::Requests,
    };
}

/// The panel, while it is open; drawn over the screen with `super::side_panel`.
pub fn show(ctx: &egui::Context, app: &mut RustyApp) {
    if app.ws.new_item.is_some() {
        super::side_panel(ctx, app, "new_item", 440.0, |_ui| {});
    }
}
