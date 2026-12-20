//! The Templates screen. Task 14 fills in the list and the editor.

use crate::app::RustyApp;
use egui::Ui;

#[derive(Default)]
pub struct TemplatesState {}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    if app.ws.open.is_none() {
        super::empty_state(ui, app);
        return;
    }
    super::heading(ui, "Templates");
}
