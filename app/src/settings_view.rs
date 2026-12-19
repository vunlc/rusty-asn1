//! The Settings screen: theme and view toggles.

use crate::app::RustyApp;
use crate::shell::heading;
use crate::theme::ThemePref;
use egui::{Label, RichText, Ui};

fn section(ui: &mut Ui, text: &str) {
    ui.add_space(12.0);
    ui.label(RichText::new(text).strong());
    ui.add_space(2.0);
}

pub fn show(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    heading(ui, "Settings");
    section(ui, "Theme");
    let mut pref = app.settings.theme;
    ui.horizontal(|ui| {
        for (value, label) in [
            (ThemePref::System, "System"),
            (ThemePref::Light, "Light"),
            (ThemePref::Dark, "Dark"),
        ] {
            ui.selectable_value(&mut pref, value, label);
        }
    });
    if pref != app.settings.theme {
        app.set_theme(&ctx, pref);
    }

    section(ui, "Tree view");
    let mut v = app.settings.view;
    ui.checkbox(&mut v.show_offset, "Show offset");
    ui.checkbox(&mut v.show_length, "Show length");
    ui.checkbox(&mut v.show_tag_number, "Show tag number");
    ui.checkbox(&mut v.show_path, "Show path");
    ui.checkbox(&mut v.integer_as_hex, "Show integers as hex");
    ui.checkbox(&mut v.iso_dates, "Show dates as ISO 8601");
    ui.checkbox(&mut v.raw_hex, "Show values as raw hex");
    if v != app.settings.view {
        app.settings.view = v;
        app.save_settings();
    }

    section(ui, "Settings folder");
    ui.add(Label::new(app.config_dir.display().to_string()).selectable(true));

    section(ui, "About");
    if ui.button("About and licences").clicked() {
        app.screen = crate::app::Screen::About;
    }
}
