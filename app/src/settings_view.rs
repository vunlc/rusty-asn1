//! The Settings screen: theme and view toggles.

use crate::app::RustyApp;
use crate::pki::detail::{card, mono, semibold, weak};
use crate::shell::heading;
use crate::theme::ThemePref;
use egui::{Align, Label, Layout, Ui};

/// The settings column is no wider than this, as in the design: rows stay readable on a wide window.
const MAX_WIDTH: f32 = 640.0;

/// A section heading, with an optional weak note after it.
fn section(ui: &mut Ui, text: &str, note: Option<&str>) {
    ui.add_space(16.0);
    ui.horizontal(|ui| {
        let color = ui.visuals().strong_text_color();
        ui.label(semibold(text, 16.0).color(color));
        if let Some(note) = note {
            ui.label(weak(ui, note));
        }
    });
    ui.add_space(4.0);
}

pub fn show(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // The same left margin as the other screens' titles.
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(8, 0))
                .show(ui, |ui| {
                    ui.set_max_width(MAX_WIDTH);
                    contents(app, ui, &ctx);
                });
        });
}

fn contents(app: &mut RustyApp, ui: &mut Ui, ctx: &egui::Context) {
    heading(ui, "Settings");

    section(ui, "Appearance", None);
    let mut pref = app.settings.theme;
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label("Theme");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                // Right to left: Dark is added first so the three read System, Light, Dark.
                for (value, label) in [
                    (ThemePref::Dark, "Dark"),
                    (ThemePref::Light, "Light"),
                    (ThemePref::System, "System"),
                ] {
                    ui.selectable_value(&mut pref, value, label);
                }
            });
        });
    });
    if pref != app.settings.theme {
        app.set_theme(ctx, pref);
    }

    section(
        ui,
        "Tree view",
        Some("Changes apply at once and are saved."),
    );
    let mut v = app.settings.view;
    card(ui, |ui| {
        for (value, label) in [
            (&mut v.show_offset, "Show offset"),
            (&mut v.show_length, "Show length"),
            (&mut v.show_tag_number, "Show tag number"),
            (&mut v.show_path, "Show path"),
            (&mut v.integer_as_hex, "Show integers as hex"),
            (&mut v.iso_dates, "Show dates as ISO 8601"),
            (&mut v.raw_hex, "Show values as raw hex"),
        ] {
            ui.checkbox(value, label);
        }
    });
    if v != app.settings.view {
        app.settings.view = v;
        app.save_settings();
    }

    section(ui, "Data", None);
    card(ui, |ui| {
        ui.label("Settings, session and your OIDs are stored in");
        // A path is data: shown with the home folder as `~`, escaped once.
        let path = crate::workspace::shown_path(&app.config_dir);
        ui.add(Label::new(mono(path)).wrap().selectable(true));
    });

    section(ui, "About", None);
    if ui.button("About and licences").clicked() {
        app.screen = crate::app::Screen::About;
    }
}
