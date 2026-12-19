//! Window chrome: sidebar, document tab bar, status bar and the screens' frames.

use crate::app::{RustyApp, Screen, TOAST_SECONDS, ToolKind};
use crate::theme::ThemePref;
use crate::{fonts, icons};
use egui::{Align, Atom, Button, Image, Layout, RichText, Sense, Ui, vec2};

const SIDEBAR_WIDTH: f32 = 200.0;

pub fn show(app: &mut RustyApp, ui: &mut Ui) {
    sidebar(app, ui);
    egui::Panel::bottom("status_bar").show(ui, |ui| status_bar(app, ui));
    if app.screen == Screen::Workbench {
        egui::Panel::top("tab_bar").show(ui, |ui| tab_bar(app, ui));
    }
    egui::CentralPanel::default().show(ui, |ui| match app.screen {
        Screen::Workbench => {
            if app.active.is_none() {
                empty_state(app, ui);
            }
        }
        Screen::Tool(kind) => heading(ui, kind.title()),
        Screen::Settings => heading(ui, "Settings"),
        Screen::About => heading(ui, "About"),
    });
    toasts(app, ui.ctx());
}

/// Stack the toasts at the bottom right and drop each after a few seconds.
fn toasts(app: &mut RustyApp, ctx: &egui::Context) {
    let now = ctx.input(|i| i.time);
    for toast in &mut app.toasts {
        toast.shown_at.get_or_insert(now);
    }
    app.toasts.retain(|t| now - t.shown_at.unwrap_or(now) < TOAST_SECONDS);
    if app.toasts.is_empty() {
        return;
    }
    let next_expiry = app.toasts.iter().map(|t| TOAST_SECONDS - (now - t.shown_at.unwrap_or(now))).fold(f64::MAX, f64::min);
    ctx.request_repaint_after(std::time::Duration::from_secs_f64(next_expiry.max(0.05)));
    egui::Area::new(egui::Id::NULL.with("toasts"))
        .anchor(egui::Align2::RIGHT_BOTTOM, vec2(-16.0, -32.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                for toast in app.toasts.iter().rev() {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_max_width(360.0);
                        ui.label(&toast.text);
                    });
                }
            });
        });
}

fn strong_text(ui: &mut Ui, text: &str, size: f32) {
    let color = ui.visuals().strong_text_color();
    ui.label(RichText::new(text).font(egui::FontId::new(size, fonts::semibold())).color(color));
}

fn heading(ui: &mut Ui, text: &str) {
    strong_text(ui, text, 20.0);
}

fn icon<'a>(source: egui::ImageSource<'a>, size: f32) -> Image<'a> {
    Image::new(source).fit_to_exact_size(vec2(size, size))
}

fn sidebar(app: &mut RustyApp, ui: &mut Ui) {
    egui::Panel::left("sidebar")
        .exact_size(SIDEBAR_WIDTH)
        .resizable(false)
        .show(ui, |ui| {
            let ctx = ui.ctx().clone();
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add_space(4.0);
                ui.add(icon(icons::logo_mark(&ctx), 28.0));
                strong_text(ui, "Rusty ASN.1", 16.0);
            });
            ui.add_space(12.0);

            let items = [
                ("nav-workbench", "Workbench", Screen::Workbench),
                ("nav-tools", "Tools", Screen::Tool(ToolKind::Dump)),
                ("settings", "Settings", Screen::Settings),
            ];
            for (icon_name, label, target) in items {
                let selected = std::mem::discriminant(&app.screen) == std::mem::discriminant(&target);
                if nav_item(ui, icon_name, label, selected).clicked() && !selected {
                    app.screen = target;
                }
            }

            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                ui.add_space(4.0);
                let dark = ctx.global_style().visuals.dark_mode;
                let (icon_name, label, next) = if dark {
                    ("theme-light", "Light mode", ThemePref::Light)
                } else {
                    ("theme-dark", "Dark mode", ThemePref::Dark)
                };
                if nav_item(ui, icon_name, label, false).clicked() {
                    app.set_theme(&ctx, next);
                }
            });
        });
}

fn nav_item(ui: &mut Ui, icon_name: &str, label: &str, selected: bool) -> egui::Response {
    let source = if selected {
        icons::ui_colored(icon_name, ui.visuals().selection.stroke.color)
    } else {
        icons::ui(ui.ctx(), icon_name)
    };
    let button = Button::new((icon(source, 18.0), label, Atom::grow()))
        .selected(selected)
        .frame_when_inactive(selected)
        .min_size(vec2(ui.available_width(), 30.0));
    ui.add(button)
}

fn tab_bar(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    let mut activate = None;
    let mut close = None;
    let mut add = false;
    ui.horizontal(|ui| {
        ui.add_space(2.0);
        for (i, tab) in app.tabs.iter().enumerate() {
            let selected = app.active == Some(i);
            let mut text = tab.name.clone();
            if tab.is_dirty() {
                text.push_str(" ●");
            }
            let doc_icon = if selected {
                icons::entity_colored("asn1-document", ui.visuals().selection.stroke.color)
            } else {
                icons::entity(&ctx, "asn1-document")
            };
            let button = Button::new((icon(doc_icon, 16.0), text))
                .selected(selected)
                .frame_when_inactive(selected);
            if ui.add(button).clicked() {
                activate = Some(i);
            }
            let image = icon(icons::ui(&ctx, "close"), 12.0).alt_text(format!("Close {}", tab.name));
            if ui.add(Button::image(image).frame(false)).clicked() {
                close = Some(i);
            }
            ui.add_space(4.0);
        }
        let image = icon(icons::ui(&ctx, "plus"), 16.0).alt_text("New document");
        if ui.add(Button::image(image).frame(false)).clicked() {
            add = true;
        }
    });
    if add {
        app.new_input_tab();
    } else if let Some(i) = close {
        app.close_tab(i);
    } else if let Some(i) = activate {
        app.active = Some(i);
    }
}

/// Content is filled in by the hex view task.
fn status_bar(_app: &mut RustyApp, ui: &mut Ui) {
    ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
}

fn empty_state(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 170.0).max(0.0));
        ui.add(Image::new(icons::illustration(&ctx, "empty-workbench")).fit_to_exact_size(vec2(240.0, 160.0)));
        ui.add_space(12.0);
        strong_text(ui, "Open ASN.1 data", 20.0);
        ui.label("Drop a file here, paste PEM, Base64 or hex, or open a sample.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            // Centre the three buttons.
            let width = 3.0 * 110.0 + 2.0 * ui.spacing().item_spacing.x;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            let size = vec2(110.0, 30.0);
            if ui.add_sized(size, Button::new("Open file…")).clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                app.pending_files.push(path);
            }
            ui.add_sized(size, Button::new("Paste text"));
            ui.add_sized(size, Button::new("Samples"));
        });
    });
}
