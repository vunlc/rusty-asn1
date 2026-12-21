//! Window chrome: sidebar, document tab bar, status bar and the screens' frames.

use crate::app::{RustyApp, Screen, TOAST_SECONDS, ToolKind};
use crate::theme::ThemePref;
use crate::workbench::TabView;
use crate::workbench::tree_view::{self, ViewCtx};
use crate::workbench::{actions, details, hex_view, input_panel, open};
use crate::{fonts, icons, workspace};
use egui::{Align, Atom, Button, Image, Layout, RichText, Ui, vec2};

const SIDEBAR_WIDTH: f32 = 200.0;

pub fn show(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    if workspace::is_workspace_screen(app.screen) {
        workspace::transfer::import_dropped(app, &ctx);
    } else {
        open::handle_dropped(app, &ctx);
    }
    workspace::check_focus(app, &ctx);
    workspace::drain_notices(app);
    crate::commands::handle_shortcuts(app, &ctx);
    crate::tools::sync_input(app);
    crate::pki::validate_view::poll(app);
    sidebar(app, ui);
    egui::Panel::bottom("status_bar").show(ui, |ui| status_bar(app, ui));
    if app.screen == Screen::Workbench {
        egui::Panel::top("tab_bar").show(ui, |ui| tab_bar(app, ui));
    }
    app.ws.screen_rect = Some(ui.available_rect_before_wrap());
    egui::CentralPanel::default().show(ui, |ui| match app.screen {
        Screen::Workbench => match app.active {
            None => empty_state(app, ui),
            Some(i) => document(app, ui, i),
        },
        Screen::Keys => workspace::keys_view::show(ui, app),
        Screen::Requests => workspace::requests_view::show(ui, app),
        Screen::Crls => workspace::crls_view::show(ui, app),
        Screen::Templates => workspace::templates_view::show(ui, app),
        Screen::Certificates => crate::pki::cert_list::show(ui, app),
        Screen::Validate => crate::pki::validate_view::show(ui, app),
        Screen::Tool(kind) => crate::tools::show_tool(ui, app, kind),
        Screen::Settings => crate::settings_view::show(app, ui),
        Screen::About => crate::about::show(ui),
    });
    // The New certificate / New request panel belongs to the screens it opens on.
    if !matches!(app.screen, Screen::Certificates | Screen::Requests) {
        app.ws.new_item = None;
    }
    workspace::new_item::show(&ctx, app);
    workspace::transfer::show_dialogs(&ctx, app);
    crate::pki::show_resign(&ctx, app);
    actions::show_dialogs(app, &ctx);
    crate::commands::show_palette(app, &ctx);
    toasts(app, &ctx);
}

/// Stack the toasts at the bottom right and drop each after a few seconds.
fn toasts(app: &mut RustyApp, ctx: &egui::Context) {
    let now = ctx.input(|i| i.time);
    for toast in &mut app.toasts {
        toast.shown_at.get_or_insert(now);
    }
    app.toasts
        .retain(|t| now - t.shown_at.unwrap_or(now) < TOAST_SECONDS);
    if app.toasts.is_empty() {
        return;
    }
    let next_expiry = app
        .toasts
        .iter()
        .map(|t| TOAST_SECONDS - (now - t.shown_at.unwrap_or(now)))
        .fold(f64::MAX, f64::min);
    ctx.request_repaint_after(std::time::Duration::from_secs_f64(next_expiry.max(0.05)));
    // Sized to the toasts, at the bottom right, and never taking clicks: what is under the area stays
    // clickable while a toast shows. The newest toast is at the bottom.
    egui::Area::new(egui::Id::NULL.with("toasts"))
        .anchor(egui::Align2::RIGHT_BOTTOM, vec2(-16.0, -32.0))
        .order(egui::Order::Foreground)
        .interactable(false)
        .show(ctx, |ui| {
            for toast in &app.toasts {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_max_width(360.0);
                    ui.label(&toast.text);
                });
            }
        });
}

fn strong_text(ui: &mut Ui, text: &str, size: f32) {
    let color = ui.visuals().strong_text_color();
    ui.label(
        RichText::new(text)
            .font(egui::FontId::new(size, fonts::semibold()))
            .color(color),
    );
}

pub(crate) fn heading(ui: &mut Ui, text: &str) {
    strong_text(ui, text, 20.0);
}

/// An error banner: a light crimson box with the error icon and the message, wrapped to the width. The
/// message is shown as it is (callers pass display-ready text).
pub(crate) fn error_banner(ui: &mut Ui, text: &str) {
    banner(ui, crate::theme::Palette::PATINA.crimson, "error", text);
}

/// A warning: the same banner in brass.
pub(crate) fn warning_banner(ui: &mut Ui, text: &str) {
    banner(ui, crate::theme::Palette::PATINA.brass, "warning", text);
}

fn banner(ui: &mut Ui, color: egui::Color32, icon_name: &str, text: &str) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add(icon(icons::ui_colored(icon_name, color), 18.0));
                ui.add(
                    egui::Label::new(RichText::new(text).color(ui.visuals().text_color())).wrap(),
                );
            });
        });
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
            workspace::switcher(ui, app);
            ui.add_space(8.0);

            let items = [
                ("nav-workbench", "Workbench", Screen::Workbench),
                ("nav-keys", "Keys", Screen::Keys),
                ("nav-certificates", "Certificates", Screen::Certificates),
                ("nav-requests", "Requests", Screen::Requests),
                ("nav-crls", "CRLs", Screen::Crls),
                ("nav-templates", "Templates", Screen::Templates),
                ("nav-validate", "Validate", Screen::Validate),
                ("nav-tools", "Tools", Screen::Tool(ToolKind::Dump)),
                ("settings", "Settings", Screen::Settings),
            ];
            for (icon_name, label, target) in items {
                let selected =
                    std::mem::discriminant(&app.screen) == std::mem::discriminant(&target);
                if nav_item(ui, icon_name, label, selected).clicked() && !selected {
                    app.screen = target;
                }
            }

            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                ui.add_space(8.0);
                if let Some(pref) = theme_switch(ui) {
                    app.set_theme(&ctx, pref);
                }
                ui.add_space(4.0);
                ui.separator();
            });
        });
}

/// The Light/Dark switch at the foot of the sidebar, as in the design. Returns the theme clicked.
fn theme_switch(ui: &mut Ui) -> Option<ThemePref> {
    let dark = ui.visuals().dark_mode;
    let mut chosen = None;
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8.0)
        .inner_margin(3.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                let width = (ui.available_width() - 2.0) / 2.0;
                for (icon_name, label, pref, selected) in [
                    ("theme-light", "Light", ThemePref::Light, !dark),
                    ("theme-dark", "Dark", ThemePref::Dark, dark),
                ] {
                    let mut button =
                        Button::new((icon(icons::ui(ui.ctx(), icon_name), 16.0), label))
                            .min_size(vec2(width, 26.0))
                            .frame_when_inactive(selected);
                    if selected {
                        button = button
                            .fill(ui.visuals().extreme_bg_color)
                            .stroke(ui.visuals().widgets.noninteractive.bg_stroke);
                    }
                    if ui.add(button).clicked() && !selected {
                        chosen = Some(pref);
                    }
                }
            });
        });
    chosen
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
    let mut open_file = false;
    let mut palette = false;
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
            let image =
                icon(icons::ui(&ctx, "close"), 12.0).alt_text(format!("Close {}", tab.name));
            if ui.add(Button::image(image).frame(false)).clicked() {
                close = Some(i);
            }
            ui.add_space(4.0);
        }
        let image = icon(icons::ui(&ctx, "plus"), 16.0).alt_text("New document");
        if ui.add(Button::image(image).frame(false)).clicked() {
            add = true;
        }
        if !app.tabs.is_empty() {
            let image = icon(icons::ui(&ctx, "open"), 16.0).alt_text("Open file…");
            if ui
                .add(Button::image(image).frame(false))
                .on_hover_text("Open file…")
                .clicked()
            {
                open_file = true;
            }
            let image = icon(icons::ui(&ctx, "samples"), 16.0).alt_text("Samples");
            open::samples_menu(app, ui, Button::image(image).frame(false));
        }
        // The command palette's button, at the right end of the bar.
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add_space(6.0);
            let shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::K);
            let button = Button::new((icon(icons::ui(&ctx, "search"), 14.0), "Commands"))
                .shortcut_text(ctx.format_shortcut(&shortcut));
            if ui.add(button).clicked() {
                palette = true;
            }
        });
    });
    if palette {
        crate::commands::run(app, "palette");
    } else if open_file {
        open::open_dialog(app);
    } else if add {
        app.new_input_tab();
    } else if let Some(i) = close {
        actions::request_close(app, i);
    } else if let Some(i) = activate {
        app.active = Some(i);
    }
}

/// The selection and size of the active document.
fn status_bar(app: &mut RustyApp, ui: &mut Ui) {
    let text = match app.active.and_then(|i| app.tabs.get(i)) {
        Some(tab) if app.screen == Screen::Workbench && tab.doc.is_some() => {
            Some(hex_view::status_text(tab))
        }
        // The tools work on the active document: its format and size, as in the design.
        Some(tab) if matches!(app.screen, Screen::Tool(_)) => hex_view::document_text(tab),
        _ if workspace::is_workspace_screen(app.screen) => workspace::status_text(app),
        _ => crate::pki::status_text(app),
    };
    // The status sits at the right end of the bar, as in the design.
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 18.0),
        Layout::right_to_left(Align::Center),
        |ui| {
            ui.add_space(4.0);
            if let Some(text) = text {
                ui.add(egui::Label::new(text).truncate());
            }
        },
    );
}

fn empty_state(app: &mut RustyApp, ui: &mut Ui) {
    let ctx = ui.ctx().clone();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 170.0).max(0.0));
        ui.add(
            Image::new(icons::illustration(&ctx, "empty-workbench"))
                .fit_to_exact_size(vec2(240.0, 160.0)),
        );
        ui.add_space(12.0);
        strong_text(ui, "Open ASN.1 data", 20.0);
        ui.label("Drop a file here, paste PEM, Base64 or hex, or open a sample.");
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            // Centre the three buttons.
            let width = 3.0 * 110.0 + 2.0 * ui.spacing().item_spacing.x;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            let size = vec2(110.0, 30.0);
            if ui.add_sized(size, Button::new("Open file…")).clicked() {
                open::open_dialog(app);
            }
            if ui.add_sized(size, Button::new("Paste text")).clicked() {
                app.new_pasted_tab();
            }
            open::samples_menu(app, ui, Button::new("Samples").min_size(size));
        });
        open::recent_list(app, ui);
    });
}

/// The active document: its tree, or the input view with the decode error.
fn document(app: &mut RustyApp, ui: &mut Ui, index: usize) {
    let modal_open = app.modal_open();
    let extracted = crate::pki::extracted(app, index);
    let pki_label = extracted.as_deref().and_then(crate::pki::segment_label);
    let now = app.now();
    let Some(tab) = app.tabs.get_mut(index) else {
        return;
    };
    let mut session_changed = false;
    egui::Panel::top("view_switch").show(ui, |ui| {
        session_changed |= input_panel::view_switch(ui, tab, &app.schemas, pki_label);
    });
    // A tab that no longer holds anything to show falls back to its structure.
    if tab.view == TabView::Pki && pki_label.is_none() {
        tab.view = TabView::Tree;
    }
    let mut pki_actions = Vec::new();
    match tab.view {
        TabView::Tree => {
            let ctx = ViewCtx {
                oids: &app.oids,
                toggles: &app.settings.view,
                tab_id: index,
                has_clipboard: app.clipboard.is_some() || app.text_clipboard.has_text(ui.ctx()),
                modal_open,
            };
            let mut out = None;
            let mut details_out = None;
            let mut hex_selected = false;
            egui::Panel::left("tree_pane")
                .resizable(true)
                .default_size(440.0)
                .size_range(260.0..=1000.0)
                .show(ui, |ui| {
                    out = Some(tree_view::show_tree(ui, tab, &ctx));
                });
            egui::Panel::bottom("details_pane")
                .resizable(true)
                .default_size(180.0)
                .size_range(40.0..=600.0)
                .show(ui, |ui| {
                    ui.set_min_height(ui.available_height());
                    details_out = Some(
                        ui.push_id(("details", index), |ui| {
                            details::show_details(ui, tab, &ctx)
                        })
                        .inner,
                    );
                });
            egui::CentralPanel::default().show(ui, |ui| {
                ui.push_id(index, |ui| hex_selected = hex_view::show_hex(ui, tab));
            });
            let out = out.unwrap_or_default();
            if let Some(toggles) = out.toggles {
                app.settings.view = toggles;
                app.save_settings();
            }
            session_changed |= out.selection_changed || hex_selected;
            let ctx = ui.ctx().clone();
            let details_actions = details_out.map(|d| d.actions).unwrap_or_default();
            // Actions name elements by path in the tree drawn this frame: once one edits, the rest are stale.
            let generation = app.tabs.get(index).map(|t| t.doc_generation);
            for action in out.actions.into_iter().chain(details_actions) {
                if app.tabs.get(index).map(|t| t.doc_generation) != generation || app.modal_open() {
                    break;
                }
                actions::handle(app, index, action, &ctx);
                ctx.request_repaint();
            }
        }
        TabView::Pki => {
            let uid = tab.uid;
            if let Some(extracted) = &extracted {
                let ctx = crate::pki::detail::DetailCtx {
                    workspace: app.ws.open.as_ref(),
                    can_resign: crate::pki::can_resign(app.ws.open.as_ref(), extracted),
                    ..crate::pki::detail::DetailCtx::new(now, &app.oids)
                };
                pki_actions = crate::pki::show_document(ui, tab, extracted, &ctx)
                    .into_iter()
                    .map(|a| (uid, a))
                    .collect();
            }
        }
        TabView::Input => {
            let now = ui.input(|i| i.time);
            egui::CentralPanel::default().show(ui, |ui| {
                session_changed |= ui
                    .push_id(index, |ui| {
                        input_panel::show_input(ui, tab, now, &app.schemas)
                    })
                    .inner;
            });
        }
    }
    if session_changed {
        app.mark_session_changed();
    }
    for (uid, action) in pki_actions {
        crate::pki::handle_action(app, uid, action);
    }
}
