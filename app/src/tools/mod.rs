//! The Tools screen: a list of tools on the left and the chosen tool on the right.

pub mod compare;
pub mod converter;
pub mod dump_view;
pub mod hashes;
pub mod modules;
pub mod oid_editor;

use crate::app::{RustyApp, Screen, ToolKind};
use crate::{icons, shell};
use asn1_core::tree::NodePath;
use egui::{Align, Atom, Button, Image, Layout, RichText, Ui, vec2};

const LIST_WIDTH: f32 = 190.0;

/// Everything the tools remember between frames.
#[derive(Default)]
pub struct ToolsState {
    /// What `app.tool_input` was shown for; see [`sync_input`].
    input_anchor: Option<InputAnchor>,
    pub dump: dump_view::DumpState,
    pub converter: converter::ConverterState,
    pub hashes: hashes::HashesState,
    pub oids: oid_editor::OidState,
    pub modules: modules::ModulesState,
    pub compare: compare::CompareState,
}

struct InputAnchor {
    seq: u64,
    tab: Option<u64>,
    selected: Option<NodePath>,
}

/// Rule for `app.tool_input` (element bytes handed over by "View hashes"): it is shown until the workbench
/// selection changes, that is until the active tab or its selected node differs from what they were when
/// the input was first seen here. Then it is dropped and the Hashes tool follows the selection again.
/// Inputs are told apart by `tool_input_seq`, never by their bytes. Called once per frame.
pub fn sync_input(app: &mut RustyApp) {
    if app.tool_input.is_none() {
        app.tools.input_anchor = None;
        return;
    }
    let tab = app.active.and_then(|i| app.tabs.get(i));
    let now = (tab.map(|t| t.uid), tab.and_then(|t| t.selected.clone()));
    match &app.tools.input_anchor {
        Some(a) if a.seq == app.tool_input_seq => {
            if (a.tab, &a.selected) != (now.0, &now.1) {
                app.tool_input = None;
                app.tools.input_anchor = None;
            }
        }
        _ => {
            app.tools.hashes.cache = None;
            app.tools.input_anchor = Some(InputAnchor {
                seq: app.tool_input_seq,
                tab: now.0,
                selected: now.1,
            });
        }
    }
}

const TOOLS: [(ToolKind, &str); 6] = [
    (ToolKind::Dump, "text-dump"),
    (ToolKind::Converter, "convert"),
    (ToolKind::Hashes, "hash"),
    (ToolKind::OidDictionary, "oid-dictionary"),
    (ToolKind::Modules, "schema-modules"),
    (ToolKind::Compare, "compare"),
];

pub fn show_tool(ui: &mut Ui, app: &mut RustyApp, kind: ToolKind) {
    egui::Panel::left("tool_list")
        .exact_size(LIST_WIDTH)
        .resizable(false)
        .show(ui, |ui| tool_list(app, ui, kind));
    egui::CentralPanel::default().show(ui, |ui| {
        let mut st = std::mem::take(&mut app.tools);
        match kind {
            ToolKind::Dump => dump_view::show(ui, app, &mut st.dump),
            ToolKind::Converter => converter::show(ui, app, &mut st.converter),
            ToolKind::Hashes => hashes::show(ui, app, &mut st.hashes),
            ToolKind::OidDictionary => oid_editor::show(ui, app, &mut st.oids),
            ToolKind::Modules => modules::show(ui, app, &mut st.modules),
            ToolKind::Compare => compare::show(ui, app, &mut st.compare),
        }
        // Keep what `sync_input` stored while the tool ran.
        st.input_anchor = app.tools.input_anchor.take().or(st.input_anchor);
        app.tools = st;
    });
}

fn tool_list(app: &mut RustyApp, ui: &mut Ui, current: ToolKind) {
    ui.add_space(8.0);
    ui.label(RichText::new("Tools").weak());
    ui.add_space(4.0);
    for (kind, icon_name) in TOOLS {
        let selected = kind == current;
        let source = if selected {
            icons::ui_colored(icon_name, ui.visuals().selection.stroke.color)
        } else {
            icons::ui(ui.ctx(), icon_name)
        };
        let image = Image::new(source).fit_to_exact_size(vec2(18.0, 18.0));
        let button = Button::new((image, kind.title(), Atom::grow()))
            .selected(selected)
            .frame_when_inactive(selected)
            .min_size(vec2(ui.available_width(), 30.0));
        if ui.add(button).clicked() && !selected {
            app.screen = Screen::Tool(kind);
        }
    }
}

/// The tool's title, with `actions` laid out at the right.
pub(crate) fn header(ui: &mut Ui, title: &str, actions: impl FnOnce(&mut Ui)) {
    header_with(ui, title, None, actions);
}

/// The tool's title and a weak subtitle after it ("of X509.cer"), with `actions` laid out at the right.
pub(crate) fn header_with(
    ui: &mut Ui,
    title: &str,
    subtitle: Option<&str>,
    actions: impl FnOnce(&mut Ui),
) {
    ui.horizontal(|ui| {
        shell::heading(ui, title);
        if let Some(subtitle) = subtitle {
            ui.add(egui::Label::new(RichText::new(subtitle).weak()).truncate());
        }
        ui.with_layout(Layout::right_to_left(Align::Center), actions);
    });
    ui.separator();
}

/// Centred message for a tool with nothing to work on.
pub(crate) fn empty_state(ui: &mut Ui, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.35).max(0.0));
        ui.label(RichText::new(text).weak());
    });
}

/// A small copy icon button; true when clicked. The caller copies and toasts.
pub(crate) fn copy_icon(ui: &mut Ui, name: &str) -> bool {
    let image = Image::new(icons::ui(ui.ctx(), "copy"))
        .fit_to_exact_size(vec2(14.0, 14.0))
        .alt_text(name.to_owned());
    ui.add(Button::image(image).frame(false))
        .on_hover_text("Copy")
        .clicked()
}

/// A primary-looking button with an icon.
pub(crate) fn icon_button<'a>(ui: &Ui, icon_name: &str, label: &'a str) -> Button<'a> {
    let image = Image::new(icons::ui(ui.ctx(), icon_name)).fit_to_exact_size(vec2(16.0, 16.0));
    Button::new((image, label))
}

/// Tab names for a dropdown; a repeated name gets " (2)", " (3)", … after it.
pub(crate) fn unique_names(names: &[&str]) -> Vec<String> {
    let mut seen = std::collections::HashMap::<&str, usize>::new();
    names
        .iter()
        .map(|&n| {
            let count = seen.entry(n).or_insert(0);
            *count += 1;
            if *count == 1 {
                n.to_owned()
            } else {
                format!("{n} ({count})")
            }
        })
        .collect()
}
