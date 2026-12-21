//! The command layer: the command registry, every global keyboard shortcut and the command palette.

use crate::app::{RustyApp, Screen, ToolKind};
use crate::icons;
use crate::theme::ThemePref;
use crate::workbench::actions::{self, NodeAction};
use crate::workbench::tree_view::EXPAND_ALL_LIMIT;
use crate::workbench::{TabView, input_panel, open};
use crate::workspace::{self, new_item::NewItemMode};
use egui::{Atom, Button, Image, Key, KeyboardShortcut, Modifiers, vec2};

const PALETTE_WIDTH: f32 = 560.0;
const MAX_RESULTS: usize = 8;

#[derive(Debug)]
pub struct Command {
    pub id: &'static str,
    pub label: &'static str,
    /// Name of a UI icon.
    pub icon: &'static str,
    pub shortcut: Option<KeyboardShortcut>,
}

const fn cmd(
    id: &'static str,
    label: &'static str,
    icon: &'static str,
    shortcut: Option<KeyboardShortcut>,
) -> Command {
    Command {
        id,
        label,
        icon,
        shortcut,
    }
}

const fn key(modifiers: Modifiers, key: Key) -> Option<KeyboardShortcut> {
    Some(KeyboardShortcut::new(modifiers, key))
}

const CMD: Modifiers = Modifiers::COMMAND;
const CMD_SHIFT: Modifiers = Modifiers {
    command: true,
    shift: true,
    ..Modifiers::NONE
};

static COMMANDS: [Command; 39] = [
    cmd("open", "Open file", "open", key(CMD, Key::O)),
    cmd("save", "Save", "save", key(CMD, Key::S)),
    cmd("save-as", "Save as", "save-as", key(CMD_SHIFT, Key::S)),
    cmd("close-tab", "Close tab", "close", key(CMD, Key::W)),
    cmd("undo", "Undo", "undo", key(CMD, Key::Z)),
    cmd("redo", "Redo", "redo", key(CMD_SHIFT, Key::Z)),
    cmd("find", "Find", "search", key(CMD, Key::F)),
    cmd("palette", "Command palette", "command", key(CMD, Key::K)),
    cmd(
        "paste-text",
        "Paste text as new document",
        "paste",
        key(CMD_SHIFT, Key::V),
    ),
    cmd("toggle-theme", "Toggle theme", "theme-dark", None),
    cmd("expand-all", "Expand all", "expand-all", None),
    cmd("collapse-all", "Collapse all", "collapse-all", None),
    cmd("tool-dump", "Text dump", "text-dump", None),
    cmd("tool-converter", "Converter", "convert", None),
    cmd("tool-hashes", "Hashes", "hash", None),
    cmd("tool-oids", "OID dictionary", "oid-dictionary", None),
    cmd("tool-modules", "Schema modules", "schema-modules", None),
    cmd("tool-compare", "Compare", "compare", None),
    cmd("settings", "Settings", "settings", None),
    cmd("about", "About", "info", None),
    cmd("certificates", "Certificates", "nav-certificates", None),
    cmd("validate", "Validate", "nav-validate", None),
    cmd("export-report", "Export validation report", "export", None),
    cmd("keys", "Keys", "nav-keys", None),
    cmd("requests", "Requests", "nav-requests", None),
    cmd("crls", "CRLs", "nav-crls", None),
    cmd("templates", "Templates", "nav-templates", None),
    cmd("new-workspace", "New workspace", "plus", None),
    cmd("open-workspace", "Open workspace", "open", None),
    cmd("close-workspace", "Close workspace", "close", None),
    cmd(
        "import-into-workspace",
        "Import into workspace",
        "import",
        None,
    ),
    cmd("new-key", "New key", "generate-key", None),
    cmd("new-certificate", "New certificate", "new-file", None),
    cmd("new-request", "New request", "nav-requests", None),
    cmd("generate-crl", "Generate CRL", "nav-crls", None),
    cmd("resign", "Re-sign with workspace key", "sign", None),
    // The window's own close request, so the quit prompt for unsaved private keys runs (lib.rs turns off
    // the macOS default menu, whose Quit would end the app without one).
    cmd("quit", "Quit", "close", key(CMD, Key::Q)),
    // macOS only, last (see `all`): the window keys the system menu would give, which lib.rs turns off.
    cmd("minimise", "Minimise window", "minus", key(CMD, Key::M)),
    cmd("hide", "Hide Rusty ASN.1", "eye", key(CMD, Key::H)),
];

/// How many commands at the end of the registry exist on macOS only.
const MACOS_ONLY: usize = 2;

/// Whether the macOS-only commands exist.
const MACOS: bool = cfg!(target_os = "macos");

/// Every command on this platform, in registry order.
pub fn all() -> &'static [Command] {
    if MACOS {
        &COMMANDS
    } else {
        &COMMANDS[..COMMANDS.len() - MACOS_ONLY]
    }
}

/// How Hide reaches the system: the real app, or a count of requests so tests never hide anything.
#[derive(Debug, Clone)]
pub enum AppHider {
    System,
    Fake(u32),
}

impl AppHider {
    /// Hide the app, as the macOS app menu's Hide does.
    pub fn hide(&mut self) {
        match self {
            Self::System =>
            {
                #[cfg(target_os = "macos")]
                if let Some(mtm) = objc2_foundation::MainThreadMarker::new() {
                    objc2_app_kit::NSApplication::sharedApplication(mtm).hide(None);
                }
            }
            Self::Fake(count) => *count += 1,
        }
    }
}

/// 0 for a label that starts with the query, 1 when a word does, 2 for any other subsequence match.
fn rank(label: &str, query: &str) -> Option<u8> {
    let label = label.to_lowercase();
    let query: Vec<char> = query
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if query.is_empty() {
        return Some(0);
    }
    let squashed: String = label.chars().filter(|c| !c.is_whitespace()).collect();
    let q: String = query.iter().collect();
    if squashed.starts_with(&q) {
        return Some(0);
    }
    if label.split_whitespace().any(|w| w.starts_with(&q)) {
        return Some(1);
    }
    let mut chars = query.iter().peekable();
    for c in label.chars() {
        if chars.peek() == Some(&&c) {
            chars.next();
        }
    }
    chars.peek().is_none().then_some(2)
}

/// Commands whose label contains the query as a case-insensitive subsequence, best matches first.
pub fn filter(query: &str) -> Vec<&'static Command> {
    let mut hits: Vec<(u8, &'static Command)> = all()
        .iter()
        .filter_map(|c| rank(c.label, query).map(|r| (r, c)))
        .collect();
    hits.sort_by_key(|(r, _)| *r); // stable: ties keep registry order
    hits.into_iter().map(|(_, c)| c).collect()
}

fn active_tab(app: &RustyApp) -> Option<&crate::workbench::DocTab> {
    app.active.and_then(|i| app.tabs.get(i))
}

/// Whether the command can run now; a disabled command does nothing.
pub fn enabled(app: &RustyApp, id: &str) -> bool {
    let tab = active_tab(app);
    let doc = tab.and_then(|t| t.doc.as_ref());
    match id {
        "save" | "save-as" | "close-tab" => tab.is_some(),
        "undo" => doc.is_some_and(|d| d.can_undo()),
        "redo" => doc.is_some_and(|d| d.can_redo()),
        "find" | "collapse-all" => doc.is_some(),
        "export-report" => crate::pki::validate_view::has_result(app),
        "close-workspace"
        | "import-into-workspace"
        | "new-key"
        | "new-certificate"
        | "new-request"
        | "generate-crl" => app.ws.open.is_some(),
        // The active tab holds one certificate, CRL or request, and a workspace key can sign it.
        "resign" => app
            .active
            .is_some_and(|i| crate::pki::can_resign_tab(app, i)),
        "expand-all" => doc.is_some_and(|d| d.tree().count() <= EXPAND_ALL_LIMIT),
        _ => all().iter().any(|c| c.id == id),
    }
}

/// Commands that act on the open document, so a shortcut only runs them while the workbench shows.
fn acts_on_document(id: &str) -> bool {
    matches!(
        id,
        "save" | "save-as" | "close-tab" | "undo" | "redo" | "find" | "expand-all" | "collapse-all"
    )
}

/// Run a command; does nothing when it is disabled or unknown.
pub fn run(app: &mut RustyApp, id: &str) {
    if !enabled(app, id) {
        return;
    }
    let ctx = app.ctx.clone();
    let index = app.active.unwrap_or(0);
    match id {
        "open" => open::open_dialog(app),
        "save" => actions::handle(app, index, NodeAction::Save, &ctx),
        "save-as" => actions::handle(app, index, NodeAction::SaveAs, &ctx),
        "close-tab" => actions::request_close(app, index),
        "undo" => actions::handle(app, index, NodeAction::Undo, &ctx),
        "redo" => actions::handle(app, index, NodeAction::Redo, &ctx),
        "find" => {
            app.screen = Screen::Workbench;
            if let Some(tab) = app.tabs.get_mut(index) {
                tab.view = TabView::Tree;
                tab.focus_search = true;
            }
        }
        "palette" => app.palette = Some(PaletteState::default()),
        "paste-text" => paste_text(app),
        "toggle-theme" => {
            let next = if ctx.global_style().visuals.dark_mode {
                ThemePref::Light
            } else {
                ThemePref::Dark
            };
            app.set_theme(&ctx, next);
        }
        "expand-all" | "collapse-all" => {
            if let Some(tab) = app.tabs.get_mut(index) {
                if id == "expand-all" {
                    tab.expand_all();
                } else {
                    tab.collapse_all();
                }
            }
        }
        "tool-dump" => app.screen = Screen::Tool(ToolKind::Dump),
        "tool-converter" => app.screen = Screen::Tool(ToolKind::Converter),
        "tool-hashes" => app.screen = Screen::Tool(ToolKind::Hashes),
        "tool-oids" => app.screen = Screen::Tool(ToolKind::OidDictionary),
        "tool-modules" => app.screen = Screen::Tool(ToolKind::Modules),
        "tool-compare" => app.screen = Screen::Tool(ToolKind::Compare),
        "settings" => app.screen = Screen::Settings,
        "about" => app.screen = Screen::About,
        "certificates" => app.screen = Screen::Certificates,
        "validate" => app.screen = Screen::Validate,
        "export-report" => crate::pki::validate_view::export_dialog(app),
        "keys" => app.screen = Screen::Keys,
        "requests" => app.screen = Screen::Requests,
        "crls" => app.screen = Screen::Crls,
        "templates" => app.screen = Screen::Templates,
        "new-workspace" => workspace::new_dialog(app),
        "open-workspace" => workspace::open_dialog(app),
        "close-workspace" => workspace::close(app),
        "import-into-workspace" => workspace::transfer::import_dialog(app),
        "new-key" => workspace::keys_view::open_new_key(app),
        "new-certificate" => workspace::new_item::open(app, NewItemMode::Certificate),
        "new-request" => workspace::new_item::open(app, NewItemMode::Request),
        "generate-crl" => workspace::crls_view::open_generate(app),
        // The popup of the tab's Certificate view, which is shown with it.
        "resign" => {
            app.screen = Screen::Workbench;
            if let Some(tab) = app.tabs.get_mut(index) {
                tab.view = TabView::Pki;
                let uid = tab.uid;
                crate::pki::open_resign(app, uid);
                app.mark_session_changed();
            }
        }
        "quit" => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        "minimise" => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
        "hide" => app.hider.hide(),
        _ => {}
    }
}

fn paste_text(app: &mut RustyApp) {
    let Some(text) = app.text_clipboard.text() else {
        app.toast("The clipboard has no text to paste.");
        return;
    };
    app.new_pasted_tab();
    if let Some(tab) = app.active.and_then(|i| app.tabs.get_mut(i)) {
        tab.input_text = text;
        // Pasted text that doesn't parse is unsaved work, like typed text.
        tab.input_unapplied = true;
        input_panel::apply_input(tab, &app.schemas);
    }
    app.mark_session_changed();
}

/// Handle every global keyboard shortcut once per frame. Nothing but Esc runs while a dialog or the palette is open.
pub fn handle_shortcuts(app: &mut RustyApp, ctx: &egui::Context) {
    if app.palette.is_some() {
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            app.palette = None;
        }
        return;
    }
    if app.modal_open() {
        return;
    }
    // Shortcuts with Shift first: a plain shortcut would also match them.
    let mut order: Vec<&Command> = all().iter().filter(|c| c.shortcut.is_some()).collect();
    order.sort_by_key(|c| !c.shortcut.is_some_and(|s| s.modifiers.shift));
    for command in order {
        let Some(shortcut) = command.shortcut else {
            continue;
        };
        // A focused text field keeps its own undo and redo: leave the event unconsumed for it.
        if matches!(command.id, "undo" | "redo") && ctx.egui_wants_keyboard_input() {
            continue;
        }
        if !ctx.input_mut(|i| i.consume_shortcut(&shortcut)) {
            continue;
        }
        let hidden = acts_on_document(command.id) && app.screen != Screen::Workbench;
        if !hidden {
            run(app, command.id);
        }
        return;
    }
}

#[derive(Debug, Default)]
pub struct PaletteState {
    query: String,
    selected: usize,
}

/// Keep the highlight on an enabled result: the first one when it is not on one, none when nothing is enabled.
fn snap(state: &mut PaletteState, ok: &[bool]) {
    if ok.get(state.selected) != Some(&true) {
        state.selected = ok.iter().position(|&e| e).unwrap_or(usize::MAX);
    }
}

/// Draw the command palette while it is open.
pub fn show_palette(app: &mut RustyApp, ctx: &egui::Context) {
    let Some(mut state) = app.palette.take() else {
        return;
    };
    let down = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
    let up = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp));
    let enter = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
    let mut results = filter(&state.query);
    results.truncate(MAX_RESULTS);
    let ok: Vec<bool> = results.iter().map(|c| enabled(app, c.id)).collect();
    snap(&mut state, &ok);
    let n = results.len();
    if down && ok.iter().any(|&e| e) {
        state.selected = (1..=n)
            .map(|d| (state.selected + d) % n)
            .find(|&i| ok[i])
            .unwrap_or(state.selected);
    }
    if up && ok.iter().any(|&e| e) {
        state.selected = (1..=n)
            .map(|d| (state.selected + n - d) % n)
            .find(|&i| ok[i])
            .unwrap_or(state.selected);
    }

    let mut chosen = None;
    if enter && ok.get(state.selected) == Some(&true) {
        chosen = Some(results[state.selected].id);
    }
    let top = (ctx.content_rect().height() * 0.18).max(48.0);
    let area = egui::Area::new(egui::Id::NULL.with("command_palette"))
        .anchor(egui::Align2::CENTER_TOP, vec2(0.0, top))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.set_width(PALETTE_WIDTH);
                let before = state.query.clone();
                let field = ui
                    .horizontal(|ui| {
                        ui.add(
                            Image::new(icons::ui(ui.ctx(), "search"))
                                .fit_to_exact_size(vec2(16.0, 16.0)),
                        );
                        let width = ui.available_width();
                        ui.add_sized(
                            vec2(width, 28.0),
                            egui::TextEdit::singleline(&mut state.query)
                                .hint_text("Type a command"),
                        )
                        .accessible_name("Type a command")
                    })
                    .inner;
                if !ui.memory(|m| m.has_focus(field.id)) {
                    field.request_focus();
                }
                let shown: Vec<_> = filter(&state.query).into_iter().take(MAX_RESULTS).collect();
                if state.query != before {
                    let ok: Vec<bool> = shown.iter().map(|c| enabled(app, c.id)).collect();
                    state.selected = 0;
                    snap(&mut state, &ok);
                }
                ui.add_space(4.0);
                if shown.is_empty() {
                    ui.weak("No matching commands.");
                }
                for (i, command) in shown.into_iter().enumerate() {
                    let on = enabled(app, command.id);
                    let highlighted = i == state.selected;
                    // On the highlighted (steel) row the icon and the shortcut take the selection's text
                    // colour, so they stay readable, as in the sidebar.
                    let on_steel = ui.visuals().selection.stroke.color;
                    let source = if highlighted {
                        icons::ui_colored(command.icon, on_steel)
                    } else {
                        icons::ui(ui.ctx(), command.icon)
                    };
                    let icon = Image::new(source).fit_to_exact_size(vec2(16.0, 16.0));
                    let mut button = Button::new((icon, command.label, Atom::grow()))
                        .selected(highlighted)
                        .frame_when_inactive(highlighted)
                        .min_size(vec2(PALETTE_WIDTH, 28.0));
                    if let Some(shortcut) = &command.shortcut {
                        let text = egui::RichText::new(ui.ctx().format_shortcut(shortcut));
                        button = button.shortcut_text(if highlighted {
                            text.color(on_steel.gamma_multiply(0.85))
                        } else {
                            text
                        });
                    }
                    if ui.add_enabled(on, button).clicked() {
                        chosen = Some(command.id);
                    }
                }
                ui.separator();
                ui.label(
                    egui::RichText::new("Enter runs the highlighted command. Esc closes.")
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });
    let outside = ctx.input(|i| i.pointer.primary_pressed())
        && ctx
            .pointer_interact_pos()
            .is_some_and(|p| !area.response.rect.contains(p));
    if !outside {
        app.palette = Some(state);
    }
    if let Some(id) = chosen {
        app.palette = None;
        run(app, id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_ranks_prefix_first() {
        let r = filter("sa");
        assert_eq!(r[0].label, "Save");
        assert_eq!(r[1].label, "Save as");
    }

    #[test]
    fn tool_commands_use_the_tool_titles() {
        for (id, kind) in [
            ("tool-dump", ToolKind::Dump),
            ("tool-converter", ToolKind::Converter),
            ("tool-hashes", ToolKind::Hashes),
            ("tool-oids", ToolKind::OidDictionary),
            ("tool-modules", ToolKind::Modules),
            ("tool-compare", ToolKind::Compare),
        ] {
            let command = all().iter().find(|c| c.id == id).unwrap();
            assert_eq!(command.label, kind.title());
        }
    }

    #[test]
    fn the_macos_only_commands_are_the_tail_and_only_listed_on_macos() {
        let tail: Vec<_> = COMMANDS[COMMANDS.len() - MACOS_ONLY..]
            .iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(tail, ["minimise", "hide"]);
        let listed: Vec<_> = filter("").iter().map(|c| c.id).collect();
        if MACOS {
            assert_eq!(listed[listed.len() - 2..], ["minimise", "hide"]);
        } else {
            assert!(!listed.contains(&"minimise") && !listed.contains(&"hide"));
            assert!(filter("hide").iter().all(|c| c.id != "hide"));
            assert!(filter("minimise").iter().all(|c| c.id != "minimise"));
        }
    }

    #[test]
    fn window_commands_are_only_on_macos() {
        for id in ["minimise", "hide"] {
            assert_eq!(all().iter().any(|c| c.id == id), MACOS, "{id}");
        }
        assert!(all().iter().any(|c| c.id == "quit"));
    }

    #[test]
    fn palette_labels_never_end_in_an_ellipsis() {
        assert!(all().iter().all(|c| !c.label.ends_with('…')));
    }

    #[test]
    fn filter_subsequence() {
        assert!(filter("cmpr").iter().any(|c| c.label == "Compare"));
    }

    #[test]
    fn empty_query_lists_everything_in_registry_order() {
        let ids: Vec<_> = filter("").iter().map(|c| c.id).collect();
        let expected: Vec<_> = all().iter().map(|c| c.id).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn word_starts_rank_before_other_matches() {
        let r = filter("dump");
        assert_eq!(r[0].label, "Text dump");
    }

    #[test]
    fn workspace_commands_sit_before_quit_and_need_a_workspace() {
        let ids: Vec<_> = COMMANDS.iter().map(|c| c.id).collect();
        let start = ids.iter().position(|&id| id == "keys").unwrap();
        assert_eq!(ids[start - 1], "export-report");
        assert_eq!(ids[start + 13], "quit");
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        for id in &ids[start..start + 13] {
            let needs_workspace = !matches!(
                *id,
                "keys" | "requests" | "crls" | "templates" | "new-workspace" | "open-workspace"
            );
            assert_eq!(enabled(&app, id), !needs_workspace, "{id}");
        }
    }

    #[test]
    fn disabled_command_does_nothing() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        assert!(!enabled(&app, "save"));
        run(&mut app, "save");
        assert!(!app.modal_open());
        assert!(app.toasts.is_empty());
        assert!(enabled(&app, "settings"));
    }

    /// The Base64 body of a PKCS #8 private key, without the PEM armour.
    fn bare_base64_key() -> String {
        let pem = include_str!("../../assets/samples/PKCS8_RSA_PRIVATE.pem");
        pem.lines().filter(|l| !l.starts_with("-----")).collect()
    }

    #[test]
    fn pasted_base64_private_key_stays_out_of_the_session() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        app.text_clipboard = actions::TextClipboard::Fake(Some(bare_base64_key()));
        run(&mut app, "paste-text");
        assert!(app.tabs[0].doc.is_some());
        assert!(app.tabs[0].holds_private_key());
        app.save_session_now();
        let stored = crate::state::load_session(dir.path());
        assert!(stored.iter().all(|t| t.unsaved_b64.is_none()), "{stored:?}");
    }

    #[test]
    fn a_key_typed_just_before_quitting_stays_out_of_the_session() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let mut app = RustyApp::new_for_test(&ctx, dir.path().to_path_buf());
        app.new_input_tab();
        // Typed, but the debounced re-parse hasn't run yet.
        app.tabs[0].input_text = bare_base64_key();
        input_panel::text_edited(&mut app.tabs[0], 0.0);
        app.save_session_now();
        let stored = crate::state::load_session(dir.path());
        assert!(stored.is_empty(), "{stored:?}");
    }
}
