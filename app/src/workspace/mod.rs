//! Workspaces in the app: the open workspace, the switcher, opening and creating, rescans when the window
//! gets the focus back, the private-key notice, the empty state and the status-bar text. The screens live
//! in the submodules.
//!
//! Data read from the workspace (item names, file names, paths) is raw in pki-core and escaped here, once;
//! messages from pki-core (errors, notices) are display-ready and shown as they are (ruling ESC).

pub mod crls_view;
pub mod forms;
pub mod keys_view;
pub mod new_item;
pub mod requests_view;
pub mod templates_view;
pub mod transfer;

use crate::app::{RustyApp, Screen};
use crate::pki::{Job, spawn};
use crate::{fonts, icons};
use egui::containers::menu::{MenuButton, MenuConfig};
use egui::text::LayoutJob;
use egui::{Align, Atom, Button, FontSelection, Image, RichText, Ui, vec2};
use pki_core::escape_text;
use pki_core::privkey::{KeyAlgorithm, KeyError, PrivateKey};
use pki_core::workspace::Workspace;
use pki_core::workspace::meta::META_FILE;
use std::path::{Path, PathBuf};

/// At most this many notices are toasted; the rest are counted.
const MAX_NOTICES: usize = 3;

pub const KEY_NOTICE: &str = "Private keys are stored unencrypted, with file permissions 0600.";

/// The open workspace and what its screens remember between frames.
#[derive(Default)]
pub struct WsState {
    pub open: Option<Workspace>,
    pub keys: keys_view::KeysState,
    pub new_item: Option<new_item::NewItemState>,
    pub requests: requests_view::RequestsState,
    pub crls: crls_view::CrlsState,
    pub templates: templates_view::TemplatesState,
    pub transfer: transfer::TransferState,
    /// Whether the window had the focus last frame, so a rescan runs when it comes back.
    pub was_focused: Option<bool>,
    /// Counts workspace opens and closes, so caches keyed on (root, generation) never match across a reopen.
    pub epoch: u64,
    /// Where the screens are drawn this frame (right of the sidebar, above the status bar), for the side
    /// panels drawn over them (`side_panel`).
    pub screen_rect: Option<egui::Rect>,
    /// The folder paths show as `~`; `None` is the user's home folder. Tests set it to their temp folder,
    /// so the status bar (and snapshots) read the same on every run.
    pub home: Option<PathBuf>,
}

/// The screens that show the workspace and nothing else.
pub fn is_workspace_screen(screen: Screen) -> bool {
    matches!(
        screen,
        Screen::Keys | Screen::Requests | Screen::Crls | Screen::Templates
    )
}

fn folder_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Open the workspace in `dir`, making the folder one when it isn't yet (its files are left as they are).
/// Notices are toasted, and the workspace becomes the most recent and the one reopened at start-up.
pub fn open_at(app: &mut RustyApp, dir: &Path) -> bool {
    open_inner(app, dir, true)
}

/// Make a new workspace in `dir`, which must be missing or empty.
pub fn create_at(app: &mut RustyApp, dir: &Path) -> bool {
    let non_empty = std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some());
    if non_empty {
        app.toast(format!(
            "{} isn't empty. Choose a new folder, or use Open workspace…",
            escape_text(&dir.display().to_string())
        ));
        return false;
    }
    open_inner(app, dir, false)
}

/// Unsaved template edits are asked about first: then this returns false, and the workspace opens once they
/// are saved or discarded.
pub(crate) fn open_inner(app: &mut RustyApp, dir: &Path, announce_made: bool) -> bool {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    // The workspace that is open already: read it again, and keep what the screens show.
    let already_open = app
        .ws
        .open
        .as_ref()
        .is_some_and(|ws| crate::app::same_file(&ws.root, &dir));
    if already_open {
        rescan(app);
        app.settings.workspaces.push_recent(dir.clone());
        app.settings.workspaces.last = Some(dir);
        app.save_settings();
        return true;
    }
    let then = templates_view::Pending::OpenWorkspace {
        dir: dir.clone(),
        announce: announce_made,
    };
    if templates_view::ask_before(app, then) {
        return false;
    }
    let made = !dir.join(META_FILE).is_file();
    match Workspace::open(&dir) {
        Ok((ws, notices)) => {
            let name = ws.name();
            set_open(app, Some(ws));
            if made && announce_made {
                app.toast(format!("{} is now a workspace.", escape_text(&name)));
            }
            toast_notices(app, &notices);
            app.settings.workspaces.push_recent(dir.clone());
            app.settings.workspaces.last = Some(dir);
            app.save_settings();
            true
        }
        Err(e) => {
            app.toast(e.to_string());
            false
        }
    }
}

/// Replace the open workspace; what the screens remember about the old one is dropped, and an import,
/// export or New certificate key generation still running is cancelled, with a toast saying so.
fn set_open(app: &mut RustyApp, ws: Option<Workspace>) {
    if app.ws.transfer.busy() {
        app.toast(
            "The import or export that was running was cancelled because the workspace changed.",
        );
    }
    if app.ws.keys.generating.is_some()
        || app
            .ws
            .new_item
            .as_ref()
            .is_some_and(new_item::NewItemState::busy)
    {
        app.toast("The key that was being generated was dropped because the workspace changed.");
    }
    // The Certificates screen's dialogs act on an item of the old workspace (New 7).
    let certs = &mut app.pki.certs;
    certs.renew = None;
    certs.revoke = None;
    certs.unrevoke = None;
    let was_focused = app.ws.was_focused;
    let screen_rect = app.ws.screen_rect;
    let home = app.ws.home.take();
    let epoch = app.ws.epoch + 1;
    app.ws = WsState {
        open: ws,
        was_focused,
        screen_rect,
        home,
        epoch,
        ..Default::default()
    };
}

/// Close the workspace; it isn't reopened at the next start-up. Unsaved template edits are asked about first.
pub fn close(app: &mut RustyApp) {
    if templates_view::ask_before(app, templates_view::Pending::CloseWorkspace) {
        return;
    }
    set_open(app, None);
    app.settings.workspaces.last = None;
    app.save_settings();
}

/// Read the folder again and toast what changed.
pub fn rescan(app: &mut RustyApp) {
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let notices = ws.rescan();
    toast_notices(app, &notices);
}

/// Toast notices from pki-core, at most a few. Messages from pki-core are display-ready (it escapes the
/// parts taken from files), so they are shown as they are (ruling ESC).
pub fn toast_notices(app: &mut RustyApp, notices: &[String]) {
    for notice in notices.iter().take(MAX_NOTICES) {
        app.toast(notice.clone());
    }
    let more = notices.len().saturating_sub(MAX_NOTICES);
    if more > 0 {
        app.toast(format!("…and {more} more."));
    }
}

/// Rescan when the window gets the focus back: the folder may have been changed outside the app.
pub fn check_focus(app: &mut RustyApp, ctx: &egui::Context) {
    let Some(focused) = ctx.input(|i| i.viewport().focused) else {
        return;
    };
    let regained = app.ws.was_focused == Some(false) && focused;
    app.ws.was_focused = Some(focused);
    if regained {
        rescan(app);
    }
}

/// Toast the notices the workspace kept from operations that return only an id or nothing (adding keys,
/// issuing, renewing, CRLs, deletions, templates). Called after each such operation and once a frame, so
/// none piles up unseen.
pub fn drain_notices(app: &mut RustyApp) {
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let notices = ws.take_notices();
    if !notices.is_empty() {
        toast_notices(app, &notices);
    }
}

/// Generate a key on a job (RSA 4096 takes seconds), for the New key and New certificate panels.
pub fn spawn_key_generation(
    app: &RustyApp,
    alg: KeyAlgorithm,
) -> Job<Result<PrivateKey, KeyError>> {
    spawn(&app.pki.jobs, &app.ctx, move || PrivateKey::generate(alg))
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// `path`, with the home folder shown as `~`, escaped.
pub fn shown_path(path: &Path) -> String {
    shown_path_from(path, None)
}

/// `path`, with `home` (else the user's home folder) shown as `~`, escaped.
pub fn shown_path_from(path: &Path, home: Option<&Path>) -> String {
    let home = home
        .map(Path::to_path_buf)
        .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()));
    let text = match home.as_deref().and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    };
    escape_text(&text)
}

/// The status-bar text of the workspace screens: where it is and what it holds.
pub fn status_text(app: &RustyApp) -> Option<String> {
    let ws = app.ws.open.as_ref()?;
    Some(format!(
        "{} · {} · {} · {} · {}",
        shown_path_from(&ws.root, app.ws.home.as_deref()),
        count(ws.keys.len(), "key", "keys"),
        count(ws.certs.len(), "certificate", "certificates"),
        count(ws.requests.len(), "request", "requests"),
        count(ws.crls.len(), "CRL", "CRLs"),
    ))
}

/// What the switcher and the empty state let the user choose.
enum Choice {
    Recent(PathBuf),
    New,
    Open,
    Close,
}

/// The workspace switcher at the top of the sidebar: the open workspace's name, and a menu with the recent
/// workspaces, New, Open and Close.
pub fn switcher(ui: &mut Ui, app: &mut RustyApp) {
    let name = app
        .ws
        .open
        .as_ref()
        .map_or_else(|| "None".to_owned(), |ws| escape_text(&ws.name()));
    let mut job = LayoutJob::default();
    let weak = ui.visuals().weak_text_color();
    let strong = ui.visuals().strong_text_color();
    RichText::new("Workspace\n")
        .size(11.0)
        .color(weak)
        .append_to(&mut job, ui.style(), FontSelection::Default, Align::Min);
    RichText::new(name)
        .font(egui::FontId::new(14.0, fonts::semibold()))
        .color(strong)
        .append_to(&mut job, ui.style(), FontSelection::Default, Align::Min);
    let chevron =
        Image::new(icons::ui(ui.ctx(), "chevron-down")).fit_to_exact_size(vec2(14.0, 14.0));
    let button = Button::new((job, Atom::grow(), chevron))
        .fill(ui.visuals().extreme_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .min_size(vec2(ui.available_width(), 44.0));
    let has_open = app.ws.open.is_some();
    let recent = app.settings.workspaces.recent.clone();
    let mut chosen = None;
    MenuButton::from_button(button)
        .config(MenuConfig::new())
        .ui(ui, |ui| {
            ui.set_min_width(220.0);
            chosen = recent_buttons(ui, &recent);
            if !recent.is_empty() {
                ui.separator();
            }
            if ui.button("New workspace…").clicked() {
                chosen = Some(Choice::New);
            }
            if ui.button("Open workspace…").clicked() {
                chosen = Some(Choice::Open);
            }
            if has_open && ui.button("Close workspace").clicked() {
                chosen = Some(Choice::Close);
            }
        });
    if let Some(choice) = chosen {
        run_choice(app, choice);
    }
}

/// One button per recent workspace: the folder name, the full path as tooltip.
fn recent_buttons(ui: &mut Ui, recent: &[PathBuf]) -> Option<Choice> {
    let mut chosen = None;
    for path in recent {
        let button = Button::new(escape_text(&folder_name(path))).frame(false);
        if ui
            .add(button)
            .on_hover_text(escape_text(&path.display().to_string()))
            .clicked()
        {
            chosen = Some(Choice::Recent(path.clone()));
        }
    }
    chosen
}

fn run_choice(app: &mut RustyApp, choice: Choice) {
    match choice {
        Choice::Recent(path) => open_recent(app, &path),
        Choice::New => new_dialog(app),
        Choice::Open => open_dialog(app),
        Choice::Close => close(app),
    }
}

/// Open a recent workspace; a folder that has gone is removed from the list.
fn open_recent(app: &mut RustyApp, path: &Path) {
    if path.is_dir() {
        open_at(app, path);
        return;
    }
    app.toast(format!(
        "{} is no longer there and was removed from the list.",
        escape_text(&path.display().to_string())
    ));
    let prefs = &mut app.settings.workspaces;
    prefs.recent.retain(|p| p != path);
    if prefs.last.as_deref() == Some(path) {
        prefs.last = None;
    }
    app.save_settings();
}

/// Ask for a new folder with the system dialog and make it a workspace.
pub fn new_dialog(app: &mut RustyApp) {
    let picked = rfd::FileDialog::new()
        .set_title("New workspace")
        .set_file_name("workspace")
        .save_file();
    if let Some(path) = picked {
        create_at(app, &path);
    }
}

/// Ask for a folder with the system dialog and open it as a workspace.
pub fn open_dialog(app: &mut RustyApp) {
    let picked = rfd::FileDialog::new()
        .set_title("Open workspace")
        .pick_folder();
    if let Some(path) = picked {
        open_at(app, &path);
    }
}

/// A screen's title.
pub fn heading(ui: &mut Ui, title: &str) {
    crate::shell::heading(ui, title);
}

/// The top of a list screen: the title and the subtitle, with `add_buttons` at the right edge (the first
/// button added is the rightmost).
pub fn screen_header(ui: &mut Ui, title: &str, subtitle: &str, add_buttons: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            heading(ui, title);
            ui.label(crate::pki::detail::weak(ui, subtitle));
        });
        ui.with_layout(egui::Layout::right_to_left(Align::Min), add_buttons);
    });
}

/// What a list screen shows when it holds nothing: a title, a sentence and `buttons` buttons, each
/// `EMPTY_BUTTON` wide, that `add_buttons` adds.
pub fn empty_list(
    ui: &mut Ui,
    title: &str,
    text: &str,
    buttons: usize,
    add_buttons: impl FnOnce(&mut Ui),
) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 100.0).max(0.0));
        empty_title(ui, title);
        ui.add_space(4.0);
        ui.label(text);
        ui.add_space(12.0);
        let width = buttons as f32 * (EMPTY_BUTTON.x + ui.spacing().item_spacing.x);
        ui.allocate_ui_with_layout(
            vec2(width, EMPTY_BUTTON.y),
            egui::Layout::left_to_right(Align::Center),
            add_buttons,
        );
    });
}

/// The title of an empty state: semibold, in the strong text colour, as on the empty workbench.
pub fn empty_title(ui: &mut Ui, title: &str) {
    let color = ui.visuals().strong_text_color();
    ui.label(crate::pki::detail::semibold(title, 20.0).color(color));
}

/// The layout of every table cell: left to right, centred vertically, so text, icons and pills of one
/// row share a baseline.
pub fn cell_layout() -> egui::Layout {
    egui::Layout::left_to_right(Align::Center)
}

/// `add_table` inside a horizontal scroll area: at the smallest window size a table wider than its
/// pane scrolls rather than running under the detail panel.
pub fn table_scroll(ui: &mut Ui, id: &str, add_table: impl FnOnce(&mut Ui)) {
    egui::ScrollArea::horizontal()
        .id_salt(("table_scroll", id))
        .auto_shrink([false, false])
        .show(ui, add_table);
}

/// The size of the buttons of an empty list.
pub const EMPTY_BUTTON: egui::Vec2 = vec2(110.0, 30.0);

/// A light steel tint marks the selected row of a table, with the text unchanged. Labels in the table
/// aren't selectable, so a click anywhere on a row selects it.
pub fn tint_selection(ui: &mut Ui) {
    ui.style_mut().interaction.selectable_labels = false;
    let text = ui.visuals().text_color();
    let visuals = ui.visuals_mut();
    visuals.selection.bg_fill = crate::theme::Palette::PATINA.steel.gamma_multiply(0.18);
    visuals.selection.stroke.color = text;
}

/// A column a table can be sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortKey {
    #[default]
    Name,
    /// The screen's date column (Keys: created, CRLs: next update).
    Date,
}

/// How a table is sorted: by name ascending until a column header is clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SortState {
    pub key: SortKey,
    pub descending: bool,
}

impl SortState {
    /// Sort `rows` by name (ignoring case), or by date with rows without one last; a tie falls back to the
    /// name. A descending sort reverses the order.
    pub fn apply<T>(
        &self,
        rows: &mut [T],
        name: impl Fn(&T) -> String,
        date: impl Fn(&T) -> Option<chrono::DateTime<chrono::Utc>>,
    ) {
        rows.sort_by_cached_key(|r| {
            (
                match self.key {
                    SortKey::Name => None,
                    SortKey::Date => date(r),
                },
                name(r).to_lowercase(),
            )
        });
        if self.descending {
            rows.reverse();
        }
    }

    fn click(&mut self, key: SortKey) {
        if self.key == key {
            self.descending = !self.descending;
        } else {
            *self = SortState {
                key,
                descending: false,
            };
        }
    }
}

/// A table's column header. With a `key` it is a button that sorts by the column (a second click flips the
/// order), and the sorted column shows an arrow; without, a plain weak label.
pub fn sort_header(ui: &mut Ui, title: &str, sort: &mut SortState, key: Option<SortKey>) {
    let Some(key) = key else {
        ui.label(crate::pki::detail::weak(ui, title));
        return;
    };
    let active = sort.key == key;
    let text = if active {
        RichText::new(title).strong()
    } else {
        crate::pki::detail::weak(ui, title)
    };
    let arrow = active.then(|| {
        let image =
            Image::new(icons::ui(ui.ctx(), "chevron-down")).fit_to_exact_size(vec2(12.0, 12.0));
        if sort.descending {
            image
        } else {
            image.rotate(std::f32::consts::PI, vec2(0.5, 0.5))
        }
    });
    let tip = if active && !sort.descending {
        format!("Sort by {} descending", title.to_lowercase())
    } else {
        format!("Sort by {}", title.to_lowercase())
    };
    let button = match arrow {
        Some(arrow) => Button::new((text, arrow)),
        None => Button::new(text),
    }
    .frame(false);
    if ui.add(button).on_hover_text(tip).clicked() {
        sort.click(key);
    }
}

/// A filter field with the filter icon, named `hint` for assistive tools.
pub fn filter_field(ui: &mut Ui, text: &mut String, hint: &str) {
    ui.horizontal(|ui| {
        ui.add(crate::pki::detail::icon(
            icons::ui(ui.ctx(), "filter"),
            16.0,
        ));
        ui.add(
            egui::TextEdit::singleline(text)
                .hint_text(hint)
                .desired_width(300.0),
        )
        .accessible_name(hint);
    });
}

/// Error text.
pub fn crimson(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(crate::theme::Palette::PATINA.crimson)
}

/// A delete button: crimson text and outline, to the right of the others.
pub fn delete_button<'a>(label: &str) -> Button<'a> {
    let crimson = crate::theme::Palette::PATINA.crimson;
    Button::image_and_text(
        crate::pki::detail::icon(icons::ui_colored("delete", crimson), 16.0),
        RichText::new(label.to_owned()).color(crimson),
    )
    .fill(egui::Color32::TRANSPARENT)
    .stroke(egui::Stroke::new(1.0, crimson))
}

/// Open the DER of a workspace item in the ASN.1 workbench as a new tab.
pub fn open_in_workbench(app: &mut RustyApp, file: &Path, der: &[u8]) {
    app.open_bytes(folder_name(file), der.to_vec(), None);
}

/// What the workspace screens show while no workspace is open.
pub fn empty_state(ui: &mut Ui, app: &mut RustyApp) {
    let ctx = ui.ctx().clone();
    let recent = app.settings.workspaces.recent.clone();
    let mut chosen = None;
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 170.0).max(0.0));
        ui.add(
            Image::new(icons::illustration(&ctx, "empty-workspace"))
                .fit_to_exact_size(vec2(240.0, 160.0)),
        );
        ui.add_space(12.0);
        empty_title(ui, "No workspace open");
        ui.label(
            "A workspace is a folder that holds your keys, certificates, requests, CRLs and \
             templates as files.",
        );
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let width = 2.0 * 150.0 + ui.spacing().item_spacing.x;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            let size = vec2(150.0, 30.0);
            if ui.add_sized(size, Button::new("New workspace…")).clicked() {
                chosen = Some(Choice::New);
            }
            if ui.add_sized(size, Button::new("Open workspace…")).clicked() {
                chosen = Some(Choice::Open);
            }
        });
        if !recent.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new("Recent").strong());
            if let Some(choice) = recent_buttons(ui, &recent) {
                chosen = Some(choice);
            }
        }
    });
    if let Some(choice) = chosen {
        run_choice(app, choice);
    }
}

/// The one-time notice that private keys are stored unencrypted, until `Got it` is clicked.
pub fn key_notice(ui: &mut Ui, app: &mut RustyApp) {
    if app.settings.workspaces.key_notice_seen {
        return;
    }
    let steel = crate::theme::Palette::PATINA.steel;
    let mut seen = false;
    egui::Frame::new()
        .fill(steel.gamma_multiply(0.08))
        .stroke(egui::Stroke::new(1.0, steel.gamma_multiply(0.4)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // The button first, at the right edge, so the sentence wraps in what is left. One row high
            // to begin with: the row grows with the sentence instead of filling the screen.
            let row = vec2(ui.available_width(), ui.spacing().interact_size.y);
            ui.allocate_ui_with_layout(row, egui::Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Got it").clicked() {
                    seen = true;
                }
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    ui.add(
                        Image::new(icons::ui_colored("info", steel))
                            .fit_to_exact_size(vec2(18.0, 18.0)),
                    );
                    ui.add(egui::Label::new(KEY_NOTICE).wrap());
                });
            });
        });
    if seen {
        app.settings.workspaces.key_notice_seen = true;
        app.save_settings();
    }
}

/// The top of a side panel: its title, and a close button at the right. True when the close button was
/// clicked. Every side panel (New key, New certificate, New request, Generate CRL, Export) starts with it.
pub fn panel_header(ui: &mut Ui, title: &str) -> bool {
    let mut close = false;
    ui.horizontal(|ui| {
        let strong = ui.visuals().strong_text_color();
        ui.add(
            egui::Label::new(
                RichText::new(title)
                    .font(egui::FontId::new(20.0, fonts::semibold()))
                    .color(strong),
            )
            .truncate(),
        );
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            let image =
                Image::new(icons::ui(ui.ctx(), "close")).fit_to_exact_size(vec2(16.0, 16.0));
            close = ui
                .add(Button::image(image).frame(false))
                .on_hover_text("Close")
                .accessible_name("Close")
                .clicked();
        });
    });
    ui.add_space(10.0);
    close
}

/// Keep the screen's right `width` points free for a side panel drawn over it, so what the screen shows
/// (its list, its empty state) stays in view beside the panel rather than under it. The reserved strip
/// ends exactly where the side panel starts.
pub fn reserve_side_panel(ui: &mut Ui, app: &RustyApp, id: &str, width: f32) {
    let right = app
        .ws
        .screen_rect
        .map_or(ui.max_rect().right(), |r| r.right());
    let inset = (right - ui.max_rect().right()).max(0.0);
    egui::Panel::right(("reserved", id))
        .exact_size((width - inset).max(0.0))
        .resizable(false)
        .show_separator_line(false)
        .show(ui, |_| {});
}

/// A panel at the right edge of the screen area, drawn over the screen: the Export panel, and the New
/// certificate panel (Task 12). `width` is in points.
pub fn side_panel(
    ctx: &egui::Context,
    app: &RustyApp,
    id: &str,
    width: f32,
    add_contents: impl FnOnce(&mut Ui),
) {
    let screen = app.ws.screen_rect.unwrap_or_else(|| ctx.content_rect());
    let rect = egui::Rect::from_min_max(
        egui::pos2((screen.right() - width).max(screen.left()), screen.top()),
        screen.right_bottom(),
    );
    egui::Area::new(egui::Id::NULL.with(("side_panel", id)))
        .fixed_pos(rect.min)
        .order(egui::Order::Middle)
        .show(ctx, |ui| {
            egui::Frame::side_top_panel(ui.style())
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(rect.width() - 32.0);
                    ui.set_min_height(rect.height() - 32.0);
                    ui.set_max_height(rect.height() - 32.0);
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, add_contents);
                });
        });
}
