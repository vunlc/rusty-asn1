//! The tree view: expansion helpers, row rendering, keyboard handling and the toolbar.

use super::actions::NodeAction;
use super::details;
use super::tab::DocTab;
use crate::icons;
use crate::state::ViewToggles;
use asn1_core::oid::OidRegistry;
use asn1_core::search;
use asn1_core::tree::{NodeId, Tree};
use asn1_core::value::preview;
use egui::epaint::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{
    Align, Button, Image, Key, Layout, Modifiers, Role, Sense, TextEdit, Ui, WidgetInfo, vec2,
};
use std::collections::{HashMap, HashSet};

/// Height of a tree row in points.
pub const ROW_HEIGHT: f32 = 22.0;
/// Indent per depth level in points.
const INDENT: f32 = 16.0;
/// Depth beyond which rows stop indenting further, so very deep files stay on screen.
const MAX_INDENT_DEPTH: usize = 40;
/// "Expand all" is disabled above this many nodes.
pub const EXPAND_ALL_LIMIT: usize = 5_000;
/// Searches run on every keystroke up to this many nodes; larger trees search on Enter.
const LIVE_SEARCH_LIMIT: usize = 20_000;
/// A row's path (Show path) shows at most this many parts: the last ones, after an ellipsis.
pub(crate) const MAX_PATH_PARTS: usize = 32;
/// What stands for the parts of a long path that are not shown.
const ELIDED: &str = "….";

/// What the tree view needs from the app.
pub struct ViewCtx<'a> {
    pub oids: &'a OidRegistry,
    pub toggles: &'a ViewToggles,
    /// Keeps the scroll position of each tab apart.
    pub tab_id: usize,
    /// The app's element clipboard or the text clipboard holds something to paste.
    pub has_clipboard: bool,
    /// A modal dialog is open: the tree ignores the keyboard.
    pub modal_open: bool,
}

/// What the tree view asks the app to do.
#[derive(Debug, Default)]
pub struct TreeOutput {
    /// The user changed a view toggle.
    pub toggles: Option<ViewToggles>,
    /// The selection changed, so the session should be saved.
    pub selection_changed: bool,
    /// Edits, clipboard and save requests for the app to carry out.
    pub actions: Vec<NodeAction>,
}

/// The start value of the path hashes; a root's hash mixes this with its index.
const PATH_SEED: u64 = 0x5253_4E31_2E70_6174;

/// The hash of the child at `index` of the element whose path hashes to `parent`.
/// Equal paths give equal hashes in any tree, so expansion follows paths across edits.
fn mix(parent: u64, index: usize) -> u64 {
    // SplitMix64's finaliser, a bijection, over the parent hash and an odd multiple of the index.
    let mut z = parent
        ^ (index as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The path hash of every node, indexed by node id: one pass over the tree.
pub(crate) fn path_hashes(tree: &Tree) -> Vec<u64> {
    let mut hashes = vec![0; tree.count()];
    let mut stack: Vec<NodeId> = Vec::new();
    for (i, &root) in tree.roots.iter().enumerate() {
        hashes[root] = mix(PATH_SEED, i);
        stack.push(root);
    }
    while let Some(id) = stack.pop() {
        let parent = hashes[id];
        for (i, &child) in tree.node(id).children.iter().enumerate() {
            hashes[child] = mix(parent, i);
            stack.push(child);
        }
    }
    hashes
}

/// The path hash of one node, from its path: O(depth).
pub(crate) fn path_hash(tree: &Tree, id: NodeId) -> u64 {
    tree.path_of(id)
        .0
        .iter()
        .fold(PATH_SEED, |hash, &index| mix(hash, index))
}

/// Rows in pre-order, descending only into nodes whose path hash is in `expanded`. Iterative, so depth is not
/// limited by the stack.
pub fn visible_rows(tree: &Tree, expanded: &HashSet<u64>, hashes: &[u64]) -> Vec<NodeId> {
    let mut rows = Vec::new();
    let mut stack: Vec<(&[NodeId], usize)> = vec![(&tree.roots, 0)];
    while let Some(top) = stack.last_mut() {
        let Some(&id) = top.0.get(top.1) else {
            stack.pop();
            continue;
        };
        top.1 += 1;
        rows.push(id);
        let children = &tree.node(id).children;
        if !children.is_empty() && expanded.contains(&hashes[id]) {
            stack.push((children, 0));
        }
    }
    rows
}

/// A path as a row shows it: its last `MAX_PATH_PARTS` parts, joined with `.`.
#[derive(Clone, Default)]
struct ShownPath {
    text: String,
    parts: usize,
}

impl ShownPath {
    /// This path with `part` added at the end.
    fn with(&self, part: &str) -> ShownPath {
        let parts = self.parts + 1;
        let text = if self.text.is_empty() {
            part.to_owned()
        } else {
            format!("{}.{part}", self.text)
        };
        if parts <= MAX_PATH_PARTS {
            return ShownPath { text, parts };
        }
        // One part too many: the oldest one shown goes.
        let shown = text.strip_prefix(ELIDED).unwrap_or(&text);
        let rest = shown.split_once('.').map_or("", |(_, rest)| rest);
        ShownPath {
            text: format!("{ELIDED}{rest}"),
            parts,
        }
    }
}

/// The path text of each row (Show path): the field names from the schema labels, or the child indices when
/// no element on the path is named. Built from each row's parent, which comes before it, so the cost is
/// linear in the rows; a long path shows its last `MAX_PATH_PARTS` parts.
pub(crate) fn row_paths(
    tree: &Tree,
    labels: Option<&asn1_core::schema::Labels>,
    rows: &[NodeId],
) -> Vec<String> {
    let mut at: HashMap<NodeId, usize> = HashMap::with_capacity(rows.len());
    // Per row: (child indices, field names).
    let mut built: Vec<(ShownPath, ShownPath)> = Vec::with_capacity(rows.len());
    let root = (ShownPath::default(), ShownPath::default());
    for (i, &id) in rows.iter().enumerate() {
        let node = tree.node(id);
        let siblings = node
            .parent
            .map_or(&tree.roots[..], |p| &tree.node(p).children);
        let index = siblings.binary_search(&id).unwrap_or(0);
        // Every ancestor of a visible row is a visible row before it.
        let parent = node
            .parent
            .and_then(|p| at.get(&p))
            .map_or(&root, |&j| &built[j]);
        let numbers = parent.0.with(&index.to_string());
        let names = match labels.and_then(|l| l.fields.get(&id)) {
            Some(name) => parent.1.with(name),
            None => parent.1.clone(),
        };
        built.push((numbers, names));
        at.insert(id, i);
    }
    built
        .into_iter()
        .map(|(numbers, names)| {
            if names.text.is_empty() {
                numbers.text
            } else {
                names.text
            }
        })
        .collect()
}

impl DocTab {
    /// The selected node, if it still exists.
    pub fn selected_id(&self) -> Option<NodeId> {
        let doc = self.doc.as_ref()?;
        doc.tree().by_path(self.selected.as_ref()?)
    }

    /// Select `id`, expand its ancestors and scroll it into view.
    pub fn select(&mut self, id: NodeId) {
        let Some(doc) = &self.doc else { return };
        let path = doc.tree().path_of(id);
        self.reveal(id);
        self.selected = Some(path);
        self.scroll_to_selected = true;
    }

    /// Recompute the search hits and select the first one.
    fn run_search(&mut self, ctx: &ViewCtx) {
        self.search_for = self.search.clone();
        self.search_index = 0;
        self.search_hits = match &self.doc {
            Some(doc) => search::find(
                doc.tree(),
                doc.bytes(),
                ctx.oids,
                &ctx.toggles.view_options(),
                &self.search,
            ),
            None => Vec::new(),
        };
        if let Some(&first) = self.search_hits.first() {
            self.select(first);
        }
    }

    /// Go to the next hit, wrapping around.
    fn next_hit(&mut self) {
        if self.search_hits.is_empty() {
            return;
        }
        self.search_index = (self.search_index + 1) % self.search_hits.len();
        self.select(self.search_hits[self.search_index]);
    }
}

pub fn show_tree(ui: &mut Ui, tab: &mut DocTab, ctx: &ViewCtx) -> TreeOutput {
    let mut out = TreeOutput::default();
    if tab.doc.is_none() {
        return out;
    }
    toolbar(ui, tab, ctx, &mut out);
    ui.add_space(2.0);
    ui.separator();
    let broken = tab.doc.as_ref().map_or(0, |doc| {
        let tree = doc.tree();
        (0..tree.count())
            .filter(|&id| tree.node(id).error.is_some())
            .count()
    });
    if broken > 0 {
        let text = if broken == 1 {
            "1 element could not be decoded. Everything else is shown as parsed.".to_string()
        } else {
            format!("{broken} elements could not be decoded. Everything else is shown as parsed.")
        };
        ui.add_space(4.0);
        crate::shell::warning_banner(ui, &text);
        ui.add_space(4.0);
    }
    if !ctx.modal_open {
        handle_keys(ui, tab, &mut out);
    }
    rows(ui, tab, ctx, &mut out);
    out
}

fn icon<'a>(source: egui::ImageSource<'a>, size: f32) -> Image<'a> {
    Image::new(source).fit_to_exact_size(vec2(size, size))
}

fn toolbar(ui: &mut Ui, tab: &mut DocTab, ctx: &ViewCtx, out: &mut TreeOutput) {
    let egui_ctx = ui.ctx().clone();
    let big = tab
        .doc
        .as_ref()
        .is_some_and(|d| d.tree().count() > EXPAND_ALL_LIMIT);
    let (can_undo, can_redo) = tab
        .doc
        .as_ref()
        .map_or((false, false), |d| (d.can_undo(), d.can_redo()));
    // A clean tab with a file is already saved; rewriting it would only normalise the file.
    let can_save = tab.is_dirty() || tab.path.is_none();
    ui.horizontal(|ui| {
        let tool = |ui: &mut Ui, name: &str, text: &str, enabled: bool| {
            let button =
                Button::image(icon(icons::ui(&egui_ctx, name), 16.0).alt_text(text)).frame(false);
            ui.add_enabled(enabled, button)
                .on_hover_text(text)
                .clicked()
        };
        for (name, text, enabled, action) in [
            ("undo", "Undo", can_undo, NodeAction::Undo),
            ("redo", "Redo", can_redo, NodeAction::Redo),
            ("save", "Save", can_save, NodeAction::Save),
            ("save-as", "Save as…", true, NodeAction::SaveAs),
        ] {
            if tool(ui, name, text, enabled) {
                out.actions.push(action);
            }
        }
        ui.add_space(4.0);
        ui.add(icon(icons::ui(&egui_ctx, "search"), 16.0));
        // The field takes the room the rest of the bar leaves: the match count, the type pill and
        // the three view buttons at the right.
        let pill = tab.labels.as_ref().map_or(0.0, |labels| {
            let body = egui::TextStyle::Body.resolve(ui.style());
            let galley =
                ui.painter()
                    .layout_no_wrap(labels.type_name.clone(), body, egui::Color32::WHITE);
            galley.size().x + 16.0 + ui.spacing().item_spacing.x
        });
        let count = if tab.search.is_empty() { 0.0 } else { 80.0 };
        let width = (ui.available_width() - 100.0 - pill - count).clamp(90.0, 360.0);
        // The long hint only where it fits uncut.
        let hint = if width >= 200.0 {
            "Search tags, values, OIDs"
        } else {
            "Search"
        };
        let field = ui
            .add(
                TextEdit::singleline(&mut tab.search)
                    .hint_text(hint)
                    .desired_width(width),
            )
            .accessible_name("Search");
        if std::mem::take(&mut tab.focus_search) {
            field.request_focus();
        }
        let live = tab
            .doc
            .as_ref()
            .is_some_and(|d| d.tree().count() <= LIVE_SEARCH_LIMIT);
        if field.changed() {
            if live || tab.search.is_empty() {
                tab.run_search(ctx);
                out.selection_changed |= !tab.search_hits.is_empty();
            } else {
                tab.clear_search_results();
            }
        }
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            if tab.search_for != tab.search {
                tab.run_search(ctx);
            } else {
                tab.next_hit();
            }
            out.selection_changed = true;
            field.request_focus();
        }
        if !tab.search.is_empty() && tab.search_for == tab.search {
            if tab.search_hits.is_empty() {
                ui.weak("No matches");
            } else {
                ui.label(format!(
                    "{} of {}",
                    tab.search_index + 1,
                    tab.search_hits.len()
                ));
            }
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            view_menu(ui, ctx, out);
            let collapse = Button::image(
                icon(icons::ui(&egui_ctx, "collapse-all"), 16.0).alt_text("Collapse all"),
            )
            .frame(false);
            if ui.add(collapse).on_hover_text("Collapse all").clicked() {
                tab.collapse_all();
            }
            let expand = Button::image(
                icon(icons::ui(&egui_ctx, "expand-all"), 16.0).alt_text("Expand all"),
            )
            .frame(false);
            let response = ui.add_enabled(!big, expand);
            if response
                .on_hover_text("Expand all")
                .on_disabled_hover_text("Too many elements to expand at once")
                .clicked()
            {
                tab.expand_all();
            }
            if let Some(labels) = &tab.labels {
                let accent = ui.visuals().selection.bg_fill;
                egui::Frame::new()
                    .fill(accent.gamma_multiply(0.15))
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::symmetric(8, 2))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(&labels.type_name).color(accent));
                    });
            }
        });
    });
}

/// The `filter` menu: which columns and value formats the rows show.
fn view_menu(ui: &mut Ui, ctx: &ViewCtx, out: &mut TreeOutput) {
    let image = icon(icons::ui(ui.ctx(), "filter"), 16.0).alt_text("View options");
    let config = egui::containers::menu::MenuConfig::new()
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
    let (response, _) =
        egui::containers::menu::MenuButton::from_button(Button::image(image).frame(false))
            .config(config)
            .ui(ui, |ui| {
                let mut v = *ctx.toggles;
                ui.checkbox(&mut v.show_offset, "Show offset");
                ui.checkbox(&mut v.show_length, "Show length");
                ui.checkbox(&mut v.show_tag_number, "Show tag number");
                ui.checkbox(&mut v.show_path, "Show path");
                ui.separator();
                ui.checkbox(&mut v.integer_as_hex, "Show integers as hex");
                ui.checkbox(&mut v.iso_dates, "Show dates as ISO 8601");
                ui.checkbox(&mut v.raw_hex, "Show values as raw hex");
                if v != *ctx.toggles {
                    out.toggles = Some(v);
                }
            });
    response.on_hover_text("View options");
}

fn handle_keys(ui: &mut Ui, tab: &mut DocTab, out: &mut TreeOutput) {
    if ui.ctx().egui_wants_keyboard_input() {
        return;
    }
    let (up, down, left, right) = ui.input_mut(|i| {
        (
            i.consume_key(Modifiers::NONE, Key::ArrowUp),
            i.consume_key(Modifiers::NONE, Key::ArrowDown),
            i.consume_key(Modifiers::NONE, Key::ArrowLeft),
            i.consume_key(Modifiers::NONE, Key::ArrowRight),
        )
    });
    if !(up || down || left || right) {
        return;
    }
    let selected = tab.selected_id();
    let rows = tab.visible_rows().to_vec();
    let position = selected.and_then(|id| rows.binary_search(&id).ok());
    let target = if up || down {
        match position {
            Some(i) if down => rows.get(i + 1).copied(),
            Some(i) => i.checked_sub(1).map(|j| rows[j]),
            None if down => rows.first().copied(),
            None => rows.last().copied(),
        }
    } else if let (Some(id), Some(doc)) = (selected, &tab.doc) {
        let node = doc.tree().node(id);
        let open = tab.is_expanded(id);
        if right && !node.children.is_empty() {
            if open {
                node.children.first().copied()
            } else {
                tab.set_expanded(id, true);
                None
            }
        } else if left && !node.children.is_empty() && open {
            tab.set_expanded(id, false);
            None
        } else if left {
            node.parent
        } else {
            None
        }
    } else {
        None
    };
    if let Some(id) = target {
        tab.select(id);
        out.selection_changed = true;
    }
}

fn node_text_format(ui: &Ui, style: egui::TextStyle, color: egui::Color32) -> TextFormat {
    TextFormat {
        font_id: style.resolve(ui.style()),
        color,
        ..Default::default()
    }
}

fn rows(ui: &mut Ui, tab: &mut DocTab, ctx: &ViewCtx, out: &mut TreeOutput) {
    let rows = tab.visible_rows().to_vec();
    if ctx.toggles.show_path {
        tab.row_paths();
    }
    let selected = tab.selected_id();
    let mut area = egui::ScrollArea::vertical()
        .id_salt(("tree", ctx.tab_id))
        .auto_shrink([false, false]);
    if let Some(offset) = tab.pending_scroll.take() {
        area = area.vertical_scroll_offset(offset);
    }
    let mut clicked = None;
    let mut toggled = None;
    let mut menu_actions = Vec::new();
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let output = area.show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
            let Some(doc) = &tab.doc else { return };
            let (tree, bytes) = (doc.tree(), doc.bytes());
            let opts = ctx.toggles.view_options();
            for (index, &id) in rows.iter().enumerate().skip(range.start).take(range.len()) {
                let path = tab.cached_row_path(index);
                let response = row(
                    ui,
                    tab,
                    tree,
                    bytes,
                    id,
                    path,
                    selected == Some(id),
                    ctx,
                    &opts,
                );
                if response.clicked_chevron || response.row.double_clicked() {
                    toggled = Some(id);
                } else if response.row.clicked() || response.row.secondary_clicked() {
                    clicked = Some(id);
                }
                response.row.context_menu(|ui| {
                    details::node_menu(ui, tree, id, ctx.has_clipboard, &mut menu_actions);
                });
            }
        });
        if std::mem::take(&mut tab.scroll_to_selected)
            && let Some(index) = selected.and_then(|id| rows.binary_search(&id).ok())
        {
            let top = index as f32 * ROW_HEIGHT;
            let view = output.inner_rect.height();
            let offset = output.state.clamped_offset().y;
            let wanted = if top < offset {
                Some(top)
            } else if top + ROW_HEIGHT > offset + view {
                Some(top + ROW_HEIGHT - view)
            } else {
                None
            };
            if let Some(y) = wanted {
                tab.pending_scroll = Some(y);
                ui.ctx().request_repaint();
            }
        }
    });
    out.actions.append(&mut menu_actions);
    if let Some(id) = toggled {
        let open = tab.is_expanded(id);
        tab.set_expanded(id, !open);
    }
    if let Some(id) = clicked.or(toggled)
        && selected != Some(id)
    {
        tab.selected = tab.doc.as_ref().map(|d| d.tree().path_of(id));
        out.selection_changed = true;
    }
}

struct RowResponse {
    row: egui::Response,
    clicked_chevron: bool,
}

#[allow(clippy::too_many_arguments)]
fn row(
    ui: &mut Ui,
    tab: &DocTab,
    tree: &Tree,
    bytes: &[u8],
    id: NodeId,
    path: Option<&str>,
    selected: bool,
    ctx: &ViewCtx,
    opts: &asn1_core::value::ViewOptions,
) -> RowResponse {
    let node = tree.node(id);
    let name = node.tag.display_name();
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, &name));
    let visuals = ui.visuals().clone();
    let painter = ui.painter_at(rect);
    if selected {
        painter.rect_filled(rect, 2.0, visuals.selection.bg_fill);
    } else if response.hovered() {
        painter.rect_filled(rect, 2.0, visuals.widgets.hovered.weak_bg_fill);
    }
    let text_color = if selected {
        visuals.selection.stroke.color
    } else {
        visuals.text_color()
    };
    let weak_color = if selected {
        visuals.selection.stroke.color.gamma_multiply(0.8)
    } else {
        visuals.weak_text_color()
    };
    let center_y = rect.center().y;

    let depth = usize::from(node.depth).min(MAX_INDENT_DEPTH);
    let mut x = rect.left() + 4.0 + depth as f32 * INDENT;

    // Chevron.
    let chevron_rect = egui::Rect::from_min_size(egui::pos2(x, rect.top()), vec2(16.0, ROW_HEIGHT));
    let mut clicked_chevron = false;
    if !node.children.is_empty() {
        let open = tab.is_expanded(id);
        let name = if open {
            "chevron-down"
        } else {
            "chevron-right"
        };
        let source = if selected {
            icons::ui_colored(name, visuals.selection.stroke.color)
        } else {
            icons::ui(ui.ctx(), name)
        };
        let image_rect = egui::Rect::from_center_size(chevron_rect.center(), vec2(12.0, 12.0));
        icon(source, 12.0).paint_at(ui, image_rect);
        let chevron = ui.interact(chevron_rect, response.id.with("chevron"), Sense::click());
        clicked_chevron = chevron.clicked();
    }
    x += 18.0;

    // Node chip.
    let chip = egui::Rect::from_center_size(egui::pos2(x + 8.0, center_y), vec2(16.0, 16.0));
    icon(icons::node(node.family()), 16.0).paint_at(ui, chip);
    x += 22.0;

    let text = |x: &mut f32, content: String, style: egui::TextStyle, color: egui::Color32| {
        let galley = painter.layout_no_wrap(content, style.resolve(ui.style()), color);
        painter.galley(
            egui::pos2(*x, center_y - galley.size().y / 2.0),
            galley.clone(),
            color,
        );
        *x += galley.size().x + 8.0;
    };
    text(&mut x, name, egui::TextStyle::Body, text_color);
    if let Some(label) = ctx_label(tab, id) {
        text(&mut x, label, egui::TextStyle::Body, weak_color);
    }
    let toggles = ctx.toggles;
    if toggles.show_offset {
        text(
            &mut x,
            format!("@0x{:X}", node.start),
            egui::TextStyle::Monospace,
            weak_color,
        );
    }
    if toggles.show_length {
        text(
            &mut x,
            format!("len {}", node.content_len()),
            egui::TextStyle::Monospace,
            weak_color,
        );
    }
    if toggles.show_tag_number {
        let tag = bytes.get(node.tag_bytes.clone()).unwrap_or_default();
        let hex: String = tag.iter().map(|b| format!("{b:02X}")).collect();
        text(
            &mut x,
            format!("tag 0x{hex}"),
            egui::TextStyle::Monospace,
            weak_color,
        );
    }
    if toggles.show_path
        && let Some(path) = path
    {
        text(
            &mut x,
            path.to_owned(),
            egui::TextStyle::Monospace,
            weak_color,
        );
    }

    // The preview takes the rest of the row, cut with an ellipsis.
    let available = rect.right() - x - 8.0;
    if available > 24.0 {
        let value = preview(tree, bytes, id, ctx.oids, opts);
        if !value.is_empty() {
            let color = if node.error.is_some() && !selected {
                visuals.error_fg_color
            } else {
                text_color
            };
            let mut job = LayoutJob::single_section(
                value,
                node_text_format(ui, egui::TextStyle::Monospace, color),
            );
            job.wrap = TextWrapping {
                max_width: available,
                max_rows: 1,
                break_anywhere: true,
                overflow_character: Some('…'),
            };
            let galley = ui.fonts_mut(|f| f.layout_job(job));
            painter.galley(
                egui::pos2(x, center_y - galley.size().y / 2.0),
                galley,
                color,
            );
        }
    }
    RowResponse {
        row: response,
        clicked_chevron,
    }
}

fn ctx_label(tab: &DocTab, id: NodeId) -> Option<String> {
    tab.labels.as_ref()?.fields.get(&id).cloned()
}
#[cfg(test)]
mod tests {
    use super::*;

    fn tab(bytes: &[u8]) -> DocTab {
        let schemas = asn1_core::schema::SchemaSet::bundled();
        DocTab::from_bytes("t", bytes.to_vec(), None, &schemas)
    }

    #[test]
    fn crl_default_expansion_is_small() {
        let mut t = tab(include_bytes!("../../../assets/samples/X509_CRL.crl"));
        assert!(t.visible_rows().len() <= 200);
    }

    /// A chain of SEQUENCEs `depth` deep around a NULL.
    fn chain(depth: usize) -> Vec<u8> {
        let mut len = 2usize;
        let mut headers = Vec::with_capacity(depth);
        for _ in 0..depth {
            let mut h = vec![0x30];
            match len {
                0..0x80 => h.push(len as u8),
                0x80..0x100 => h.extend([0x81, len as u8]),
                0x100..0x10000 => h.extend([0x82, (len >> 8) as u8, len as u8]),
                _ => h.extend([0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]),
            }
            len += h.len();
            headers.push(h);
        }
        let mut out = Vec::with_capacity(len);
        for h in headers.iter().rev() {
            out.extend(h);
        }
        out.extend([0x05, 0x00]);
        out
    }

    #[test]
    fn selecting_the_deepest_node_is_linear() {
        let depth = 50_000;
        let mut t = tab(&chain(depth));
        let deepest = t.doc.as_ref().unwrap().tree().count() - 1;
        assert_eq!(deepest, depth);
        let started = std::time::Instant::now();
        t.select(deepest);
        assert_eq!(t.visible_rows().len(), depth + 1);
        // Selecting again, as a search hit or a hex click would, finds everything expanded already.
        t.select(deepest);
        let elapsed = started.elapsed();
        assert!(elapsed.as_secs_f64() < 2.0, "took {elapsed:?}");
        assert!(t.expanded_count() <= depth, "{}", t.expanded_count());
        assert_eq!(
            t.selected,
            Some(t.doc.as_ref().unwrap().tree().path_of(deepest))
        );
    }

    /// A row's path as it was built before the paths were cached: from the root, for each row on its own.
    fn full_path(t: &DocTab, id: NodeId) -> String {
        let tree = t.doc.as_ref().unwrap().tree();
        t.labels
            .as_ref()
            .map(|l| l.path(tree, id))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                let parts: Vec<_> = tree.path_of(id).0.iter().map(usize::to_string).collect();
                parts.join(".")
            })
    }

    #[test]
    fn row_paths_match_the_full_paths() {
        let mut t = tab(include_bytes!("../../../assets/samples/X509.cer"));
        assert!(t.labels.is_some());
        t.expand_all();
        let rows = t.visible_rows().to_vec();
        let paths = t.row_paths().to_vec();
        assert_eq!(paths.len(), rows.len());
        for (&id, path) in rows.iter().zip(&paths) {
            assert_eq!(*path, full_path(&t, id));
        }
        // New labels give new paths.
        t.set_labels(None);
        assert_eq!(t.row_paths()[1], "0.0");
    }

    #[test]
    fn row_paths_of_a_very_deep_file_are_built_in_linear_time() {
        let depth = 50_000;
        let mut t = tab(&chain(depth));
        t.select(depth);
        let started = std::time::Instant::now();
        let paths = t.row_paths().to_vec();
        let elapsed = started.elapsed();
        assert!(elapsed.as_secs_f64() < 2.0, "took {elapsed:?}");
        assert_eq!(paths.len(), depth + 1);
        assert_eq!(paths[0], "0");
        let parts = |p: &str| p.split('.').filter(|s| *s == "0").count();
        assert_eq!(parts(&paths[MAX_PATH_PARTS - 1]), MAX_PATH_PARTS);
        assert!(!paths[MAX_PATH_PARTS - 1].starts_with('…'));
        assert!(paths[MAX_PATH_PARTS].starts_with(ELIDED));
        assert_eq!(parts(&paths[depth]), MAX_PATH_PARTS);
        // Cached: asking again builds nothing.
        let again = std::time::Instant::now();
        t.row_paths();
        assert!(again.elapsed() < elapsed);
    }

    #[test]
    fn expansion_follows_paths_across_edits() {
        let mut t = tab(&[0x30, 0x07, 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01]);
        t.collapse_all();
        t.reveal(3);
        assert_eq!(t.visible_rows(), &[0, 1, 2, 3]);
        // Re-parsing the same bytes gives a new document; the same paths stay expanded.
        t.doc = Some(
            asn1_core::document::Document::from_bytes(t.doc.as_ref().unwrap().bytes().to_vec())
                .unwrap(),
        );
        t.doc_changed();
        assert_eq!(t.visible_rows(), &[0, 1, 2, 3]);
        t.collapse_subtree(1);
        assert_eq!(t.visible_rows(), &[0, 1]);
        assert!(t.is_expanded(0) && !t.is_expanded(1) && !t.is_expanded(2));
        t.expand_subtree(0);
        assert_eq!(t.visible_rows(), &[0, 1, 2, 3]);
        assert_eq!(t.expanded_count(), 3);
    }

    #[test]
    fn path_hashes_match_the_per_node_hash() {
        let t = tab(include_bytes!("../../../assets/samples/X509.cer"));
        let tree = t.doc.as_ref().unwrap().tree();
        let all = path_hashes(tree);
        for id in tree.preorder() {
            assert_eq!(all[id], path_hash(tree, id));
        }
        let distinct: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len());
    }

    #[test]
    fn reveal_expands_ancestors() {
        let b = asn1_core::input::decode_text("30 05 30 03 02 01 01")
            .unwrap()
            .bytes;
        let mut t = tab(&b);
        t.collapse_all();
        t.reveal(2);
        assert_eq!(t.visible_rows(), &[0, 1, 2]);
    }
}
