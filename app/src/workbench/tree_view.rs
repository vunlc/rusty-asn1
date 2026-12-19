//! The tree view: expansion helpers, row rendering, keyboard handling and the toolbar.

use super::actions::NodeAction;
use super::details;
use super::tab::DocTab;
use crate::icons;
use crate::state::ViewToggles;
use asn1_core::oid::OidRegistry;
use asn1_core::search;
use asn1_core::tree::{NodeId, NodePath, Tree};
use asn1_core::value::preview;
use egui::epaint::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{
    Align, Button, Image, Key, Layout, Modifiers, Role, Sense, TextEdit, Ui, WidgetInfo, vec2,
};
use std::collections::HashSet;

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

/// Every node at depth 0 or 1 that has children.
pub fn default_expanded(tree: &Tree) -> HashSet<NodePath> {
    tree.nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.depth <= 1 && !n.children.is_empty())
        .map(|(id, _)| tree.path_of(id))
        .collect()
}

/// Every node that has children.
pub fn expand_all(tree: &Tree) -> HashSet<NodePath> {
    tree.nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.children.is_empty())
        .map(|(id, _)| tree.path_of(id))
        .collect()
}

/// Rows in pre-order, descending only into expanded nodes. Iterative, so depth is not limited by the stack.
pub fn visible_rows(tree: &Tree, expanded: &HashSet<NodePath>) -> Vec<NodeId> {
    let mut rows = Vec::new();
    let mut path = NodePath(Vec::new());
    let mut stack: Vec<(&[NodeId], usize)> = vec![(&tree.roots, 0)];
    while let Some(top) = stack.last_mut() {
        let Some(&id) = top.0.get(top.1) else {
            stack.pop();
            path.0.pop();
            continue;
        };
        let index = top.1;
        top.1 += 1;
        rows.push(id);
        let children = &tree.node(id).children;
        if !children.is_empty() {
            path.0.push(index);
            if expanded.contains(&path) {
                stack.push((children, 0));
            } else {
                path.0.pop();
            }
        }
    }
    rows
}

/// Expand every ancestor of `id`.
pub fn reveal(tree: &Tree, expanded: &mut HashSet<NodePath>, id: NodeId) {
    let path = tree.path_of(id).0;
    for len in 1..path.len() {
        expanded.insert(NodePath(path[..len].to_vec()));
    }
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
        let tree = doc.tree();
        let before = self.expanded.len();
        reveal(tree, &mut self.expanded, id);
        let path = tree.path_of(id);
        if self.expanded.len() != before {
            self.invalidate_rows();
        }
        self.selected = Some(path);
        self.scroll_to_selected = true;
    }

    fn set_expanded(&mut self, id: NodeId, open: bool) {
        let Some(doc) = &self.doc else { return };
        let path = doc.tree().path_of(id);
        if open {
            self.expanded.insert(path);
        } else {
            self.expanded.remove(&path);
        }
        self.invalidate_rows();
    }

    fn is_expanded(&self, id: NodeId) -> bool {
        self.doc
            .as_ref()
            .is_some_and(|d| self.expanded.contains(&d.tree().path_of(id)))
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
            ("save-as", "Save As…", true, NodeAction::SaveAs),
        ] {
            if tool(ui, name, text, enabled) {
                out.actions.push(action);
            }
        }
        ui.add_space(4.0);
        ui.add(icon(icons::ui(&egui_ctx, "search"), 16.0));
        let field = ui
            .add(
                TextEdit::singleline(&mut tab.search)
                    .hint_text("Search")
                    .desired_width((ui.available_width() - 230.0).clamp(90.0, 220.0)),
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
            );
            if ui.add(collapse).on_hover_text("Collapse all").clicked() {
                tab.expanded.clear();
                tab.invalidate_rows();
            }
            let expand = Button::image(
                icon(icons::ui(&egui_ctx, "expand-all"), 16.0).alt_text("Expand all"),
            );
            let response = ui.add_enabled(!big, expand);
            if response
                .on_hover_text("Expand all")
                .on_disabled_hover_text("Too many elements to expand at once")
                .clicked()
                && let Some(doc) = &tab.doc
            {
                tab.expanded = expand_all(doc.tree());
                tab.invalidate_rows();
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
    let (response, _) = egui::containers::menu::MenuButton::from_button(Button::image(image))
        .config(config)
        .ui(ui, |ui| {
            let mut v = *ctx.toggles;
            ui.checkbox(&mut v.show_offset, "Show offset");
            ui.checkbox(&mut v.show_length, "Show length");
            ui.checkbox(&mut v.show_tag_number, "Show tag number");
            ui.checkbox(&mut v.show_path, "Show path");
            ui.separator();
            ui.checkbox(&mut v.integer_as_hex, "Integers as hex");
            ui.checkbox(&mut v.iso_dates, "Dates as ISO 8601");
            ui.checkbox(&mut v.raw_hex, "Values as raw hex");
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
            for &id in &rows[range] {
                let response = row(ui, tab, tree, bytes, id, selected == Some(id), ctx, &opts);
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
        let open = tab.expanded.contains(&tree.path_of(id));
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
    if toggles.show_path {
        let path = tab
            .labels
            .as_ref()
            .map(|l| l.path(tree, id))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                tree.path_of(id)
                    .0
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(".")
            });
        text(&mut x, path, egui::TextStyle::Monospace, weak_color);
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
    use std::collections::HashSet;

    #[test]
    fn crl_default_expansion_is_small() {
        let raw = include_bytes!("../../../assets/samples/X509_CRL.crl");
        let b = asn1_core::input::decode_input(raw).unwrap().bytes;
        let t = asn1_core::parse::parse(&b).unwrap();
        assert!(visible_rows(&t, &default_expanded(&t)).len() <= 200);
    }

    #[test]
    fn reveal_expands_ancestors() {
        let b = asn1_core::input::decode_text("30 05 30 03 02 01 01")
            .unwrap()
            .bytes;
        let t = asn1_core::parse::parse(&b).unwrap();
        let mut e = HashSet::new();
        reveal(&t, &mut e, 2);
        assert_eq!(visible_rows(&t, &e), vec![0, 1, 2]);
    }
}
