//! Compare: two open documents side by side, with the differences tinted.

use super::{empty_state, header, unique_names};
use crate::app::RustyApp;
use crate::theme::Palette;
use asn1_core::diff::{DiffKind, DiffRow, count_differences, diff};
use asn1_core::document::Document;
use asn1_core::tree::NodeId;
use asn1_core::value::preview;
use egui::{Color32, ComboBox, RichText, Sense, TextStyle, Ui, vec2};

const ROW_HEIGHT: f32 = 22.0;
const INDENT: f32 = 14.0;

#[derive(Default)]
pub struct CompareState {
    /// Tabs by `DocTab::uid`; `None` picks a default.
    pub left: Option<u64>,
    pub right: Option<u64>,
    cache: Option<DiffCache>,
}

struct DiffCache {
    key: ((u64, u64), (u64, u64)),
    rows: Vec<DiffRow>,
    differences: usize,
}

/// "No differences", "1 difference" or "{n} differences".
pub fn summary(n: usize) -> String {
    match n {
        0 => "No differences".into(),
        1 => "1 difference".into(),
        n => format!("{n} differences"),
    }
}

fn tint(kind: DiffKind) -> Option<Color32> {
    let p = Palette::PATINA;
    let base = match kind {
        DiffKind::Same => return None,
        DiffKind::Changed => p.brass,
        DiffKind::OnlyLeft => p.crimson,
        DiffKind::OnlyRight => p.verdigris,
    };
    Some(base.gamma_multiply(0.22))
}

fn picker(ui: &mut Ui, id: &str, name: &str, current: &mut Option<u64>, names: &[(u64, String)]) {
    let shown = names
        .iter()
        .find(|(u, _)| Some(*u) == *current)
        .map_or("", |(_, n)| n.as_str());
    let combo = ComboBox::from_id_salt(id)
        .selected_text(shown)
        .width(260.0)
        .show_ui(ui, |ui| {
            for (uid, label) in names {
                ui.selectable_value(current, Some(*uid), label);
            }
        });
    combo.response.accessible_name(name);
}

pub fn show(ui: &mut Ui, app: &mut RustyApp, st: &mut CompareState) {
    header(ui, "Compare", |_| {});
    let candidates: Vec<usize> = (0..app.tabs.len())
        .filter(|&i| app.tabs[i].doc.is_some())
        .collect();
    if candidates.len() < 2 {
        empty_state(ui, "Open two documents in the workbench to compare them.");
        return;
    }
    let tab_names: Vec<&str> = candidates
        .iter()
        .map(|&i| app.tabs[i].name.as_str())
        .collect();
    let names: Vec<(u64, String)> = candidates
        .iter()
        .zip(unique_names(&tab_names))
        .map(|(&i, n)| (app.tabs[i].uid, n))
        .collect();
    // Defaults: the active tab on the left, the next one on the right.
    let has = |uid: Option<u64>| uid.is_some_and(|u| names.iter().any(|(n, _)| *n == u));
    if !has(st.left) {
        let active = app.active.and_then(|i| app.tabs.get(i)).map(|t| t.uid);
        st.left = names
            .iter()
            .map(|(u, _)| *u)
            .find(|u| Some(*u) == active)
            .or(names.first().map(|(u, _)| *u));
    }
    if !has(st.right) {
        let at = names
            .iter()
            .position(|(u, _)| Some(*u) == st.left)
            .unwrap_or(0);
        st.right = Some(names[(at + 1) % names.len()].0);
    }
    ui.horizontal(|ui| {
        picker(ui, "compare_left", "Left document", &mut st.left, &names);
        ui.label("with");
        picker(ui, "compare_right", "Right document", &mut st.right, &names);
    });
    let (Some(l), Some(r)) = (
        app.tabs.iter().position(|t| Some(t.uid) == st.left),
        app.tabs.iter().position(|t| Some(t.uid) == st.right),
    ) else {
        return;
    };
    let key = (
        (app.tabs[l].uid, app.tabs[l].doc_generation),
        (app.tabs[r].uid, app.tabs[r].doc_generation),
    );
    if st.cache.as_ref().is_none_or(|c| c.key != key) {
        let (Some(a), Some(b)) = (&app.tabs[l].doc, &app.tabs[r].doc) else {
            return;
        };
        let rows = diff(a, b);
        st.cache = Some(DiffCache {
            key,
            differences: count_differences(&rows),
            rows,
        });
    }
    let Some(cache) = &st.cache else { return };
    ui.horizontal(|ui| {
        let color = ui.visuals().strong_text_color();
        ui.label(
            RichText::new(summary(cache.differences))
                .font(egui::FontId::new(16.0, crate::fonts::semibold()))
                .color(color),
        );
        ui.add_space(12.0);
        for (kind, text) in [
            (DiffKind::Changed, "Changed"),
            (DiffKind::OnlyLeft, "Only left"),
            (DiffKind::OnlyRight, "Only right"),
        ] {
            let (rect, _) = ui.allocate_exact_size(vec2(12.0, 12.0), Sense::hover());
            ui.painter().rect_filled(
                rect,
                2.0,
                tint(kind).map_or(Color32::TRANSPARENT, |c| c.gamma_multiply(2.5)),
            );
            ui.label(RichText::new(text).weak());
        }
    });
    ui.separator();
    let opts = app.settings.view.view_options();
    let (ta, tb) = (&app.tabs[l], &app.tabs[r]);
    let (Some(da), Some(db)) = (&ta.doc, &tb.doc) else {
        return;
    };
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(ui, ROW_HEIGHT, cache.rows.len(), |ui, range| {
            for row in &cache.rows[range] {
                let (rect, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::hover());
                let half = rect.width() / 2.0;
                let left = egui::Rect::from_min_size(rect.min, vec2(half - 1.0, ROW_HEIGHT));
                let right = egui::Rect::from_min_size(
                    rect.min + vec2(half + 1.0, 0.0),
                    vec2(half - 1.0, ROW_HEIGHT),
                );
                for (rect, side, doc, labels) in [
                    (left, row.left, da, ta.labels.as_ref()),
                    (right, row.right, db, tb.labels.as_ref()),
                ] {
                    match side {
                        Some(id) => {
                            if let Some(c) = tint(row.kind) {
                                ui.painter().rect_filled(rect, 2.0, c);
                            }
                            paint_node(ui, rect, doc, id, row.depth, labels, app, &opts);
                        }
                        None => {
                            let stroke = egui::Stroke::new(
                                1.0,
                                ui.visuals().weak_text_color().gamma_multiply(0.3),
                            );
                            ui.painter().rect_stroke(
                                rect.shrink(1.0),
                                2.0,
                                stroke,
                                egui::StrokeKind::Inside,
                            );
                        }
                    }
                }
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn paint_node(
    ui: &Ui,
    rect: egui::Rect,
    doc: &Document,
    id: NodeId,
    depth: u16,
    labels: Option<&asn1_core::schema::Labels>,
    app: &RustyApp,
    opts: &asn1_core::value::ViewOptions,
) {
    let tree = doc.tree();
    let node = tree.node(id);
    let painter = ui.painter_at(rect);
    let mut x = rect.left() + 6.0 + f32::from(depth.min(30)) * INDENT;
    let y = rect.center().y;
    // The node's type chip, as in the tree view.
    let chip = egui::Rect::from_center_size(egui::pos2(x + 8.0, y), vec2(16.0, 16.0));
    egui::Image::new(crate::icons::node(node.family()))
        .fit_to_exact_size(vec2(16.0, 16.0))
        .paint_at(ui, chip);
    x += 16.0 + 6.0;
    // Each part is cut short with "…" where the half ends, rather than running under its edge.
    let mut put = |text: String, style: TextStyle, color: Color32| {
        let room = rect.right() - 6.0 - x;
        if room <= 8.0 {
            return;
        }
        let mut job =
            egui::text::LayoutJob::simple_singleline(text, style.resolve(ui.style()), color);
        job.wrap = egui::text::TextWrapping::truncate_at_width(room);
        let galley = painter.layout_job(job);
        painter.galley(
            egui::pos2(x, y - galley.size().y / 2.0),
            galley.clone(),
            color,
        );
        x += galley.size().x + 8.0;
    };
    put(
        node.tag.display_name(),
        TextStyle::Body,
        ui.visuals().strong_text_color(),
    );
    if let Some(label) = labels.and_then(|l| l.fields.get(&id)) {
        put(
            label.clone(),
            TextStyle::Body,
            ui.visuals().weak_text_color(),
        );
    }
    let value = preview(tree, doc.bytes(), id, &app.oids, opts);
    if !value.is_empty() {
        put(value, TextStyle::Monospace, ui.visuals().text_color());
    }
}
