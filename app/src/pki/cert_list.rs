//! The Certificates screen: the certificates of every open document as an issuer tree, with the detail beside it.

use super::detail;
use crate::app::RustyApp;
use crate::workbench::open;
use crate::{fonts, icons, shell};
use chrono::{DateTime, Utc};
use egui::{Align, Button, Image, Label, Layout, RichText, Sense, TextEdit, Ui, vec2};
use pki_core::cert::Certificate;
use pki_core::source::PkiObject;
use std::collections::HashSet;
use std::sync::Arc;

const LIST_WIDTH: f32 = 380.0;
const ROW_HEIGHT: f32 = 30.0;
const INDENT: f32 = 18.0;
const DATE_WIDTH: f32 = 128.0;

#[derive(Default)]
pub struct CertListState {
    pub filter: String,
    pub sort: CertSort,
    pub selected: Option<[u8; 32]>,
    pub collapsed: HashSet<[u8; 32]>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum CertSort {
    #[default]
    Name,
    Expiry,
}

/// A certificate of an open document, and where it sits there.
#[derive(Clone)]
pub struct ListedCert {
    pub cert: Arc<Certificate>,
    pub tab_uid: u64,
    pub tab_name: String,
    /// Index into the tab's extracted items.
    pub item: usize,
    pub offset: usize,
}

pub struct CertNode {
    pub index: usize,
    pub children: Vec<CertNode>,
}

/// Every certificate of every open tab, once (the first occurrence wins).
pub fn collect(app: &mut RustyApp) -> Vec<ListedCert> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tab_index in 0..app.tabs.len() {
        let Some(extracted) = super::extracted(app, tab_index) else {
            continue;
        };
        let (uid, name) = (app.tabs[tab_index].uid, app.tabs[tab_index].name.clone());
        for (item, found) in extracted.items.iter().enumerate() {
            if let PkiObject::Certificate(cert) = &found.object
                && seen.insert(cert.fingerprint_sha256())
            {
                out.push(ListedCert {
                    cert: cert.clone(),
                    tab_uid: uid,
                    tab_name: name.clone(),
                    item,
                    offset: found.offset,
                });
            }
        }
    }
    out
}

/// Certificates nested under the listed certificate that issued them.
pub fn hierarchy(certs: &[ListedCert], sort: CertSort) -> Vec<CertNode> {
    let mut parent: Vec<Option<usize>> = vec![None; certs.len()];
    for (i, listed) in certs.iter().enumerate() {
        let cert = &listed.cert;
        if cert.is_self_issued() {
            continue;
        }
        let candidates: Vec<usize> = (0..certs.len())
            .filter(|&j| j != i && certs[j].cert.subject.matches(&cert.issuer))
            .collect();
        let aki = cert.authority_key_id();
        let best = candidates
            .iter()
            .copied()
            .find(|&j| aki.is_some() && certs[j].cert.subject_key_id() == aki)
            .or_else(|| candidates.first().copied());
        let Some(p) = best else { continue };
        // A parent that leads back to this certificate would make a loop.
        let mut at = Some(p);
        let mut loops = false;
        for _ in 0..=certs.len() {
            match at {
                Some(x) if x == i => {
                    loops = true;
                    break;
                }
                Some(x) => at = parent[x],
                None => break,
            }
        }
        if !loops {
            parent[i] = Some(p);
        }
    }
    let order = |a: &usize, b: &usize| match sort {
        CertSort::Name => certs[*a]
            .cert
            .display_name()
            .to_lowercase()
            .cmp(&certs[*b].cert.display_name().to_lowercase()),
        CertSort::Expiry => certs[*a].cert.not_after.cmp(&certs[*b].cert.not_after),
    };
    fn build(
        i: usize,
        parent: &[Option<usize>],
        order: &dyn Fn(&usize, &usize) -> std::cmp::Ordering,
    ) -> CertNode {
        let mut kids: Vec<usize> = (0..parent.len())
            .filter(|&k| parent[k] == Some(i))
            .collect();
        kids.sort_by(order);
        CertNode {
            index: i,
            children: kids.into_iter().map(|k| build(k, parent, order)).collect(),
        }
    }
    let mut roots: Vec<usize> = (0..certs.len()).filter(|&i| parent[i].is_none()).collect();
    roots.sort_by(order);
    roots
        .into_iter()
        .map(|r| build(r, &parent, &order))
        .collect()
}

/// A case-insensitive substring test over the names and the serial (with or without colons).
pub fn matches_filter(cert: &Certificate, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let serial = cert.serial_hex().to_lowercase();
    [
        cert.display_name(),
        cert.subject.display(),
        cert.issuer.display(),
    ]
    .iter()
    .any(|s| s.to_lowercase().contains(&q))
        || serial.contains(&q)
        || serial.replace(':', "").contains(&q.replace(':', ""))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The status-bar text of the screen.
pub fn status_text(app: &mut RustyApp) -> String {
    let n = collect(app).len();
    format!(
        "{} in {}",
        plural(n, "certificate", "certificates"),
        plural(app.tabs.len(), "open file", "open files")
    )
}

struct Row {
    index: usize,
    depth: usize,
    has_children: bool,
}

fn flatten(
    nodes: &[CertNode],
    depth: usize,
    collapsed: &HashSet<[u8; 32]>,
    certs: &[ListedCert],
    out: &mut Vec<Row>,
) {
    for node in nodes {
        out.push(Row {
            index: node.index,
            depth,
            has_children: !node.children.is_empty(),
        });
        if !collapsed.contains(&certs[node.index].cert.fingerprint_sha256()) {
            flatten(&node.children, depth + 1, collapsed, certs, out);
        }
    }
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    let listed = collect(app);
    if listed.is_empty() {
        empty_state(ui, app);
        return;
    }
    let now = app.now();
    let mut state = std::mem::take(&mut app.pki.certs);
    if !state
        .selected
        .is_some_and(|s| listed.iter().any(|l| l.cert.fingerprint_sha256() == s))
    {
        state.selected = Some(listed[0].cert.fingerprint_sha256());
    }
    // A selection the filter hides gives way to the first certificate that matches.
    if !state.filter.trim().is_empty() {
        let shown = |l: &ListedCert| matches_filter(&l.cert, &state.filter);
        let selected_shown = listed
            .iter()
            .any(|l| Some(l.cert.fingerprint_sha256()) == state.selected && shown(l));
        if !selected_shown {
            state.selected = listed
                .iter()
                .find(|l| shown(l))
                .map(|l| l.cert.fingerprint_sha256());
        }
    }
    egui::Panel::left("cert_list")
        .exact_size(LIST_WIDTH)
        .resizable(false)
        .show(ui, |ui| list_pane(ui, app, &mut state, &listed, now));
    let selected = listed
        .iter()
        .find(|l| Some(l.cert.fingerprint_sha256()) == state.selected)
        .cloned();
    app.pki.certs = state;
    let mut actions = Vec::new();
    if let Some(sel) = &selected {
        egui::CentralPanel::default().show(ui, |ui| {
            let tab_index = app.tabs.iter().position(|t| t.uid == sel.tab_uid);
            if let Some(extracted) = tab_index.and_then(|i| super::extracted(app, i)) {
                actions =
                    detail::show_item(ui, &extracted.items[sel.item], sel.item, now, &app.oids);
            }
        });
    }
    for action in actions {
        let uid = selected.as_ref().map_or(0, |s| s.tab_uid);
        super::handle_action(app, uid, action);
    }
}

fn empty_state(ui: &mut Ui, app: &mut RustyApp) {
    let ctx = ui.ctx().clone();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.5 - 150.0).max(0.0));
        ui.add(
            Image::new(icons::illustration(&ctx, "empty-workspace"))
                .fit_to_exact_size(vec2(240.0, 160.0)),
        );
        ui.add_space(12.0);
        ui.label(
            RichText::new("No certificates open").font(egui::FontId::new(20.0, fonts::semibold())),
        );
        ui.label("Open a certificate, bundle or PKCS#7 file to see it here.");
        ui.add_space(12.0);
        if ui
            .add_sized(vec2(110.0, 30.0), Button::new("Open file…"))
            .clicked()
        {
            open::open_dialog(app);
        }
    });
}

fn list_pane(
    ui: &mut Ui,
    app: &mut RustyApp,
    state: &mut CertListState,
    listed: &[ListedCert],
    now: DateTime<Utc>,
) {
    ui.add_space(8.0);
    shell::heading(ui, "Certificates");
    ui.label(
        RichText::new(format!(
            "from {}",
            plural(app.tabs.len(), "open file", "open files")
        ))
        .color(ui.visuals().weak_text_color()),
    );
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add(Image::new(icons::ui(ui.ctx(), "filter")).fit_to_exact_size(vec2(16.0, 16.0)));
        ui.add(
            TextEdit::singleline(&mut state.filter)
                .hint_text("Filter by name, issuer or serial")
                .desired_width(ui.available_width() - 40.0),
        );
        let tip = match state.sort {
            CertSort::Name => "Sort by expiry date",
            CertSort::Expiry => "Sort by name",
        };
        let image = Image::new(icons::ui(ui.ctx(), "sort"))
            .fit_to_exact_size(vec2(16.0, 16.0))
            .alt_text(tip);
        if ui
            .add(Button::image(image).frame(false))
            .on_hover_text(tip)
            .clicked()
        {
            state.sort = match state.sort {
                CertSort::Name => CertSort::Expiry,
                CertSort::Expiry => CertSort::Name,
            };
        }
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let weak = ui.visuals().weak_text_color();
        ui.label(RichText::new("Name").color(weak));
        ui.add_space((ui.available_width() - DATE_WIDTH + 24.0).max(0.0));
        ui.label(RichText::new("Expires").color(weak));
    });
    ui.separator();

    let mut rows = Vec::new();
    if state.filter.trim().is_empty() {
        let tree = hierarchy(listed, state.sort);
        flatten(&tree, 0, &state.collapsed, listed, &mut rows);
    } else {
        let mut flat: Vec<usize> = (0..listed.len())
            .filter(|&i| matches_filter(&listed[i].cert, &state.filter))
            .collect();
        flat.sort_by(|&a, &b| match state.sort {
            CertSort::Name => listed[a]
                .cert
                .display_name()
                .to_lowercase()
                .cmp(&listed[b].cert.display_name().to_lowercase()),
            CertSort::Expiry => listed[a].cert.not_after.cmp(&listed[b].cert.not_after),
        });
        rows = flat
            .into_iter()
            .map(|index| Row {
                index,
                depth: 0,
                has_children: false,
            })
            .collect();
    }
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
            for row in &rows[range] {
                cert_row(ui, state, &listed[row.index], row, now);
            }
        });
}

fn cert_row(
    ui: &mut Ui,
    state: &mut CertListState,
    listed: &ListedCert,
    row: &Row,
    now: DateTime<Utc>,
) {
    let cert = &listed.cert;
    let key = cert.fingerprint_sha256();
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::hover());
    let selected = state.selected == Some(key);
    if selected {
        ui.painter().rect_filled(
            rect,
            4.0,
            ui.visuals().selection.bg_fill.gamma_multiply(0.25),
        );
    }
    let click = ui.interact(rect, egui::Id::NULL.with(("cert-row", key)), Sense::click());
    if click.clicked() {
        state.selected = Some(key);
    }
    let mut inner = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::left_to_right(Align::Center)),
    );
    inner.add_space(row.depth as f32 * INDENT);
    if row.has_children {
        let open = !state.collapsed.contains(&key);
        let name = if open {
            "chevron-down"
        } else {
            "chevron-right"
        };
        let image = Image::new(icons::ui(inner.ctx(), name))
            .fit_to_exact_size(vec2(14.0, 14.0))
            .alt_text(if open { "Collapse" } else { "Expand" });
        if inner.add(Button::image(image).frame(false)).clicked() && !state.collapsed.remove(&key) {
            state.collapsed.insert(key);
        }
    } else {
        inner.add_space(18.0);
    }
    inner.add(
        Image::new(icons::entity(inner.ctx(), cert.role().icon()))
            .fit_to_exact_size(vec2(20.0, 20.0)),
    );
    let name_width = (inner.available_width() - DATE_WIDTH - 28.0).max(40.0);
    inner.allocate_ui_with_layout(
        vec2(name_width, ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(name_width);
            let mut text = RichText::new(cert.display_name());
            if selected {
                text = text.font(egui::FontId::new(14.0, fonts::semibold()));
            }
            ui.add(Label::new(text).truncate().selectable(false));
        },
    );
    let (status, _) = detail::status_line(cert, now);
    inner.add(Image::new(icons::status(status)).fit_to_exact_size(vec2(16.0, 16.0)));
    inner.label(
        RichText::new(cert.not_after.format("%Y-%m-%d").to_string())
            .font(egui::FontId::monospace(13.0)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(name: &str) -> Certificate {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../crates/pki-core/tests/data/fixtures")
            .join(name);
        let raw = std::fs::read(path).unwrap();
        Certificate::from_der(&asn1_core::input::decode_input(&raw).unwrap().bytes).unwrap()
    }

    fn listed(names: &[&str]) -> Vec<ListedCert> {
        names
            .iter()
            .enumerate()
            .map(|(i, n)| ListedCert {
                cert: Arc::new(cert(n)),
                tab_uid: 1,
                tab_name: "t".into(),
                item: i,
                offset: 0,
            })
            .collect()
    }

    fn name(l: &[ListedCert], n: &CertNode) -> String {
        l[n.index].cert.display_name()
    }

    #[test]
    fn hierarchy_nests_by_issuer() {
        let l = listed(&["leaf.pem", "root.pem", "int.pem", "leaf2.pem", "int2.pem"]);
        let tree = hierarchy(&l, CertSort::Name);
        assert_eq!(tree.len(), 1);
        assert_eq!(name(&l, &tree[0]), "Rusty Test Root CA");
        let int = &tree[0].children;
        assert_eq!(int.len(), 1);
        assert_eq!(name(&l, &int[0]), "Rusty Test Issuing CA");
        let kids: Vec<String> = int[0].children.iter().map(|c| name(&l, c)).collect();
        assert_eq!(kids, ["api.example.test", "Rusty Test Sub CA"]);
        let sub = &int[0].children[1];
        assert_eq!(sub.children.len(), 1);
        assert_eq!(name(&l, &sub.children[0]), "deep.example.test");
    }

    #[test]
    fn filter_matches_serial_with_or_without_colons() {
        let leaf = cert("leaf.pem");
        assert!(matches_filter(&leaf, "4f1c930a"));
        assert!(matches_filter(&leaf, "4F:1C:93"));
        assert!(!matches_filter(&leaf, "nomatch"));
        assert!(matches_filter(&leaf, ""));
    }
}
