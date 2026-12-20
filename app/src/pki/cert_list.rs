//! The Certificates screen: the certificates of every open document as an issuer tree, with the detail beside it.

use super::detail;
use crate::app::RustyApp;
use crate::workbench::open;
use crate::{fonts, icons, shell};
use chrono::{DateTime, Utc};
use egui::{Align, Button, Image, Label, Layout, RichText, Sense, TextEdit, Ui, vec2};
use pki_core::cert::Certificate;
use pki_core::source::PkiObject;
use std::collections::{HashMap, HashSet};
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
    /// The open documents (uid, generation) the cached list and tree were made from.
    cache: Option<CacheKey>,
    listed: Arc<Vec<ListedCert>>,
    /// What couldn't be read in the open documents, ready to show (escaped once).
    problems: Arc<Vec<String>>,
    tree: Option<(CertSort, Arc<Vec<CertNode>>)>,
    /// Bumped each time `listed` is rebuilt.
    version: u64,
    /// The indices a filter shows, sorted: (version, sort, filter text, indices).
    filtered: Option<(u64, CertSort, String, Arc<Vec<usize>>)>,
}

type CacheKey = Vec<(u64, u64)>;

/// Nesting deeper than this is not drawn: a certificate that would sit deeper is shown as a root.
pub const MAX_DEPTH: usize = 32;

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
    pub fingerprint: [u8; 32],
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
                    fingerprint: cert.fingerprint_sha256(),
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
///
/// Built without recursion, in linear time apart from the sorting: parents come from a subject index, a
/// parent chain that loops is cut open (the certificate where it was entered becomes a root), and
/// a certificate that would nest deeper than `MAX_DEPTH` levels is shown as a root instead.
pub fn hierarchy(certs: &[ListedCert], sort: CertSort) -> Vec<CertNode> {
    hierarchy_counted(certs, sort, &mut 0)
}

/// How many certificates sharing a name bucket are looked at, at most, to find one certificate's issuer.
pub(crate) const MAX_ISSUER_PROBES: usize = 16;

/// A coarse, case- and spacing-insensitive form of a name. Names that `matches` always get the same key;
/// names that share one are then compared with `matches`.
pub(crate) fn name_bucket(name: &pki_core::name::Name) -> String {
    let mut out = format!("{}:", name.rdns.len());
    for rdn in &name.rdns {
        let mut parts: Vec<String> = rdn
            .0
            .iter()
            .filter_map(|atv| atv.text())
            .map(|t| {
                // Lowercase the whole string first: some non-ASCII letters (the Kelvin sign) fold to ASCII.
                t.to_lowercase()
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .collect()
            })
            .collect();
        parts.sort();
        out.push_str(&parts.join(","));
        out.push('/');
    }
    out
}

/// `hierarchy`, also counting every issuer comparison and index probe in `work`.
fn hierarchy_counted(certs: &[ListedCert], sort: CertSort, work: &mut usize) -> Vec<CertNode> {
    let n = certs.len();
    // Subject index, built once: name bucket -> certificates, and (bucket, subject key id) -> first one.
    let mut by_bucket: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_ski: HashMap<(String, Vec<u8>), usize> = HashMap::new();
    for (i, listed) in certs.iter().enumerate() {
        let bucket = name_bucket(&listed.cert.subject);
        if let Some(ski) = listed.cert.subject_key_id() {
            by_ski.entry((bucket.clone(), ski)).or_insert(i);
        }
        by_bucket.entry(bucket).or_default().push(i);
    }
    let mut parent: Vec<Option<usize>> = vec![None; n];
    for (i, listed) in certs.iter().enumerate() {
        let cert = &listed.cert;
        if cert.is_self_issued() {
            continue;
        }
        let bucket = name_bucket(&cert.issuer);
        let issues_it = |j: usize, work: &mut usize| {
            *work += 1;
            j != i && certs[j].cert.subject.matches(&cert.issuer)
        };
        // The certificate whose key id is the authority key id, else the first one that matches the name.
        let by_key = cert.authority_key_id().and_then(|aki| {
            *work += 1;
            by_ski.get(&(bucket.clone(), aki)).copied()
        });
        parent[i] = by_key.filter(|&j| issues_it(j, work)).or_else(|| {
            by_bucket.get(&bucket).and_then(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .take(MAX_ISSUER_PROBES)
                    .find(|&j| issues_it(j, work))
            })
        });
    }

    // Cut loops: walk each chain; meeting a node of the chain being walked closes a loop.
    let mut state = vec![0u8; n]; // 0 new, 1 on the current walk, 2 done
    for start in 0..n {
        let mut walk = Vec::new();
        let mut at = Some(start);
        while let Some(x) = at {
            match state[x] {
                0 => {
                    state[x] = 1;
                    walk.push(x);
                    at = parent[x];
                }
                1 => {
                    parent[x] = None;
                    break;
                }
                _ => break,
            }
        }
        for x in walk {
            state[x] = 2;
        }
    }

    // Depths, from the roots down; too deep means a root again.
    let mut depth: Vec<Option<usize>> = vec![None; n];
    for start in 0..n {
        let mut chain = Vec::new();
        let mut at = Some(start);
        while let Some(x) = at {
            if depth[x].is_some() {
                break;
            }
            chain.push(x);
            at = parent[x];
        }
        for &x in chain.iter().rev() {
            let d = match parent[x] {
                None => 0,
                Some(p) => depth[p].map_or(0, |d| d + 1),
            };
            if d >= MAX_DEPTH {
                parent[x] = None;
                depth[x] = Some(0);
            } else {
                depth[x] = Some(d);
            }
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
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots = Vec::new();
    for (i, p) in parent.iter().enumerate() {
        match p {
            Some(p) => children[*p].push(i),
            None => roots.push(i),
        }
    }
    for kids in children.iter_mut().chain(std::iter::once(&mut roots)) {
        kids.sort_by(order);
    }

    // Deepest first, so a node's children are complete before it is moved into its parent.
    let mut nodes: Vec<Option<CertNode>> = (0..n)
        .map(|index| {
            Some(CertNode {
                index,
                children: Vec::new(),
            })
        })
        .collect();
    let mut by_depth: Vec<usize> = (0..n).collect();
    by_depth.sort_by_key(|&i| std::cmp::Reverse(depth[i]));
    for i in by_depth {
        let kids: Vec<CertNode> = children[i]
            .iter()
            .filter_map(|&c| nodes[c].take())
            .collect();
        if let Some(node) = nodes[i].as_mut() {
            node.children = kids;
        }
    }
    roots.into_iter().filter_map(|r| nodes[r].take()).collect()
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
    let n = cached_listed(app).len();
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

fn flatten(nodes: &[CertNode], collapsed: &HashSet<[u8; 32]>, certs: &[ListedCert]) -> Vec<Row> {
    let mut out = Vec::new();
    let mut stack: Vec<(&CertNode, usize)> = nodes.iter().rev().map(|n| (n, 0)).collect();
    while let Some((node, depth)) = stack.pop() {
        out.push(Row {
            index: node.index,
            depth,
            has_children: !node.children.is_empty(),
        });
        if !collapsed.contains(&certs[node.index].fingerprint) {
            stack.extend(node.children.iter().rev().map(|c| (c, depth + 1)));
        }
    }
    out
}

/// The listed certificates of the open documents, rebuilt only when a document changed.
pub(crate) fn cached_listed(app: &mut RustyApp) -> Arc<Vec<ListedCert>> {
    let key: CacheKey = app.tabs.iter().map(|t| (t.uid, t.doc_generation)).collect();
    if app.pki.certs.cache.as_ref() != Some(&key) {
        let listed = Arc::new(collect(app));
        let mut problems = Vec::new();
        for tab_index in 0..app.tabs.len() {
            if let Some(extracted) = super::extracted(app, tab_index) {
                let name = &app.tabs[tab_index].name;
                problems.extend(super::problem_lines(name, &extracted.problems));
            }
        }
        app.pki.certs.problems = Arc::new(problems);
        app.pki.certs.listed = listed;
        app.pki.certs.cache = Some(key);
        app.pki.certs.tree = None;
        app.pki.certs.version += 1;
        app.pki.certs.filtered = None;
    }
    app.pki.certs.listed.clone()
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    let listed = cached_listed(app);
    if listed.is_empty() {
        let problems = app.pki.certs.problems.clone();
        empty_state(ui, app, &problems);
        return;
    }
    let now = app.now();
    // The state is out of `app` for the rest of the frame: nothing below may call `cached_listed` or
    // `status_text`, which would see an empty default state and rebuild everything.
    let mut state = std::mem::take(&mut app.pki.certs);
    if !state
        .selected
        .is_some_and(|s| listed.iter().any(|l| l.fingerprint == s))
    {
        state.selected = Some(listed[0].fingerprint);
    }
    // A selection the filter hides gives way to the first certificate that matches.
    if !state.filter.trim().is_empty() {
        let shown = |l: &ListedCert| matches_filter(&l.cert, &state.filter);
        let selected_shown = listed
            .iter()
            .any(|l| Some(l.fingerprint) == state.selected && shown(l));
        if !selected_shown {
            state.selected = listed.iter().find(|l| shown(l)).map(|l| l.fingerprint);
        }
    }
    egui::Panel::left("cert_list")
        .exact_size(LIST_WIDTH)
        .resizable(false)
        .show(ui, |ui| list_pane(ui, app, &mut state, &listed, now));
    let selected = listed
        .iter()
        .find(|l| Some(l.fingerprint) == state.selected)
        .cloned();
    app.pki.certs = state;
    let mut actions = Vec::new();
    if let Some(sel) = &selected {
        egui::CentralPanel::default().show(ui, |ui| {
            let tab_index = app.tabs.iter().position(|t| t.uid == sel.tab_uid);
            if let Some(extracted) = tab_index.and_then(|i| super::extracted(app, i)) {
                let ctx = detail::DetailCtx::new(now, &app.oids);
                actions = detail::show_item(ui, &extracted.items[sel.item], sel.item, &ctx);
            }
        });
    }
    for action in actions {
        let uid = selected.as_ref().map_or(0, |s| s.tab_uid);
        super::handle_action(app, uid, action);
    }
}

fn empty_state(ui: &mut Ui, app: &mut RustyApp, problems: &[String]) {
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
        super::show_problem_lines(ui, problems);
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
    super::show_problem_lines(ui, &state.problems);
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

    let rows = if state.filter.trim().is_empty() {
        let tree = match &state.tree {
            Some((sort, tree)) if *sort == state.sort => tree.clone(),
            _ => {
                let tree = Arc::new(hierarchy(listed, state.sort));
                state.tree = Some((state.sort, tree.clone()));
                tree
            }
        };
        flatten(&tree, &state.collapsed, listed)
    } else {
        let current = state.filtered.as_ref().filter(|(version, sort, text, _)| {
            *version == state.version && *sort == state.sort && *text == state.filter
        });
        let flat = match current {
            Some((_, _, _, indices)) => indices.clone(),
            None => {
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
                let flat = Arc::new(flat);
                state.filtered = Some((
                    state.version,
                    state.sort,
                    state.filter.clone(),
                    flat.clone(),
                ));
                flat
            }
        };
        flat.iter()
            .map(|&index| Row {
                index,
                depth: 0,
                has_children: false,
            })
            .collect()
    };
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
    let key = listed.fingerprint;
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
                fingerprint: cert(n).fingerprint_sha256(),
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

    // ---- synthetic certificates: a name, an issuer and nothing checked ----

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n if n < 128 => out.push(n as u8),
            n if n < 256 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend(content);
        out
    }

    fn name_der(cn: &str) -> Vec<u8> {
        let atv = [tlv(6, &[0x55, 0x04, 0x03]), tlv(12, cn.as_bytes())].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &atv)))
    }

    /// A certificate issued by `issuer`; its signature is never checked here.
    fn fake(serial: u32, subject: &str, issuer: &str) -> ListedCert {
        let spki = cert("leaf.pem").spki.der;
        let alg = tlv(
            0x30,
            &tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
        );
        let validity = tlv(
            0x30,
            &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"450101000000Z")].concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(2, &serial.to_be_bytes()),
                alg.clone(),
                name_der(issuer),
                validity,
                name_der(subject),
                spki,
            ]
            .concat(),
        );
        let der = tlv(0x30, &[tbs, alg, tlv(3, &[0, 1, 2, 3])].concat());
        let cert = Certificate::from_der(&der).unwrap();
        ListedCert {
            fingerprint: cert.fingerprint_sha256(),
            cert: Arc::new(cert),
            tab_uid: 1,
            tab_name: "t".into(),
            item: 0,
            offset: 0,
        }
    }

    fn count(nodes: &[CertNode]) -> usize {
        let mut total = 0;
        let mut stack: Vec<&CertNode> = nodes.iter().collect();
        while let Some(n) = stack.pop() {
            total += 1;
            stack.extend(n.children.iter());
        }
        total
    }

    fn deepest(nodes: &[CertNode]) -> usize {
        let mut best = 0;
        let mut stack: Vec<(&CertNode, usize)> = nodes.iter().map(|n| (n, 1)).collect();
        while let Some((n, d)) = stack.pop() {
            best = best.max(d);
            stack.extend(n.children.iter().map(|c| (c, d + 1)));
        }
        best
    }

    #[test]
    fn a_chain_of_ten_thousand_does_not_overflow_the_stack() {
        let n = 10_000;
        let certs: Vec<ListedCert> = (0..n)
            .map(|i| fake(i as u32, &format!("n{i}"), &format!("n{}", i + 1)))
            .collect();
        // n0 is issued by n1, n1 by n2, ...: the last one's issuer is not listed.
        let tree = hierarchy(&certs, CertSort::Name);
        assert_eq!(count(&tree), n);
        assert!(deepest(&tree) <= MAX_DEPTH);
        assert_eq!(flatten(&tree, &HashSet::new(), &certs).len(), n);
    }

    #[test]
    fn a_parent_cycle_becomes_a_root() {
        let certs = vec![
            fake(1, "a", "b"),
            fake(2, "b", "c"),
            fake(3, "c", "a"),
            fake(4, "leaf", "a"),
        ];
        let tree = hierarchy(&certs, CertSort::Name);
        assert_eq!(count(&tree), 4);
        assert!(!tree.is_empty());
        // Every certificate is reachable from a root exactly once.
        let mut seen = HashSet::new();
        let mut stack: Vec<&CertNode> = tree.iter().collect();
        while let Some(n) = stack.pop() {
            assert!(seen.insert(n.index));
            stack.extend(n.children.iter());
        }
    }

    #[test]
    fn nesting_is_capped_and_deeper_certificates_become_roots() {
        let n = MAX_DEPTH + 8;
        let certs: Vec<ListedCert> = (0..n)
            .map(|i| fake(i as u32, &format!("n{i}"), &format!("n{}", i + 1)))
            .collect();
        let tree = hierarchy(&certs, CertSort::Name);
        assert_eq!(count(&tree), n);
        assert_eq!(deepest(&tree), MAX_DEPTH);
        assert!(tree.len() >= 2);
    }

    #[test]
    fn many_certificates_sharing_a_name_cost_linear_work() {
        // One root, 5,000 CAs that all share one subject, and 5,000 leaves that each name that CA as issuer.
        let ca_count = 5_000;
        let mut certs = vec![fake(0, "ROOT", "ROOT")];
        certs.extend((0..ca_count).map(|i| fake(1 + i as u32, "CA", "ROOT")));
        certs.extend((0..ca_count).map(|i| fake(10_000 + i as u32, &format!("leaf{i}"), "CA")));
        let mut work = 0;
        let tree = hierarchy_counted(&certs, CertSort::Name, &mut work);
        assert_eq!(count(&tree), certs.len());
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].children.len(), ca_count);
        // Every leaf hangs under the first CA in the list: none scans the other 4,999.
        let loaded: Vec<usize> = tree[0]
            .children
            .iter()
            .map(|c| c.children.len())
            .filter(|&k| k > 0)
            .collect();
        assert_eq!(loaded, [ca_count]);
        assert!(
            work <= 4 * certs.len(),
            "{work} comparisons for {} certificates",
            certs.len()
        );
    }

    #[test]
    fn names_that_differ_only_by_a_folded_letter_share_a_bucket() {
        let sign = fake(1, "\u{212A}ey", "ROOT");
        let plain = fake(2, "key", "ROOT");
        assert!(sign.cert.subject.matches(&plain.cert.subject));
        assert_eq!(
            name_bucket(&sign.cert.subject),
            name_bucket(&plain.cert.subject)
        );
    }
}
