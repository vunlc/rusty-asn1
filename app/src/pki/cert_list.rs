//! The Certificates screen: the certificates of the open workspace and of every open document as an issuer
//! tree, with the detail beside it, and the workspace certificates' Renew, Revoke and Unrevoke dialogs.
//!
//! Item names from the workspace are raw data and escaped once when shown; messages from pki-core are
//! display-ready and shown as they are (ruling ESC).

use super::detail::{self, DetailAction, WorkspaceAction, WorkspaceCert};
use super::validate_view::parse_at;
use crate::app::RustyApp;
use crate::theme::Palette;
use crate::workbench::open;
use crate::workspace::{forms, new_item, transfer};
use crate::{fonts, icons, shell};
use chrono::{DateTime, Utc};
use egui::{Align, Button, Image, Label, Layout, RichText, Sense, TextEdit, Ui, vec2};
use pki_core::cert::Certificate;
use pki_core::crl::RevocationReason;
use pki_core::escape_text;
use pki_core::source::{Item, PkiObject};
use pki_core::spec::template::{ValiditySpec, ValidityUnit};
use pki_core::workspace::{ItemId, KeyState, SignedData, Workspace};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

const LIST_WIDTH: f32 = 380.0;
const ROW_HEIGHT: f32 = 30.0;
const INDENT: f32 = 18.0;
const DATE_WIDTH: f32 = 128.0;
const PILL_WIDTH: f32 = 56.0;
const KEY_ICON_WIDTH: f32 = 18.0;

#[derive(Default)]
pub struct CertListState {
    pub filter: String,
    pub sort: CertSort,
    /// The fingerprint of the certificate whose detail is shown. It is looked up again in every new list:
    /// when it is gone, nothing is shown (no row index is kept across lists).
    pub selected: Option<[u8; 32]>,
    pub collapsed: HashSet<[u8; 32]>,
    /// The Renew dialog, while open.
    pub renew: Option<RenewForm>,
    /// The Revoke dialog, while open.
    pub revoke: Option<RevokeForm>,
    /// The certificate whose revocation the Unrevoke confirmation asks to remove.
    pub unrevoke: Option<ItemId>,
    /// The workspace and open documents the cached list and tree were made from.
    cache: Option<CacheKey>,
    listed: Arc<Vec<ListedCert>>,
    /// The certificates of the open documents alone, every one of them (for the Validate screen).
    open_docs: Arc<Vec<ListedCert>>,
    /// Per listed certificate (same order): the Revoked pill and the key icon.
    flags: Arc<Vec<RowFlags>>,
    /// What couldn't be read in the open documents, ready to show (escaped once).
    problems: Arc<Vec<String>>,
    tree: Option<(CertSort, Arc<Vec<CertNode>>)>,
    /// Bumped each time `listed` is rebuilt.
    version: u64,
    /// The indices a filter shows, sorted: (version, sort, filter text, indices).
    filtered: Option<(u64, CertSort, String, Arc<Vec<usize>>)>,
    /// The detail extras of one workspace certificate, for the list `version` they were read at.
    extras: Option<(u64, ItemId, Arc<WorkspaceCert>)>,
}

impl CertListState {
    /// Whether the Renew, Revoke or Unrevoke dialog is open.
    pub fn modal_open(&self) -> bool {
        self.renew.is_some() || self.revoke.is_some() || self.unrevoke.is_some()
    }
}

/// The Renew dialog: a validity defaulting to the old certificate's length in days, from now.
pub struct RenewForm {
    pub cert: ItemId,
    pub validity: ValiditySpec,
    pub start_text: String,
    pub error: Option<String>,
}

/// The Revoke dialog.
pub struct RevokeForm {
    pub cert: ItemId,
    pub reason: RevocationReason,
    pub date_text: String,
    pub error: Option<String>,
}

/// The workspace (open count, folder and generation) and the open documents (uid, generation) a list was
/// made from. The open count (`WsState::epoch`) keeps a reopened workspace, whose generation starts again,
/// from matching the list of its earlier instance.
type CacheKey = (u64, Option<(PathBuf, u64)>, Vec<(u64, u64)>);

/// Nesting deeper than this is not drawn: a certificate that would sit deeper is shown as a root.
pub const MAX_DEPTH: usize = 32;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum CertSort {
    #[default]
    Name,
    Expiry,
}

/// Where a listed certificate is: an item of an open document, or a workspace certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertOrigin {
    Tab {
        uid: u64,
        name: String,
        /// Index into the tab's extracted items.
        item: usize,
        offset: usize,
    },
    Workspace {
        id: ItemId,
    },
}

/// A listed certificate, and where it is.
#[derive(Clone)]
pub struct ListedCert {
    pub cert: Arc<Certificate>,
    pub fingerprint: [u8; 32],
    /// The name shown, escaped once: the workspace's name for a workspace certificate.
    pub name: String,
    pub origin: CertOrigin,
}

#[derive(Default, Clone, Copy)]
struct RowFlags {
    revoked: bool,
    has_key: bool,
}

/// The revocation reasons a certificate can be revoked with: all but removeFromCRL.
const REASONS: [RevocationReason; 9] = [
    RevocationReason::Unspecified,
    RevocationReason::KeyCompromise,
    RevocationReason::CaCompromise,
    RevocationReason::AffiliationChanged,
    RevocationReason::Superseded,
    RevocationReason::CessationOfOperation,
    RevocationReason::CertificateHold,
    RevocationReason::PrivilegeWithdrawn,
    RevocationReason::AaCompromise,
];

/// M2's label with its first letter capitalised: "Key compromise", "CA compromise".
pub fn reason_label(reason: RevocationReason) -> String {
    let label = reason.label();
    let mut chars = label.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

pub struct CertNode {
    pub index: usize,
    pub children: Vec<CertNode>,
}

/// Every certificate of every open tab, once (the first occurrence wins).
pub fn collect_open_documents(app: &mut RustyApp) -> Vec<ListedCert> {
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
                    name: cert.display_name(),
                    origin: CertOrigin::Tab {
                        uid,
                        name: name.clone(),
                        item,
                        offset: found.offset,
                    },
                });
            }
        }
    }
    out
}

/// The workspace's certificates, in workspace order.
fn collect_workspace(ws: &Workspace) -> Vec<ListedCert> {
    ws.certs
        .iter()
        .map(|c| ListedCert {
            cert: c.cert.clone(),
            fingerprint: c.cert.fingerprint_sha256(),
            name: escape_text(&ws.display_name(&c.id)),
            origin: CertOrigin::Workspace { id: c.id },
        })
        .collect()
}

/// The workspace's certificates first, then those of the open documents not already listed.
pub fn collect(app: &mut RustyApp) -> Vec<ListedCert> {
    let open_docs = collect_open_documents(app);
    merge(app.ws.open.as_ref(), &open_docs)
}

fn merge(ws: Option<&Workspace>, open_docs: &[ListedCert]) -> Vec<ListedCert> {
    let mut out = ws.map(collect_workspace).unwrap_or_default();
    let seen: HashSet<[u8; 32]> = out.iter().map(|l| l.fingerprint).collect();
    out.extend(
        open_docs
            .iter()
            .filter(|l| !seen.contains(&l.fingerprint))
            .cloned(),
    );
    out
}

/// The Revoked pill and the key icon of each listed certificate. A revocation is looked up (which checks
/// signatures) only for the certificates whose serial a CA of the workspace has revoked.
fn row_flags(ws: Option<&Workspace>, listed: &[ListedCert]) -> Vec<RowFlags> {
    let Some(ws) = ws else {
        return vec![RowFlags::default(); listed.len()];
    };
    // Hex digits without leading zeros: a quick look before the exact one.
    let digits = |hex: &str| hex.trim_start_matches('0').to_ascii_lowercase();
    let revoked_serials: HashSet<String> = ws
        .meta
        .cas
        .values()
        .flat_map(|ca| &ca.revoked)
        .map(|r| digits(&r.serial))
        .collect();
    listed
        .iter()
        .map(|l| match &l.origin {
            CertOrigin::Workspace { id } => RowFlags {
                revoked: revoked_serials.contains(&digits(&serial_hex(&l.cert.serial)))
                    && ws.revocation(id).is_some(),
                has_key: ws.cert(id).is_some_and(|c| c.key.is_some()),
            },
            CertOrigin::Tab { .. } => RowFlags::default(),
        })
        .collect()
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
            .name
            .to_lowercase()
            .cmp(&certs[*b].name.to_lowercase()),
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

fn serial_hex(serial: &[u8]) -> String {
    serial.iter().map(|b| format!("{b:02x}")).collect()
}

/// `matches_filter`, or the name shown contains the query.
fn listed_matches(listed: &ListedCert, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    listed.name.to_lowercase().contains(&q) || matches_filter(&listed.cert, query)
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

/// The listed certificates (the workspace's, then the open documents'), rebuilt only when the workspace or
/// a document changed.
pub(crate) fn cached_listed(app: &mut RustyApp) -> Arc<Vec<ListedCert>> {
    refresh(app);
    app.pki.certs.listed.clone()
}

/// Every certificate of the open documents, workspace or not, as cached with the list.
pub(crate) fn cached_open_documents(app: &mut RustyApp) -> Arc<Vec<ListedCert>> {
    refresh(app);
    app.pki.certs.open_docs.clone()
}

fn refresh(app: &mut RustyApp) {
    let key: CacheKey = (
        app.ws.epoch,
        app.ws
            .open
            .as_ref()
            .map(|ws| (ws.root.clone(), ws.generation)),
        app.tabs.iter().map(|t| (t.uid, t.doc_generation)).collect(),
    );
    if app.pki.certs.cache.as_ref() == Some(&key) {
        return;
    }
    let open_docs = collect_open_documents(app);
    let listed = merge(app.ws.open.as_ref(), &open_docs);
    let flags = row_flags(app.ws.open.as_ref(), &listed);
    let mut problems = Vec::new();
    for tab_index in 0..app.tabs.len() {
        if let Some(extracted) = super::extracted(app, tab_index) {
            let name = &app.tabs[tab_index].name;
            problems.extend(super::problem_lines(name, &extracted.problems));
        }
    }
    let state = &mut app.pki.certs;
    state.problems = Arc::new(problems);
    state.listed = Arc::new(listed);
    state.open_docs = Arc::new(open_docs);
    state.flags = Arc::new(flags);
    state.cache = Some(key);
    state.tree = None;
    state.version += 1;
    state.filtered = None;
    state.extras = None;
}

/// The title row's subtitle: what is listed, and from where.
struct Header {
    /// The open workspace's name, escaped.
    workspace: Option<String>,
    in_workspace: usize,
    from_files: usize,
    open_files: usize,
}

impl Header {
    fn of(app: &RustyApp, listed: &[ListedCert]) -> Header {
        let in_workspace = listed
            .iter()
            .filter(|l| matches!(l.origin, CertOrigin::Workspace { .. }))
            .count();
        Header {
            workspace: app.ws.open.as_ref().map(|ws| escape_text(&ws.name())),
            in_workspace,
            from_files: listed.len() - in_workspace,
            open_files: app.tabs.len(),
        }
    }

    fn subtitle(&self) -> String {
        match &self.workspace {
            Some(name) if self.from_files > 0 => format!(
                "{} in {name}, {} from open files",
                self.in_workspace, self.from_files
            ),
            Some(name) => format!("{} in {name}", self.in_workspace),
            None => format!(
                "from {}",
                plural(self.open_files, "open file", "open files")
            ),
        }
    }
}

/// What the title row asks for.
enum ListAction {
    NewCertificate,
    Import,
}

/// Keep the selection when its certificate is still listed: none yet means the first one, and a selection
/// the filter hides gives way to the first certificate that matches. A certificate that is gone is not
/// replaced: the detail shows nothing until another one is chosen.
fn resolve_selection(state: &mut CertListState, listed: &[ListedCert]) {
    if state.selected.is_none() {
        state.selected = listed.first().map(|l| l.fingerprint);
    }
    if state.filter.trim().is_empty() {
        return;
    }
    let Some(at) = state
        .selected
        .and_then(|s| listed.iter().position(|l| l.fingerprint == s))
    else {
        return;
    };
    if !listed_matches(&listed[at], &state.filter) {
        state.selected = listed
            .iter()
            .find(|l| listed_matches(l, &state.filter))
            .map(|l| l.fingerprint);
    }
}

pub fn show(ui: &mut Ui, app: &mut RustyApp) {
    let listed = cached_listed(app);
    if app.ws.open.is_none() {
        // Dialogs about workspace certificates end with the workspace.
        let state = &mut app.pki.certs;
        (state.renew, state.revoke, state.unrevoke) = (None, None, None);
        if listed.is_empty() {
            let problems = app.pki.certs.problems.clone();
            empty_state(ui, app, &problems);
            return;
        }
    }
    let now = app.now();
    let header = Header::of(app, &listed);
    // The state is out of `app` while the list is drawn: nothing in it may call `cached_listed` or
    // `status_text`, which would see an empty default state and rebuild everything.
    let mut state = std::mem::take(&mut app.pki.certs);
    resolve_selection(&mut state, &listed);
    let mut list_actions = Vec::new();
    egui::Panel::left("cert_list")
        .exact_size(LIST_WIDTH)
        .resizable(false)
        .show(ui, |ui| {
            list_pane(ui, &header, &mut state, &listed, now, &mut list_actions);
        });
    let selected = state
        .selected
        .and_then(|s| listed.iter().position(|l| l.fingerprint == s));
    app.pki.certs = state;
    let mut actions = Vec::new();
    // The New certificate panel covers the detail while it is open, as the New key panel does on Keys.
    let panel_open = app.ws.new_item.is_some();
    if let Some(index) = selected.filter(|_| !panel_open) {
        egui::CentralPanel::default().show(ui, |ui| {
            actions = show_detail(ui, app, &listed[index], index, now);
        });
    }
    for action in list_actions {
        match action {
            ListAction::NewCertificate => new_item::open(app, new_item::NewItemMode::Certificate),
            ListAction::Import => transfer::import_dialog(app),
        }
    }
    if let Some(index) = selected {
        for action in actions {
            match &listed[index].origin {
                CertOrigin::Tab { uid, .. } => super::handle_action(app, *uid, action),
                CertOrigin::Workspace { id } => super::handle_workspace_action(app, *id, action),
            }
        }
    }
    dialogs(ui.ctx(), app);
}

/// The detail of the selected certificate; nothing when its item is no longer that certificate.
fn show_detail(
    ui: &mut Ui,
    app: &mut RustyApp,
    sel: &ListedCert,
    index: usize,
    now: DateTime<Utc>,
) -> Vec<DetailAction> {
    match &sel.origin {
        CertOrigin::Tab { uid, item, .. } => {
            let Some(tab_index) = app.tabs.iter().position(|t| t.uid == *uid) else {
                return Vec::new();
            };
            let Some(extracted) = super::extracted(app, tab_index) else {
                return Vec::new();
            };
            // An item index is trusted only while that item is still this certificate.
            let found = extracted.items.get(*item).filter(|found| {
                matches!(&found.object, PkiObject::Certificate(c)
                    if c.fingerprint_sha256() == sel.fingerprint)
            });
            let Some(found) = found else {
                return Vec::new();
            };
            let ctx = detail::DetailCtx::new(now, &app.oids);
            detail::show_item(ui, found, *item, &ctx)
        }
        CertOrigin::Workspace { id } => {
            let Some(extras) = workspace_extras(app, *id) else {
                return Vec::new();
            };
            let item = Item {
                object: PkiObject::Certificate(sel.cert.clone()),
                offset: 0,
                len: sel.cert.der.len(),
                in_pkcs7: false,
            };
            let mut ctx = detail::DetailCtx::new(now, &app.oids);
            ctx.workspace = app.ws.open.as_ref();
            ctx.workspace_item = Some(*id);
            ctx.workspace_cert = Some(&extras);
            detail::show_item(ui, &item, index, &ctx)
        }
    }
}

/// The detail extras of a workspace certificate, read once per list (they check signatures).
fn workspace_extras(app: &mut RustyApp, id: ItemId) -> Option<Arc<WorkspaceCert>> {
    let version = app.pki.certs.version;
    if let Some((v, cached, extras)) = &app.pki.certs.extras
        && *v == version
        && *cached == id
    {
        return Some(extras.clone());
    }
    let extras = Arc::new(workspace_cert(app.ws.open.as_ref()?, &id)?);
    app.pki.certs.extras = Some((version, id, extras.clone()));
    Some(extras)
}

/// Whether the workspace key of the certificate `id` is unlocked and can sign.
fn can_sign_with(ws: &Workspace, id: &ItemId) -> bool {
    ws.cert(id)
        .and_then(|c| c.key)
        .and_then(|k| ws.key(&k))
        .is_some_and(|k| matches!(&k.state, KeyState::Ready(key) if key.can_sign()))
}

/// Read what the detail shows of the workspace certificate `id`.
pub fn workspace_cert(ws: &Workspace, id: &ItemId) -> Option<WorkspaceCert> {
    let c = ws.cert(id)?;
    let issuer = ws.issuer_of(id);
    let self_signed =
        c.cert.is_self_issued() && SignedData::of_cert(&c.cert).verified_by(&c.cert.spki);
    let can_renew = match &issuer {
        Some(ca) => can_sign_with(ws, ca),
        None => self_signed && can_sign_with(ws, id),
    };
    let revoked = ws.revocation(id).map(|r| {
        let reason = RevocationReason::from_rfc_name(&r.reason)
            .map_or_else(|| escape_text(&r.reason), reason_label);
        format!("Revoked on {} ({reason})", r.date.format("%Y-%m-%d"))
    });
    Some(WorkspaceCert {
        id: *id,
        name: ws.display_name(id),
        comment: ws.comment(id).to_owned(),
        key: c.key.map(|k| ws.display_name(&k)),
        issuer: issuer.map(|ca| ws.display_name(&ca)),
        is_ca: matches!(c.cert.basic_constraints(), Ok(Some(bc)) if bc.ca),
        trusted: ws.is_trusted(id),
        revoked,
        can_renew,
        can_revoke: issuer.is_some(),
    })
}

/// Open the workspace certificate's file in the workbench (or show its tab) with the certificate selected.
pub fn open_in_workbench_ws(app: &mut RustyApp, id: ItemId) {
    let Some((path, fingerprint)) = app.ws.open.as_ref().and_then(|ws| {
        let c = ws.cert(&id)?;
        Some((ws.abs_path(&c.file), c.cert.fingerprint_sha256()))
    }) else {
        return;
    };
    app.open_path(&path);
    let on_file = |t: &crate::workbench::DocTab| {
        t.path
            .as_deref()
            .is_some_and(|p| crate::app::same_file(p, &path))
    };
    let Some(tab_index) = app.active.filter(|&i| app.tabs.get(i).is_some_and(on_file)) else {
        return; // It couldn't be opened; `open_path` said why.
    };
    let uid = app.tabs[tab_index].uid;
    let offset = super::extracted(app, tab_index)
        .and_then(|extracted| {
            extracted.items.iter().find_map(|item| match &item.object {
                PkiObject::Certificate(c) if c.fingerprint_sha256() == fingerprint => {
                    Some(item.offset)
                }
                _ => None,
            })
        })
        .unwrap_or(0);
    detail::open_in_workbench(app, uid, offset);
}

/// Carry out a workspace action from a certificate's detail.
pub(crate) fn workspace_action(app: &mut RustyApp, id: ItemId, action: WorkspaceAction) {
    match action {
        WorkspaceAction::Rename(name) => save(app, |ws| ws.set_name(&id, &name)),
        WorkspaceAction::Comment(comment) => save(app, |ws| ws.set_comment(&id, &comment)),
        WorkspaceAction::Trust(trusted) => save(app, |ws| ws.set_trusted(&id, trusted)),
        WorkspaceAction::Export => transfer::open_export(app, id, None),
        WorkspaceAction::Renew => open_renew(app, id),
        WorkspaceAction::Revoke => {
            let date_text = app.now().format("%Y-%m-%d %H:%M").to_string();
            app.pki.certs.revoke = Some(RevokeForm {
                cert: id,
                reason: RevocationReason::Unspecified,
                date_text,
                error: None,
            });
        }
        WorkspaceAction::Unrevoke => app.pki.certs.unrevoke = Some(id),
        WorkspaceAction::Delete => transfer::confirm_delete(app, id),
    }
}

/// Run a change of the workspace; a failure is toasted as pki-core words it.
fn save(
    app: &mut RustyApp,
    change: impl FnOnce(&mut Workspace) -> Result<(), pki_core::workspace::WorkspaceError>,
) {
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    if let Err(e) = change(ws) {
        app.toast(e.to_string());
    }
    crate::workspace::drain_notices(app);
}

/// Open the Renew dialog: the old certificate's length in days (or no expiry), from now.
fn open_renew(app: &mut RustyApp, id: ItemId) {
    let Some(c) = app.ws.open.as_ref().and_then(|ws| ws.cert(&id)) else {
        return;
    };
    let (not_before, not_after) = (c.cert.not_before, c.cert.not_after);
    let days = (not_after - not_before)
        .num_days()
        .clamp(1, i64::from(u32::MAX));
    let validity = ValiditySpec {
        amount: u32::try_from(days).unwrap_or(365),
        unit: ValidityUnit::Days,
        midnight: false,
        no_expiry: chrono::Datelike::year(&not_after) == 9999,
    };
    let start_text = app.now().format("%Y-%m-%d %H:%M").to_string();
    app.pki.certs.renew = Some(RenewForm {
        cert: id,
        validity,
        start_text,
        error: None,
    });
}

/// Renew the certificate of the Renew dialog, select the new one and close the dialog. A failure stays in
/// the dialog.
pub fn renew_confirmed(app: &mut RustyApp) {
    let now = app.now();
    let Some(form) = app.pki.certs.renew.as_mut() else {
        return;
    };
    let start = match parse_at(&form.start_text) {
        Ok(start) => start,
        Err(e) => {
            form.error = Some(format!("Validity: {e}"));
            return;
        }
    };
    let (cert, validity) = (form.cert, form.validity.clone());
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let name = escape_text(&ws.display_name(&cert));
    match ws.renew(&cert, &validity, start, now) {
        Ok(new) => {
            let new_name = escape_text(&ws.display_name(&new));
            app.pki.certs.renew = None;
            app.pki.certs.selected = Some(new.0);
            app.toast(format!(
                "Renewed {name}. The new certificate is {new_name}."
            ));
        }
        Err(e) => {
            if let Some(form) = app.pki.certs.renew.as_mut() {
                form.error = Some(e.to_string());
            }
        }
    }
    crate::workspace::drain_notices(app);
}

/// Record the revocation of the Revoke dialog and close it. A failure stays in the dialog.
pub fn revoke_confirmed(app: &mut RustyApp) {
    let Some(form) = app.pki.certs.revoke.as_mut() else {
        return;
    };
    let date = match parse_at(&form.date_text) {
        Ok(date) => date,
        Err(e) => {
            form.error = Some(format!("Date: {e}"));
            return;
        }
    };
    let (cert, reason) = (form.cert, form.reason);
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let name = escape_text(&ws.display_name(&cert));
    match ws.revoke(&cert, reason, date) {
        Ok(()) => {
            app.pki.certs.revoke = None;
            app.toast(format!("Revoked {name}."));
        }
        Err(e) => {
            if let Some(form) = app.pki.certs.revoke.as_mut() {
                form.error = Some(e.to_string());
            }
        }
    }
    crate::workspace::drain_notices(app);
}

/// Remove the revocation the Unrevoke confirmation asked about.
pub fn unrevoke_confirmed(app: &mut RustyApp) {
    let Some(cert) = app.pki.certs.unrevoke.take() else {
        return;
    };
    let Some(ws) = app.ws.open.as_mut() else {
        return;
    };
    let name = escape_text(&ws.display_name(&cert));
    match ws.unrevoke(&cert) {
        Ok(()) => app.toast(format!("Removed the revocation of {name}.")),
        Err(e) => app.toast(e.to_string()),
    }
    crate::workspace::drain_notices(app);
}

fn crimson(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(Palette::PATINA.crimson)
}

/// The Renew, Revoke and Unrevoke dialogs, while open. A dialog about a certificate that has left the
/// workspace closes.
fn dialogs(ctx: &egui::Context, app: &mut RustyApp) {
    let gone =
        |app: &RustyApp, id: &ItemId| app.ws.open.as_ref().is_none_or(|ws| ws.cert(id).is_none());
    if app
        .pki
        .certs
        .renew
        .as_ref()
        .is_some_and(|f| gone(app, &f.cert))
    {
        app.pki.certs.renew = None;
    }
    if app
        .pki
        .certs
        .revoke
        .as_ref()
        .is_some_and(|f| gone(app, &f.cert))
    {
        app.pki.certs.revoke = None;
    }
    if app.pki.certs.unrevoke.is_some_and(|id| gone(app, &id)) {
        app.pki.certs.unrevoke = None;
    }
    renew_dialog(ctx, app);
    revoke_dialog(ctx, app);
    unrevoke_dialog(ctx, app);
}

fn shown_name(app: &RustyApp, id: &ItemId) -> String {
    app.ws
        .open
        .as_ref()
        .map_or_else(String::new, |ws| escape_text(&ws.display_name(id)))
}

fn renew_dialog(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(mut form) = app.pki.certs.renew.take() else {
        return;
    };
    let name = shown_name(app, &form.cert);
    let (mut submit, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("renew_cert")).show(ctx, |ui| {
        ui.set_width(440.0);
        ui.label(detail::semibold(format!("Renew {name}"), 16.0));
        ui.add_space(4.0);
        ui.add(
            Label::new(
                "A new certificate with the same subject and key, new dates and a new serial number, \
                 signed by the same issuer. The old certificate stays.",
            )
            .wrap(),
        );
        ui.add_space(8.0);
        forms::validity_editor(ui, &mut form.validity, Some(&mut form.start_text));
        if let Some(error) = &form.error {
            ui.add_space(4.0);
            ui.add(Label::new(crimson(error.as_str())).wrap());
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.add(detail::primary_button("renew", "Renew")).clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if cancel || (modal.should_close() && !submit) {
        return;
    }
    app.pki.certs.renew = Some(form);
    if submit {
        renew_confirmed(app);
    }
}

fn revoke_dialog(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(mut form) = app.pki.certs.revoke.take() else {
        return;
    };
    let name = shown_name(app, &form.cert);
    let ca = workspace_extras(app, form.cert)
        .and_then(|w| w.issuer.clone())
        .map(|ca| escape_text(&ca))
        .unwrap_or_default();
    let (mut submit, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("revoke_cert")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.label(detail::semibold(format!("Revoke {name}"), 16.0));
        ui.add_space(8.0);
        forms::field_label(ui, "Reason");
        egui::ComboBox::from_id_salt("revoke_reason")
            .selected_text(reason_label(form.reason))
            .width(ui.available_width() - 8.0)
            .show_ui(ui, |ui| {
                for reason in REASONS {
                    ui.selectable_value(&mut form.reason, reason, reason_label(reason));
                }
            })
            .response
            .accessible_name("Reason");
        ui.add_space(8.0);
        forms::field_label(ui, "Date");
        ui.add(
            TextEdit::singleline(&mut form.date_text)
                .font(egui::TextStyle::Monospace)
                .hint_text("YYYY-MM-DD HH:MM")
                .desired_width(160.0),
        )
        .accessible_name("Date");
        ui.add_space(8.0);
        let note =
            format!("The revocation takes effect for others when you generate a new CRL for {ca}.");
        ui.add(Label::new(detail::weak(ui, &note)).wrap());
        if let Some(error) = &form.error {
            ui.add_space(4.0);
            ui.add(Label::new(crimson(error.as_str())).wrap());
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            let revoke = Button::new(RichText::new("Revoke").color(egui::Color32::WHITE))
                .fill(Palette::PATINA.crimson);
            if ui.add(revoke).clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if cancel || (modal.should_close() && !submit) {
        return;
    }
    app.pki.certs.revoke = Some(form);
    if submit {
        revoke_confirmed(app);
    }
}

fn unrevoke_dialog(ctx: &egui::Context, app: &mut RustyApp) {
    let Some(id) = app.pki.certs.unrevoke else {
        return;
    };
    let name = shown_name(app, &id);
    let (mut remove, mut cancel) = (false, false);
    let modal = egui::Modal::new(egui::Id::NULL.with("unrevoke_cert")).show(ctx, |ui| {
        ui.set_width(380.0);
        ui.label(detail::semibold(
            format!("Remove the revocation of {name}?"),
            16.0,
        ));
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if ui.button("Remove").clicked() {
                remove = true;
            }
            if ui.button("Cancel").clicked() {
                cancel = true;
            }
        });
    });
    if remove {
        unrevoke_confirmed(app);
    } else if cancel || modal.should_close() {
        app.pki.certs.unrevoke = None;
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
    header: &Header,
    state: &mut CertListState,
    listed: &[ListedCert],
    now: DateTime<Utc>,
    actions: &mut Vec<ListAction>,
) {
    ui.add_space(8.0);
    if header.workspace.is_some() {
        ui.horizontal(|ui| {
            shell::heading(ui, "Certificates");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(detail::primary_button("plus", "New certificate"))
                    .clicked()
                {
                    actions.push(ListAction::NewCertificate);
                }
                if ui
                    .add(detail::icon_button(ui, "import", "Import"))
                    .clicked()
                {
                    actions.push(ListAction::Import);
                }
            });
        });
    } else {
        shell::heading(ui, "Certificates");
    }
    ui.label(RichText::new(header.subtitle()).color(ui.visuals().weak_text_color()));
    super::show_problem_lines(ui, &state.problems);
    ui.add_space(6.0);
    if listed.is_empty() {
        ui.add_space(12.0);
        ui.add(
            Label::new(detail::weak(
                ui,
                "No certificates yet. Create one with New certificate, or import one.",
            ))
            .wrap(),
        );
        return;
    }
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
                    .filter(|&i| listed_matches(&listed[i], &state.filter))
                    .collect();
                flat.sort_by(|&a, &b| match state.sort {
                    CertSort::Name => listed[a]
                        .name
                        .to_lowercase()
                        .cmp(&listed[b].name.to_lowercase()),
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
            let flags = state.flags.clone();
            for row in &rows[range] {
                let row_flags = flags.get(row.index).copied().unwrap_or_default();
                cert_row(ui, state, &listed[row.index], row, row_flags, now);
            }
        });
}

fn cert_row(
    ui: &mut Ui,
    state: &mut CertListState,
    listed: &ListedCert,
    row: &Row,
    flags: RowFlags,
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
    let extra = if flags.has_key { KEY_ICON_WIDTH } else { 0.0 }
        + if flags.revoked { PILL_WIDTH } else { 0.0 };
    let name_width = (inner.available_width() - DATE_WIDTH - 28.0 - extra).max(40.0);
    inner.allocate_ui_with_layout(
        vec2(name_width, ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(name_width);
            let mut text = RichText::new(&listed.name);
            if selected {
                text = text.font(egui::FontId::new(14.0, fonts::semibold()));
            }
            ui.add(Label::new(text).truncate().selectable(false));
        },
    );
    if flags.has_key {
        inner.add(
            Image::new(icons::entity(inner.ctx(), "key-private"))
                .fit_to_exact_size(vec2(14.0, 14.0))
                .alt_text("Key in this workspace"),
        );
    }
    if flags.revoked {
        let crimson = Palette::PATINA.crimson;
        egui::Frame::new()
            .fill(crimson.gamma_multiply(0.12))
            .corner_radius(9.0)
            .inner_margin(vec2(8.0, 1.0))
            .show(&mut inner, |ui| {
                ui.add(
                    Label::new(RichText::new("Revoked").color(crimson).small()).selectable(false),
                );
            });
    }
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
                name: cert(n).display_name(),
                origin: CertOrigin::Tab {
                    uid: 1,
                    name: "t".into(),
                    item: i,
                    offset: 0,
                },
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
            name: cert.display_name(),
            cert: Arc::new(cert),
            origin: CertOrigin::Tab {
                uid: 1,
                name: "t".into(),
                item: 0,
                offset: 0,
            },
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
