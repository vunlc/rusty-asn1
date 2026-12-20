//! An open document in the workbench.

use asn1_core::document::Document;
use asn1_core::input::{InputError, InputFormat, decode_input};
use asn1_core::schema::{Labels, SchemaSet};
use asn1_core::tree::{NodeId, NodePath};
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabView {
    Tree,
    Input,
    /// Certificates, requests and CRLs found in the document.
    Pki,
}

pub struct DocTab {
    /// Unique for the life of the app; dialogs refer to a tab by this, never by its position.
    pub uid: u64,
    pub name: String,
    pub path: Option<PathBuf>,
    pub doc: Option<Document>,
    pub view: TabView,
    /// The item shown in the Certificate view, when the document holds several.
    pub pki_selected: usize,
    pub selected: Option<NodePath>,
    /// The expanded elements, by path hash (see `tree_view::path_hashes`): changed only through the methods
    /// below, which keep the visible rows in step.
    expanded: HashSet<u64>,
    /// The path hash of every node of the current document, computed once per document generation.
    path_hashes: Option<PathHashes>,
    pub labels: Option<Labels>,
    pub input_text: String,
    pub input_error: Option<String>,
    pub search: String,
    pub search_hits: Vec<NodeId>,
    pub search_index: usize,
    pub format: InputFormat,
    pub pem_labels: Vec<String>,
    /// The tab holds unsaved changes that the document's undo history doesn't know about: bytes restored from
    /// the session at startup, or text re-parsed in the input view. Cleared when the tab is saved.
    pub dirty_outside_history: bool,
    /// The input text was edited and has not parsed since: with `input_error`, it holds changes the document
    /// doesn't.
    pub(crate) input_unapplied: bool,
    /// When the input text was last edited (seconds, egui time); `Some` while a re-parse is pending.
    pub(crate) input_edited_at: Option<f64>,
    /// The `doc_generation` the input text was last generated from or parsed into.
    pub(crate) input_generation: Option<u64>,
    /// Focus the input editor on the next frame.
    pub(crate) focus_input: bool,
    /// Focus the tree's search field on the next frame (the Find command).
    pub(crate) focus_search: bool,
    /// The stored session entry this tab could not be restored from; re-saved unchanged.
    pub restore_failed: Option<crate::state::SessionTab>,
    /// Visible rows of the tree view, rebuilt when the expansion or the document changes.
    pub(crate) rows_cache: Option<RowsCache>,
    /// The path text of each visible row (Show path), rebuilt with the rows or when the labels change.
    paths_cache: Option<PathsCache>,
    /// Bumped whenever `labels` changes; part of the paths cache key.
    labels_generation: u64,
    /// A scroll offset the tree view applies on its next frame.
    pub(crate) pending_scroll: Option<f32>,
    /// Scroll the selected row into view on the next frame.
    pub(crate) scroll_to_selected: bool,
    /// The selection the hex view last scrolled to, so it only scrolls when the selection changes.
    pub(crate) hex_scrolled: Option<NodePath>,
    /// A scroll offset the hex view applies on its next frame.
    pub(crate) hex_pending_scroll: Option<f32>,
    /// The query `search_hits` was computed for.
    pub(crate) search_for: String,
    /// Bumped by `doc_changed`; part of the rows cache key.
    pub doc_generation: u64,
    /// Bumped whenever `expanded` changes; part of the rows cache key.
    pub(crate) expansion_generation: u64,
    /// The value editor of the selected element.
    pub(crate) editor: Option<super::details::EditorSlot>,
    /// The open "Add element…" form.
    pub(crate) add_form: Option<super::details::AddForm>,
    /// The content came out of a tab holding a private key ("Parse as ASN.1"), so it is treated as one.
    pub(crate) derived_private: bool,
    /// The bytes an untitled tab was opened from when they didn't parse: `input_text` holds them only as lossy
    /// UTF-8, so the session keeps these instead. Dropped once the text is edited.
    pub(crate) unparsed_bytes: Option<Vec<u8>>,
}

/// Path hashes plus the document generation and node count they were computed for.
struct PathHashes {
    key: (u64, usize),
    hashes: Vec<u64>,
}

/// The visible rows plus what they were computed from.
pub(crate) struct RowsCache {
    key: (u64, u64),
    rows: Vec<NodeId>,
}

/// The path text of each visible row plus what it was computed from.
struct PathsCache {
    key: (u64, u64, u64),
    paths: Vec<String>,
}

/// Why text or bytes could not become a document.
pub(crate) enum LoadFailure {
    /// The input could not be decoded to bytes.
    Decode(InputError),
    /// The bytes decoded but are not valid ASN.1.
    Parse(String),
}

impl LoadFailure {
    /// The banner shown for this failure.
    pub(crate) fn message(&self) -> String {
        const ADVICE: &str = "Check the input format, or paste the data as hex.";
        match self {
            Self::Decode(InputError::NotRecognised) => {
                format!("{} {ADVICE}", InputError::NotRecognised)
            }
            Self::Decode(e) => e.to_string(),
            Self::Parse(detail) => {
                let detail = detail.trim_end_matches('.');
                format!("This doesn't look like ASN.1: {detail}. {ADVICE}")
            }
        }
    }
}

impl DocTab {
    /// A new, empty input-text document.
    pub fn new_input(name: impl Into<String>) -> Self {
        static NEXT_UID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            uid: NEXT_UID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            name: name.into(),
            path: None,
            doc: None,
            view: TabView::Input,
            selected: None,
            expanded: HashSet::new(),
            path_hashes: None,
            labels: None,
            input_text: String::new(),
            input_error: None,
            search: String::new(),
            search_hits: Vec::new(),
            search_index: 0,
            format: InputFormat::Der,
            pem_labels: Vec::new(),
            dirty_outside_history: false,
            input_unapplied: false,
            input_edited_at: None,
            input_generation: None,
            focus_input: false,
            focus_search: false,
            restore_failed: None,
            rows_cache: None,
            paths_cache: None,
            labels_generation: 0,
            pending_scroll: None,
            scroll_to_selected: false,
            hex_scrolled: None,
            hex_pending_scroll: None,
            search_for: String::new(),
            doc_generation: 0,
            pki_selected: 0,
            expansion_generation: 0,
            editor: None,
            add_form: None,
            derived_private: false,
            unparsed_bytes: None,
        }
    }

    /// Rebuild the visible rows on the next frame.
    pub fn invalidate_rows(&mut self) {
        self.expansion_generation += 1;
        self.rows_cache = None;
    }

    /// The document was edited, undone, redone or re-parsed: drop everything derived from the old tree
    /// (rows, search hits, a selection that no longer resolves). Every edit, undo, redo and re-parse must call this.
    pub fn doc_changed(&mut self) {
        self.doc_generation += 1;
        self.rows_cache = None;
        self.path_hashes = None;
        self.hex_scrolled = None;
        self.hex_pending_scroll = None;
        self.clear_search_results();
        let gone = match (&self.doc, &self.selected) {
            (Some(doc), Some(path)) => doc.tree().by_path(path).is_none(),
            (None, Some(_)) => true,
            _ => false,
        };
        if gone {
            self.selected = None;
        }
    }

    /// Forget the hits so the next Enter searches again.
    pub(crate) fn clear_search_results(&mut self) {
        self.search_hits.clear();
        self.search_for.clear();
        self.search_index = 0;
    }

    /// The rows the tree view shows, in order. Cached until the expansion or the document changes.
    pub fn visible_rows(&mut self) -> &[NodeId] {
        self.ensure_path_hashes();
        let Some(doc) = &self.doc else { return &[] };
        let key = (self.doc_generation, self.expansion_generation);
        if self.rows_cache.as_ref().is_none_or(|c| c.key != key) {
            let hashes = self.path_hashes.as_ref().map_or(&[][..], |h| &h.hashes);
            let rows = super::tree_view::visible_rows(doc.tree(), &self.expanded, hashes);
            self.rows_cache = Some(RowsCache { key, rows });
        }
        self.rows_cache.as_ref().map_or(&[], |c| c.rows.as_slice())
    }

    /// The path text of each visible row, in row order (Show path). Cached with the rows.
    pub fn row_paths(&mut self) -> &[String] {
        self.visible_rows();
        let key = self.paths_key();
        if self.paths_cache.as_ref().is_none_or(|c| c.key != key) {
            let paths = match (&self.doc, &self.rows_cache) {
                (Some(doc), Some(rows)) => {
                    super::tree_view::row_paths(doc.tree(), self.labels.as_ref(), &rows.rows)
                }
                _ => Vec::new(),
            };
            self.paths_cache = Some(PathsCache { key, paths });
        }
        self.paths_cache
            .as_ref()
            .map_or(&[], |c| c.paths.as_slice())
    }

    /// The path text of the visible row at `index`, when `row_paths` is up to date.
    pub(crate) fn cached_row_path(&self, index: usize) -> Option<&str> {
        let cache = self
            .paths_cache
            .as_ref()
            .filter(|c| c.key == self.paths_key())?;
        cache.paths.get(index).map(String::as_str)
    }

    fn paths_key(&self) -> (u64, u64, u64) {
        (
            self.doc_generation,
            self.expansion_generation,
            self.labels_generation,
        )
    }

    /// Replace the schema labels.
    pub fn set_labels(&mut self, labels: Option<Labels>) {
        self.labels = labels;
        self.labels_generation += 1;
    }

    /// Compute the path hashes of the current document unless they are up to date.
    fn ensure_path_hashes(&mut self) {
        let Some(doc) = &self.doc else { return };
        let key = (self.doc_generation, doc.tree().count());
        if self.path_hashes.as_ref().is_none_or(|h| h.key != key) {
            let hashes = super::tree_view::path_hashes(doc.tree());
            self.path_hashes = Some(PathHashes { key, hashes });
        }
    }

    /// The path hash of `id`: from the cache when it is up to date, else from the node's path.
    fn path_hash(&self, id: NodeId) -> Option<u64> {
        let doc = self.doc.as_ref()?;
        let tree = doc.tree();
        if id >= tree.count() {
            return None;
        }
        let key = (self.doc_generation, tree.count());
        Some(match &self.path_hashes {
            Some(h) if h.key == key => h.hashes[id],
            _ => super::tree_view::path_hash(tree, id),
        })
    }

    /// Whether `id` shows its children.
    pub fn is_expanded(&self, id: NodeId) -> bool {
        self.path_hash(id)
            .is_some_and(|h| self.expanded.contains(&h))
    }

    /// How many elements are expanded.
    pub fn expanded_count(&self) -> usize {
        self.expanded.len()
    }

    /// Expand or collapse one element.
    pub fn set_expanded(&mut self, id: NodeId, open: bool) {
        self.ensure_path_hashes();
        let Some(hash) = self.path_hash(id) else {
            return;
        };
        let changed = if open {
            self.expanded.insert(hash)
        } else {
            self.expanded.remove(&hash)
        };
        if changed {
            self.invalidate_rows();
        }
    }

    /// Expand the nodes with children that `keep` accepts (by id), replacing the expansion when `replace`.
    fn expand_where(
        &mut self,
        replace: bool,
        keep: impl Fn(&asn1_core::tree::Tree, NodeId) -> bool,
    ) {
        self.ensure_path_hashes();
        if replace {
            self.expanded.clear();
        }
        if let (Some(doc), Some(hashes)) = (&self.doc, &self.path_hashes) {
            let tree = doc.tree();
            for id in tree.preorder() {
                if !tree.node(id).children.is_empty() && keep(tree, id) {
                    self.expanded.insert(hashes.hashes[id]);
                }
            }
        }
        self.invalidate_rows();
    }

    /// The expansion a newly opened document starts with: every element at depth 0 or 1 that has children.
    pub fn expand_default(&mut self) {
        self.expand_where(true, |tree, id| tree.node(id).depth <= 1);
    }

    /// Expand every element that has children.
    pub fn expand_all(&mut self) {
        self.expand_where(true, |_, _| true);
    }

    pub fn collapse_all(&mut self) {
        self.expanded.clear();
        self.invalidate_rows();
    }

    /// Expand `id` and everything inside it.
    pub fn expand_subtree(&mut self, id: NodeId) {
        let Some(range) = self.subtree(id) else {
            return;
        };
        self.expand_where(false, |_, sub| range.contains(&sub));
    }

    /// Collapse `id` and everything inside it.
    pub fn collapse_subtree(&mut self, id: NodeId) {
        let Some(range) = self.subtree(id) else {
            return;
        };
        self.ensure_path_hashes();
        if let Some(hashes) = &self.path_hashes {
            for sub in range {
                self.expanded.remove(&hashes.hashes[sub]);
            }
        }
        self.invalidate_rows();
    }

    /// The ids of `id` and its descendants, which follow it in the arena.
    fn subtree(&self, id: NodeId) -> Option<std::ops::Range<NodeId>> {
        let tree = self.doc.as_ref()?.tree();
        let end = tree.nodes.get(id)?.end;
        let inside = tree.nodes[id..]
            .iter()
            .take_while(|n| n.start < end)
            .count();
        Some(id..id + inside.max(1))
    }

    /// Expand every ancestor of `id`: O(depth).
    pub fn reveal(&mut self, id: NodeId) {
        self.ensure_path_hashes();
        let (Some(doc), Some(hashes)) = (&self.doc, &self.path_hashes) else {
            return;
        };
        let tree = doc.tree();
        if id >= tree.count() {
            return;
        }
        let mut changed = false;
        for ancestor in tree.ancestors(id) {
            changed |= self.expanded.insert(hashes.hashes[ancestor]);
        }
        if changed {
            self.invalidate_rows();
        }
    }

    /// After the document changed: forget expanded elements that no longer exist or no longer have children.
    pub fn prune_expansion(&mut self) {
        self.ensure_path_hashes();
        let (Some(doc), Some(hashes)) = (&self.doc, &self.path_hashes) else {
            return;
        };
        let tree = doc.tree();
        let live: HashSet<u64> = tree
            .preorder()
            .filter(|&id| !tree.node(id).children.is_empty())
            .map(|id| hashes.hashes[id])
            .collect();
        self.expanded.retain(|h| live.contains(h));
        self.invalidate_rows();
    }

    /// Decode and parse `bytes`. On failure the tab opens in the input view with a message.
    pub fn from_bytes(
        name: impl Into<String>,
        bytes: Vec<u8>,
        path: Option<PathBuf>,
        schemas: &SchemaSet,
    ) -> Self {
        let name = name.into();
        let failure = match decode_input(&bytes) {
            Ok(decoded) => {
                let (format, pem_labels) = (decoded.format, decoded.pem_labels);
                match Document::from_bytes(decoded.bytes) {
                    Ok(doc) => {
                        return Self::from_document(name, doc, path, format, pem_labels, schemas);
                    }
                    Err(e) => LoadFailure::Parse(e.message),
                }
            }
            Err(e) => LoadFailure::Decode(e),
        };
        let mut tab = Self::new_input(name);
        tab.input_text = String::from_utf8_lossy(&bytes).into_owned();
        tab.input_error = Some(failure.message());
        if path.is_none() {
            tab.unparsed_bytes = Some(bytes);
        }
        tab.path = path;
        tab
    }

    /// A tree tab for a parsed document that `Save` writes in `format` with `pem_labels`.
    pub fn from_document(
        name: impl Into<String>,
        doc: Document,
        path: Option<PathBuf>,
        format: InputFormat,
        pem_labels: Vec<String>,
        schemas: &SchemaSet,
    ) -> Self {
        let mut tab = Self::new_input(name);
        tab.path = path;
        tab.format = format;
        tab.pem_labels = pem_labels;
        tab.doc = Some(doc);
        tab.expand_default();
        tab.relabel(schemas);
        tab.view = TabView::Tree;
        tab
    }

    /// Recompute the schema labels of the current document.
    pub fn relabel(&mut self, schemas: &SchemaSet) {
        let labels = self.doc.as_ref().and_then(|doc| {
            let &root = doc.tree().roots.first()?;
            schemas.auto_label(doc.tree(), doc.bytes(), root)
        });
        self.set_labels(labels);
    }

    /// Whether the content is a private key, which is never written to the session file.
    pub fn holds_private_key(&self) -> bool {
        const TYPES: [&str; 5] = [
            "RSAPrivateKey",
            "ECPrivateKey",
            "DSAPrivateKey",
            "PrivateKeyInfo",
            "EncryptedPrivateKeyInfo",
        ];
        self.derived_private
            || self.input_text.contains("PRIVATE KEY")
            || self.pem_labels.iter().any(|l| l.contains("PRIVATE KEY"))
            || self
                .labels
                .as_ref()
                .is_some_and(|l| TYPES.contains(&l.type_name.as_str()))
    }

    /// Unsaved changes: in the document, text typed in the input view that doesn't parse, or the text of an
    /// untitled tab that has never parsed.
    pub fn is_dirty(&self) -> bool {
        self.doc_is_dirty() || self.has_unapplied_input() || self.holds_only_text()
    }

    /// An untitled tab with text that has never parsed: the text is all there is of it, so, like typed text, it
    /// is unsaved work (the session keeps it, and the restored tab asks before closing too). Blank text isn't.
    fn holds_only_text(&self) -> bool {
        self.path.is_none() && self.doc.is_none() && !self.input_text.trim().is_empty()
    }

    /// The document holds changes that are not in its file.
    pub fn doc_is_dirty(&self) -> bool {
        self.dirty_outside_history || self.doc.as_ref().is_some_and(|d| d.is_dirty())
    }

    /// The input text was edited and doesn't parse, so the document lacks what it says. Text whose re-parse is
    /// still pending counts once it has been parsed (`input_panel::reparse`).
    pub fn has_unapplied_input(&self) -> bool {
        self.input_unapplied && self.input_error.is_some()
    }
}
