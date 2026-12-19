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
}

pub struct DocTab {
    /// Unique for the life of the app; dialogs refer to a tab by this, never by its position.
    pub uid: u64,
    pub name: String,
    pub path: Option<PathBuf>,
    pub doc: Option<Document>,
    pub view: TabView,
    pub selected: Option<NodePath>,
    pub expanded: HashSet<NodePath>,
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
}

/// The visible rows plus what they were computed from.
pub(crate) struct RowsCache {
    key: (u64, u64),
    rows: Vec<NodeId>,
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
            labels: None,
            input_text: String::new(),
            input_error: None,
            search: String::new(),
            search_hits: Vec::new(),
            search_index: 0,
            format: InputFormat::Der,
            pem_labels: Vec::new(),
            dirty_outside_history: false,
            input_edited_at: None,
            input_generation: None,
            focus_input: false,
            focus_search: false,
            restore_failed: None,
            rows_cache: None,
            pending_scroll: None,
            scroll_to_selected: false,
            hex_scrolled: None,
            hex_pending_scroll: None,
            search_for: String::new(),
            doc_generation: 0,
            expansion_generation: 0,
            editor: None,
            add_form: None,
            derived_private: false,
        }
    }

    /// Call after changing `expanded` directly; rebuilds the visible rows.
    pub fn invalidate_rows(&mut self) {
        self.expansion_generation += 1;
        self.rows_cache = None;
    }

    /// The document was edited, undone, redone or re-parsed: drop everything derived from the old tree
    /// (rows, search hits, a selection that no longer resolves). Every edit, undo, redo and re-parse must call this.
    pub fn doc_changed(&mut self) {
        self.doc_generation += 1;
        self.rows_cache = None;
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
        let Some(doc) = &self.doc else { return &[] };
        let key = (self.doc_generation, self.expansion_generation);
        if self.rows_cache.as_ref().is_none_or(|c| c.key != key) {
            let rows = super::tree_view::visible_rows(doc.tree(), &self.expanded);
            self.rows_cache = Some(RowsCache { key, rows });
        }
        self.rows_cache.as_ref().map_or(&[], |c| c.rows.as_slice())
    }

    /// Decode and parse `bytes`. On failure the tab opens in the input view with a message.
    pub fn from_bytes(
        name: impl Into<String>,
        bytes: Vec<u8>,
        path: Option<PathBuf>,
        schemas: &SchemaSet,
    ) -> Self {
        let mut tab = Self::new_input(name);
        tab.path = path;
        let failure = match decode_input(&bytes) {
            Ok(decoded) => {
                let (format, pem_labels) = (decoded.format, decoded.pem_labels);
                match Document::from_bytes(decoded.bytes) {
                    Ok(doc) => {
                        tab.format = format;
                        tab.pem_labels = pem_labels;
                        tab.expanded = super::tree_view::default_expanded(doc.tree());
                        tab.doc = Some(doc);
                        tab.relabel(schemas);
                        tab.view = TabView::Tree;
                        None
                    }
                    Err(e) => Some(LoadFailure::Parse(e.message)),
                }
            }
            Err(e) => Some(LoadFailure::Decode(e)),
        };
        if let Some(failure) = failure {
            tab.input_text = String::from_utf8_lossy(&bytes).into_owned();
            tab.input_error = Some(failure.message());
        }
        tab
    }

    /// Recompute the schema labels of the current document.
    pub fn relabel(&mut self, schemas: &SchemaSet) {
        self.labels = self.doc.as_ref().and_then(|doc| {
            let &root = doc.tree().roots.first()?;
            schemas.auto_label(doc.tree(), doc.bytes(), root)
        });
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

    pub fn is_dirty(&self) -> bool {
        self.dirty_outside_history || self.doc.as_ref().is_some_and(|d| d.is_dirty())
    }
}
