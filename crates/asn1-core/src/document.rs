//! An editable byte buffer with its parsed tree and undo/redo history.
//!
//! Every edit is expressed as byte splices: the target change plus new length
//! bytes for each definite-length ancestor. Everything else stays untouched.

use crate::encode::encode_length;
use crate::parse::{ParseError, parse};
use crate::tree::{NodeId, NodePath, Tree};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splice {
    pub offset: usize,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

/// `splices` are in the order they were applied, which is descending offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub label: String,
    pub splices: Vec<Splice>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertPos {
    Before(NodeId),
    After(NodeId),
    LastChild(NodeId),
}

#[derive(Debug, Error)]
pub enum EditError {
    #[error("Only primitive elements have an editable value. Edit the children instead.")]
    NotPrimitive,
    #[error("This element can't contain children.")]
    NotContainer,
    #[error("The pasted data must be exactly one complete ASN.1 element.")]
    NotSingleElement,
    #[error("Can't delete the only top-level element.")]
    OnlyRoot,
    #[error("{0}")]
    Parse(String),
}

#[derive(Debug, Clone)]
pub struct Document {
    bytes: Vec<u8>,
    tree: Tree,
    undo: Vec<Edit>,
    redo: Vec<Edit>,
    revision: usize,
    /// `None` when the saved state was discarded from history.
    saved_revision: Option<usize>,
}

impl Document {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ParseError> {
        let tree = parse(&bytes)?;
        Ok(Self {
            bytes,
            tree,
            undo: Vec::new(),
            redo: Vec::new(),
            revision: 0,
            saved_revision: Some(0),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn element_bytes(&self, id: NodeId) -> &[u8] {
        let n = self.tree.node(id);
        &self.bytes[n.start..n.end]
    }

    pub fn content_bytes(&self, id: NodeId) -> &[u8] {
        let n = self.tree.node(id);
        &self.bytes[n.content_start..n.content_end]
    }

    pub fn is_dirty(&self) -> bool {
        self.saved_revision != Some(self.revision)
    }

    pub fn mark_saved(&mut self) {
        self.saved_revision = Some(self.revision);
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Replaces the content bytes of a primitive element. `Ok(false)` means
    /// the content was identical and nothing was recorded.
    pub fn set_content(&mut self, id: NodeId, content: Vec<u8>) -> Result<bool, EditError> {
        let n = self.tree.node(id);
        if n.tag.constructed {
            return Err(EditError::NotPrimitive);
        }
        if self.content_bytes(id) == content.as_slice() {
            return Ok(false);
        }
        let (old_len, new_len) = (n.content_len(), content.len());
        let mut splices = vec![Splice {
            offset: n.content_start,
            old: self.content_bytes(id).to_vec(),
            new: content,
        }];
        let mut delta = new_len as isize - old_len as isize;
        if !n.indefinite
            && self
                .declared_len(id)
                .is_some_and(|declared| declared != new_len)
        {
            let new_header = encode_length(new_len);
            delta += new_header.len() as isize - (n.content_start - n.tag_bytes.end) as isize;
            splices.push(self.length_splice(id, new_header));
        }
        self.add_ancestor_splices(n.parent, &mut splices, delta);
        self.apply_new("Edit value", splices, None)?;
        Ok(true)
    }

    /// Swaps an element for another single element. Returns the new element's id.
    pub fn replace_element(&mut self, id: NodeId, element: Vec<u8>) -> Result<NodeId, EditError> {
        Self::check_single_element(&element)?;
        let n = self.tree.node(id);
        let delta = element.len() as isize - n.len() as isize;
        let mut splices = vec![Splice {
            offset: n.start,
            old: self.element_bytes(id).to_vec(),
            new: element,
        }];
        self.add_ancestor_splices(n.parent, &mut splices, delta);
        let path = self.tree.path_of(id);
        self.apply_new("Replace element", splices, Some(path))
            .map(Option::unwrap_or_default)
    }

    pub fn insert(&mut self, pos: InsertPos, element: Vec<u8>) -> Result<NodeId, EditError> {
        let (offset, chain_start, path) = match pos {
            InsertPos::Before(id) => (
                self.tree.node(id).start,
                self.tree.node(id).parent,
                self.tree.path_of(id),
            ),
            InsertPos::After(id) => {
                let mut path = self.tree.path_of(id);
                if let Some(last) = path.0.last_mut() {
                    *last += 1;
                }
                (self.tree.node(id).end, self.tree.node(id).parent, path)
            }
            InsertPos::LastChild(id) => {
                let n = self.tree.node(id);
                if !n.tag.constructed && !n.encapsulated {
                    return Err(EditError::NotContainer);
                }
                let mut path = self.tree.path_of(id);
                path.0.push(n.children.len());
                (n.content_end, Some(id), path)
            }
        };
        Self::check_single_element(&element)?;
        let delta = element.len() as isize;
        let mut splices = vec![Splice {
            offset,
            old: Vec::new(),
            new: element,
        }];
        self.add_ancestor_splices(chain_start, &mut splices, delta);
        self.apply_new("Insert element", splices, Some(path))
            .map(Option::unwrap_or_default)
    }

    pub fn delete(&mut self, id: NodeId) -> Result<(), EditError> {
        let n = self.tree.node(id);
        if n.parent.is_none() && self.tree.roots.len() == 1 {
            return Err(EditError::OnlyRoot);
        }
        let delta = -(n.len() as isize);
        let mut splices = vec![Splice {
            offset: n.start,
            old: self.element_bytes(id).to_vec(),
            new: Vec::new(),
        }];
        self.add_ancestor_splices(n.parent, &mut splices, delta);
        self.apply_new("Delete element", splices, None)?;
        Ok(())
    }

    pub fn undo(&mut self) -> bool {
        let Some(edit) = self.undo.pop() else {
            return false;
        };
        let mut bytes = self.bytes.clone();
        for s in edit.splices.iter().rev() {
            splice_in_place(&mut bytes, s.offset, &s.new, &s.old);
        }
        match parse(&bytes) {
            Ok(tree) => {
                (self.bytes, self.tree) = (bytes, tree);
                self.revision -= 1;
                self.redo.push(edit);
                true
            }
            Err(_) => {
                self.undo.push(edit);
                false
            }
        }
    }

    pub fn redo(&mut self) -> bool {
        let Some(edit) = self.redo.pop() else {
            return false;
        };
        let mut bytes = self.bytes.clone();
        for s in &edit.splices {
            splice_in_place(&mut bytes, s.offset, &s.old, &s.new);
        }
        match parse(&bytes) {
            Ok(tree) => {
                (self.bytes, self.tree) = (bytes, tree);
                self.revision += 1;
                self.undo.push(edit);
                true
            }
            Err(_) => {
                self.redo.push(edit);
                false
            }
        }
    }

    fn check_single_element(bytes: &[u8]) -> Result<(), EditError> {
        match parse(bytes) {
            Ok(t)
                if t.roots.len() == 1
                    && t.trailing_padding == 0
                    && t.node(t.roots[0]).end == bytes.len()
                    && t.nodes.iter().all(|n| n.error.is_none() && !n.truncated) =>
            {
                Ok(())
            }
            _ => Err(EditError::NotSingleElement),
        }
    }

    /// The length written in a definite-length header, which for a truncated
    /// element is larger than the content actually present. `None` when the
    /// node has no length bytes (malformed placeholder), the header is shorter
    /// than its long form claims, or the length doesn't fit a usize.
    fn declared_len(&self, id: NodeId) -> Option<usize> {
        let n = self.tree.node(id);
        let len = self.bytes.get(n.tag_bytes.end..n.content_start)?;
        let first = *len.first()?;
        if first < 0x80 {
            return Some(first as usize);
        }
        len.get(1..1 + (first & 0x7F) as usize)?
            .iter()
            .try_fold(0usize, |acc, &x| {
                acc.checked_mul(256)?.checked_add(x as usize)
            })
    }

    fn length_splice(&self, id: NodeId, new_header: Vec<u8>) -> Splice {
        let n = self.tree.node(id);
        Splice {
            offset: n.tag_bytes.end,
            old: self.bytes[n.tag_bytes.end..n.content_start].to_vec(),
            new: new_header,
        }
    }

    /// Walks from `start` to the root, re-encoding each definite-length
    /// header whose content length changes by `delta`.
    fn add_ancestor_splices(
        &self,
        start: Option<NodeId>,
        splices: &mut Vec<Splice>,
        mut delta: isize,
    ) {
        let mut cur = start;
        while let Some(id) = cur {
            let n = self.tree.node(id);
            if delta != 0 && !n.indefinite && !n.truncated {
                let new_len = (n.content_len() as isize + delta) as usize;
                let new_header = encode_length(new_len);
                delta += new_header.len() as isize - (n.content_start - n.tag_bytes.end) as isize;
                splices.push(self.length_splice(id, new_header));
            }
            cur = n.parent;
        }
    }

    /// Applies `splices`, re-parses and records the edit. On a parse failure
    /// nothing changes. Returns the node at `path` in the new tree, if given.
    fn apply_new(
        &mut self,
        label: &str,
        mut splices: Vec<Splice>,
        path: Option<NodePath>,
    ) -> Result<Option<NodeId>, EditError> {
        splices.sort_by_key(|s| std::cmp::Reverse(s.offset));
        let mut bytes = self.bytes.clone();
        for s in &splices {
            splice_in_place(&mut bytes, s.offset, &s.old, &s.new);
        }
        let tree = parse(&bytes).map_err(|e| EditError::Parse(e.message))?;
        // If the edit made a container stop being encapsulated, its new child
        // no longer has a node; fall back to the nearest surviving ancestor.
        let id = path.and_then(|mut p| {
            loop {
                if let Some(id) = tree.by_path(&p) {
                    break Some(id);
                }
                p.0.pop();
                if p.0.is_empty() {
                    break None;
                }
            }
        });
        (self.bytes, self.tree) = (bytes, tree);
        self.undo.push(Edit {
            label: label.to_string(),
            splices,
        });
        if !self.redo.is_empty() {
            if self.saved_revision.is_some_and(|s| s > self.revision) {
                self.saved_revision = None;
            }
            self.redo.clear();
        }
        self.revision += 1;
        Ok(id)
    }
}

fn splice_in_place(bytes: &mut Vec<u8>, offset: usize, old: &[u8], new: &[u8]) {
    bytes.splice(offset..offset + old.len(), new.iter().copied());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(h: &str) -> Document {
        Document::from_bytes(crate::input::decode_text(h).unwrap().bytes).unwrap()
    }
    fn hx(h: &str) -> Vec<u8> {
        crate::input::decode_text(h).unwrap().bytes
    }

    #[test]
    fn edit_same_length() {
        let mut d = doc("30 06 02 01 01 04 01 41");
        assert!(!d.set_content(1, hx("01")).unwrap());
        assert!(d.set_content(1, hx("02")).unwrap());
        assert_eq!(d.bytes(), hx("30 06 02 01 02 04 01 41"));
    }
    #[test]
    fn edit_resize_grow_and_shrink() {
        let mut d = doc("30 08 30 03 04 01 41 02 01 01");
        d.set_content(2, hx("41 42 43")).unwrap();
        assert_eq!(d.bytes(), hx("30 0A 30 05 04 03 41 42 43 02 01 01"));
        d.set_content(2, vec![]).unwrap();
        assert_eq!(d.bytes(), hx("30 07 30 02 04 00 02 01 01"));
    }
    #[test]
    fn edit_long_length() {
        let mut d = doc("30 06 04 01 41 02 01 01");
        d.set_content(1, vec![0x41; 128]).unwrap();
        let mut want = hx("30 81 86 04 81 80");
        want.extend([0x41; 128]);
        want.extend(hx("02 01 01"));
        assert_eq!(d.bytes(), want);
        d.set_content(1, hx("41")).unwrap();
        assert_eq!(d.bytes(), hx("30 06 04 01 41 02 01 01"));
    }
    #[test]
    fn ancestor_length_crosses_long_form_boundaries() {
        // SEQUENCE { SEQUENCE { OCTET STRING (123 bytes) } }: inner content 125, outer 127
        let mut b = hx("30 7F 30 7D 04 7B");
        b.extend([0u8; 123]);
        let mut d = Document::from_bytes(b).unwrap();
        d.set_content(2, vec![0u8; 252]).unwrap(); // octet 252 → inner 255 → outer 258
        let bytes = d.bytes();
        assert_eq!(&bytes[..9], &hx("30 82 01 02 30 81 FF 04 81")[..]);
        assert_eq!(bytes[9], 0xFC);
    }
    #[test]
    fn edit_inside_encapsulated_updates_all_ancestors() {
        // SEQUENCE { OCTET STRING { SEQUENCE { INTEGER 1 } } }
        let mut d = doc("30 07 04 05 30 03 02 01 01");
        let int = d.tree().preorder().last().unwrap();
        d.set_content(int, hx("01 00")).unwrap();
        assert_eq!(d.bytes(), hx("30 08 04 06 30 04 02 02 01 00"));
        assert!(d.tree().node(1).encapsulated);
    }
    #[test]
    fn indefinite_ancestor_keeps_header() {
        let mut d = doc("30 80 02 01 01 00 00");
        d.set_content(1, hx("01 02")).unwrap();
        assert_eq!(d.bytes(), hx("30 80 02 02 01 02 00 00"));
    }
    #[test]
    fn insert_delete_undo_redo_roundtrip() {
        let original = hx("30 03 02 01 01");
        let mut d = Document::from_bytes(original.clone()).unwrap();
        d.insert(InsertPos::LastChild(0), hx("05 00")).unwrap();
        assert_eq!(d.bytes(), hx("30 05 02 01 01 05 00"));
        d.delete(1).unwrap();
        assert_eq!(d.bytes(), hx("30 02 05 00"));
        assert!(d.undo() && d.undo());
        assert_eq!(d.bytes(), original);
        assert!(!d.is_dirty());
        assert!(d.redo());
        assert_eq!(d.bytes(), hx("30 05 02 01 01 05 00"));
    }
    #[test]
    fn rejects_bad_inserts_and_root_delete() {
        let mut d = doc("30 03 02 01 01");
        assert!(matches!(
            d.insert(InsertPos::After(1), hx("02 01")),
            Err(EditError::NotSingleElement)
        ));
        assert!(matches!(
            d.insert(InsertPos::LastChild(1), hx("05 00")),
            Err(EditError::NotContainer)
        ));
        assert!(matches!(d.delete(0), Err(EditError::OnlyRoot)));
    }
    #[test]
    fn unchanged_roundtrip_is_byte_identical() {
        for name in ["X509.cer", "PKCS12.pfx", "PKCS7_SignedData.txt"] {
            let raw = std::fs::read(format!(
                "{}/../../assets/samples/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let bytes = crate::input::decode_input(&raw).unwrap().bytes;
            assert_eq!(
                Document::from_bytes(bytes.clone()).unwrap().bytes(),
                &bytes[..]
            );
        }
    }

    #[test]
    fn same_length_edit_keeps_non_minimal_ancestor_header() {
        let mut d = doc("30 81 03 02 01 01");
        d.set_content(1, hx("02")).unwrap();
        assert_eq!(d.bytes(), hx("30 81 03 02 01 02"));
        assert_eq!(d.undo.last().unwrap().splices.len(), 1);
    }
    #[test]
    fn non_minimal_ancestor_is_rewritten_when_length_changes() {
        let mut d = doc("30 81 03 02 01 01");
        d.set_content(1, hx("01 00")).unwrap();
        assert_eq!(d.bytes(), hx("30 04 02 02 01 00"));
    }
    #[test]
    fn nested_indefinite_ancestor_is_skipped_but_definite_ones_update() {
        // SEQUENCE { SEQUENCE(indefinite) { INTEGER 1 } }
        let mut d = doc("30 07 30 80 02 01 01 00 00");
        d.set_content(2, hx("01 02")).unwrap();
        assert_eq!(d.bytes(), hx("30 08 30 80 02 02 01 02 00 00"));
        d.insert(InsertPos::LastChild(1), hx("05 00")).unwrap();
        assert_eq!(d.bytes(), hx("30 0A 30 80 02 02 01 02 05 00 00 00"));
    }
    #[test]
    fn truncated_ancestor_keeps_header() {
        let mut d = doc("30 10 02 01 01");
        d.set_content(1, hx("02")).unwrap();
        assert_eq!(d.bytes(), hx("30 10 02 01 02"));
        d.set_content(1, hx("02 03")).unwrap();
        assert_eq!(d.bytes(), hx("30 10 02 02 02 03"));
    }
    #[test]
    fn set_content_on_truncated_target_rewrites_its_header() {
        let mut d = doc("04 05 41 42");
        assert!(d.tree().node(0).truncated);
        d.set_content(0, hx("41 42 43")).unwrap();
        assert_eq!(d.bytes(), hx("04 03 41 42 43"));
        assert!(!d.tree().node(0).truncated);
        assert_eq!(d.tree().roots.len(), 1);
        assert!(d.undo());
        assert_eq!(d.bytes(), hx("04 05 41 42"));
    }
    #[test]
    fn set_content_on_malformed_placeholder_does_not_panic() {
        let mut d = doc("30 02 02 82");
        let bad = d
            .tree()
            .preorder()
            .find(|&i| d.tree().node(i).error.is_some())
            .unwrap();
        assert!(d.tree().node(bad).tag_bytes.is_empty());
        assert!(d.set_content(bad, hx("05 00")).unwrap());
        assert_eq!(d.bytes(), hx("30 02 05 00"));
    }
    #[test]
    fn set_content_never_panics_on_malformed_inputs() {
        let inputs = [
            "30 02 02 82",
            "30 05 02 01",
            "30 80 02 01 01",
            "04 84 FF FF FF FF 00",
            "02 89 01 02 03 04 05 06 07 08 09 00",
        ];
        for h in inputs {
            let original = hx(h);
            let Ok(base) = Document::from_bytes(original.clone()) else {
                continue;
            };
            for id in base
                .tree()
                .preorder()
                .filter(|&i| !base.tree().node(i).tag.constructed)
            {
                for content in [vec![], vec![0x41], vec![0x42; 200]] {
                    let mut d = base.clone();
                    if let Ok(true) = d.set_content(id, content) {
                        assert!(d.undo(), "{h} node {id}");
                        assert_eq!(d.bytes(), original, "{h} node {id}");
                    }
                }
            }
        }
    }
    #[test]
    fn replace_element_and_undo() {
        let original = hx("30 06 02 01 01 04 01 41");
        let mut d = Document::from_bytes(original.clone()).unwrap();
        let id = d.replace_element(1, hx("04 02 41 42")).unwrap();
        assert_eq!(id, 1);
        assert_eq!(d.bytes(), hx("30 07 04 02 41 42 04 01 41"));
        assert!(d.undo());
        assert_eq!(d.bytes(), original);
        assert!(!d.is_dirty());
        assert!(matches!(
            d.replace_element(1, hx("04 02 41")),
            Err(EditError::NotSingleElement)
        ));
        assert!(matches!(
            d.replace_element(0, hx("04 00 04 00")),
            Err(EditError::NotSingleElement)
        ));
    }
    #[test]
    fn insert_before_and_after_roots() {
        let mut d = doc("02 01 01");
        let a = d.insert(InsertPos::Before(0), hx("05 00")).unwrap();
        assert_eq!(a, 0);
        assert_eq!(d.bytes(), hx("05 00 02 01 01"));
        let b = d.insert(InsertPos::After(1), hx("04 00")).unwrap();
        assert_eq!(b, 2);
        assert_eq!(d.bytes(), hx("05 00 02 01 01 04 00"));
        assert_eq!(d.tree().roots.len(), 3);
    }
    #[test]
    fn insert_child_into_encapsulated_octet_string() {
        let mut d = doc("04 05 30 03 02 01 01");
        assert!(d.tree().node(0).encapsulated);
        let id = d.insert(InsertPos::LastChild(0), hx("05 00")).unwrap();
        assert_eq!(d.bytes(), hx("04 07 30 03 02 01 01 05 00"));
        // Two children no longer count as encapsulated, so the container id comes back.
        assert_eq!(id, 0);
    }
    #[test]
    fn set_content_rejects_constructed() {
        let mut d = doc("30 03 02 01 01");
        assert!(matches!(
            d.set_content(0, vec![]),
            Err(EditError::NotPrimitive)
        ));
    }
    #[test]
    fn new_edit_clears_redo_and_dirty_tracks_saved_state() {
        let mut d = doc("30 06 02 01 01 04 01 41");
        d.set_content(1, hx("02")).unwrap();
        d.mark_saved();
        assert!(!d.is_dirty());
        assert!(d.undo());
        assert!(d.is_dirty() && d.can_redo());
        d.set_content(1, hx("03")).unwrap();
        assert!(!d.can_redo() && !d.redo());
        assert!(
            d.is_dirty(),
            "same revision number as the saved one, but different content"
        );
        assert!(d.undo());
        assert!(d.is_dirty());
        assert!(!d.undo());
    }
    #[test]
    fn error_messages() {
        assert_eq!(
            EditError::OnlyRoot.to_string(),
            "Can't delete the only top-level element."
        );
        assert_eq!(EditError::Parse("boom".into()).to_string(), "boom");
    }
}
