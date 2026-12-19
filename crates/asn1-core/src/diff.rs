//! Structural comparison of two documents, for the side-by-side Tools view.

use crate::document::Document;
use crate::tree::NodeId;
use similar::{Algorithm, DiffOp, capture_diff_slices_deadline};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

/// Wall-clock budget for all sequence alignment in one `diff` call.
const DEADLINE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Same,
    Changed,
    OnlyLeft,
    OnlyRight,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiffRow {
    pub left: Option<NodeId>,
    pub right: Option<NodeId>,
    pub kind: DiffKind,
    pub depth: u16,
}

enum Work<'a> {
    /// Align two child lists.
    Lists(&'a [NodeId], &'a [NodeId]),
    /// Identical subtrees.
    Same(NodeId, NodeId),
    /// A pair of nodes with equal tags whose subtrees may differ.
    Pair(NodeId, NodeId),
    /// All children of the pair at `row` are done: settle its kind.
    Finish {
        row: usize,
        header_differs: bool,
    },
    OnlyLeft(NodeId),
    OnlyRight(NodeId),
}

/// Bytes of a node outside its children: the header (and, for a node with
/// children, any bytes between children and the end, such as end-of-contents).
fn framing(doc: &Document, id: NodeId) -> (&[u8], &[u8]) {
    let t = doc.tree();
    let n = t.node(id);
    let bytes = doc.bytes();
    match (n.children.first(), n.children.last()) {
        (Some(&f), Some(&l)) => (
            &bytes[n.start..t.node(f).start],
            &bytes[t.node(l).end..n.end],
        ),
        _ => (&bytes[n.start..n.content_start], &[]),
    }
}

/// Bottom-up 64-bit fingerprint of every subtree, in one linear pass.
fn fingerprints(doc: &Document) -> Vec<u64> {
    let t = doc.tree();
    let mut fp = vec![0u64; t.nodes.len()];
    // Preorder ids: children have larger ids than their parent.
    for id in (0..t.nodes.len()).rev() {
        let n = t.node(id);
        let mut h = DefaultHasher::new();
        let (head, tail) = framing(doc, id);
        head.hash(&mut h);
        if n.children.is_empty() {
            doc.content_bytes(id).hash(&mut h);
        } else {
            for &c in &n.children {
                fp[c].hash(&mut h);
            }
            tail.hash(&mut h);
        }
        fp[id] = h.finish();
    }
    fp
}

/// Compares two documents, returning pre-order rows for side-by-side display.
///
/// Work is linear in the input size: subtrees are matched by fingerprint and
/// each byte is compared at most a constant number of times.
pub fn diff(a: &Document, b: &Document) -> Vec<DiffRow> {
    let (ta, tb) = (a.tree(), b.tree());
    let deadline = Some(Instant::now() + DEADLINE);
    let (fa, fb) = (fingerprints(a), fingerprints(b));
    let key = |doc: &Document, fps: &[u64], n: NodeId| {
        let node = doc.tree().node(n);
        (fps[n], node.end - node.start)
    };
    let mut rows = Vec::new();
    // Per open pair with children: has any descendant row differed?
    let mut dirty: Vec<bool> = Vec::new();
    let mut stack = vec![Work::Lists(&ta.roots, &tb.roots)];
    while let Some(work) = stack.pop() {
        match work {
            Work::Lists(l, r) => {
                let lk: Vec<(u64, usize)> = l.iter().map(|&n| key(a, &fa, n)).collect();
                let rk: Vec<(u64, usize)> = r.iter().map(|&n| key(b, &fb, n)).collect();
                let mut items = Vec::new();
                for op in capture_diff_slices_deadline(Algorithm::Myers, &lk, &rk, deadline) {
                    match op {
                        DiffOp::Equal {
                            old_index,
                            new_index,
                            len,
                        } => {
                            for i in 0..len {
                                let (x, y) = (l[old_index + i], r[new_index + i]);
                                // Confirm against hash collisions.
                                items.push(if a.element_bytes(x) == b.element_bytes(y) {
                                    Work::Same(x, y)
                                } else {
                                    Work::Pair(x, y)
                                });
                            }
                        }
                        DiffOp::Delete {
                            old_index, old_len, ..
                        } => {
                            items.extend(
                                l[old_index..old_index + old_len]
                                    .iter()
                                    .map(|&n| Work::OnlyLeft(n)),
                            );
                        }
                        DiffOp::Insert {
                            new_index, new_len, ..
                        } => {
                            items.extend(
                                r[new_index..new_index + new_len]
                                    .iter()
                                    .map(|&n| Work::OnlyRight(n)),
                            );
                        }
                        DiffOp::Replace {
                            old_index,
                            old_len,
                            new_index,
                            new_len,
                        } => {
                            let ls = &l[old_index..old_index + old_len];
                            let rs = &r[new_index..new_index + new_len];
                            let paired = ls
                                .iter()
                                .zip(rs)
                                .take_while(|&(&x, &y)| ta.node(x).tag == tb.node(y).tag)
                                .count();
                            items.extend((0..paired).map(|i| Work::Pair(ls[i], rs[i])));
                            items.extend(ls[paired..].iter().map(|&n| Work::OnlyLeft(n)));
                            items.extend(rs[paired..].iter().map(|&n| Work::OnlyRight(n)));
                        }
                    }
                }
                stack.extend(items.into_iter().rev());
            }
            Work::Same(x, y) => {
                let depth = ta.node(x).depth;
                rows.push(DiffRow {
                    left: Some(x),
                    right: Some(y),
                    kind: DiffKind::Same,
                    depth,
                });
                let (xc, yc) = (&ta.node(x).children, &tb.node(y).children);
                if xc.len() == yc.len() {
                    stack.extend(xc.iter().zip(yc).rev().map(|(&p, &q)| Work::Same(p, q)));
                } else {
                    stack.push(Work::Lists(xc, yc));
                }
            }
            Work::Pair(x, y) => {
                let depth = ta.node(x).depth;
                let row = rows.len();
                let (nx, ny) = (ta.node(x), tb.node(y));
                if nx.children.is_empty() && ny.children.is_empty() {
                    let same =
                        framing(a, x) == framing(b, y) && a.content_bytes(x) == b.content_bytes(y);
                    let kind = if same {
                        DiffKind::Same
                    } else {
                        DiffKind::Changed
                    };
                    if !same && let Some(d) = dirty.last_mut() {
                        *d = true;
                    }
                    rows.push(DiffRow {
                        left: Some(x),
                        right: Some(y),
                        kind,
                        depth,
                    });
                } else {
                    rows.push(DiffRow {
                        left: Some(x),
                        right: Some(y),
                        kind: DiffKind::Same,
                        depth,
                    });
                    dirty.push(false);
                    stack.push(Work::Finish {
                        row,
                        header_differs: framing(a, x) != framing(b, y),
                    });
                    stack.push(Work::Lists(&nx.children, &ny.children));
                }
            }
            Work::Finish {
                row,
                header_differs,
            } => {
                let child_dirty = dirty.pop().unwrap_or(false);
                if header_differs || child_dirty {
                    rows[row].kind = DiffKind::Changed;
                    if let Some(d) = dirty.last_mut() {
                        *d = true;
                    }
                }
            }
            Work::OnlyLeft(x) => {
                let n = ta.node(x);
                if let Some(d) = dirty.last_mut() {
                    *d = true;
                }
                rows.push(DiffRow {
                    left: Some(x),
                    right: None,
                    kind: DiffKind::OnlyLeft,
                    depth: n.depth,
                });
                stack.extend(n.children.iter().rev().map(|&c| Work::OnlyLeft(c)));
            }
            Work::OnlyRight(y) => {
                let n = tb.node(y);
                if let Some(d) = dirty.last_mut() {
                    *d = true;
                }
                rows.push(DiffRow {
                    left: None,
                    right: Some(y),
                    kind: DiffKind::OnlyRight,
                    depth: n.depth,
                });
                stack.extend(n.children.iter().rev().map(|&c| Work::OnlyRight(c)));
            }
        }
    }
    rows
}

/// Number of differences for a summary: changed leaves, plus the roots of
/// added or removed subtrees (each counted once however large).
pub fn count_differences(rows: &[DiffRow]) -> usize {
    let is_only = |k: DiffKind| matches!(k, DiffKind::OnlyLeft | DiffKind::OnlyRight);
    let mut count = 0;
    // Ancestors of the current row: (depth, kind).
    let mut ancestors: Vec<(u16, DiffKind)> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        while ancestors.last().is_some_and(|&(d, _)| d >= row.depth) {
            ancestors.pop();
        }
        match row.kind {
            DiffKind::Same => {}
            DiffKind::Changed => {
                if rows.get(i + 1).is_none_or(|next| next.depth <= row.depth) {
                    count += 1;
                }
            }
            _ => {
                let parent_only = ancestors
                    .last()
                    .is_some_and(|&(d, k)| d + 1 == row.depth && is_only(k));
                if !parent_only {
                    count += 1;
                }
            }
        }
        ancestors.push((row.depth, row.kind));
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(h: &str) -> Document {
        Document::from_bytes(crate::input::decode_text(h).unwrap().bytes).unwrap()
    }
    fn kinds(rows: &[DiffRow]) -> Vec<DiffKind> {
        rows.iter().map(|r| r.kind).collect()
    }
    fn sample(name: &str) -> Document {
        let p = format!("{}/../../assets/samples/{name}", env!("CARGO_MANIFEST_DIR"));
        let raw = std::fs::read(p).unwrap();
        Document::from_bytes(crate::input::decode_input(&raw).unwrap().bytes).unwrap()
    }

    #[test]
    fn identical_is_all_same() {
        assert!(
            diff(&d("30 03 02 01 01"), &d("30 03 02 01 01"))
                .iter()
                .all(|r| r.kind == DiffKind::Same)
        );
    }

    #[test]
    fn changed_value_marks_path() {
        let rows = diff(&d("30 06 02 01 01 05 00"), &d("30 06 02 01 02 05 00"));
        assert_eq!(
            kinds(&rows),
            [DiffKind::Changed, DiffKind::Changed, DiffKind::Same]
        );
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn added_child() {
        let rows = diff(&d("30 03 02 01 01"), &d("30 05 02 01 01 05 00"));
        assert_eq!(rows.last().unwrap().kind, DiffKind::OnlyRight);
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn identical_counts_zero() {
        assert_eq!(
            count_differences(&diff(&d("30 03 02 01 01"), &d("30 03 02 01 01"))),
            0
        );
    }

    #[test]
    fn removed_child() {
        let rows = diff(&d("30 05 02 01 01 05 00"), &d("30 03 02 01 01"));
        assert_eq!(
            kinds(&rows),
            [DiffKind::Changed, DiffKind::Same, DiffKind::OnlyLeft]
        );
        assert_eq!(rows[2].right, None);
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn replaced_child_with_different_tag() {
        let rows = diff(&d("30 03 02 01 01"), &d("30 02 05 00"));
        assert_eq!(
            kinds(&rows),
            [DiffKind::Changed, DiffKind::OnlyLeft, DiffKind::OnlyRight]
        );
        assert_eq!(count_differences(&rows), 2);
    }

    #[test]
    fn change_inside_encapsulated_content() {
        let rows = diff(
            &d("30 07 04 05 30 03 02 01 01"),
            &d("30 07 04 05 30 03 02 01 02"),
        );
        assert_eq!(kinds(&rows), [DiffKind::Changed; 4]);
        assert_eq!(
            rows.iter().map(|r| r.depth).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn added_subtree_counts_once() {
        let rows = diff(&d("30 00"), &d("30 0b 30 09 30 07 30 05 02 01 01 05 00"));
        assert!(rows.len() > 4);
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn different_root_counts() {
        let rows = diff(&d("02 01 01"), &d("02 01 01 05 00"));
        assert_eq!(kinds(&rows), [DiffKind::Same, DiffKind::OnlyRight]);
        let rows = diff(&d("02 01 01 05 00"), &d("05 00"));
        assert_eq!(kinds(&rows), [DiffKind::OnlyLeft, DiffKind::Same]);
        assert_eq!(count_differences(&rows), 1);
    }

    fn nested(depth: usize, value: u8) -> Document {
        let mut bytes = vec![0x02, 0x01, value];
        for _ in 0..depth {
            let len = bytes.len();
            let mut out = vec![0x30];
            if len < 128 {
                out.push(len as u8);
            } else {
                let be: Vec<u8> = len
                    .to_be_bytes()
                    .iter()
                    .copied()
                    .skip_while(|&b| b == 0)
                    .collect();
                out.push(0x80 | be.len() as u8);
                out.extend(be);
            }
            out.extend(bytes);
            bytes = out;
        }
        Document::from_bytes(bytes).unwrap()
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        let rows = diff(&nested(5000, 1), &nested(5000, 2));
        assert_eq!(rows.len(), 5001);
        assert!(rows.iter().all(|r| r.kind == DiffKind::Changed));
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn header_only_difference_is_changed() {
        let rows = diff(&d("30 03 02 01 01"), &d("30 80 02 01 01 00 00"));
        assert_eq!(kinds(&rows), [DiffKind::Changed, DiffKind::Same]);
    }

    #[test]
    fn deep_chain_with_large_payload_is_linear() {
        fn chain(last: u8) -> Document {
            let mut payload = vec![0u8; 1 << 20];
            *payload.last_mut().unwrap() = last;
            let mut bytes = vec![0x04, 0x83, 0x10, 0x00, 0x00];
            bytes.extend(payload);
            for _ in 0..4000 {
                let be: Vec<u8> = bytes
                    .len()
                    .to_be_bytes()
                    .iter()
                    .copied()
                    .skip_while(|&b| b == 0)
                    .collect();
                let mut out = vec![0x30, 0x80 | be.len() as u8];
                out.extend(be);
                out.extend(bytes);
                bytes = out;
            }
            Document::from_bytes(bytes).unwrap()
        }
        let (a, b) = (chain(1), chain(2));
        let start = Instant::now();
        let rows = diff(&a, &b);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "took {:?}",
            start.elapsed()
        );
        assert_eq!(rows.len(), 4001);
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn certificate_against_itself_is_same() {
        let rows = diff(&sample("X509.cer"), &sample("X509.cer"));
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|r| r.kind == DiffKind::Same));
    }

    #[test]
    fn unrelated_large_files_finish_quickly() {
        let (a, b) = (sample("X509_CRL.crl"), sample("X509.cer"));
        let start = Instant::now();
        let rows = diff(&a, &b);
        assert!(!rows.is_empty());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "took {:?}",
            start.elapsed()
        );
    }
}
