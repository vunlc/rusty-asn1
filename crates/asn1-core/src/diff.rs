//! Structural comparison of two documents, for the side-by-side Tools view.

use crate::document::Document;
use crate::tag::Tag;
use crate::tree::NodeId;
use similar::{Algorithm, DiffOp, capture_diff_slices_deadline};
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
    OnlyLeft(NodeId),
    OnlyRight(NodeId),
}

/// Compares two documents, returning pre-order rows for side-by-side display.
///
/// A paired node is `Changed` when its content differs; since content includes
/// all descendants, that also marks every ancestor of a difference.
pub fn diff(a: &Document, b: &Document) -> Vec<DiffRow> {
    let (ta, tb) = (a.tree(), b.tree());
    let deadline = Some(Instant::now() + DEADLINE);
    let mut rows = Vec::new();
    let mut stack = vec![Work::Lists(&ta.roots, &tb.roots)];
    while let Some(work) = stack.pop() {
        match work {
            Work::Lists(l, r) => {
                let lk: Vec<(Tag, &[u8])> =
                    l.iter().map(|&n| (ta.node(n).tag, a.element_bytes(n))).collect();
                let rk: Vec<(Tag, &[u8])> =
                    r.iter().map(|&n| (tb.node(n).tag, b.element_bytes(n))).collect();
                let mut items = Vec::new();
                for op in capture_diff_slices_deadline(Algorithm::Myers, &lk, &rk, deadline) {
                    match op {
                        DiffOp::Equal { old_index, new_index, len } => {
                            for i in 0..len {
                                items.push(Work::Same(l[old_index + i], r[new_index + i]));
                            }
                        }
                        DiffOp::Delete { old_index, old_len, .. } => {
                            items.extend(
                                l[old_index..old_index + old_len].iter().map(|&n| Work::OnlyLeft(n)),
                            );
                        }
                        DiffOp::Insert { new_index, new_len, .. } => {
                            items.extend(
                                r[new_index..new_index + new_len].iter().map(|&n| Work::OnlyRight(n)),
                            );
                        }
                        DiffOp::Replace { old_index, old_len, new_index, new_len } => {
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
                rows.push(DiffRow { left: Some(x), right: Some(y), kind: DiffKind::Same, depth });
                let (xc, yc) = (&ta.node(x).children, &tb.node(y).children);
                if xc.len() == yc.len() {
                    stack.extend(xc.iter().zip(yc).rev().map(|(&p, &q)| Work::Same(p, q)));
                } else {
                    stack.push(Work::Lists(xc, yc));
                }
            }
            Work::Pair(x, y) => {
                let kind = if a.content_bytes(x) == b.content_bytes(y) {
                    DiffKind::Same
                } else {
                    DiffKind::Changed
                };
                let depth = ta.node(x).depth;
                rows.push(DiffRow { left: Some(x), right: Some(y), kind, depth });
                stack.push(Work::Lists(&ta.node(x).children, &tb.node(y).children));
            }
            Work::OnlyLeft(x) => {
                let n = ta.node(x);
                rows.push(DiffRow { left: Some(x), right: None, kind: DiffKind::OnlyLeft, depth: n.depth });
                stack.extend(n.children.iter().rev().map(|&c| Work::OnlyLeft(c)));
            }
            Work::OnlyRight(y) => {
                let n = tb.node(y);
                rows.push(DiffRow { left: None, right: Some(y), kind: DiffKind::OnlyRight, depth: n.depth });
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
        assert!(diff(&d("30 03 02 01 01"), &d("30 03 02 01 01")).iter().all(|r| r.kind == DiffKind::Same));
    }

    #[test]
    fn changed_value_marks_path() {
        let rows = diff(&d("30 06 02 01 01 05 00"), &d("30 06 02 01 02 05 00"));
        assert_eq!(kinds(&rows), [DiffKind::Changed, DiffKind::Changed, DiffKind::Same]);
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
        assert_eq!(count_differences(&diff(&d("30 03 02 01 01"), &d("30 03 02 01 01"))), 0);
    }

    #[test]
    fn removed_child() {
        let rows = diff(&d("30 05 02 01 01 05 00"), &d("30 03 02 01 01"));
        assert_eq!(kinds(&rows), [DiffKind::Changed, DiffKind::Same, DiffKind::OnlyLeft]);
        assert_eq!(rows[2].right, None);
        assert_eq!(count_differences(&rows), 1);
    }

    #[test]
    fn replaced_child_with_different_tag() {
        let rows = diff(&d("30 03 02 01 01"), &d("30 02 05 00"));
        assert_eq!(kinds(&rows), [DiffKind::Changed, DiffKind::OnlyLeft, DiffKind::OnlyRight]);
        assert_eq!(count_differences(&rows), 2);
    }

    #[test]
    fn change_inside_encapsulated_content() {
        let rows = diff(&d("30 07 04 05 30 03 02 01 01"), &d("30 07 04 05 30 03 02 01 02"));
        assert_eq!(kinds(&rows), [DiffKind::Changed; 4]);
        assert_eq!(rows.iter().map(|r| r.depth).collect::<Vec<_>>(), [0, 1, 2, 3]);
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
                let be: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|&b| b == 0).collect();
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
        assert!(start.elapsed() < Duration::from_secs(3), "took {:?}", start.elapsed());
    }
}
