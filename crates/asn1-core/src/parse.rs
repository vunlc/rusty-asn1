//! Lenient BER/DER parser producing a [`Tree`].

use crate::tag::{Tag, TagClass};
use crate::tree::{Node, NodeId, Tree};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: String,
}

enum Len {
    Definite(usize),
    Indefinite,
    TooLong,
}

struct Header {
    tag: Tag,
    first_byte: u8,
    tag_end: usize,
    header_end: usize,
    len: Len,
}

/// Reads tag and length at `pos` without looking past `limit`.
fn read_header(bytes: &[u8], pos: usize, limit: usize) -> Option<Header> {
    let limit = limit.min(bytes.len());
    if pos >= limit {
        return None;
    }
    let first_byte = bytes[pos];
    let class = match first_byte >> 6 {
        0 => TagClass::Universal,
        1 => TagClass::Application,
        2 => TagClass::Context,
        _ => TagClass::Private,
    };
    let mut p = pos + 1;
    let mut number = u32::from(first_byte & 0x1f);
    if number == 0x1f {
        number = 0;
        loop {
            let b = *bytes.get(p).filter(|_| p < limit)?;
            p += 1;
            number = number.checked_mul(128)?.checked_add(u32::from(b & 0x7f))?;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let tag = Tag {
        class,
        constructed: first_byte & 0x20 != 0,
        number,
    };
    let tag_end = p;
    if p >= limit {
        return None;
    }
    let l = bytes[p];
    p += 1;
    let len = if l & 0x80 == 0 {
        Len::Definite(usize::from(l))
    } else {
        match l & 0x7f {
            0 => Len::Indefinite,
            n if n > 4 => Len::TooLong,
            n => {
                let n = usize::from(n);
                if p + n > limit {
                    return None;
                }
                let v = bytes[p..p + n]
                    .iter()
                    .fold(0usize, |a, &b| (a << 8) | usize::from(b));
                p += n;
                Len::Definite(v)
            }
        }
    };
    Some(Header {
        tag,
        first_byte,
        tag_end,
        header_end: p,
        len,
    })
}

struct Measured {
    first_byte: u8,
    content_start: usize,
    content_end: usize,
    end: usize,
}

const MEASURE_MAX_DEPTH: usize = 256;

/// Finds the extent of one element in `pos..limit`; used only to decide on
/// encapsulation. Mirrors the reference viewer's element measurement.
fn measure(bytes: &[u8], pos: usize, limit: usize, depth: usize) -> Option<Measured> {
    let h = read_header(bytes, pos, limit)?;
    if h.first_byte == 0 && bytes[h.tag_end] == 0 {
        return Some(Measured {
            first_byte: 0,
            content_start: pos + 2,
            content_end: pos + 2,
            end: pos + 2,
        });
    }
    match h.len {
        Len::TooLong => None,
        Len::Definite(n) => {
            let end = h.header_end.checked_add(n).filter(|&e| e <= limit)?;
            Some(Measured {
                first_byte: h.first_byte,
                content_start: h.header_end,
                content_end: end,
                end,
            })
        }
        Len::Indefinite => {
            if !h.tag.constructed || depth >= MEASURE_MAX_DEPTH {
                return None;
            }
            let mut s = h.header_end;
            while s < limit {
                let m = measure(bytes, s, limit, depth + 1)?;
                if m.first_byte == 0 && m.end - s == 2 {
                    return Some(Measured {
                        first_byte: h.first_byte,
                        content_start: h.header_end,
                        content_end: s,
                        end: m.end,
                    });
                }
                s = m.end;
            }
            None
        }
    }
}

/// True when the range is tiled by elements, the last ending exactly at `end`.
/// An empty range is not tiled: the reference viewer rejects empty constructed
/// content here, and the `test_IsASNValid` fixture depends on it.
fn tiled(bytes: &[u8], mut pos: usize, end: usize) -> bool {
    while pos < end {
        match measure(bytes, pos, end, 1) {
            Some(m) if m.end == end => return true,
            Some(m) => pos = m.end,
            None => return false,
        }
    }
    false
}

/// A single valid element spans the whole range `start..end`.
fn is_single_element(bytes: &[u8], start: usize, end: usize) -> bool {
    if end < start + 2 {
        return false;
    }
    match measure(bytes, start, end, 0) {
        Some(m) if m.end == end && m.first_byte != 0 => {
            m.first_byte & 0x20 == 0 || tiled(bytes, m.content_start, m.content_end)
        }
        _ => false,
    }
}

struct Frame {
    id: NodeId,
    pos: usize,
    limit: usize,
    indefinite: bool,
}

enum Added {
    Leaf,
    Pushed,
}

// What is wrong with a malformed element, shown on its own in the tree and the details: whole sentences.
// `ParseError` messages are different: they are fragments the app puts inside its own sentence.
const TOO_LONG: &str = "The length field is longer than 4 bytes.";
const INDEFINITE_PRIMITIVE: &str = "A primitive element can't have an indefinite length.";
const MISSING_EOC: &str = "The end-of-contents marker is missing.";
const UNREADABLE_CHILD: &str = "This element's header can't be read.";
const TRAILING: &str = "The data from here on isn't valid ASN.1.";

/// An element whose declared length runs past its parent, or past the end of the data at the top level.
fn overflow_message(declared: usize, available: usize, top_level: bool) -> String {
    let unit = if declared == 1 { "byte" } else { "bytes" };
    let left = match available {
        0 => "nothing".to_owned(),
        n => n.to_string(),
    };
    let container = if top_level { "the data" } else { "its parent" };
    format!("Declares {declared} {unit}, but {container} has {left} left.")
}

#[allow(clippy::too_many_arguments)]
fn malformed_node(
    tree: &mut Tree,
    tag: Tag,
    tag_bytes: std::ops::Range<usize>,
    start: usize,
    end: usize,
    parent: Option<NodeId>,
    depth: usize,
    message: &str,
) -> NodeId {
    let id = tree.nodes.len();
    tree.nodes.push(Node {
        tag,
        tag_bytes,
        start,
        content_start: start,
        content_end: end,
        end,
        indefinite: false,
        encapsulated: false,
        parent,
        children: Vec::new(),
        depth: depth.min(usize::from(u16::MAX)) as u16,
        error: Some(message.to_string()),
        truncated: false,
    });
    if let Some(p) = parent {
        tree.nodes[p].children.push(id);
    }
    id
}

/// Parses the element header at `pos` and appends the node. `Err` means the
/// header itself is unreadable (nothing was added).
#[allow(clippy::too_many_arguments)]
fn add_element(
    tree: &mut Tree,
    bytes: &[u8],
    pos: usize,
    limit: usize,
    parent: Option<NodeId>,
    depth: usize,
    stack: &mut Vec<Frame>,
) -> Result<Added, ()> {
    let h = read_header(bytes, pos, limit).ok_or(())?;
    let tag_bytes = pos..h.tag_end;
    let tag = h.tag;
    let error = |msg: &str, tree: &mut Tree| {
        // The rest of the parent is swallowed: nothing after a bad length can be trusted.
        let id = malformed_node(tree, tag, tag_bytes.clone(), pos, limit, parent, depth, msg);
        tree.nodes[id].content_start = h.header_end.min(limit);
        id
    };
    let (indefinite, content_end, end, err) = match h.len {
        Len::TooLong => {
            error(TOO_LONG, tree);
            return Ok(Added::Leaf);
        }
        Len::Indefinite if !tag.constructed => {
            error(INDEFINITE_PRIMITIVE, tree);
            return Ok(Added::Leaf);
        }
        Len::Indefinite => (true, limit, limit, None),
        Len::Definite(n) => {
            let avail = limit - h.header_end;
            if n > avail {
                (
                    false,
                    limit,
                    limit,
                    Some(overflow_message(n, avail, parent.is_none())),
                )
            } else {
                (false, h.header_end + n, h.header_end + n, None)
            }
        }
    };
    let id = tree.nodes.len();
    let mut node = Node {
        tag,
        tag_bytes,
        start: pos,
        content_start: h.header_end,
        content_end,
        end,
        indefinite,
        encapsulated: false,
        parent,
        children: Vec::new(),
        depth: depth.min(usize::from(u16::MAX)) as u16,
        truncated: err.is_some(),
        error: err,
    };
    let mut child_start = h.header_end;
    // A truncated constructed node still parses what it has, clamped to its parent.
    let mut has_children = tag.constructed;
    if node.error.is_none()
        && !tag.constructed
        && tag.class == TagClass::Universal
        && (h.first_byte == 0x04 || h.first_byte == 0x03)
    {
        let range_start = if h.first_byte == 0x03 {
            h.header_end + 1
        } else {
            h.header_end
        };
        if is_single_element(bytes, range_start, content_end) {
            node.encapsulated = true;
            has_children = true;
            child_start = range_start;
        }
    }
    tree.nodes.push(node);
    if let Some(p) = parent {
        tree.nodes[p].children.push(id);
    }
    if !has_children {
        return Ok(Added::Leaf);
    }
    stack.push(Frame {
        id,
        pos: child_start,
        limit: if indefinite { limit } else { content_end },
        indefinite,
    });
    Ok(Added::Pushed)
}

/// Parses one element and its whole subtree iteratively. Returns its end offset.
fn parse_subtree(tree: &mut Tree, bytes: &[u8], pos: usize, limit: usize) -> Result<usize, ()> {
    let first = tree.nodes.len();
    let mut stack: Vec<Frame> = Vec::new();
    if let Added::Leaf = add_element(tree, bytes, pos, limit, None, 0, &mut stack)? {
        return Ok(tree.nodes[first].end);
    }
    while let Some(top) = stack.last() {
        let (id, p, lim, indef) = (top.id, top.pos, top.limit, top.indefinite);
        let eoc = indef && p + 2 <= lim && bytes[p] == 0 && bytes[p + 1] == 0;
        if eoc || p >= lim {
            let node = &mut tree.nodes[id];
            if eoc {
                node.content_end = p;
                node.end = p + 2;
            } else if indef {
                node.error = Some(MISSING_EOC.to_string());
            }
            let end = node.end;
            stack.pop();
            match stack.last_mut() {
                Some(parent) => parent.pos = end,
                None => return Ok(end),
            }
            continue;
        }
        let depth = usize::from(tree.nodes[id].depth) + 1;
        match add_element(tree, bytes, p, lim, Some(id), depth, &mut stack) {
            Ok(Added::Leaf) => {
                let child = tree.nodes.len() - 1;
                // A leaf is the last node pushed; with children appended later it is not.
                let end = tree.nodes[*tree.nodes[id].children.last().unwrap_or(&child)].end;
                stack.last_mut().unwrap().pos = end;
            }
            Ok(Added::Pushed) => {}
            Err(()) => {
                let tag = Tag {
                    class: TagClass::Universal,
                    constructed: false,
                    number: 0,
                };
                malformed_node(tree, tag, p..p, p, lim, Some(id), depth, UNREADABLE_CHILD);
                stack.last_mut().unwrap().pos = lim;
            }
        }
    }
    Ok(tree.nodes[first].end)
}

pub fn parse(bytes: &[u8]) -> Result<Tree, ParseError> {
    let mut tree = Tree {
        nodes: Vec::new(),
        roots: Vec::new(),
        trailing_padding: 0,
    };
    let mut pos = 0;
    // Everything from here on is zero padding; computed once to stay linear.
    let data_end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    while pos < bytes.len() {
        if pos >= data_end {
            tree.trailing_padding = bytes.len() - pos;
            break;
        }
        let id = tree.nodes.len();
        match parse_subtree(&mut tree, bytes, pos, bytes.len()) {
            Ok(end) => {
                tree.roots.push(id);
                pos = end;
            }
            Err(()) if tree.roots.is_empty() => {
                return Err(ParseError {
                    offset: pos,
                    message: "unreadable element header".to_string(),
                });
            }
            Err(()) => {
                let tag = Tag {
                    class: TagClass::Universal,
                    constructed: false,
                    number: 0,
                };
                let id = malformed_node(
                    &mut tree,
                    tag,
                    pos..pos,
                    pos,
                    bytes.len(),
                    None,
                    0,
                    TRAILING,
                );
                tree.roots.push(id);
                break;
            }
        }
    }
    if tree.roots.is_empty() {
        return Err(ParseError {
            offset: 0,
            message: "no ASN.1 elements found".to_string(),
        });
    }
    Ok(tree)
}

/// Whether `bytes` are plausibly a (possibly damaged) DER/BER file.
/// Either every root is error-free and roots plus trailing zero padding
/// cover the input, or the first root is truncated and constructed with children and its
/// first-child chain is sound: each node is error-free, or truncated,
/// constructed and itself has a first child to continue with.
pub fn is_plausible_der(bytes: &[u8]) -> bool {
    let Ok(tree) = parse(bytes) else { return false };
    let covered = tree.roots.last().map_or(0, |&r| tree.node(r).end);
    if tree.roots.iter().all(|&r| tree.node(r).error.is_none())
        && covered + tree.trailing_padding == bytes.len()
    {
        return true;
    }
    let mut id = tree.roots[0];
    let root = tree.node(id);
    if !root.truncated || !root.tag.constructed || root.children.is_empty() {
        return false;
    }
    loop {
        let n = tree.node(id);
        if n.error.is_none() {
            return true;
        }
        match n.children.first() {
            Some(&c) if n.truncated && n.tag.constructed => id = c,
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag::TagClass;

    fn hex(s: &str) -> Vec<u8> {
        crate::input::decode_text(s).unwrap().bytes
    }
    fn offs(t: &Tree, id: NodeId) -> (usize, usize, usize, usize) {
        let n = t.node(id);
        (n.start, n.end, n.content_start, n.content_end)
    }
    #[test]
    fn structure_offsets() {
        let t = parse(&hex("30 08 02 01 2A 04 03 61 62 63")).unwrap();
        let r = t.roots[0];
        assert_eq!(t.node(r).children.len(), 2);
        assert_eq!(offs(&t, r), (0, 10, 2, 10));
        assert_eq!(offs(&t, t.node(r).children[0]), (2, 5, 4, 5));
        assert_eq!(offs(&t, t.node(r).children[1]), (5, 10, 7, 10));
        assert_eq!(t.count(), 3);
    }
    #[test]
    fn embedded_octet_and_bit_string() {
        let t = parse(&hex("04 03 02 01 2A")).unwrap();
        assert!(t.node(0).encapsulated);
        assert_eq!(offs(&t, t.node(0).children[0]), (2, 5, 4, 5));
        let t = parse(&hex("03 04 00 02 01 2A")).unwrap();
        assert_eq!(offs(&t, t.node(0).children[0]), (3, 6, 5, 6));
    }
    #[test]
    fn indefinite_length() {
        let t = parse(&hex("30 80 02 01 2A 00 00")).unwrap();
        let r = t.roots[0];
        assert!(t.node(r).indefinite);
        assert_eq!(t.node(r).children.len(), 1);
        assert_eq!(offs(&t, r), (0, 7, 2, 5));
    }
    #[test]
    fn multi_byte_tag() {
        let t = parse(&hex("BF 85 3D 03 02 01 01")).unwrap();
        let n = t.node(0);
        assert_eq!(
            (n.tag.number, n.tag.class, n.tag_bytes.len()),
            (701, TagClass::Context, 3)
        );
        assert_eq!(offs(&t, 0), (0, 7, 4, 7));
    }
    #[test]
    fn truncated_is_malformed_not_panic() {
        let t = parse(&hex("30 03 02 01")).unwrap();
        assert_eq!(
            t.node(0).error.as_deref(),
            Some("Declares 3 bytes, but the data has 2 left.")
        );
    }
    #[test]
    fn missing_end_of_contents_says_so() {
        let t = parse(&hex("30 80 02 01 05")).unwrap();
        assert_eq!(t.node(0).error.as_deref(), Some(MISSING_EOC));
    }
    #[test]
    fn overflow_messages_name_the_parent_and_count_bytes() {
        let t = parse(&hex("30 03 04 05 41")).unwrap();
        assert_eq!(
            t.node(1).error.as_deref(),
            Some("Declares 5 bytes, but its parent has 1 left.")
        );
        let t = parse(&hex("30 02 04 01")).unwrap();
        assert_eq!(
            t.node(1).error.as_deref(),
            Some("Declares 1 byte, but its parent has nothing left.")
        );
    }
    #[test]
    fn trailing_zero_padding_is_ignored() {
        let t = parse(&hex("30 03 02 01 01 00 00 00")).unwrap();
        assert_eq!((t.roots.len(), t.trailing_padding), (1, 3));
    }
    #[test]
    fn parse_never_panics_on_any_prefix() {
        let der = crate::input::decode_input(include_bytes!("../../../assets/samples/X509.cer"))
            .unwrap()
            .bytes;
        for n in 0..=der.len() {
            let _ = parse(&der[..n]);
        }
        for i in 0..der.len() {
            let mut d = der.clone();
            d[i] ^= 0xFF;
            let _ = parse(&d);
        }
    }
    #[test]
    fn node_at_returns_deepest() {
        let t = parse(&hex("30 08 02 01 2A 04 03 61 62 63")).unwrap();
        assert_eq!(t.node_at(4), Some(t.node(0).children[0]));
        assert_eq!(t.node_at(0), Some(0));
    }
    #[test]
    fn long_length_and_primitive_indefinite_are_malformed() {
        let t = parse(&hex("30 85 01 02 03 04 05")).unwrap();
        assert_eq!(t.node(0).error.as_deref(), Some(TOO_LONG));
        let t = parse(&hex("02 80 01 00 00")).unwrap();
        assert_eq!(t.node(0).error.as_deref(), Some(INDEFINITE_PRIMITIVE));
    }
    #[test]
    fn bad_trailing_data_becomes_malformed_root() {
        let t = parse(&hex("02 01 01 30 82")).unwrap();
        assert_eq!(t.roots.len(), 2);
        assert_eq!(t.node(t.roots[1]).error.as_deref(), Some(TRAILING));
        assert!(parse(&hex("30 82")).is_err());
    }
    #[test]
    fn unreadable_child_header_is_malformed_child() {
        let t = parse(&hex("30 02 02 82")).unwrap();
        let c = t.node(t.node(0).children[0]);
        assert_eq!(c.error.as_deref(), Some(UNREADABLE_CHILD));
        assert_eq!(c.end, 4);
    }
    #[test]
    fn paths_siblings_ancestors() {
        let t = parse(&hex("30 08 02 01 2A 04 03 61 62 63")).unwrap();
        let c1 = t.node(0).children[1];
        let p = t.path_of(c1);
        assert_eq!(p.0, vec![0, 1]);
        assert_eq!(t.by_path(&p), Some(c1));
        assert_eq!(t.next_sibling(t.node(0).children[0]), Some(c1));
        assert_eq!(t.next_sibling(c1), None);
        assert_eq!(t.ancestors(c1).collect::<Vec<_>>(), vec![0]);
    }
    #[test]
    fn deep_nesting_does_not_overflow() {
        let mut d = Vec::new();
        for _ in 0..50_000 {
            d.extend([0x30, 0x80]);
        }
        for _ in 0..50_000 {
            d.extend([0, 0]);
        }
        let t = parse(&d).unwrap();
        assert_eq!(t.count(), 50_000);
    }
    #[test]
    fn plausible_der_rules() {
        assert!(is_plausible_der(&hex("30 03 02 01 01 00 00")));
        assert!(
            is_plausible_der(&hex("30 06 02 01 01 02")),
            "cut-off DER is still plausible"
        );
        assert!(!is_plausible_der(b"30 03 02 01 01"));
        assert!(!is_plausible_der(&[0, 0, 0]));
    }
    #[test]
    fn truncated_constructed_keeps_children() {
        let t = parse(&hex("30 06 02 01 01 02")).unwrap();
        let r = t.node(0);
        assert_eq!(
            r.error.as_deref(),
            Some("Declares 6 bytes, but the data has 4 left.")
        );
        assert_eq!(r.children.len(), 2);
        assert!(t.node(r.children[0]).error.is_none());
        assert!(t.node(r.children[1]).error.is_some());
    }
    #[test]
    fn truncated_certificate_keeps_nested_children() {
        let der = crate::input::decode_input(include_bytes!("../../../assets/samples/X509.cer"))
            .unwrap()
            .bytes;
        let cut = &der[..der.len() * 6 / 10];
        let d = crate::input::decode_input(cut).unwrap();
        assert_eq!(d.format, crate::input::InputFormat::Der);
        let t = parse(&d.bytes).unwrap();
        let r = t.node(t.roots[0]);
        assert!(r.error.as_deref().unwrap().starts_with("Declares "));
        assert!(!r.children.is_empty());
        assert!(!t.node(r.children[0]).children.is_empty());
    }
    #[test]
    fn no_roots_is_an_error() {
        assert!(parse(&[0, 0, 0]).is_err());
    }
    #[test]
    fn long_zero_run_is_linear() {
        let mut d = vec![0u8; 1 << 20];
        d.push(1);
        let t = parse(&d).unwrap();
        assert!(!t.roots.is_empty());
        let mut z = vec![0x30, 3, 2, 1, 1];
        z.extend(vec![0u8; 1 << 20]);
        let t = parse(&z).unwrap();
        assert_eq!((t.roots.len(), t.trailing_padding), (1, 1 << 20));
    }
}
