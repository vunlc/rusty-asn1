//! Tree search over node names, previews and dotted OIDs.

use crate::oid::{OidRegistry, decode_oid};
use crate::tag::NodeFamily;
use crate::tree::{NodeId, Tree};
use crate::value::{ViewOptions, preview};

/// Pre-order ids whose display name, preview or dotted OID contains `query`
/// (case-insensitive). An empty query matches nothing.
pub fn find(
    tree: &Tree,
    bytes: &[u8],
    oids: &OidRegistry,
    opts: &ViewOptions,
    query: &str,
) -> Vec<NodeId> {
    let q = query.to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    tree.preorder()
        .filter(|&id| {
            let node = tree.node(id);
            if node.tag.display_name().to_lowercase().contains(&q) {
                return true;
            }
            if preview(tree, bytes, id, oids, opts)
                .to_lowercase()
                .contains(&q)
            {
                return true;
            }
            if node.family() == NodeFamily::Oid && node.error.is_none() && node.tag.number == 6 {
                let end = node.content_end.min(bytes.len());
                let start = node.content_start.min(end);
                if let Ok(d) = decode_oid(&bytes[start..end]) {
                    return d.contains(&q);
                }
            }
            false
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::ViewOptions;

    fn tree(h: &str) -> (Vec<u8>, Tree) {
        let b = crate::input::decode_text(h).unwrap().bytes;
        let t = crate::parse::parse(&b).unwrap();
        (b, t)
    }

    #[test]
    fn search_finds_oid_by_name() {
        let o = OidRegistry::builtin();
        let (b, t) = tree("30 05 06 03 55 04 03");
        assert_eq!(
            find(&t, &b, &o, &ViewOptions::default(), "COMMONname"),
            vec![1]
        );
    }

    #[test]
    fn search_by_type_dotted_and_empty() {
        let o = OidRegistry::builtin();
        let v = ViewOptions::default();
        let (b, t) = tree("30 05 06 03 55 04 03");
        assert_eq!(find(&t, &b, &o, &v, "sequence"), vec![0]);
        assert_eq!(find(&t, &b, &o, &v, "2.5.4"), vec![1]);
        assert!(find(&t, &b, &o, &v, "").is_empty());
    }
}
