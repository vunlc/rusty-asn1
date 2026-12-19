//! Matches a parsed BER/DER tree against the bundled ASN.1 modules and
//! produces field labels for the nodes that fit.

use std::collections::HashMap;

use super::{Field, Module, TagMode, TaggingDefault, Type, parse_module};
use crate::tag::TagClass;
use crate::tree::{NodeId, Tree};

/// Matching gives up beyond this nesting, which also stops reference cycles.
const MAX_DEPTH: usize = 256;

/// Matcher calls allowed per top-level attempt; bounds work that depth alone does not.
const MAX_STEPS: usize = 2_000_000;

/// Field names assigned to the nodes of one successful match.
#[derive(Debug, Clone, PartialEq)]
pub struct Labels {
    pub type_name: String,
    pub fields: HashMap<NodeId, String>,
}

impl Labels {
    /// Field names from the root down to `id` (inclusive), joined with `.`.
    /// Unnamed nodes are skipped; the result is empty when none is named.
    pub fn path(&self, tree: &Tree, id: NodeId) -> String {
        let mut names: Vec<&str> = Vec::new();
        let mut cur = Some(id);
        while let Some(n) = cur {
            if let Some(name) = self.fields.get(&n) {
                names.push(name);
            }
            cur = tree.nodes.get(n).and_then(|node| node.parent);
        }
        names.reverse();
        names.join(".")
    }
}

/// A set of parsed modules that types can be resolved and matched against.
#[derive(Debug, Clone)]
pub struct SchemaSet {
    pub modules: Vec<Module>,
    /// Type name to (module, type) indices; the first definition wins.
    index: HashMap<String, (usize, usize)>,
}

const BUNDLED: &[&str] = &[
    include_str!("../../../../assets/asn1-modules/KerberosV5.txt"),
    include_str!("../../../../assets/asn1-modules/NIST-SHA2.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS10_RFC2986_PKCS-10.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS12_RFC7292_PKCS-12.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS1_RFC8017_PKCS-1.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS5_RFC8018_PKCS5v2-1.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS8_RFC5958_PKCS-8.txt"),
    include_str!("../../../../assets/asn1-modules/PKCS9_RFC2985_PKCS-9.txt"),
    include_str!("../../../../assets/asn1-modules/RFC3281_PKIXAttributeCertificate.txt"),
    include_str!("../../../../assets/asn1-modules/RFC5280_PKIX1Explicit88.txt"),
    include_str!("../../../../assets/asn1-modules/RFC5280_PKIX1Implicit88.txt"),
    include_str!("../../../../assets/asn1-modules/RFC5652_AttributeCertificateVersion1.txt"),
    include_str!("../../../../assets/asn1-modules/RFC5652_CryptographicMessageSyntax2004.txt"),
    include_str!("../../../../assets/asn1-modules/RFC5915_ECPrivateKey.txt"),
    include_str!("../../../../assets/asn1-modules/UsefulDefinitions.txt"),
];

const KNOWN_ROOTS: &str = include_str!("../../../../assets/asn1-modules/Known_ASN1_Types.txt");

impl SchemaSet {
    /// Builds a set from already parsed modules.
    pub fn new(modules: Vec<Module>) -> Self {
        let mut index = HashMap::new();
        for (mi, m) in modules.iter().enumerate() {
            for (ti, (name, _)) in m.types.iter().enumerate() {
                index.entry(name.clone()).or_insert((mi, ti));
            }
        }
        SchemaSet { modules, index }
    }

    /// Every bundled module; a module that fails to parse is skipped.
    pub fn bundled() -> Self {
        Self::new(
            BUNDLED
                .iter()
                .filter_map(|t| parse_module(t).ok())
                .collect(),
        )
    }

    /// Candidate root types in `Known_ASN1_Types.txt` order, then
    /// `CertificateList` and `CertificationRequest`; unresolvable names are skipped.
    pub fn known_roots(&self) -> Vec<&str> {
        KNOWN_ROOTS
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .chain(["CertificateList", "CertificationRequest"])
            .filter(|n| self.index.contains_key(*n))
            .collect()
    }

    /// The first definition of `name` across the modules, in order.
    pub fn resolve(&self, name: &str) -> Option<&Type> {
        self.resolve_in_module(name).map(|(_, t)| t)
    }

    fn resolve_in_module(&self, name: &str) -> Option<(usize, &Type)> {
        let &(mi, ti) = self.index.get(name)?;
        Some((mi, &self.modules[mi].types[ti].1))
    }

    /// Matches the node `root` against the named type.
    pub fn match_type(
        &self,
        type_name: &str,
        tree: &Tree,
        _bytes: &[u8],
        root: NodeId,
    ) -> Option<Labels> {
        let (mi, ty) = self.resolve_in_module(type_name)?;
        if root >= tree.nodes.len() {
            return None;
        }
        let mut m = Matcher {
            set: self,
            tree,
            root,
            fields: HashMap::new(),
            log: Vec::new(),
            steps: 0,
        };
        if m.matches(mi, ty, root, false, 0) && m.steps <= MAX_STEPS {
            Some(Labels {
                type_name: type_name.to_string(),
                fields: m.fields,
            })
        } else {
            None
        }
    }

    /// The first full match over `known_roots`.
    pub fn auto_label(&self, tree: &Tree, bytes: &[u8], root: NodeId) -> Option<Labels> {
        self.known_roots()
            .into_iter()
            .find_map(|n| self.match_type(n, tree, bytes, root))
    }
}

struct Matcher<'a> {
    set: &'a SchemaSet,
    tree: &'a Tree,
    root: NodeId,
    fields: HashMap<NodeId, String>,
    /// Nodes labelled so far, in order, so a failed attempt can be undone.
    log: Vec<NodeId>,
    /// Calls to `matches` so far; the attempt fails once it passes `MAX_STEPS`.
    steps: usize,
}

impl<'a> Matcher<'a> {
    /// Records a name for `id`. The root never gets one. A node can be named
    /// twice (CHOICE alternative, then the enclosing field); the later,
    /// field name takes precedence over the alternative name.
    fn label(&mut self, id: NodeId, name: &str) {
        if id == self.root {
            return;
        }
        self.fields.insert(id, name.to_string());
        self.log.push(id);
    }

    fn rollback(&mut self, mark: usize) {
        for id in self.log.drain(mark..) {
            self.fields.remove(&id);
        }
    }

    /// Matches `ty` (defined in module `mi`) against `id`. When `tag_ok` the
    /// node's class and number were already checked by an implicit tag.
    fn matches(&mut self, mi: usize, ty: &'a Type, id: NodeId, tag_ok: bool, depth: usize) -> bool {
        self.steps += 1;
        if depth > MAX_DEPTH || self.steps > MAX_STEPS {
            return false;
        }
        let mark = self.log.len();
        let ok = self.matches_inner(mi, ty, id, tag_ok, depth);
        if !ok {
            self.rollback(mark);
        }
        ok
    }

    fn matches_inner(
        &mut self,
        mi: usize,
        ty: &'a Type,
        id: NodeId,
        tag_ok: bool,
        depth: usize,
    ) -> bool {
        let tree = self.tree;
        let node = tree.node(id);
        let d = depth + 1;
        match ty {
            Type::Any => true,
            Type::Reference(name) => match self.set.resolve_in_module(name) {
                Some((m2, t2)) => self.matches(m2, t2, id, tag_ok, d),
                None => true,
            },
            _ if node.error.is_some() => false,
            Type::Builtin(t) => {
                tag_ok || (node.tag.class == TagClass::Universal && node.tag.number == t.number)
            }
            Type::Sequence(fields) | Type::Set(fields) => {
                let want = if matches!(ty, Type::Sequence(_)) {
                    16
                } else {
                    17
                };
                let tag_matches =
                    tag_ok || (node.tag.class == TagClass::Universal && node.tag.number == want);
                tag_matches
                    && node.tag.constructed
                    && !node.encapsulated
                    && self.match_fields(mi, fields, id, d)
            }
            Type::SequenceOf(elem) | Type::SetOf(elem) => {
                let want = if matches!(ty, Type::SequenceOf(_)) {
                    16
                } else {
                    17
                };
                let tag_matches =
                    tag_ok || (node.tag.class == TagClass::Universal && node.tag.number == want);
                if !(tag_matches && node.tag.constructed && !node.encapsulated) {
                    return false;
                }
                node.children
                    .iter()
                    .all(|&c| self.matches(mi, elem, c, false, d))
            }
            Type::Choice(alts) => {
                for alt in alts {
                    if self.matches(mi, &alt.ty, id, tag_ok, d) {
                        self.label(id, &alt.name);
                        return true;
                    }
                }
                false
            }
            Type::Tagged {
                class,
                number,
                mode,
                inner,
            } => {
                if !tag_ok && !(node.tag.class == *class && node.tag.number == *number) {
                    return false;
                }
                let explicit = match mode {
                    Some(TagMode::Explicit) => true,
                    Some(TagMode::Implicit) => false,
                    None => self.module_default_explicit(mi) || self.forces_explicit(inner),
                };
                // `[UNIVERSAL n]` appears in the bundled PKCS#8 module to mean the
                // universal type itself, whose content may be an encapsulated value.
                if *class == TagClass::Universal {
                    if explicit && node.encapsulated {
                        let mark = self.log.len();
                        let ok = node.children.len() == 1
                            && self.matches(mi, inner, node.children[0], false, d);
                        self.rollback(mark);
                        return ok;
                    }
                    return self.matches(mi, inner, id, true, d);
                }
                // A tag already consumed by an enclosing implicit tag is
                // replaced; only the structure below it remains to be checked.
                if explicit {
                    node.tag.constructed
                        && !node.encapsulated
                        && node.children.len() == 1
                        && self.matches(mi, inner, node.children[0], false, d)
                } else {
                    self.matches(mi, inner, id, true, d)
                }
            }
        }
    }

    fn match_fields(&mut self, mi: usize, fields: &'a [Field], id: NodeId, depth: usize) -> bool {
        let tree = self.tree;
        let children = &tree.node(id).children;
        let mut next = 0;
        for f in fields {
            if next < children.len() && self.matches(mi, &f.ty, children[next], false, depth) {
                self.label(children[next], &f.name);
                next += 1;
            } else if !(f.optional || f.has_default) {
                return false;
            }
        }
        next == children.len()
    }

    fn module_default_explicit(&self, mi: usize) -> bool {
        self.set.modules[mi].tagging == TaggingDefault::Explicit
    }

    /// X.680 31.2.7: tags on CHOICE, open types and unresolved references are explicit.
    fn forces_explicit(&self, mut ty: &'a Type) -> bool {
        for _ in 0..MAX_DEPTH {
            match ty {
                Type::Choice(_) | Type::Any => return true,
                Type::Reference(name) => match self.set.resolve_in_module(name) {
                    Some((_, t)) => ty = t,
                    None => return true,
                },
                _ => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(name: &str) -> (Tree, Vec<u8>) {
        let raw = std::fs::read(format!(
            "{}/../../assets/samples/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let b = crate::input::decode_input(&raw).unwrap().bytes;
        (crate::parse::parse(&b).unwrap(), b)
    }

    #[test]
    fn certificate_is_labelled() {
        let (t, b) = load("X509.cer");
        let s = SchemaSet::bundled();
        let l = s.auto_label(&t, &b, t.roots[0]).unwrap();
        assert_eq!(l.type_name, "Certificate");
        let tbs = t.node(t.roots[0]).children[0];
        assert_eq!(l.fields[&tbs], "tbsCertificate");
        let serial = t
            .node(tbs)
            .children
            .iter()
            .copied()
            .find(|c| l.fields.get(c).map(String::as_str) == Some("serialNumber"));
        assert!(serial.is_some());
    }

    #[test]
    fn key_files_are_labelled() {
        let s = SchemaSet::bundled();
        for (f, want) in [
            ("PKCS1_RSA_PRIVATE.pem", "RSAPrivateKey"),
            ("PKCS8_EC_PRIVATE.pem", "PrivateKeyInfo"),
            ("PKCS12.pfx", "PFX"),
            ("X509_CRL.crl", "CertificateList"),
        ] {
            let (t, b) = load(f);
            assert_eq!(
                s.auto_label(&t, &b, t.roots[0]).map(|l| l.type_name),
                Some(want.to_string()),
                "{f}"
            );
        }
    }

    #[test]
    fn null_matches_nothing() {
        let b = vec![0x05, 0x00];
        let t = crate::parse::parse(&b).unwrap();
        assert!(SchemaSet::bundled().auto_label(&t, &b, 0).is_none());
    }

    #[test]
    fn path_reaches_not_before() {
        let (t, b) = load("X509.cer");
        let s = SchemaSet::bundled();
        let l = s.auto_label(&t, &b, t.roots[0]).unwrap();
        let id = t
            .preorder()
            .find(|&n| l.fields.get(&n).map(String::as_str) == Some("notBefore"))
            .unwrap();
        assert_eq!(l.path(&t, id), "tbsCertificate.validity.notBefore");
        assert_eq!(l.path(&t, t.roots[0]), "");
    }

    #[test]
    fn crl_labels_quickly() {
        let (t, b) = load("X509_CRL.crl");
        let s = SchemaSet::bundled();
        let start = std::time::Instant::now();
        let l = s.auto_label(&t, &b, t.roots[0]).unwrap();
        let took = start.elapsed();
        eprintln!("CRL nodes {} labelled in {took:?}", t.count());
        assert_eq!(l.type_name, "CertificateList");
        assert!(took.as_secs_f64() < 2.0, "{took:?}");
    }

    #[test]
    fn signed_data_is_content_info() {
        let (t, b) = load("PKCS7_SignedData.txt");
        let l = SchemaSet::bundled().auto_label(&t, &b, t.roots[0]).unwrap();
        assert_eq!(l.type_name, "ContentInfo");
    }

    fn custom(src: &str) -> SchemaSet {
        SchemaSet::new(vec![parse_module(src).unwrap()])
    }

    const HAND: &str = "M DEFINITIONS IMPLICIT TAGS ::= BEGIN
        T ::= SEQUENCE {
            a INTEGER OPTIONAL,
            b BOOLEAN DEFAULT FALSE,
            c [0] OCTET STRING,
            d [1] EXPLICIT UTF8String,
            e CHOICE { n NULL, i INTEGER, s SEQUENCE { x INTEGER, y INTEGER } } }
        END";

    fn names(l: &Labels, t: &Tree) -> Vec<String> {
        t.preorder()
            .filter_map(|n| l.fields.get(&n).cloned())
            .collect()
    }

    #[test]
    fn hand_made_module() {
        let s = custom(HAND);
        // a and b absent; [0] implicit, [1] explicit, CHOICE picks the SEQUENCE.
        let b = [
            0x30, 0x10, 0x80, 0x01, 0x78, 0xa1, 0x03, 0x0c, 0x01, 0x79, 0x30, 0x06, 0x02, 0x01,
            0x01, 0x02, 0x01, 0x02,
        ];
        let t = crate::parse::parse(&b).unwrap();
        let l = s.match_type("T", &t, &b, 0).unwrap();
        assert_eq!(names(&l, &t), ["c", "d", "e", "x", "y"]);

        // a present (INTEGER), b present (BOOLEAN), CHOICE picks INTEGER.
        let b = [
            0x30, 0x11, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x80, 0x01, 0x78, 0xa1, 0x03, 0x0c,
            0x01, 0x79, 0x02, 0x01, 0x07,
        ];
        let t = crate::parse::parse(&b).unwrap();
        let l = s.match_type("T", &t, &b, 0).unwrap();
        assert_eq!(names(&l, &t), ["a", "b", "c", "d", "e"]);

        // [1] given as implicit encoding (primitive) must not match the explicit tag.
        let b = [0x30, 0x0b, 0x80, 0x01, 0x78, 0x81, 0x01, 0x79, 0x05, 0x00];
        let t = crate::parse::parse(&b).unwrap();
        assert!(s.match_type("T", &t, &b, 0).is_none());
    }

    #[test]
    fn failed_alternative_leaves_no_labels() {
        let s = custom(
            "M DEFINITIONS EXPLICIT TAGS ::= BEGIN
            T ::= CHOICE { first SEQUENCE { p INTEGER, q INTEGER, r INTEGER }, second SEQUENCE { u INTEGER, v INTEGER, w BOOLEAN } }
            END",
        );
        // INTEGER INTEGER BOOLEAN: `first` labels p and q before failing on r.
        let b = [
            0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x01, 0x01, 0xff,
        ];
        let t = crate::parse::parse(&b).unwrap();
        let l = s.match_type("T", &t, &b, 0).unwrap();
        assert_eq!(names(&l, &t), ["u", "v", "w"]);
        assert!(!l.fields.values().any(|v| v == "p" || v == "q"));
    }

    #[test]
    fn reference_cycle_terminates() {
        let s = custom("M DEFINITIONS ::= BEGIN A ::= B B ::= A END");
        let b = [0x05, 0x00];
        let t = crate::parse::parse(&b).unwrap();
        assert!(s.match_type("A", &t, &b, 0).is_none());
    }

    #[test]
    fn choice_root_is_unlabelled() {
        let s = custom("M DEFINITIONS ::= BEGIN T ::= CHOICE { n NULL, i INTEGER } END");
        let b = [0x05, 0x00];
        let t = crate::parse::parse(&b).unwrap();
        let l = s.match_type("T", &t, &b, 0).unwrap();
        assert!(!l.fields.contains_key(&0));
        assert_eq!(l.path(&t, 0), "");
    }

    #[test]
    fn branching_cycle_terminates() {
        let s = custom("M DEFINITIONS ::= BEGIN A ::= CHOICE { x A, y A } END");
        let b = [0x05, 0x00];
        let t = crate::parse::parse(&b).unwrap();
        let start = std::time::Instant::now();
        assert!(s.match_type("A", &t, &b, 0).is_none());
        assert!(start.elapsed().as_secs_f64() < 1.0, "{:?}", start.elapsed());
    }
}
