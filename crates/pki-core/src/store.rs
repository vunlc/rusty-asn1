//! Where path building finds certificates: sources of intermediates and the
//! set of trust anchors.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::cert::Certificate;
use crate::name::NameKey;

/// A place path building can look for issuers. M3's workspace becomes one more
/// source next to the pools built from open documents and fetched files.
///
/// # Contract
///
/// Every source, M3's workspace included, must keep two promises that
/// validation relies on:
///
/// - [`issuers_of`](CertSource::issuers_of) depends only on `cert`'s issuer
///   name: two certificates whose issuer names match (RFC 5280 §7.1) get the
///   same answer. Path building shares one lookup by every certificate with
///   a matching issuer name (`build::LookupCache`), and the separate CRL
///   signer search caches its result by issuer name.
/// - Within one validation it is deterministic: asked again, it gives the
///   same certificates in the same order. So it must not change, or do I/O
///   whose result may differ, while a validation runs; snapshot first.
pub trait CertSource: Send + Sync {
    /// Where the certificates come from, shown next to each certificate of a path.
    fn label(&self) -> &str;

    /// Every certificate whose subject matches `cert`'s issuer (RFC 5280 §7.1).
    /// Key identifiers play no part here: name matching decides.
    fn issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>>;
}

/// Certificates deduplicated by SHA-256 fingerprint, in insertion order. Two
/// certificates that share a key (and so a subject key identifier) are still
/// two certificates. Indexed by subject name, so finding issuers costs the
/// number of matches, not the size of the set.
#[derive(Default)]
struct Deduped {
    certs: Vec<Arc<Certificate>>,
    index: HashMap<[u8; 32], usize>,
    by_subject: HashMap<NameKey, Vec<usize>>,
}

impl Deduped {
    fn new(certs: Vec<Arc<Certificate>>) -> Self {
        let mut out = Deduped::default();
        for cert in certs {
            out.push(cert);
        }
        out
    }

    fn push(&mut self, cert: Arc<Certificate>) {
        if let Entry::Vacant(slot) = self.index.entry(cert.fingerprint_sha256()) {
            slot.insert(self.certs.len());
            self.by_subject
                .entry(cert.subject.match_key())
                .or_default()
                .push(self.certs.len());
            self.certs.push(cert);
        }
    }

    fn get(&self, fingerprint: &[u8; 32]) -> Option<&Arc<Certificate>> {
        self.index.get(fingerprint).map(|&i| &self.certs[i])
    }

    /// In insertion order. The index only narrows the search; `matches`
    /// still decides.
    fn issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>> {
        let Some(indices) = self.by_subject.get(&cert.issuer.match_key()) else {
            return Vec::new();
        };
        indices
            .iter()
            .map(|&i| &self.certs[i])
            .filter(|c| c.subject.matches(&cert.issuer))
            .cloned()
            .collect()
    }
}

/// A labelled set of certificates offered as intermediates, deduplicated by
/// SHA-256 fingerprint.
pub struct CertPool {
    label: String,
    certs: Deduped,
}

impl CertPool {
    pub fn new(label: impl Into<String>, certs: Vec<Arc<Certificate>>) -> Self {
        CertPool {
            label: label.into(),
            certs: Deduped::new(certs),
        }
    }

    pub fn certs(&self) -> &[Arc<Certificate>] {
        &self.certs.certs
    }

    /// Adds `cert` unless a certificate with the same SHA-256 is already here.
    pub fn push(&mut self, cert: Arc<Certificate>) {
        self.certs.push(cert);
    }
}

impl CertSource for CertPool {
    fn label(&self) -> &str {
        &self.label
    }

    fn issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>> {
        self.certs.issuers_of(cert)
    }
}

/// The certificates the user trusts, deduplicated by SHA-256 fingerprint.
///
/// Some may be trusted for TLS only: the operating system's trust store
/// lists roots trusted for websites, so its roots anchor only
/// [`Purpose::TlsServer`], [`Purpose::TlsClient`] and [`Purpose::Any`].
///
/// [`Purpose::TlsServer`]: crate::validate::Purpose::TlsServer
/// [`Purpose::TlsClient`]: crate::validate::Purpose::TlsClient
/// [`Purpose::Any`]: crate::validate::Purpose::Any
pub struct TrustAnchors {
    label: String,
    certs: Deduped,
    /// Fingerprints of the anchors trusted for TLS only.
    tls_only: HashSet<[u8; 32]>,
}

impl TrustAnchors {
    pub fn new(label: impl Into<String>, certs: Vec<Arc<Certificate>>) -> Self {
        TrustAnchors {
            label: label.into(),
            certs: Deduped::new(certs),
            tls_only: HashSet::new(),
        }
    }

    /// Anchors trusted for TLS only, such as the OS trust store's roots.
    pub fn new_tls_only(label: impl Into<String>, certs: Vec<Arc<Certificate>>) -> Self {
        let tls_only = certs.iter().map(|c| c.fingerprint_sha256()).collect();
        TrustAnchors {
            tls_only,
            ..TrustAnchors::new(label, certs)
        }
    }

    /// Whether `cert` is an anchor trusted for TLS only.
    pub fn is_tls_only(&self, cert: &Certificate) -> bool {
        self.tls_only.contains(&cert.fingerprint_sha256())
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn certs(&self) -> &[Arc<Certificate>] {
        &self.certs.certs
    }

    /// Whether this exact certificate (by SHA-256) is an anchor.
    pub fn contains(&self, cert: &Certificate) -> bool {
        self.get(&cert.fingerprint_sha256()).is_some()
    }

    /// The anchor with this SHA-256 fingerprint.
    pub(crate) fn get(&self, fingerprint: &[u8; 32]) -> Option<&Arc<Certificate>> {
        self.certs.get(fingerprint)
    }

    /// Every anchor whose subject matches `cert`'s issuer.
    pub fn issuers_of(&self, cert: &Certificate) -> Vec<Arc<Certificate>> {
        self.certs.issuers_of(cert)
    }

    /// Both sets of anchors under a new label: `self`'s first, then those of
    /// `other` that are not already present. An anchor is trusted for TLS
    /// only when every set that has it says so.
    pub fn merge(self, other: TrustAnchors, label: String) -> TrustAnchors {
        let in_both = |fp: &[u8; 32], set: &TrustAnchors| set.get(fp).is_some();
        let mut tls_only: HashSet<[u8; 32]> = self
            .tls_only
            .iter()
            .filter(|fp| !in_both(fp, &other) || other.tls_only.contains(*fp))
            .copied()
            .collect();
        tls_only.extend(
            other
                .tls_only
                .iter()
                .filter(|fp| !in_both(fp, &self))
                .copied(),
        );
        let mut certs = self.certs;
        for cert in other.certs.certs {
            certs.push(cert);
        }
        TrustAnchors {
            label,
            certs,
            tls_only,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::fixture;

    fn c(f: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(f)).unwrap())
    }

    fn names(certs: &[Arc<Certificate>]) -> Vec<String> {
        certs.iter().map(|c| c.display_name()).collect()
    }

    #[test]
    fn pool_dedupes_by_fingerprint_not_by_key() {
        // leaf.pem and leaf-revoked.pem share a key and so a subject key id.
        let leaf = c("leaf.pem");
        let revoked = c("leaf-revoked.pem");
        assert_eq!(leaf.subject_key_id(), revoked.subject_key_id());
        let mut pool = CertPool::new("p", vec![leaf, revoked, c("leaf.pem")]);
        pool.push(c("leaf.pem"));
        pool.push(c("int.pem"));
        pool.push(c("int.pem"));
        assert_eq!(
            names(pool.certs()),
            [
                "api.example.test",
                "revoked.example.test",
                "Rusty Test Issuing CA"
            ]
        );
        assert_eq!(pool.label(), "p");
    }

    #[test]
    fn pool_issuers_match_by_name() {
        let pool = CertPool::new(
            "p",
            vec![
                c("root.pem"),
                c("int-nc.pem"),
                c("int.pem"),
                c("int2.pem"),
                c("leaf.pem"),
            ],
        );
        assert_eq!(
            names(&pool.issuers_of(&c("leaf.pem"))),
            ["Rusty Test Issuing CA"]
        );
        assert_eq!(
            names(&pool.issuers_of(&c("leaf2.pem"))),
            ["Rusty Test Sub CA"]
        );
        assert_eq!(
            names(&pool.issuers_of(&c("int.pem"))),
            ["Rusty Test Root CA"]
        );
        // A self-issued root is its own issuer; the builder's loop check, not
        // the pool, keeps it out of its own path.
        assert_eq!(
            names(&pool.issuers_of(&c("root.pem"))),
            ["Rusty Test Root CA"]
        );
        assert!(pool.issuers_of(&c("old-1950.pem")).is_empty());
    }

    #[test]
    fn pushed_certificates_are_found_as_issuers_in_order() {
        let mut pool = CertPool::new("p", vec![c("int-nc.pem")]);
        assert!(pool.issuers_of(&c("leaf.pem")).is_empty());
        pool.push(c("int.pem"));
        pool.push(c("old-1950.pem"));
        // Named like the issuing CA, but a different certificate.
        let int = c("int.pem");
        let mut twin = (*c("int2.pem")).clone();
        twin.subject = int.subject.clone();
        pool.push(Arc::new(twin));
        let found = pool.issuers_of(&c("leaf.pem"));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].fingerprint_sha256(), int.fingerprint_sha256());
        assert_eq!(
            found[1].fingerprint_sha256(),
            pool.certs()[3].fingerprint_sha256()
        );
    }

    #[test]
    fn anchors_contains_by_fingerprint() {
        let anchors = TrustAnchors::new("t", vec![c("leaf.pem"), c("root.pem"), c("root.pem")]);
        assert_eq!(anchors.label(), "t");
        assert_eq!(anchors.certs().len(), 2);
        assert!(anchors.contains(&c("root.pem")));
        assert!(anchors.contains(&c("leaf.pem")));
        // Same key and issuer as leaf.pem, but a different certificate.
        assert!(!anchors.contains(&c("leaf-revoked.pem")));
        assert_eq!(
            names(&anchors.issuers_of(&c("int.pem"))),
            ["Rusty Test Root CA"]
        );
        assert!(anchors.issuers_of(&c("leaf2.pem")).is_empty());
    }

    #[test]
    fn merge_keeps_order_and_dedupes() {
        let a = TrustAnchors::new("OS trust store", vec![c("root.pem"), c("int.pem")]);
        let b = TrustAnchors::new("anchors.pem", vec![c("int.pem"), c("old-1950.pem")]);
        let m = a.merge(b, "OS trust store + anchors.pem".to_string());
        assert_eq!(m.label(), "OS trust store + anchors.pem");
        assert_eq!(
            names(m.certs()),
            ["Rusty Test Root CA", "Rusty Test Issuing CA", "Old 1950"]
        );
        assert!(m.contains(&c("old-1950.pem")));
        assert!(!m.is_tls_only(&c("root.pem")));
    }

    #[test]
    fn tls_only_anchors_stay_tls_only_unless_also_chosen() {
        let os = || TrustAnchors::new_tls_only("OS trust store", vec![c("root.pem"), c("int.pem")]);
        assert!(os().is_tls_only(&c("root.pem")));
        assert!(!TrustAnchors::new("t", vec![c("root.pem")]).is_tls_only(&c("root.pem")));
        // A root the user also chose in a file is trusted for every purpose,
        // whichever side of the merge it is on.
        let file = || TrustAnchors::new("anchors.pem", vec![c("int.pem"), c("old-1950.pem")]);
        for m in [
            os().merge(file(), "both".into()),
            file().merge(os(), "both".into()),
        ] {
            assert!(m.is_tls_only(&c("root.pem")));
            assert!(!m.is_tls_only(&c("int.pem")));
            assert!(!m.is_tls_only(&c("old-1950.pem")));
        }
    }
}
