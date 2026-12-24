//! Which certificate of a set issued each of the others, for showing them as
//! a hierarchy. Certificates are linked by the issuer's public key, never by
//! name alone: two CAs can share a name.
//!
//! A link is where a certificate belongs, not a verdict on it: only
//! [`validate`](crate::validate::validate) says whether it is valid.

use std::collections::HashMap;
use std::sync::Arc;

use crate::cert::Certificate;
use crate::name::NameKey;
use crate::workspace::SignedData;

/// The most possible issuers looked at for one certificate.
const MAX_CANDIDATES: usize = 16;
/// The most signatures checked for one set. Past it, a certificate whose
/// issuer only its signature can tell is left without one.
const MAX_VERIFICATIONS: usize = 1024;

/// For each certificate, the index of the one in `certs` that issued it;
/// `None` for a self-signed one and when the issuer isn't there.
///
/// The authority key identifier is looked up among the other certificates'
/// key ids: the SHA-1 of the public key, and the subject key identifier for
/// CAs that make theirs another way. A certificate without one, or whose
/// identifier nobody has, is linked to the certificate with its issuer's name
/// whose public key verifies its signature.
///
/// Of several certificates that fit (a CA and its renewal share a key), one
/// whose key verifies the signature is preferred, then one with the issuer's
/// name, then one that was valid when the certificate was issued, then the
/// first.
pub fn issuers(certs: &[Arc<Certificate>]) -> Vec<Option<usize>> {
    issuers_counted(certs, &mut 0)
}

/// [`issuers`], also counting the candidates looked at in `work`.
fn issuers_counted(certs: &[Arc<Certificate>], work: &mut usize) -> Vec<Option<usize>> {
    let mut by_key_id: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
    let mut by_name: HashMap<NameKey, Vec<usize>> = HashMap::new();
    for (i, c) in certs.iter().enumerate() {
        let computed = c.spki.key_sha1().to_vec();
        if let Some(stated) = c.subject_key_id().filter(|id| *id != computed) {
            by_key_id.entry(stated).or_default().push(i);
        }
        by_key_id.entry(computed).or_default().push(i);
        by_name.entry(c.subject.match_key()).or_default().push(i);
    }
    let mut verifications = 0;
    let mut issuer_of = |i: usize| {
        let c = &certs[i];
        let aki = c.authority_key_id();
        let self_issued = c.is_self_issued();
        let names_itself = |id: &Vec<u8>| {
            c.spki.key_sha1().as_slice() == id.as_slice() || c.subject_key_id().as_ref() == Some(id)
        };
        if self_issued && aki.as_ref().is_some_and(names_itself) {
            return None;
        }
        let mut others = |found: Option<&Vec<usize>>| -> Vec<usize> {
            let found: Vec<usize> = found
                .into_iter()
                .flatten()
                .copied()
                .filter(|&j| j != i)
                .take(MAX_CANDIDATES)
                .collect();
            *work += found.len();
            found
        };
        // Whether each candidate's key verifies the signature; each distinct key is tried once.
        let mut tried: Vec<(&[u8], bool)> = Vec::new();
        let mut verifies = |j: usize| {
            let key = &certs[j].spki;
            if let Some((_, known)) = tried.iter().find(|(der, _)| *der == key.der) {
                return *known;
            }
            let valid = verifications < MAX_VERIFICATIONS && {
                verifications += 1;
                SignedData::of_cert(c).verified_by(key)
            };
            tried.push((&key.der, valid));
            valid
        };

        let mut fits = others(aki.as_ref().and_then(|id| by_key_id.get(id)));
        // Certificates that all share one key need no signature check to tell them apart.
        if fits
            .iter()
            .any(|&j| certs[j].spki.der != certs[fits[0]].spki.der)
            && fits.iter().any(|&j| verifies(j))
        {
            fits.retain(|&j| verifies(j));
        }
        if fits.is_empty() {
            fits = others(by_name.get(&c.issuer.match_key()));
            if !fits.is_empty() && self_issued && verifies(i) {
                return None;
            }
            fits.retain(|&j| verifies(j));
        }
        fits.into_iter().min_by_key(|&j| {
            let ca = &certs[j];
            let valid_then = ca.not_before <= c.not_before && c.not_before <= ca.not_after;
            // `false` sorts first, and the first of equals wins.
            (!ca.subject.matches(&c.issuer), !valid_then)
        })
    };
    (0..certs.len()).map(&mut issuer_of).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oids;
    use crate::test_util::fixture;

    fn c(file: &str) -> Arc<Certificate> {
        altered(file, |_| {})
    }

    /// A fixture with some fields changed. Its signature still covers the
    /// original bytes, so it verifies as before.
    fn altered(file: &str, change: impl FnOnce(&mut Certificate)) -> Arc<Certificate> {
        let mut cert = Certificate::from_der(&fixture(file)).unwrap();
        change(&mut cert);
        Arc::new(cert)
    }

    fn without(cert: &mut Certificate, oid: const_oid::ObjectIdentifier) {
        cert.extensions.retain(|e| e.oid != oid);
    }

    #[test]
    fn a_chain_in_any_order_is_linked() {
        let certs = [
            c("leaf.pem"),
            c("root.pem"),
            c("int.pem"),
            c("leaf2.pem"),
            c("int2.pem"),
        ];
        assert_eq!(issuers(&certs), [Some(2), None, Some(1), Some(4), Some(2)]);
        assert_eq!(issuers(&[]), []);
    }

    #[test]
    fn the_key_links_whatever_the_name() {
        let int = c("int.pem");
        let renamed = altered("int.pem", |x| x.subject = c("old-1950.pem").subject.clone());
        assert_eq!(issuers(&[c("leaf.pem"), renamed]), [Some(1), None]);
        let impostor = altered("int2.pem", |x| x.subject = int.subject.clone());
        assert_eq!(issuers(&[c("leaf.pem"), impostor]), [None, None]);
    }

    #[test]
    fn the_key_id_is_computed_when_the_ca_does_not_state_it() {
        let int = altered("int.pem", |x| without(x, oids::SUBJECT_KEY_IDENTIFIER));
        assert_eq!(issuers(&[c("leaf.pem"), int])[0], Some(1));
    }

    #[test]
    fn a_copied_key_id_loses_to_the_key_that_signed() {
        let int = c("int.pem");
        let copy = altered("int2.pem", |x| {
            x.subject = int.subject.clone();
            without(x, oids::SUBJECT_KEY_IDENTIFIER);
            x.extensions.push(
                int.extension(&oids::SUBJECT_KEY_IDENTIFIER)
                    .unwrap()
                    .clone(),
            );
        });
        assert_eq!(issuers(&[c("leaf.pem"), copy, int])[0], Some(2));
    }

    #[test]
    fn without_a_key_id_the_signature_decides() {
        let leaf = altered("leaf.pem", |x| without(x, oids::AUTHORITY_KEY_IDENTIFIER));
        let impostor = altered("int2.pem", |x| x.subject = c("int.pem").subject.clone());
        let certs = [leaf.clone(), impostor.clone(), c("int.pem")];
        assert_eq!(issuers(&certs)[0], Some(2));
        assert_eq!(issuers(&[leaf, impostor])[0], None);
    }

    #[test]
    fn a_renewed_root_is_a_root_of_its_own() {
        let bare = |x: &mut Certificate| {
            without(x, oids::AUTHORITY_KEY_IDENTIFIER);
            without(x, oids::SUBJECT_KEY_IDENTIFIER);
        };
        assert_eq!(issuers(&[c("root.pem"), c("root.pem")]), [None, None]);
        let twins = [altered("root.pem", bare), altered("root.pem", bare)];
        assert_eq!(issuers(&twins), [None, None]);
    }

    #[test]
    fn a_renewed_ca_keeps_only_what_it_issued() {
        let leaf = c("leaf.pem");
        let renewed = altered("int.pem", |x| {
            x.not_before = leaf.not_before + chrono::Duration::days(30)
        });
        assert_eq!(
            issuers(&[leaf.clone(), renewed.clone(), c("int.pem")])[0],
            Some(2)
        );
        // It has the same key, so it still links when the old one isn't there.
        assert_eq!(issuers(&[leaf, renewed])[0], Some(1));
    }

    #[test]
    fn many_certificates_sharing_a_key_cost_bounded_work() {
        let n = 2_000;
        let no_aki = altered("leaf.pem", |x| without(x, oids::AUTHORITY_KEY_IDENTIFIER));
        let mut certs = vec![c("int.pem"); n];
        certs.extend(vec![c("leaf.pem"); n]);
        certs.extend(vec![no_aki; 50]);
        let (mut work, before) = (0, crate::sig::verify_calls());
        let links = issuers_counted(&certs, &mut work);
        assert!(links[n..].iter().all(|l| *l == Some(0)));
        assert!(work <= MAX_CANDIDATES * certs.len(), "{work}");
        // Only the certificates without a key id need a signature check, one each.
        assert_eq!(crate::sig::verify_calls() - before, 50);
    }
}
