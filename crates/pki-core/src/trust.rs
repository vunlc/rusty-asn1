//! Where trust anchors come from: the operating system's store, a fixed list,
//! or a file the user chose.

use std::sync::Arc;

use crate::cert::Certificate;
use crate::source::extract_input;

/// Loads trust anchors. Injectable so tests never read the real OS store.
pub trait RootsProvider: Send + Sync {
    fn load(&self) -> Result<Vec<Arc<Certificate>>, String>;
}

/// The operating system's trust store, read through `rustls-native-certs`.
pub struct OsRoots;

impl RootsProvider for OsRoots {
    /// Certificates that don't parse are skipped. Fails only when nothing
    /// loaded and the store reported errors.
    fn load(&self) -> Result<Vec<Arc<Certificate>>, String> {
        let found = rustls_native_certs::load_native_certs();
        let certs: Vec<Arc<Certificate>> = found
            .certs
            .iter()
            .filter_map(|der| Certificate::from_der(der).ok().map(Arc::new))
            .collect();
        match found.errors.first() {
            Some(e) if certs.is_empty() => Err(format!("Couldn't read the OS trust store: {e}.")),
            _ => Ok(certs),
        }
    }
}

/// A fixed list of anchors, for tests and the app's test constructor.
pub struct FixedRoots(pub Vec<Arc<Certificate>>);

impl RootsProvider for FixedRoots {
    fn load(&self) -> Result<Vec<Arc<Certificate>>, String> {
        Ok(self.0.clone())
    }
}

/// Every certificate in an anchor file (PEM, Base64 or DER; bundles and
/// PKCS#7 included). Each one becomes a trust anchor. When none can be read,
/// the error is the first problem found reading the file, if any.
pub fn anchors_from_bytes(raw: &[u8]) -> Result<Vec<Arc<Certificate>>, String> {
    let extracted = extract_input(raw).map_err(|e| e.to_string())?;
    let certs: Vec<Arc<Certificate>> = extracted.certificates().cloned().collect();
    if certs.is_empty() {
        // A damaged file says why, not just that nothing was found.
        return Err(extracted
            .problems
            .into_iter()
            .next()
            .unwrap_or_else(|| "This file has no certificates.".to_string()));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{fixture, fixture_path};

    #[test]
    fn anchors_from_bytes_reads_every_cert() {
        assert_eq!(
            anchors_from_bytes(&std::fs::read(fixture_path("bundle.pem")).unwrap())
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            anchors_from_bytes(&std::fs::read(fixture_path("req.csr")).unwrap()).unwrap_err(),
            "This file has no certificates."
        );
    }

    #[test]
    fn anchors_from_bytes_reads_pkcs7_and_reports_input_errors() {
        let p7 = anchors_from_bytes(&std::fs::read(fixture_path("chain.p7b")).unwrap()).unwrap();
        assert_eq!(p7.len(), 3);
        assert_eq!(
            anchors_from_bytes(b"").unwrap_err(),
            "There is nothing to decode."
        );
        assert_eq!(
            anchors_from_bytes(b"\x01not a certificate at all\x02").unwrap_err(),
            "This doesn't look like DER, PEM, Base64 or hex."
        );
    }

    #[test]
    fn damaged_anchor_file_says_why_nothing_was_read() {
        let der = fixture("root.pem");
        let truncated = &der[..der.len() / 2];
        let problems = crate::source::extract(truncated).problems;
        assert!(!problems.is_empty());
        assert_eq!(anchors_from_bytes(truncated).unwrap_err(), problems[0]);
        assert_ne!(problems[0], "This file has no certificates.");
    }

    #[test]
    fn fixed_roots_load_their_list() {
        let root = Arc::new(Certificate::from_der(&fixture("root.pem")).unwrap());
        let loaded = FixedRoots(vec![root.clone()]).load().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(Arc::ptr_eq(&loaded[0], &root));
        assert!(FixedRoots(vec![]).load().unwrap().is_empty());
    }
}
