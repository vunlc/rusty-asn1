//! GUI-free PKI model and RFC 5280 path validator.

pub mod alg;
pub mod ber;
pub mod build;
pub mod cert;
pub mod create;
pub mod crl;
pub mod csr;
pub mod der_util;
pub mod der_write;
pub mod ext;
pub mod fetch;
pub mod import;
pub mod key;
pub mod link;
pub mod name;
pub mod ocsp;
pub mod oids;
pub mod pbe;
pub mod pem;
pub mod pkcs12;
pub mod pkcs7;
pub mod privkey;
pub mod report;
pub mod sig;
pub mod source;
pub mod spec;
pub mod store;
pub mod time;
pub mod trust;
pub mod validate;
pub mod workspace;

pub use name::sanitize_text as escape_text;

/// A structure that could not be read, in words a user can act on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("This {what} can't be read: {detail}.")]
pub struct ParseError {
    pub what: &'static str,
    pub detail: String,
}

/// Shared helpers for unit tests.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod test_util {
    use std::path::PathBuf;

    pub fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/fixtures")
    }

    pub fn fixture_path(name: &str) -> PathBuf {
        fixture_dir().join(name)
    }

    fn decode(path: PathBuf) -> Vec<u8> {
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        asn1_core::input::decode_input(&raw)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .bytes
    }

    /// A generated fixture, decoded the way the app decodes opened files.
    pub fn fixture(name: &str) -> Vec<u8> {
        decode(fixture_path(name))
    }

    /// A fixture's bytes exactly as stored.
    pub fn raw_fixture(name: &str) -> Vec<u8> {
        let path = fixture_path(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// `der` (a DER PFX) rewritten as BER: the PFX SEQUENCE, the authSafe
    /// ContentInfo and its `[0]` get indefinite lengths, and the authSafe
    /// OCTET STRING is split into two primitive chunks.
    pub fn indefinite_pfx(der: &[u8]) -> Vec<u8> {
        use crate::der_util::DerReader;
        let indefinite = |tag: u8, parts: &[&[u8]]| {
            let mut out = vec![tag, 0x80];
            for p in parts {
                out.extend_from_slice(p);
            }
            out.extend([0, 0]);
            out
        };
        let pfx = DerReader::new(der).read_tag(0x30).unwrap();
        let mut r = DerReader::sub(&pfx);
        let version = r.read_tag(0x02).unwrap();
        let auth_safe = r.read_tag(0x30).unwrap();
        let rest = &pfx.value[auth_safe.end() - pfx.offset - pfx.header_len..];
        let mut a = DerReader::sub(&auth_safe);
        let oid = a.read_tag(0x06).unwrap();
        let explicit = a.read_tag(0xa0).unwrap();
        let octets = DerReader::sub(&explicit).read_tag(0x04).unwrap().value;
        let (one, two) = octets.split_at(octets.len() / 2);
        let chunks = indefinite(
            0x24,
            &[
                &crate::der_write::octet_string(one),
                &crate::der_write::octet_string(two),
            ],
        );
        let explicit = indefinite(0xa0, &[&chunks]);
        let auth_safe = indefinite(0x30, &[oid.raw, &explicit]);
        indefinite(0x30, &[version.raw, &auth_safe, rest])
    }

    /// A bundled sample from `assets/samples`.
    pub fn sample(name: &str) -> Vec<u8> {
        decode(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../assets/samples")
                .join(name),
        )
    }
}
