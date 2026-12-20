//! GUI-free PKI model and RFC 5280 path validator.

pub mod alg;
pub mod build;
pub mod cert;
pub mod create;
pub mod crl;
pub mod csr;
pub mod der_util;
pub mod der_write;
pub mod ext;
pub mod fetch;
pub mod key;
pub mod name;
pub mod ocsp;
pub mod oids;
pub mod pbe;
pub mod pem;
pub mod privkey;
pub mod report;
pub mod sig;
pub mod source;
pub mod spec;
pub mod store;
pub mod time;
pub mod trust;
pub mod validate;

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

    /// A bundled sample from `assets/samples`.
    pub fn sample(name: &str) -> Vec<u8> {
        decode(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../assets/samples")
                .join(name),
        )
    }
}
