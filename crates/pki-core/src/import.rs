//! Import: what a file holds, whatever its format.
//!
//! `classify` is the one place that decides what bytes are: PEM blocks,
//! Base64, hex, DER or BER; keys (plain or encrypted), certificates, CSRs,
//! CRLs, PKCS#7 bundles and PKCS#12 files. `import_bytes` builds on it, and
//! the workspace scan uses it directly.

use std::sync::Arc;

use asn1_core::input::{MAX_INPUT_BYTES, decode_input_secret};
use zeroize::Zeroizing;

use crate::ber;
use crate::cert::Certificate;
use crate::crl::Crl;
use crate::csr::Csr;
use crate::der_util::DerReader;
use crate::escape_text;
use crate::pem::{self, PemBlock};
use crate::pkcs12;
use crate::privkey::{KeyError, KeyFormat, NOT_A_KEY, ParsedKey, PrivateKey};
use crate::source::{self, PkiObject};

/// Everything read from one file. Names are PKCS#12 friendlyNames.
#[derive(Debug, Default)]
pub struct Imported {
    pub keys: Vec<(ParsedKey, Option<String>)>,
    pub certs: Vec<(Arc<Certificate>, Option<String>)>,
    pub csrs: Vec<Arc<Csr>>,
    pub crls: Vec<Arc<Crl>>,
    pub notices: Vec<String>,
}

#[derive(Debug)]
pub enum ImportOutcome {
    Done(Imported),
    /// Ask for a password, then call `import_bytes` again with it.
    NeedsPassword {
        /// "PKCS#12 file" or "encrypted key".
        what: &'static str,
    },
}

const TOO_LARGE: &str = "This file is larger than 16 MiB, so it can't be imported.";
const NOTHING: &str = "Nothing Rusty ASN.1 can import was found in this file.";

/// Reads everything in a file. An encrypted key or a PKCS#12 file without
/// `password` gives `NeedsPassword`; one password opens everything in the
/// file, and a wrong one refuses the whole file. Problems with single items
/// (a damaged certificate, a key in a format Rusty ASN.1 can't read) become
/// notices. A file with nothing to import is refused with those problems,
/// or with a general sentence when there are none.
pub fn import_bytes(raw: &[u8], password: Option<&str>) -> Result<ImportOutcome, KeyError> {
    let classified = classify(raw)?;
    let mut out = Imported::default();
    for found in classified.items {
        match found {
            Found::Key(key) => out.keys.push((key, None)),
            Found::EncryptedKey { block, .. } => {
                let Some(password) = password else {
                    return Ok(ImportOutcome::NeedsPassword {
                        what: "encrypted key",
                    });
                };
                // Like a key inside a PKCS#12 file: only a wrong password
                // stops the import.
                match PrivateKey::from_pem_block_with_password(&block, password) {
                    Ok(key) => out.keys.push((key, None)),
                    Err(KeyError::WrongPassword) => return Err(KeyError::WrongPassword),
                    Err(e) => out.notices.push(e.to_string()),
                }
            }
            Found::Object(PkiObject::Certificate(c)) => out.certs.push((c, None)),
            Found::Object(PkiObject::Csr(c)) => out.csrs.push(c),
            Found::Object(PkiObject::Crl(c)) => out.crls.push(c),
            Found::Pfx(der) => {
                let Some(password) = password else {
                    return Ok(ImportOutcome::NeedsPassword {
                        what: "PKCS#12 file",
                    });
                };
                let pfx = pkcs12::read_pfx(&der, password)?;
                out.keys.extend(pfx.keys);
                out.certs.extend(pfx.certs);
                out.crls.extend(pfx.crls);
                out.notices.extend(pfx.notices);
            }
        }
    }
    out.notices.extend(classified.problems);
    if out.keys.is_empty() && out.certs.is_empty() && out.csrs.is_empty() && out.crls.is_empty() {
        // Something was found but couldn't be read: say what.
        let why = if out.notices.is_empty() {
            NOTHING.to_string()
        } else {
            out.notices.join(" ")
        };
        return Err(KeyError::Unsupported(why));
    }
    Ok(ImportOutcome::Done(out))
}

/// One thing `classify` found.
#[derive(Debug)]
pub(crate) enum Found {
    /// An unencrypted private key.
    Key(ParsedKey),
    /// An encrypted private key, not decrypted. `block` opens it with
    /// `PrivateKey::from_pem_block_with_password`; a DER
    /// EncryptedPrivateKeyInfo is given the label `ENCRYPTED PRIVATE KEY`.
    EncryptedKey { format: KeyFormat, block: PemBlock },
    /// A certificate, CSR or CRL, including those of a PKCS#7 bundle.
    Object(PkiObject),
    /// A PKCS#12 file as DER, for `pkcs12::read_pfx` with a password. It
    /// may hold unencrypted keys, so the buffer is wiped when dropped.
    Pfx(Zeroizing<Vec<u8>>),
}

/// What one file holds, in file order: an item's index within the file is
/// its position in `items`, and `items.len()` is the file's object count.
/// `problems` are full sentences about parts that couldn't be read.
#[derive(Debug, Default)]
pub(crate) struct Classified {
    pub items: Vec<Found>,
    pub problems: Vec<String>,
}

const KEY_LABELS: [&str; 5] = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
];

/// Says what `raw` (a whole file) holds without decrypting anything. PEM
/// text is read block by block; anything else is decoded as Base64, hex or
/// binary, and binary that isn't strict DER is first rewritten with
/// `ber::to_der`. Files over 16 MiB are refused.
pub(crate) fn classify(raw: &[u8]) -> Result<Classified, KeyError> {
    if raw.len() > MAX_INPUT_BYTES {
        return Err(KeyError::Unsupported(TOO_LARGE.into()));
    }
    let mut out = Classified::default();
    if pem::is_pem(raw) {
        match pem::parse_blocks(raw) {
            Ok(blocks) => {
                for block in blocks {
                    classify_block(block, &mut out);
                }
            }
            // M2's parse errors are raw (its UI escapes them); notices and
            // problems from here are display-ready.
            Err(e) => out.problems.push(escape_text(&e.to_string())),
        }
        return Ok(out);
    }
    // The file may be a key, so its decoded bytes, and every copy made while
    // decoding them, are wiped when dropped.
    let bytes = match decode_input_secret(raw) {
        Ok(decoded) => decoded.bytes,
        // BER that the DER sniffing in `decode_input` doesn't accept.
        Err(_) => match ber::to_der_zeroizing(raw) {
            Ok(der) => der,
            Err(_) => return Ok(out),
        },
    };
    classify_der(&bytes, &mut out);
    Ok(out)
}

fn classify_block(block: PemBlock, out: &mut Classified) {
    if !KEY_LABELS.contains(&block.label.as_str()) {
        classify_der(&block.der, out);
        return;
    }
    match PrivateKey::from_pem_block(&block) {
        Ok(key) => out.items.push(Found::Key(key)),
        Err(KeyError::Encrypted) => {
            let format = if block.label == "ENCRYPTED PRIVATE KEY" {
                KeyFormat::EncryptedPkcs8
            } else {
                KeyFormat::EncryptedPem
            };
            out.items.push(Found::EncryptedKey { format, block });
        }
        Err(e) => out.problems.push(e.to_string()),
    }
}

/// Binary data: a PKCS#12 file, a private key (plain or encrypted), or what
/// `source::extract` finds. Data that isn't strict DER is read as BER.
fn classify_der(bytes: &[u8], out: &mut Classified) {
    let normalised = if ber::is_der(bytes) {
        None
    } else {
        ber::to_der_zeroizing(bytes).ok()
    };
    let der: &[u8] = normalised.as_ref().map_or(bytes, |d| d.as_slice());
    if let Ok(tlv) = DerReader::new(der).read()
        && tlv.tag == 0x30
        && source::is_pfx(&tlv)
    {
        out.items.push(Found::Pfx(Zeroizing::new(der.to_vec())));
        return;
    }
    let key_error = match PrivateKey::from_der(der) {
        Ok(key) => {
            out.items.push(Found::Key(key));
            return;
        }
        Err(KeyError::Encrypted) => {
            out.items.push(Found::EncryptedKey {
                format: KeyFormat::EncryptedPkcs8,
                block: PemBlock {
                    label: "ENCRYPTED PRIVATE KEY".into(),
                    headers: Vec::new(),
                    der: Zeroizing::new(der.to_vec()),
                },
            });
            return;
        }
        Err(e) => e,
    };
    let extracted = source::extract(der);
    let found_nothing = extracted.items.is_empty() && extracted.problems.is_empty();
    out.items.extend(
        extracted
            .items
            .into_iter()
            .map(|item| Found::Object(item.object)),
    );
    out.problems
        .extend(extracted.problems.iter().map(|p| escape_text(p)));
    // A key that was recognised but can't be read is worth saying so.
    if found_nothing && key_error != KeyError::Unreadable(NOT_A_KEY.into()) {
        out.problems.push(key_error.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{indefinite_pfx, raw_fixture};

    /// Problems quoting file text are escaped exactly once.
    #[test]
    fn problems_escape_file_text_once() {
        let raw = "-----BEGIN x\\\u{202e}y-----\nAAAA\n";
        let e = import_bytes(raw.as_bytes(), None).unwrap_err().to_string();
        assert!(
            e.contains(r"the x\\\E2\80\AEy block has no END line"),
            "{e}"
        );
        assert!(!e.contains('\u{202e}'), "{e}");
    }

    const PW: &str = "rusty-test";

    fn done(raw: &[u8], password: Option<&str>) -> Imported {
        match import_bytes(raw, password) {
            Ok(ImportOutcome::Done(i)) => i,
            other => panic!("{other:?}"),
        }
    }

    fn needs(raw: &[u8]) -> &'static str {
        match import_bytes(raw, None) {
            Ok(ImportOutcome::NeedsPassword { what }) => what,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn import_classifies_everything() {
        assert_eq!(done(&raw_fixture("bundle.pem"), None).certs.len(), 4);
        let key = done(&raw_fixture("m3/p256.key"), None);
        assert_eq!((key.keys.len(), key.certs.len()), (1, 0));
        let enc = raw_fixture("m3/p256-enc-aes256.key");
        assert_eq!(needs(&enc), "encrypted key");
        let key = done(&enc, Some(PW));
        assert_eq!(key.keys.len(), 1);
        assert_eq!(key.keys[0].0.key.describe(), "EC P-256");
        assert_eq!(needs(&raw_fixture("m3/int.p12")), "PKCS#12 file");
        assert_eq!(done(&raw_fixture("int.crl"), None).crls.len(), 1);
        assert_eq!(done(&raw_fixture("req.csr"), None).csrs.len(), 1);
        assert_eq!(done(&raw_fixture("chain.p7b"), None).certs.len(), 3);
        // DER keys, plain and encrypted.
        assert_eq!(done(&raw_fixture("m3/p256.der"), None).keys.len(), 1);
        let block = &crate::pem::parse_blocks(&enc).unwrap()[0];
        assert_eq!(needs(&block.der), "encrypted key");
        assert_eq!(done(&block.der, Some(PW)).keys.len(), 1);
        assert_eq!(
            import_bytes(&enc, Some("nope")).unwrap_err(),
            KeyError::WrongPassword
        );
    }

    #[test]
    fn import_reads_pfx_with_password() {
        let i = done(&raw_fixture("m3/int.p12"), Some(PW));
        assert_eq!((i.keys.len(), i.certs.len()), (1, 2));
        assert_eq!(
            import_bytes(&raw_fixture("m3/int.p12"), Some("nope")).unwrap_err(),
            KeyError::WrongPassword
        );
    }

    #[test]
    fn import_reads_ber_pfx() {
        let der = raw_fixture("m3/int.p12");
        let ber = indefinite_pfx(&der);
        assert_eq!(needs(&ber), "PKCS#12 file");
        let from_ber = done(&ber, Some(PW));
        let from_der = done(&der, Some(PW));
        let summary = |i: &Imported| {
            (
                i.keys
                    .iter()
                    .map(|(k, n)| (k.key.spki(), n.clone()))
                    .collect::<Vec<_>>(),
                i.certs
                    .iter()
                    .map(|(c, n)| (c.der.clone(), n.clone()))
                    .collect::<Vec<_>>(),
                i.notices.clone(),
            )
        };
        assert_eq!(summary(&from_ber), summary(&from_der));
    }

    #[test]
    fn import_refusals_are_sentences() {
        let mut state = 0x2545_f491_u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        assert_eq!(
            import_bytes(&noise, None).unwrap_err(),
            KeyError::Unsupported("Nothing Rusty ASN.1 can import was found in this file.".into())
        );
        let big = vec![b'A'; asn1_core::input::MAX_INPUT_BYTES + 1];
        assert_eq!(
            import_bytes(&big, None).unwrap_err(),
            KeyError::Unsupported(
                "This file is larger than 16 MiB, so it can't be imported.".into()
            )
        );
    }

    #[test]
    fn import_keeps_pem_order_and_problems() {
        let mut text = raw_fixture("m3/p256.key");
        text.extend(raw_fixture("root.pem"));
        text.extend(b"-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n");
        let c = classify(&text).unwrap();
        assert!(matches!(c.items[0], Found::Key(_)));
        assert!(matches!(
            c.items[1],
            Found::Object(crate::source::PkiObject::Certificate(_))
        ));
        assert_eq!(c.items.len(), 2);
        assert_eq!(c.problems.len(), 1, "{:?}", c.problems);
        assert!(
            c.problems[0].starts_with("This key can't be read"),
            "{:?}",
            c.problems
        );
        let i = done(&text, None);
        assert_eq!(i.notices, c.problems);
    }

    #[test]
    fn nothing_imported_says_why() {
        let refused = |raw: &[u8]| match import_bytes(raw, None) {
            Err(KeyError::Unsupported(why)) => why,
            other => panic!("{other:?}"),
        };
        // A damaged key on its own.
        let key = b"-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END RSA PRIVATE KEY-----\n";
        let why = refused(key);
        assert!(why.starts_with("This key can't be read: "), "{why}");
        // A certificate whose signature can't be read.
        let mut cert = crate::test_util::fixture("leaf.pem");
        let sig = {
            let outer = DerReader::new(&cert).read_tag(0x30).unwrap();
            let mut o = DerReader::sub(&outer);
            o.read().unwrap();
            o.read().unwrap();
            let sig = o.read().unwrap();
            sig.offset + sig.header_len
        };
        cert[sig] = 8;
        assert_eq!(
            refused(&cert),
            "This certificate can't be read: a BIT STRING has an invalid unused-bits count. (at offset 0)"
        );
        // A PEM block that isn't Base64.
        let why = refused(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        assert!(why.starts_with("This PEM block can't be read: "), "{why}");
        // An encrypted key in a cipher Rusty ASN.1 can't read, once unlocked.
        let mut dek = String::from_utf8(raw_fixture("m3/rsa2048-dekinfo.key")).unwrap();
        dek = dek.replace("AES-256-CBC", "DES-CBC");
        assert_eq!(
            import_bytes(dek.as_bytes(), Some(PW)).unwrap_err(),
            KeyError::Unsupported(
                "This key is encrypted with DES-CBC, which Rusty ASN.1 can't read.".into()
            )
        );
        // Next to a readable item, the problem is a notice.
        let mut both = dek.into_bytes();
        both.extend(raw_fixture("root.pem"));
        let i = done(&both, Some(PW));
        assert_eq!((i.certs.len(), i.notices.len()), (1, 1));
    }

    #[test]
    fn classify_reports_locked_keys_and_pfx_without_decrypting() {
        let c = classify(&raw_fixture("m3/rsa2048-dekinfo.key")).unwrap();
        assert!(matches!(
            c.items[..],
            [Found::EncryptedKey {
                format: crate::privkey::KeyFormat::EncryptedPem,
                ..
            }]
        ));
        let c = classify(&raw_fixture("m3/p256-enc-aes256.key")).unwrap();
        assert!(matches!(
            c.items[..],
            [Found::EncryptedKey {
                format: crate::privkey::KeyFormat::EncryptedPkcs8,
                ..
            }]
        ));
        let c = classify(&raw_fixture("m3/int.p12")).unwrap();
        assert!(matches!(c.items[..], [Found::Pfx(_)]));
    }
}
