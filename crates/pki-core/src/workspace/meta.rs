//! `workspace.json`: names, comments, trust and revocation records, keyed
//! by item id. It never holds private keys or passwords.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use asn1_core::input::MAX_INPUT_BYTES;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::WorkspaceError;
use crate::cert::Certificate;

/// The file name of a workspace's metadata, in its root folder.
pub const META_FILE: &str = "workspace.json";

/// The `workspace.json` format this version reads and writes.
const VERSION: u32 = 1;

/// What to do about a `workspace.json` that can't be read.
const FIX: &str = "Fix it, or move it out of the folder to start again. Names, comments, trust \
                   and revocations recorded in it are lost if you do.";

const NEWER: &str =
    "This workspace was saved by a newer version of Rusty ASN.1. Update Rusty ASN.1 to open it.";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    /// 1.
    pub version: u32,
    /// Names and comments, by `ItemId::hex`.
    pub items: BTreeMap<String, ItemMeta>,
    /// Certificates trusted as anchors for validation, by `ItemId::hex`.
    pub trusted: BTreeSet<String>,
    /// Revocation records, by `ca_id` of the CA certificate.
    pub cas: BTreeMap<String, CaState>,
    /// The CRLs this workspace generated, by `ItemId::hex`, each with the `ItemId::hex` of the CA
    /// certificate that generated it. Of these, validation uses only each CA's newest; every other CRL
    /// always counts. An empty CA means the CA the CRL is linked to: files from before the CA was
    /// recorded list the CRLs only. Missing in files from before it was added; a value that can't be
    /// read counts as missing, so every CRL counts.
    #[serde(deserialize_with = "generated_crls")]
    pub generated_crls: BTreeMap<String, String>,
}

/// `generated_crls` as a map, or as the list of CRL ids written before the CA was recorded. Anything
/// else is read as empty, and entries that aren't text are skipped: a CRL not listed always counts.
fn generated_crls<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    use serde_json::Value;
    Ok(match Value::deserialize(d)? {
        Value::Object(map) => map
            .into_iter()
            .filter_map(|(crl, ca)| Some((crl, ca.as_str()?.to_string())))
            .collect(),
        Value::Array(ids) => ids
            .into_iter()
            .filter_map(|crl| Some((crl.as_str()?.to_string(), String::new())))
            .collect(),
        _ => BTreeMap::new(),
    })
}

impl Default for Meta {
    fn default() -> Meta {
        Meta {
            version: VERSION,
            items: BTreeMap::new(),
            trusted: BTreeSet::new(),
            cas: BTreeMap::new(),
            generated_crls: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ItemMeta {
    pub name: String,
    pub comment: String,
    pub created: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CaState {
    /// The number of the last CRL generated.
    pub crl_number: u64,
    pub revoked: Vec<Revocation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Revocation {
    /// The certificate's serial bytes as hex.
    pub serial: String,
    pub date: DateTime<Utc>,
    /// The RFC 5280 name, as `RevocationReason::rfc_name` gives it.
    pub reason: String,
    pub invalidity_date: Option<DateTime<Utc>>,
}

/// Identifies a CA across renewals of its certificate: hex SHA-256 of the
/// subject DER followed by the SubjectPublicKeyInfo DER.
pub fn ca_id(cert: &Certificate) -> String {
    ca_id_of(&cert.subject.der, &cert.spki.der)
}

/// `ca_id` from a subject's DER and a SubjectPublicKeyInfo's DER.
pub(super) fn ca_id_of(subject: &[u8], spki: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(subject);
    h.update(spki);
    hex::encode(h.finalize())
}

/// Which version of `workspace.json` is on disk: SHA-256 of its bytes, or
/// that there is none. A file that can't be read at all is `Unreadable`,
/// which never matches a version the workspace has seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MetaStamp {
    Missing,
    Hash([u8; 32]),
    Unreadable,
}

impl MetaStamp {
    pub(super) fn of(bytes: &[u8]) -> MetaStamp {
        MetaStamp::Hash(Sha256::digest(bytes).into())
    }
}

/// Reads `workspace.json`; `None` when there is none. A file that can't be
/// read is an error, and is left as it is.
#[cfg(test)]
pub(super) fn load(root: &Path) -> Result<Option<Meta>, WorkspaceError> {
    read(root).1
}

/// Reads `workspace.json`: which version is on disk, and what it holds
/// (`None` when there is none). A file that can't be read is an error, and
/// is left as it is.
pub(super) fn read(root: &Path) -> (MetaStamp, Result<Option<Meta>, WorkspaceError>) {
    let path = root.join(META_FILE);
    // Parser errors may quote the file.
    let unreadable = |detail: String| {
        WorkspaceError::Refused(format!(
            "{META_FILE} can't be read: {}. {FIX}",
            crate::escape_text(&detail)
        ))
    };
    // A FIFO or device would block or never end.
    match fs::metadata(&path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return (
                MetaStamp::Unreadable,
                Err(unreadable("it isn't a file".into())),
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (MetaStamp::Missing, Ok(None)),
        Err(e) => return (MetaStamp::Unreadable, Err(unreadable(e.to_string()))),
    }
    let mut bytes = Vec::new();
    let read = fs::File::open(&path).and_then(|file| {
        file.take(MAX_INPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
    });
    match read {
        Ok(_) => {}
        // Deleted since it was looked at.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (MetaStamp::Missing, Ok(None)),
        Err(e) => return (MetaStamp::Unreadable, Err(unreadable(e.to_string()))),
    }
    let stamp = MetaStamp::of(&bytes);
    if bytes.len() > MAX_INPUT_BYTES {
        return (stamp, Err(unreadable("it is larger than 16 MiB".into())));
    }
    let meta: Meta = match serde_json::from_slice(&bytes) {
        Ok(meta) => meta,
        Err(e) => return (stamp, Err(unreadable(e.to_string()))),
    };
    // A newer format may hold fields a save here would drop.
    if meta.version > VERSION {
        return (stamp, Err(WorkspaceError::Refused(NEWER.into())));
    }
    (stamp, Ok(Some(meta)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crl::RevocationReason;
    use crate::test_util::fixture;
    use chrono::TimeZone;

    /// The parser's quote of the file is escaped exactly once.
    #[test]
    fn unreadable_meta_is_escaped_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(META_FILE),
            "{\"version\": \"x\\\\\u{202e}y\"}",
        )
        .unwrap();
        let e = load(dir.path()).unwrap_err().to_string();
        // serde quotes it as `"x\\\u{202e}y"`; each backslash is doubled once.
        assert!(e.contains(r#"string "x\\\\\\u{202e}y""#), "{e}");
    }

    #[test]
    fn meta_round_trips_with_rfc_reason_names() {
        let t = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let mut meta = Meta::default();
        meta.items.insert(
            "ab".repeat(32),
            ItemMeta {
                name: "My root".into(),
                comment: "Offline".into(),
                created: Some(t),
            },
        );
        meta.trusted.insert("ab".repeat(32));
        meta.cas.insert(
            "cd".repeat(32),
            CaState {
                crl_number: 2,
                revoked: vec![Revocation {
                    serial: "1001".into(),
                    date: t,
                    reason: RevocationReason::KeyCompromise.rfc_name().into(),
                    invalidity_date: None,
                }],
            },
        );
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("\"keyCompromise\""), "{json}");
        assert!(json.contains("2026-06-01T12:00:00Z"), "{json}");
        assert_eq!(serde_json::from_str::<Meta>(&json).unwrap(), meta);
        // Missing fields take their defaults.
        assert_eq!(serde_json::from_str::<Meta>("{}").unwrap(), Meta::default());
    }

    #[test]
    fn ca_id_hashes_subject_and_key() {
        let cert = Certificate::from_der(&fixture("root.pem")).unwrap();
        let mut both = cert.subject.der.clone();
        both.extend_from_slice(&cert.spki.der);
        assert_eq!(ca_id(&cert), hex::encode(Sha256::digest(&both)));
    }
}
