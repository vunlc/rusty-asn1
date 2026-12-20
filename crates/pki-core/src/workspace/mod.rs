//! A workspace: a folder of keys, certificates, requests, CRLs and
//! templates, plus `workspace.json` with names, comments, trust and
//! revocation records. The files are the truth: what a file holds decides
//! what it is, and changes made outside the app are picked up by `rescan`.
//!
//! Text read from files (names, labels, file names in notices) is returned
//! as read; the UI escapes it.

pub mod files;
pub mod meta;
mod ops;
mod scan;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::alg::AlgorithmId;
use crate::cert::Certificate;
use crate::create::CreateError;
use crate::crl::Crl;
use crate::csr::Csr;
use crate::key::Spki;
use crate::name::Name;
use crate::privkey::{KeyError, KeyFormat, PrivateKey};
use crate::sig::{self, SigOutcome};
use crate::spec::template::Template;
use crate::store::CertPool;

use files::save_meta;
pub use files::{delete_file, slug, write_new};
pub use meta::{CaState, ItemMeta, Meta, Revocation, ca_id};
pub use ops::{ExportFormat, ExportTask, ImportSummary, IssueInput, IssueSubjectKey, RequestInput};

/// The workspace's folders, in scan order.
pub const SUBFOLDERS: [&str; 5] = ["keys", "certs", "requests", "crls", "templates"];

/// Certificates with a matching subject tried as a signer.
const MAX_ISSUER_CANDIDATES: usize = 16;

const NOT_HERE: &str = "This item isn't in the workspace any more.";

/// Identifies an item by content: SHA-256 of a certificate's, CSR's or
/// CRL's DER, or of a key's SubjectPublicKeyInfo (of the file's bytes for a
/// key whose public key the file doesn't show without a password).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ItemId(pub [u8; 32]);

impl ItemId {
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<ItemId> {
        let bytes = hex::decode(s).ok()?;
        Some(ItemId(bytes.try_into().ok()?))
    }
}

/// Where an item was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFile {
    /// Relative to the workspace root.
    pub path: PathBuf,
    /// The item's position among the objects in the file.
    pub index: usize,
    pub objects_in_file: usize,
    /// The file's modification time when it was scanned.
    pub modified: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub enum KeyState {
    Ready(Arc<PrivateKey>),
    /// Encrypted, and not unlocked this session.
    Locked,
}

#[derive(Debug, Clone)]
pub struct WsKey {
    /// Fixed when the file is scanned; unlocking doesn't change it.
    pub id: ItemId,
    pub file: WsFile,
    pub state: KeyState,
    pub format: KeyFormat,
    /// Known for unencrypted keys that carry it, and once unlocked.
    pub spki: Option<Spki>,
    /// `PrivateKey::describe`, or "Encrypted key".
    pub kind_label: String,
    /// The file's Unix permission bits; `None` elsewhere.
    pub mode: Option<u32>,
    /// The file is PEM text (else DER).
    pub pem: bool,
}

#[derive(Debug, Clone)]
pub struct WsCert {
    pub id: ItemId,
    pub file: WsFile,
    pub cert: Arc<Certificate>,
    /// The workspace key whose public key the certificate carries.
    pub key: Option<ItemId>,
}

#[derive(Debug, Clone)]
pub struct WsCsr {
    pub id: ItemId,
    pub file: WsFile,
    pub csr: Arc<Csr>,
    pub key: Option<ItemId>,
}

#[derive(Debug, Clone)]
pub struct WsCrl {
    pub id: ItemId,
    pub file: WsFile,
    pub crl: Arc<Crl>,
    /// The workspace certificate whose key signed the CRL.
    pub issuer: Option<ItemId>,
}

#[derive(Debug, Clone)]
pub struct WsTemplate {
    /// Relative to the workspace root.
    pub path: PathBuf,
    pub template: Template,
}

pub struct Workspace {
    pub root: PathBuf,
    pub meta: Meta,
    pub keys: Vec<WsKey>,
    pub certs: Vec<WsCert>,
    pub requests: Vec<WsCsr>,
    pub crls: Vec<WsCrl>,
    pub templates: Vec<WsTemplate>,
    /// Increases whenever the lists, their links or the metadata change.
    pub generation: u64,
    cache: scan::Cache,
    /// Where each id sits in the lists, rebuilt with the links.
    index: HashMap<ItemId, Slot>,
    /// Notices from operations, kept for `take_notices`.
    notices: Vec<String>,
    /// The version of `workspace.json` last read or saved.
    meta_seen: meta::MetaStamp,
    /// Why `workspace.json` couldn't be read at the last rescan: `meta` is
    /// the copy from before, and isn't saved over the file until it can be.
    meta_blocked: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Key(usize),
    Cert(usize),
    Csr(usize),
    Crl(usize),
}

#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Create(#[from] CreateError),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// A locked key taken out of the workspace by `Workspace::prepare_unlock`:
/// its encrypted block and where it is. It can move to another thread.
pub struct UnlockTask {
    key: ItemId,
    path: PathBuf,
    index: usize,
    block: crate::pem::PemBlock,
}

impl UnlockTask {
    /// Decrypts the key with `password`, for `Workspace::finish_unlock`.
    pub fn run(self, password: &str) -> Result<Unlocked, WorkspaceError> {
        let key = Arc::new(PrivateKey::from_pem_block_with_password(&self.block, password)?.key);
        let spki = key.spki();
        Ok(Unlocked {
            task: self,
            key,
            spki,
        })
    }
}

/// A key `UnlockTask::run` decrypted.
pub struct Unlocked {
    task: UnlockTask,
    key: Arc<PrivateKey>,
    spki: Option<Spki>,
}

/// What a signature covers, for finding the certificate whose key made it.
#[derive(Debug, Clone, Copy)]
pub struct SignedData<'a> {
    pub algorithm: &'a AlgorithmId,
    pub message: &'a [u8],
    pub signature: &'a [u8],
    /// Unused bits of the signature BIT STRING; anything but 0 never verifies.
    pub unused_bits: u8,
}

impl<'a> SignedData<'a> {
    pub fn of_cert(cert: &'a Certificate) -> SignedData<'a> {
        SignedData {
            algorithm: &cert.signature_alg,
            message: cert.tbs(),
            signature: &cert.signature,
            unused_bits: cert.signature_unused_bits,
        }
    }

    pub fn of_crl(crl: &'a Crl) -> SignedData<'a> {
        SignedData {
            algorithm: &crl.signature_alg,
            message: crl.tbs(),
            signature: &crl.signature,
            unused_bits: crl.signature_unused_bits,
        }
    }

    /// Whether `key` made this signature.
    pub fn verified_by(&self, key: &Spki) -> bool {
        self.unused_bits == 0
            && sig::verify(self.algorithm, self.message, self.signature, key, None)
                == SigOutcome::Valid
    }
}

impl Workspace {
    /// Opens the workspace at `root`, making it one if needed: missing
    /// folders and `workspace.json` are created. Returns scan notices.
    pub fn open(root: &Path) -> Result<(Workspace, Vec<String>), WorkspaceError> {
        fs::create_dir_all(root).map_err(|e| {
            WorkspaceError::Io(format!(
                "The folder {} couldn't be created: {e}.",
                crate::escape_text(&root.to_string_lossy())
            ))
        })?;
        // Read before anything is created, so a bad file changes nothing.
        let (mut meta_seen, loaded) = meta::read(root);
        let loaded = loaded?;
        for sub in SUBFOLDERS {
            files::create_folder(root, sub)?;
        }
        let meta = match loaded {
            Some(meta) => meta,
            None => {
                let meta = Meta::default();
                meta_seen = save_meta(root, &meta)?;
                meta
            }
        };
        let mut ws = Workspace {
            root: root.to_path_buf(),
            meta,
            keys: Vec::new(),
            certs: Vec::new(),
            requests: Vec::new(),
            crls: Vec::new(),
            templates: Vec::new(),
            generation: 0,
            cache: scan::Cache::default(),
            index: HashMap::new(),
            notices: Vec::new(),
            meta_seen,
            meta_blocked: None,
        };
        let notices = ws.scan();
        Ok((ws, notices))
    }

    /// Reads the folder again. Notices are about files that are new or
    /// changed since the last scan, metadata dropped because its item is
    /// gone, and a `workspace.json` that can't be read. `workspace.json` is
    /// read again when it changed outside the app. `generation` increases
    /// when anything changed.
    pub fn rescan(&mut self) -> Vec<String> {
        self.scan()
    }

    /// Notices from the operations that return only an id or nothing
    /// (`issue`, `renew`, `add_key`, `create_request`, `generate_crl`,
    /// `delete`, `save_template`, `delete_template`): extensions of a request
    /// that `issue` left out, and what the rescan after the change reported.
    /// The app shows them after each operation; taking them clears them.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }

    /// The folder's name.
    pub fn name(&self) -> String {
        self.root.file_name().map_or_else(
            || self.root.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// The name given in the workspace, else one taken from the item.
    pub fn display_name(&self, id: &ItemId) -> String {
        if let Some(m) = self.meta.items.get(&id.hex())
            && !m.name.is_empty()
        {
            return m.name.clone();
        }
        match self.slot(id) {
            Some(Slot::Key(i)) => self.keys[i]
                .file
                .path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
            Some(Slot::Cert(i)) => self.certs[i].cert.display_name_raw(),
            Some(Slot::Csr(i)) => name_or_dn(&self.requests[i].csr.subject),
            Some(Slot::Crl(i)) => format!("CRL from {}", name_or_dn(&self.crls[i].crl.issuer)),
            None => String::new(),
        }
    }

    pub fn comment(&self, id: &ItemId) -> &str {
        self.meta
            .items
            .get(&id.hex())
            .map_or("", |m| m.comment.as_str())
    }

    pub fn created(&self, id: &ItemId) -> Option<DateTime<Utc>> {
        self.meta.items.get(&id.hex()).and_then(|m| m.created)
    }

    pub fn key(&self, id: &ItemId) -> Option<&WsKey> {
        match self.slot(id)? {
            Slot::Key(i) => self.keys.get(i),
            _ => None,
        }
    }

    pub fn cert(&self, id: &ItemId) -> Option<&WsCert> {
        match self.slot(id)? {
            Slot::Cert(i) => self.certs.get(i),
            _ => None,
        }
    }

    pub fn csr(&self, id: &ItemId) -> Option<&WsCsr> {
        match self.slot(id)? {
            Slot::Csr(i) => self.requests.get(i),
            _ => None,
        }
    }

    pub fn crl(&self, id: &ItemId) -> Option<&WsCrl> {
        match self.slot(id)? {
            Slot::Crl(i) => self.crls.get(i),
            _ => None,
        }
    }

    /// The key with this public key, preferring one that is ready to sign.
    pub fn key_for_spki(&self, spki: &Spki) -> Option<&WsKey> {
        let mut matching = self
            .keys
            .iter()
            .filter(|k| k.spki.as_ref().is_some_and(|s| s.der == spki.der));
        let first = matching.next()?;
        if matches!(first.state, KeyState::Ready(_)) {
            return Some(first);
        }
        matching
            .find(|k| matches!(k.state, KeyState::Ready(_)))
            .or(Some(first))
    }

    /// The certificates, requests and CRLs made with `key`.
    pub fn used_by(&self, key: &ItemId) -> (Vec<ItemId>, Vec<ItemId>, Vec<ItemId>) {
        let certs = self
            .certs
            .iter()
            .filter(|c| c.key == Some(*key))
            .map(|c| c.id)
            .collect();
        let requests = self
            .requests
            .iter()
            .filter(|r| r.key == Some(*key))
            .map(|r| r.id)
            .collect();
        let crls = self
            .crls
            .iter()
            .filter(|c| {
                c.issuer
                    .and_then(|issuer| self.cert(&issuer))
                    .is_some_and(|issuer| issuer.key == Some(*key))
            })
            .map(|c| c.id)
            .collect();
        (certs, requests, crls)
    }

    /// CA certificates (cA TRUE) whose key is ready and can sign.
    pub fn signing_cas(&self) -> Vec<ItemId> {
        self.certs
            .iter()
            .filter(|c| matches!(c.cert.basic_constraints(), Ok(Some(bc)) if bc.ca))
            .filter(|c| {
                c.key
                    .and_then(|k| self.key(&k))
                    .is_some_and(|k| matches!(&k.state, KeyState::Ready(key) if key.can_sign()))
            })
            .map(|c| c.id)
            .collect()
    }

    /// Every workspace certificate, offered to the validator.
    pub fn cert_pool(&self) -> CertPool {
        CertPool::new(
            format!("workspace {}", self.name()),
            self.certs.iter().map(|c| c.cert.clone()).collect(),
        )
    }

    pub fn crl_list(&self) -> Vec<Arc<Crl>> {
        self.crls.iter().map(|c| c.crl.clone()).collect()
    }

    /// The CRLs validation should use: of the CRLs this workspace generated, only the newest of each
    /// CA that generated them, so a later generated CRL supersedes an earlier one. Every other CRL
    /// counts.
    ///
    /// CRLs are grouped by the CA that generated them (`generated_by`), never by the scan's link alone:
    /// a CA certificate whose subject only matches another's (other case, other string type) with the
    /// same key is another CA, with its own revocation records. Among one CA's generated CRLs,
    /// `newest_crls` decides. Imported CRLs, CRLs no workspace CA verifies, and generated CRLs whose CA
    /// can't be told are all kept: they can only add revocations. Without `generated_crls` (a lost
    /// `workspace.json`) every CRL is kept, so nothing can be hidden. The result is in workspace order.
    pub fn current_crls(&self) -> Vec<Arc<Crl>> {
        let mut by_ca: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, c) in self.crls.iter().enumerate() {
            if let Some(ca) = self.generated_by(c) {
                by_ca.entry(ca).or_default().push(i);
            }
        }
        let mut superseded = std::collections::HashSet::new();
        for group in by_ca.values() {
            let crls: Vec<&Crl> = group.iter().map(|&i| &*self.crls[i].crl).collect();
            let kept = newest_crls(&crls);
            superseded.extend(
                group
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| !kept.contains(k))
                    .map(|(_, &i)| i),
            );
        }
        self.crls
            .iter()
            .enumerate()
            .filter(|(i, _)| !superseded.contains(i))
            .map(|(_, c)| c.crl.clone())
            .collect()
    }

    /// The `ca_id` of the CA that generated `crl`, when this workspace generated it and that CA can be
    /// told: SHA-256 of the CRL's issuer DER (which `create_crl` copies from the CA's subject) and the
    /// public key of the certificate it is linked to (whose key verified it). When `generated_crls`
    /// names the CA certificate and it is here, it must be that CA; otherwise the CRL is no CA's.
    pub(crate) fn generated_by(&self, crl: &WsCrl) -> Option<String> {
        let recorded = self.meta.generated_crls.get(&crl.id.hex())?;
        let signer = self.cert(&crl.issuer?)?;
        let ca = meta::ca_id_of(&crl.crl.issuer.der, &signer.cert.spki.der);
        let named = ItemId::from_hex(recorded).and_then(|id| self.cert(&id));
        match named {
            Some(generator) if ca_id(&generator.cert) != ca => None,
            _ => Some(ca),
        }
    }

    /// Certificates the user trusts as anchors.
    pub fn trusted_cas(&self) -> Vec<Arc<Certificate>> {
        self.certs
            .iter()
            .filter(|c| self.is_trusted(&c.id))
            .map(|c| c.cert.clone())
            .collect()
    }

    pub fn is_trusted(&self, cert: &ItemId) -> bool {
        self.meta.trusted.contains(&cert.hex())
    }

    /// Workspace certificates whose subject matches `issuer` and whose key
    /// verifies `signed`, in workspace order. At most 16 certificates with a
    /// matching subject are tried.
    pub fn issuer_candidates(&self, issuer: &Name, signed: SignedData<'_>) -> Vec<ItemId> {
        self.find_issuers(issuer, |c| signed.verified_by(&c.cert.spki))
    }

    /// Decrypts a locked key for this session. The file stays encrypted.
    /// `prepare_unlock`, `UnlockTask::run` and `finish_unlock` in one go.
    pub fn unlock(&mut self, key: &ItemId, password: &str) -> Result<(), WorkspaceError> {
        match self.prepare_unlock(key)? {
            None => Ok(()),
            Some(task) => self.finish_unlock(task.run(password)?),
        }
    }

    /// What unlocking `key` needs, taken out of the workspace, so the key
    /// derivation (seconds, for a costly one) can run on another thread.
    /// `None` when the key is unlocked already.
    pub fn prepare_unlock(&self, key: &ItemId) -> Result<Option<UnlockTask>, WorkspaceError> {
        let Some(k) = self.key(key) else {
            return Err(WorkspaceError::Refused(NOT_HERE.into()));
        };
        if matches!(k.state, KeyState::Ready(_)) {
            return Ok(None);
        }
        let block = self
            .cache
            .locked_block(&k.file.path, k.file.index)
            .ok_or_else(|| WorkspaceError::Refused("This key isn't locked.".into()))?
            .clone();
        Ok(Some(UnlockTask {
            key: *key,
            path: k.file.path.clone(),
            index: k.file.index,
            block,
        }))
    }

    /// Keeps a key `UnlockTask::run` decrypted for this session, unless its
    /// file changed meanwhile.
    pub fn finish_unlock(&mut self, unlocked: Unlocked) -> Result<(), WorkspaceError> {
        let Unlocked { task, key, spki } = unlocked;
        if !self.cache.set_unlocked(
            &task.path,
            task.index,
            &task.block,
            key.clone(),
            spki.clone(),
        ) {
            return Err(WorkspaceError::Refused(
                "This key's file changed while it was being unlocked. Unlock it again.".into(),
            ));
        }
        if let Some(k) = self.keys.iter_mut().find(|k| k.id == task.key) {
            k.state = KeyState::Ready(key);
            k.spki = spki;
        }
        self.link();
        self.generation += 1;
        Ok(())
    }

    pub fn set_name(&mut self, id: &ItemId, name: &str) -> Result<(), WorkspaceError> {
        let name = name.trim().to_string();
        self.update_meta(id, |m| m.name = name)
    }

    pub fn set_comment(&mut self, id: &ItemId, comment: &str) -> Result<(), WorkspaceError> {
        let comment = comment.to_string();
        self.update_meta(id, |m| m.comment = comment)
    }

    /// Where `id` is in the lists. The index is checked, and searched past
    /// when the public lists were changed without a rescan.
    fn slot(&self, id: &ItemId) -> Option<Slot> {
        let holds = |slot: Slot| match slot {
            Slot::Key(i) => self.keys.get(i).is_some_and(|k| k.id == *id),
            Slot::Cert(i) => self.certs.get(i).is_some_and(|c| c.id == *id),
            Slot::Csr(i) => self.requests.get(i).is_some_and(|r| r.id == *id),
            Slot::Crl(i) => self.crls.get(i).is_some_and(|c| c.id == *id),
        };
        if let Some(&slot) = self.index.get(id)
            && holds(slot)
        {
            return Some(slot);
        }
        fn find<T>(items: &[T], id: &ItemId, of: impl Fn(&T) -> ItemId) -> Option<usize> {
            items.iter().position(|item| of(item) == *id)
        }
        find(&self.keys, id, |k| k.id)
            .map(Slot::Key)
            .or_else(|| find(&self.certs, id, |c| c.id).map(Slot::Cert))
            .or_else(|| find(&self.requests, id, |r| r.id).map(Slot::Csr))
            .or_else(|| find(&self.crls, id, |c| c.id).map(Slot::Crl))
    }

    /// Certificates whose subject matches `issuer`, in workspace order and
    /// at most `MAX_ISSUER_CANDIDATES` of them, for which `verifies` holds.
    fn find_issuers(
        &self,
        issuer: &Name,
        mut verifies: impl FnMut(&WsCert) -> bool,
    ) -> Vec<ItemId> {
        self.certs
            .iter()
            .filter(|c| c.cert.subject.matches(issuer))
            .take(MAX_ISSUER_CANDIDATES)
            .filter(|c| verifies(c))
            .map(|c| c.id)
            .collect()
    }

    /// Changes one item's metadata and saves `workspace.json`; memory
    /// changes only once the file is saved.
    fn update_meta(
        &mut self,
        id: &ItemId,
        change: impl FnOnce(&mut ItemMeta),
    ) -> Result<(), WorkspaceError> {
        if self.slot(id).is_none() {
            return Err(WorkspaceError::Refused(NOT_HERE.into()));
        }
        let mut meta = self.meta.clone();
        let entry = meta.items.entry(id.hex()).or_default();
        change(entry);
        if *entry == ItemMeta::default() {
            meta.items.remove(&id.hex());
        }
        self.store_meta(meta)?;
        self.generation += 1;
        Ok(())
    }

    pub fn abs_path(&self, file: &WsFile) -> PathBuf {
        self.root.join(&file.path)
    }
}

/// Of one CA's CRLs, the indices of those validation uses: the newest, which is the highest CRL number,
/// then the latest thisUpdate. When one of them has no readable number, thisUpdate alone decides. CRLs
/// tied for newest are all kept. When one is a delta CRL or has an issuingDistributionPoint, all are
/// kept, since CRLs of different scopes can't be compared.
fn newest_crls(crls: &[&Crl]) -> Vec<usize> {
    if crls.iter().any(|c| has_partitioned_scope(c)) {
        return (0..crls.len()).collect();
    }
    let numbers: Option<Vec<Vec<u8>>> = crls.iter().map(|c| crl_number_value(c)).collect();
    let key = |i: usize| {
        (
            numbers.as_ref().map(|n| n[i].as_slice()),
            crls[i].this_update,
        )
    };
    let Some(newest) = (0..crls.len()).map(key).max_by(|a, b| newer(a, b)) else {
        return Vec::new();
    };
    (0..crls.len())
        .filter(|&i| newer(&key(i), &newest).is_eq())
        .collect()
}

/// A delta CRL, or one whose issuingDistributionPoint limits its scope.
fn has_partitioned_scope(crl: &Crl) -> bool {
    crl.extension(&crate::oids::DELTA_CRL_INDICATOR).is_some()
        || crl
            .extension(&crate::oids::ISSUING_DISTRIBUTION_POINT)
            .is_some()
}

/// The CRL number as unsigned big-endian bytes without leading zeros; `None` when it is missing,
/// unreadable or negative.
pub(crate) fn crl_number_value(crl: &Crl) -> Option<Vec<u8>> {
    let e = crl.extension(&crate::oids::CRL_NUMBER)?;
    let mut r = crate::der_util::DerReader::new(&e.value);
    let t = r.read_tag(0x02).ok()?;
    r.expect_end().ok()?;
    if t.value.first().is_none_or(|b| b & 0x80 != 0) {
        return None;
    }
    let start = t
        .value
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(t.value.len());
    Some(t.value[start..].to_vec())
}

/// Compares two CRLs of one CA by (CRL number, thisUpdate); without numbers, by thisUpdate.
fn newer(
    a: &(Option<&[u8]>, DateTime<Utc>),
    b: &(Option<&[u8]>, DateTime<Utc>),
) -> std::cmp::Ordering {
    let number = match (a.0, b.0) {
        (Some(x), Some(y)) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
        _ => std::cmp::Ordering::Equal,
    };
    number.then(a.1.cmp(&b.1))
}

/// The common name, else the whole name.
fn name_or_dn(name: &Name) -> String {
    name.common_name().unwrap_or_else(|| name.display_raw())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privkey::KeyAlgorithm;
    use crate::spec::template::builtin_templates;
    use crate::test_util::{fixture, fixture_path, raw_fixture};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use std::fs;

    /// A CRL from "CA" with thisUpdate 2026-06-`day`, CRL number content `number` (as written, so it
    /// can be non-minimal) and `extra` extensions. Only its fields matter here, not its signature.
    fn crl_with(number: Option<&[u8]>, day: u32, extra: &[Vec<u8>]) -> Crl {
        use crate::der_write::{
            bit_string, context, octet_string, oid, seq, set_of, tlv, uint_u64, utf8,
        };
        use crate::oids;
        let alg = seq(&[&oid(&oids::ECDSA_WITH_SHA256)]);
        let name = seq(&[&set_of(&[&seq(&[
            &oid(&oids::AT_COMMON_NAME),
            &utf8("CA"),
        ])])]);
        let time = tlv(0x17, format!("2606{day:02}000000Z").as_bytes());
        let mut exts: Vec<Vec<u8>> = number
            .map(|n| seq(&[&oid(&oids::CRL_NUMBER), &octet_string(&tlv(0x02, n))]))
            .into_iter()
            .collect();
        exts.extend(extra.iter().cloned());
        let version = uint_u64(1);
        let mut parts: Vec<&[u8]> = vec![&version, &alg, &name, &time];
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let exts = context(0, true, &seq(&ext_refs));
        if !ext_refs.is_empty() {
            parts.push(&exts);
        }
        let tbs = seq(&parts);
        Crl::from_der(&seq(&[&tbs, &alg, &bit_string(0, &[0])])).unwrap()
    }

    fn kept(crls: &[Crl]) -> Vec<usize> {
        newest_crls(&crls.iter().collect::<Vec<_>>())
    }

    #[test]
    fn newest_crl_by_number_then_this_update() {
        // Multi-byte numbers compare by value: 0x0100 (256) is above 0xFF (255, written 00 FF).
        let crls = [
            crl_with(Some(&[0x00, 0xff]), 9, &[]),
            crl_with(Some(&[0x01, 0x00]), 1, &[]),
            crl_with(Some(&[0x7f]), 20, &[]),
        ];
        assert_eq!(kept(&crls), [1]);
        // Redundant leading zeros don't change a number: 00 00 05 ties with 05, and thisUpdate decides.
        let crls = [
            crl_with(Some(&[0x00, 0x00, 0x05]), 3, &[]),
            crl_with(Some(&[0x05]), 2, &[]),
        ];
        assert_eq!(kept(&crls), [0]);
        // A full tie keeps both.
        let crls = [crl_with(Some(&[5]), 2, &[]), crl_with(Some(&[5]), 2, &[])];
        assert_eq!(kept(&crls), [0, 1]);
        assert!(kept(&[]).is_empty());
    }

    #[test]
    fn newest_crl_without_numbers_is_the_latest() {
        // One CRL has no number (and one a negative one): thisUpdate alone decides, for all of them.
        let crls = [
            crl_with(Some(&[0x09]), 1, &[]),
            crl_with(None, 4, &[]),
            crl_with(Some(&[0x02]), 3, &[]),
        ];
        assert_eq!(kept(&crls), [1]);
        let crls = [
            crl_with(Some(&[0x09]), 1, &[]),
            crl_with(Some(&[0xff]), 2, &[]),
        ];
        assert_eq!(kept(&crls), [1]);
    }

    #[test]
    fn delta_or_idp_crls_are_all_kept() {
        use crate::der_write::{boolean, octet_string, oid, seq, tlv};
        use crate::oids;
        let delta = seq(&[
            &oid(&oids::DELTA_CRL_INDICATOR),
            &boolean(true),
            &octet_string(&tlv(0x02, &[1])),
        ]);
        let idp = seq(&[
            &oid(&oids::ISSUING_DISTRIBUTION_POINT),
            &boolean(true),
            &octet_string(&seq(&[])),
        ]);
        for scoped in [delta, idp] {
            let crls = [
                crl_with(Some(&[1]), 1, &[]),
                crl_with(Some(&[2]), 2, std::slice::from_ref(&scoped)),
                crl_with(Some(&[3]), 3, &[]),
            ];
            assert_eq!(kept(&crls), [0, 1, 2]);
        }
    }

    /// File names in notices and errors are escaped exactly once.
    #[cfg(unix)]
    #[test]
    fn notices_escape_file_names_once() {
        let (dir, mut ws) = new_ws();
        put(dir.path(), "certs/x\\\u{202e}y\n.pem", b"garbage");
        assert_eq!(
            ws.rescan(),
            vec![
                r"certs/x\\\E2\80\AEy\0A.pem: nothing Rusty ASN.1 can read was found.".to_string()
            ]
        );
        let file = dir.path().join("f\\\u{202e}");
        fs::write(&file, b"").unwrap();
        let e = Workspace::open(&file.join("sub"))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains(r"f\\\E2\80\AE/sub couldn't be created: "), "{e}");
        assert!(!e.contains('\u{202e}'), "{e}");
    }

    const PW: &str = "rusty-test";

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        fs::write(root.join(rel), bytes).unwrap();
    }

    /// A key file as the app writes it: owner-only.
    fn put_key(root: &Path, rel: &str, bytes: &[u8]) {
        put(root, rel, bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.join(rel), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn copy(root: &Path, name: &str, rel: &str) {
        put(root, rel, &raw_fixture(name));
    }

    fn id_of(name: &str) -> ItemId {
        ItemId(Sha256::digest(fixture(name)).into())
    }

    fn new_ws() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        let (ws, notices) = Workspace::open(dir.path()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        (dir, ws)
    }

    fn on_disk(root: &Path) -> Meta {
        serde_json::from_slice(&fs::read(root.join("workspace.json")).unwrap()).unwrap()
    }

    fn ids<'a>(items: impl IntoIterator<Item = &'a ItemId>) -> BTreeSet<ItemId> {
        items.into_iter().copied().collect()
    }

    #[test]
    fn item_ids_in_hex() {
        let id = ItemId([0xab; 32]);
        assert_eq!(id.hex(), "ab".repeat(32));
        assert_eq!(ItemId::from_hex(&id.hex()), Some(id));
        assert_eq!(ItemId::from_hex("abcd"), None);
        assert_eq!(ItemId::from_hex(&"zz".repeat(32)), None);
    }

    #[test]
    fn open_creates_layout() {
        let dir = tempfile::tempdir().unwrap();
        let (ws, notices) = Workspace::open(dir.path()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        for sub in SUBFOLDERS {
            assert!(dir.path().join(sub).is_dir(), "{sub}");
        }
        let meta = on_disk(dir.path());
        assert_eq!(meta.version, 1);
        assert_eq!(meta, Meta::default());
        assert_eq!(ws.meta, meta);
        assert!(ws.keys.is_empty() && ws.certs.is_empty() && ws.templates.is_empty());
        assert_eq!(ws.name(), dir.path().file_name().unwrap().to_string_lossy());
        // Opening again reads what is there.
        let (again, notices) = Workspace::open(dir.path()).unwrap();
        assert!(notices.is_empty());
        assert_eq!(again.meta, meta);
    }

    #[test]
    fn scan_classifies_by_content() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "int.crl", "crls/int.crl");
        copy(root, "req.csr", "requests/req.csr");
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        put_key(root, "keys/a.pem", key.storage_pem().unwrap().as_bytes());
        copy(root, "bundle.pem", "certs/bundle.pem");
        let mut template = builtin_templates()[0].clone();
        template.name = "Web".into();
        put(
            root,
            "templates/web.json",
            &serde_json::to_vec(&template).unwrap(),
        );
        let generation = ws.generation;
        let notices = ws.rescan();
        assert!(notices.is_empty(), "{notices:?}");
        assert!(ws.generation > generation);

        let (root_id, leaf_id, int_id) = (id_of("root.pem"), id_of("leaf.pem"), id_of("int.pem"));
        assert_eq!(ws.certs.len(), 3);
        assert_eq!(
            ids(ws.certs.iter().map(|c| &c.id)),
            ids(&[root_id, leaf_id, int_id])
        );
        // Listed once, from the first path in sorted order.
        for c in &ws.certs {
            assert_eq!(c.file.path, Path::new("certs/bundle.pem"));
            assert_eq!(c.file.objects_in_file, 4);
            assert!(c.file.modified.is_some());
        }
        assert_eq!(ws.cert(&int_id).unwrap().file.index, 2);

        assert_eq!(ws.crls.len(), 1);
        assert_eq!(ws.crls[0].id, id_of("int.crl"));
        assert_eq!(ws.crls[0].issuer, Some(int_id));
        assert_eq!(ws.requests.len(), 1);
        assert_eq!(ws.requests[0].id, id_of("req.csr"));
        assert_eq!(ws.requests[0].key, None);

        assert_eq!(ws.keys.len(), 1);
        let k = &ws.keys[0];
        assert_eq!(k.id, ItemId(key.spki().unwrap().sha256()));
        assert!(matches!(k.state, KeyState::Ready(_)));
        assert_eq!(k.format, KeyFormat::Pkcs8);
        assert_eq!(k.spki, key.spki());
        assert_eq!(k.kind_label, "EC P-256");
        assert!(k.pem);
        assert_eq!(k.file.objects_in_file, 1);

        assert_eq!(ws.templates.len(), 1);
        assert_eq!(ws.templates[0].path, Path::new("templates/web.json"));
        assert_eq!(ws.templates[0].template.name, "Web");

        // Default names.
        assert_eq!(ws.display_name(&root_id), "Rusty Test Root CA");
        assert_eq!(ws.display_name(&k.id), "a");
        assert_eq!(ws.display_name(&ws.requests[0].id), "req.example.test");
        assert_eq!(
            ws.display_name(&ws.crls[0].id),
            "CRL from Rusty Test Issuing CA"
        );
        assert_eq!(ws.comment(&root_id), "");
        assert_eq!(ws.created(&root_id), None);

        assert_eq!(ws.cert_pool().certs().len(), 3);
        assert_eq!(ws.crl_list().len(), 1);
        assert!(ws.trusted_cas().is_empty());
        assert!(!ws.is_trusted(&root_id));
        // No key for any certificate, so nothing can sign.
        assert!(ws.signing_cas().is_empty());
    }

    #[test]
    fn scan_explains_what_it_cannot_use() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "m3/int.p12", "keys/int.p12");
        put(root, "templates/bad.json", b"{\"format\": \"other\"}");
        put(root, "certs/empty.pem", b"");
        put(root, ".hidden.pem", b"ignored: not in a folder");
        put(root, "certs/.hidden.pem", b"ignored: a dot file");
        // Folder by folder, in `SUBFOLDERS` order.
        let notices = ws.rescan();
        assert_eq!(
            notices,
            vec![
                "keys/int.p12 is a PKCS#12 file, which needs its password. Import it to \
                 add what it holds to the workspace."
                    .to_string(),
                "certs/empty.pem: nothing Rusty ASN.1 can read was found.".to_string(),
                "templates/bad.json: Template: This isn't a Rusty ASN.1 template.".to_string(),
            ]
        );
        assert!(ws.keys.is_empty() && ws.certs.is_empty() && ws.templates.is_empty());
    }

    #[test]
    fn links_by_public_key() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "int.pem", "certs/int.pem");
        put_key(root, "keys/int.key", &raw_fixture("int.key"));
        copy(root, "int.crl", "crls/int.crl");
        let notices = ws.rescan();
        assert!(notices.is_empty(), "{notices:?}");
        let int_id = id_of("int.pem");
        let crl_id = id_of("int.crl");
        let key_id = ws.keys[0].id;
        let cert = ws.cert(&int_id).unwrap();
        assert_eq!(cert.key, Some(key_id));
        assert_eq!(ws.key_for_spki(&cert.cert.spki).unwrap().id, key_id);
        let (certs, requests, crls) = ws.used_by(&key_id);
        assert_eq!(certs, vec![int_id]);
        assert!(requests.is_empty());
        assert_eq!(crls, vec![crl_id]);
        assert_eq!(ws.crl(&crl_id).unwrap().issuer, Some(int_id));
        // The issuing CA's key is here and can sign.
        assert_eq!(ws.signing_cas(), vec![int_id]);
        let crl = ws.crl(&crl_id).unwrap().crl.clone();
        assert_eq!(
            ws.issuer_candidates(&crl.issuer, SignedData::of_crl(&crl)),
            vec![int_id]
        );
        // The same helper finds a certificate's issuer.
        let leaf = Certificate::from_der(&fixture("leaf.pem")).unwrap();
        assert_eq!(
            ws.issuer_candidates(&leaf.issuer, SignedData::of_cert(&leaf)),
            vec![int_id]
        );
        let mut tampered = (*crl).clone();
        tampered.signature[0] ^= 1;
        assert!(
            ws.issuer_candidates(&crl.issuer, SignedData::of_crl(&tampered))
                .is_empty()
        );
    }

    #[test]
    fn rescan_survives_outside_edits() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "leaf.pem", "certs/leaf.pem");
        assert!(ws.rescan().is_empty());
        let before = ws.cert(&id_of("leaf.pem")).unwrap().cert.clone();
        let generation = ws.generation;

        fs::remove_file(root.join("certs/root.pem")).unwrap();
        let mut state = 0x2545_f491_u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        put(root, "certs/garbage.bin", &noise);
        fs::File::create(root.join("certs/large.pem"))
            .unwrap()
            .set_len(20_000_000)
            .unwrap();
        let encrypted = raw_fixture("m3/p256-enc-aes256.key");
        put_key(root, "keys/enc.key", &encrypted);
        #[cfg(unix)]
        std::os::unix::fs::symlink(fixture_path("root.pem"), root.join("certs/link.pem")).unwrap();
        // APFS refuses names that aren't UTF-8.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::OsStr::from_bytes(b"bad-\xff.pem");
            fs::write(root.join("certs").join(name), raw_fixture("int.pem")).unwrap();
        }
        #[cfg(unix)]
        let can_lock = {
            use std::os::unix::fs::PermissionsExt;
            let path = root.join("certs/locked.pem");
            fs::write(&path, raw_fixture("int.pem")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads anything.
            fs::read(&path).is_err()
        };

        let notices = ws.rescan();
        let has = |text: &str| notices.iter().any(|n| n == text);
        assert!(
            has("certs/garbage.bin: nothing Rusty ASN.1 can read was found."),
            "{notices:?}"
        );
        assert!(
            has("certs/large.pem is larger than 16 MiB and was skipped."),
            "{notices:?}"
        );
        #[cfg(unix)]
        if can_lock {
            assert!(
                notices
                    .iter()
                    .any(|n| n.starts_with("certs/locked.pem couldn't be read: ")
                        && n.ends_with('.')),
                "{notices:?}"
            );
        }
        assert!(ws.generation > generation);

        // The encrypted key is listed, locked, with an id from its file.
        assert_eq!(ws.keys.len(), 1);
        let k = &ws.keys[0];
        assert!(matches!(k.state, KeyState::Locked));
        assert_eq!(k.format, KeyFormat::EncryptedPkcs8);
        assert_eq!(k.kind_label, "Encrypted key");
        assert_eq!(k.spki, None);
        assert_eq!(k.id, ItemId(Sha256::digest(&encrypted).into()));

        // The unchanged file wasn't parsed again.
        let leaf = ws.cert(&id_of("leaf.pem")).unwrap();
        assert!(Arc::ptr_eq(&leaf.cert, &before));
        #[cfg(unix)]
        assert_eq!(
            ws.cert(&id_of("root.pem")).unwrap().file.path,
            Path::new("certs/link.pem")
        );
        #[cfg(not(unix))]
        assert!(ws.cert(&id_of("root.pem")).is_none());
        #[cfg(target_os = "linux")]
        assert_eq!(
            ws.cert(&id_of("int.pem"))
                .unwrap()
                .file
                .path
                .to_string_lossy(),
            "certs/bad-\u{fffd}.pem"
        );

        // Nothing changed: no notices, same generation.
        let generation = ws.generation;
        assert!(ws.rescan().is_empty());
        assert_eq!(ws.generation, generation);
    }

    #[test]
    fn rename_outside_keeps_metadata() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        ws.rescan();
        let id = id_of("root.pem");
        ws.set_name(&id, "My root").unwrap();
        assert_eq!(ws.display_name(&id), "My root");
        fs::rename(root.join("certs/root.pem"), root.join("certs/other.pem")).unwrap();
        assert!(ws.rescan().is_empty());
        assert_eq!(ws.display_name(&id), "My root");
        assert_eq!(
            ws.cert(&id).unwrap().file.path,
            Path::new("certs/other.pem")
        );
        assert_eq!(
            ws.abs_path(&ws.cert(&id).unwrap().file),
            root.join("certs/other.pem")
        );
    }

    #[test]
    fn missing_files_drop_metadata_with_notice() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "leaf.pem", "certs/leaf.pem");
        ws.rescan();
        let (root_id, leaf_id) = (id_of("root.pem"), id_of("leaf.pem"));
        ws.set_comment(&root_id, "Kept offline").unwrap();
        assert_eq!(ws.comment(&root_id), "Kept offline");

        fs::remove_file(root.join("certs/root.pem")).unwrap();
        let notices = ws.rescan();
        assert_eq!(
            notices,
            vec!["Names and comments of 1 item whose file is gone were removed.".to_string()]
        );
        assert_eq!(ws.comment(&root_id), "");
        // workspace.json is written only by a metadata change.
        assert!(on_disk(root).items.contains_key(&root_id.hex()));
        ws.set_name(&leaf_id, "Leaf").unwrap();
        let meta = on_disk(root);
        assert!(!meta.items.contains_key(&root_id.hex()));
        assert_eq!(meta.items[&leaf_id.hex()].name, "Leaf");

        // Plural.
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "int.pem", "certs/int.pem");
        ws.rescan();
        ws.set_name(&root_id, "Root").unwrap();
        ws.set_name(&id_of("int.pem"), "Int").unwrap();
        fs::remove_file(root.join("certs/root.pem")).unwrap();
        fs::remove_file(root.join("certs/int.pem")).unwrap();
        assert_eq!(
            ws.rescan(),
            vec!["Names and comments of 2 items whose files are gone were removed.".to_string()]
        );
    }

    #[test]
    fn missing_ca_keeps_revocations_and_trust() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "int.pem", "certs/int.pem");
        copy(root, "leaf.pem", "certs/leaf.pem");
        ws.rescan();
        let (root_id, int_id, leaf_id) = (id_of("root.pem"), id_of("int.pem"), id_of("leaf.pem"));
        let int_ca = ca_id(&ws.cert(&int_id).unwrap().cert);
        let records = CaState {
            crl_number: 3,
            revoked: vec![Revocation {
                serial: "4f1c930a7e22d108".into(),
                date: chrono::DateTime::UNIX_EPOCH,
                reason: "keyCompromise".into(),
                invalidity_date: None,
            }],
        };
        // The root is trusted and named; the issuing CA is trusted only.
        ws.meta.trusted.insert(root_id.hex());
        ws.meta.trusted.insert(int_id.hex());
        ws.meta.cas.insert(int_ca.clone(), records.clone());
        ws.set_name(&root_id, "Root").unwrap();

        fs::remove_file(root.join("certs/root.pem")).unwrap();
        fs::remove_file(root.join("certs/int.pem")).unwrap();
        assert_eq!(
            ws.rescan(),
            vec!["Names and comments of 1 item whose file is gone were removed.".to_string()]
        );
        let kept = |meta: &Meta| {
            assert!(meta.trusted.contains(&root_id.hex()));
            assert!(meta.trusted.contains(&int_id.hex()));
            assert_eq!(meta.cas.get(&int_ca), Some(&records));
        };
        kept(&ws.meta);
        ws.set_name(&leaf_id, "Leaf").unwrap();
        let meta = on_disk(root);
        assert!(!meta.items.contains_key(&root_id.hex()));
        kept(&meta);
        // Neither is listed as a trusted CA while its certificate is gone.
        assert!(ws.trusted_cas().is_empty());
        assert!(!ws.is_trusted(&leaf_id));
    }

    #[test]
    fn incomplete_scan_prunes_nothing() {
        const KEPT: &str = "1 item whose file wasn't found keeps its name and comment, \
                            because not every file could be read.";
        // An unreadable file: the missing item may be in it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (dir, mut ws) = new_ws();
            let root = dir.path();
            copy(root, "root.pem", "certs/root.pem");
            copy(root, "leaf.pem", "certs/leaf.pem");
            ws.rescan();
            let (root_id, leaf_id) = (id_of("root.pem"), id_of("leaf.pem"));
            ws.set_comment(&root_id, "Kept").unwrap();
            let locked = root.join("certs/locked.pem");
            fs::rename(root.join("certs/root.pem"), &locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads anything.
            if fs::read(&locked).is_err() {
                let notices = ws.rescan();
                assert!(notices.iter().any(|n| n == KEPT), "{notices:?}");
                assert_eq!(ws.comment(&root_id), "Kept");
                ws.set_name(&leaf_id, "Leaf").unwrap();
                assert_eq!(on_disk(root).items[&root_id.hex()].comment, "Kept");
                // Said once.
                assert!(ws.rescan().is_empty());
                // Readable again: it was there all along.
                fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
                assert!(ws.rescan().is_empty());
                assert_eq!(ws.comment(&root_id), "Kept");
            }
        }
        // The file cutoff.
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        for (name, rel) in [
            ("root.pem", "certs/a.pem"),
            ("leaf.pem", "certs/b.pem"),
            ("int.pem", "certs/c.pem"),
            ("int2.pem", "certs/d.pem"),
        ] {
            copy(root, name, rel);
        }
        ws.rescan();
        let root_id = id_of("root.pem");
        ws.set_comment(&root_id, "Kept").unwrap();
        ws.cache.max_files = 2;
        fs::remove_file(root.join("certs/a.pem")).unwrap();
        let notices = ws.rescan();
        assert!(
            notices
                .iter()
                .any(|n| n == "Only the first 2 files in certs/ were read."),
            "{notices:?}"
        );
        assert!(
            notices
                .iter()
                .any(|n| n.ends_with("because not every file could be read.")),
            "{notices:?}"
        );
        assert_eq!(ws.comment(&root_id), "Kept");
        // A complete scan removes it.
        ws.cache.max_files = 10;
        assert_eq!(
            ws.rescan(),
            vec!["Names and comments of 1 item whose file is gone were removed.".to_string()]
        );
    }

    #[test]
    fn key_ids_come_from_the_file() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        let enc = raw_fixture("m3/p256-enc-aes256.key");
        let enc2 = raw_fixture("m3/p256-enc-des3-sha1.key");
        // A certificate first: the key is still the file's first locked key.
        let mixed = [raw_fixture("root.pem"), enc.clone()].concat();
        put_key(root, "keys/mixed.pem", &mixed);
        let two = [enc, enc2].concat();
        put_key(root, "keys/two.pem", &two);
        assert!(ws.rescan().is_empty());
        let ids: Vec<_> = ws
            .keys
            .iter()
            .map(|k| (k.file.path.clone(), k.file.index, k.id))
            .collect();
        let mut second = Sha256::new();
        second.update(&two);
        second.update(1u64.to_be_bytes());
        assert_eq!(
            ids,
            vec![
                (
                    PathBuf::from("keys/mixed.pem"),
                    1,
                    ItemId(Sha256::digest(&mixed).into())
                ),
                (
                    PathBuf::from("keys/two.pem"),
                    0,
                    ItemId(Sha256::digest(&two).into())
                ),
                (
                    PathBuf::from("keys/two.pem"),
                    1,
                    ItemId(second.finalize().into())
                ),
            ]
        );
    }

    #[test]
    fn default_names_are_raw() {
        let name = Name::from_der(&crate::name::encode_for_test(&[&[(
            "2.5.4.10",
            12,
            "Acme, Inc",
        )]]))
        .unwrap();
        assert_eq!(name_or_dn(&name), "O=Acme, Inc");
    }

    #[test]
    fn newer_meta_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        put(
            dir.path(),
            "workspace.json",
            b"{\"version\": 2, \"later\": true}",
        );
        let err = Workspace::open(dir.path()).err().unwrap().to_string();
        assert_eq!(
            err,
            "This workspace was saved by a newer version of Rusty ASN.1. Update Rusty ASN.1 \
             to open it."
        );
        assert_eq!(
            fs::read(dir.path().join("workspace.json")).unwrap(),
            b"{\"version\": 2, \"later\": true}"
        );
    }

    #[test]
    fn names_and_comments_are_saved() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        ws.rescan();
        let id = id_of("root.pem");
        let generation = ws.generation;
        ws.set_name(&id, "  My root  ").unwrap();
        ws.set_comment(&id, "Offline").unwrap();
        assert!(ws.generation > generation);
        assert_eq!(ws.display_name(&id), "My root");
        let (again, _) = Workspace::open(root).unwrap();
        assert_eq!(again.display_name(&id), "My root");
        assert_eq!(again.comment(&id), "Offline");
        // An empty name falls back to the default.
        ws.set_name(&id, "").unwrap();
        assert_eq!(ws.display_name(&id), "Rusty Test Root CA");
        assert!(matches!(
            ws.set_name(&ItemId([0; 32]), "x"),
            Err(WorkspaceError::Refused(_))
        ));
    }

    #[test]
    fn unreadable_meta_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        put(dir.path(), "workspace.json", b"{");
        let err = Workspace::open(dir.path()).err().unwrap().to_string();
        assert!(err.starts_with("workspace.json can't be read: "), "{err}");
        assert!(
            err.ends_with(
                ". Fix it, or move it out of the folder to start again. Names, comments, \
                 trust and revocations recorded in it are lost if you do."
            ),
            "{err}"
        );
        assert_eq!(fs::read(dir.path().join("workspace.json")).unwrap(), b"{");
    }

    const CHANGED_OUTSIDE: &str = "workspace.json was changed outside the app. The workspace \
                                   has been reloaded; do that again.";

    /// Changes `workspace.json` as another program would.
    fn edit_outside(root: &Path, change: impl FnOnce(&mut Meta)) {
        let mut meta = on_disk(root);
        change(&mut meta);
        put(
            root,
            "workspace.json",
            &serde_json::to_vec_pretty(&meta).unwrap(),
        );
    }

    #[test]
    fn outside_meta_edits_are_picked_up_by_a_rescan() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        ws.rescan();
        let id = id_of("root.pem");
        assert!(!ws.is_trusted(&id));
        let generation = ws.generation;
        edit_outside(root, |m| {
            m.trusted.insert(id.hex());
        });
        assert!(ws.rescan().is_empty());
        assert!(ws.is_trusted(&id));
        assert_eq!(ws.trusted_cas().len(), 1);
        assert!(ws.generation > generation);
        // Unchanged since: nothing to do.
        let generation = ws.generation;
        assert!(ws.rescan().is_empty());
        assert_eq!(ws.generation, generation);
        // A removed file is a version too: an empty one, saved over freely.
        fs::remove_file(root.join("workspace.json")).unwrap();
        ws.rescan();
        assert!(!ws.is_trusted(&id));
        assert!(ws.generation > generation);
        ws.set_name(&id, "Root").unwrap();
        assert_eq!(on_disk(root).items[&id.hex()].name, "Root");
    }

    #[test]
    fn saving_over_an_outside_edit_is_refused() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        copy(root, "int.pem", "certs/int.pem");
        ws.rescan();
        let (root_id, int_id) = (id_of("root.pem"), id_of("int.pem"));
        ws.set_name(&root_id, "Root").unwrap();
        let records = CaState {
            crl_number: 7,
            revoked: vec![Revocation {
                serial: "1001".into(),
                date: chrono::DateTime::UNIX_EPOCH,
                reason: "keyCompromise".into(),
                invalidity_date: None,
            }],
        };
        // A teammate's trust and revocation, from a git pull.
        edit_outside(root, |m| {
            m.trusted.insert(int_id.hex());
            m.cas.insert("ab".repeat(32), records.clone());
        });
        let generation = ws.generation;
        let err = ws.set_name(&root_id, "Renamed").unwrap_err().to_string();
        assert_eq!(err, CHANGED_OUTSIDE);
        // Nothing is lost, and the workspace is the file now.
        let disk = on_disk(root);
        assert!(disk.trusted.contains(&int_id.hex()));
        assert_eq!(disk.cas.get(&"ab".repeat(32)), Some(&records));
        assert_eq!(disk.items[&root_id.hex()].name, "Root");
        assert_eq!(ws.meta, disk);
        assert!(ws.is_trusted(&int_id));
        assert!(ws.generation > generation);
        // Done again, it is saved along with the outside change.
        ws.set_name(&root_id, "Renamed").unwrap();
        let disk = on_disk(root);
        assert!(disk.trusted.contains(&int_id.hex()));
        assert_eq!(disk.cas.get(&"ab".repeat(32)), Some(&records));
        assert_eq!(disk.items[&root_id.hex()].name, "Renamed");

        // The same for every kind of save: trust …
        edit_outside(root, |m| {
            m.trusted.remove(&int_id.hex());
        });
        let err = ws.set_trusted(&root_id, true).unwrap_err().to_string();
        assert_eq!(err, CHANGED_OUTSIDE);
        assert!(on_disk(root).trusted.is_empty());
        assert!(!ws.is_trusted(&int_id));
        // … a new key, whose file isn't written …
        edit_outside(root, |m| m.items.clear());
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let err = ws
            .add_key("New", key, chrono::DateTime::UNIX_EPOCH)
            .unwrap_err()
            .to_string();
        assert_eq!(err, CHANGED_OUTSIDE);
        assert_eq!(fs::read_dir(root.join("keys")).unwrap().count(), 0);
        assert!(ws.keys.is_empty());
        assert_eq!(ws.display_name(&root_id), "Rusty Test Root CA");
        // … and a delete, whose file stays.
        edit_outside(root, |m| {
            m.trusted.insert(root_id.hex());
        });
        let err = ws.delete(&root_id).unwrap_err().to_string();
        assert_eq!(err, CHANGED_OUTSIDE);
        assert!(root.join("certs/root.pem").exists());
        assert!(ws.is_trusted(&root_id));
        assert!(ws.take_notices().is_empty());
    }

    #[test]
    fn unreadable_meta_on_rescan_keeps_memory_and_the_file() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        copy(root, "root.pem", "certs/root.pem");
        ws.rescan();
        let id = id_of("root.pem");
        ws.set_name(&id, "Root").unwrap();
        let before = ws.meta.clone();
        put(root, "workspace.json", b"{");
        let notices = ws.rescan();
        assert_eq!(notices.len(), 1, "{notices:?}");
        // The same notice as when opening.
        let opened = Workspace::open(root).err().unwrap().to_string();
        assert_eq!(notices[0], opened);
        assert_eq!(ws.meta, before);
        assert_eq!(ws.display_name(&id), "Root");
        // Said once.
        assert!(ws.rescan().is_empty());
        // Never saved over, and refused with why.
        let err = ws.set_name(&id, "Other").unwrap_err().to_string();
        assert_eq!(err, opened);
        assert!(ws.take_notices().is_empty());
        assert!(ws.set_trusted(&id, true).is_err());
        assert_eq!(fs::read(root.join("workspace.json")).unwrap(), b"{");
        assert_eq!(ws.meta, before);
        // Readable again, it is read.
        let mut fixed = before.clone();
        fixed.items.get_mut(&id.hex()).unwrap().name = "Fixed".into();
        put(root, "workspace.json", &serde_json::to_vec(&fixed).unwrap());
        assert!(ws.rescan().is_empty());
        assert_eq!(ws.display_name(&id), "Fixed");
        ws.set_name(&id, "Other").unwrap();
        assert_eq!(on_disk(root).items[&id.hex()].name, "Other");
    }

    /// New 3: the key derivation runs away from the workspace (another thread), and a key whose file
    /// changed meanwhile isn't kept.
    #[test]
    fn unlock_runs_on_another_thread() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        put_key(root, "keys/enc.key", &raw_fixture("m3/p256-enc-aes256.key"));
        ws.rescan();
        let id = ws.keys[0].id;
        let task = ws.prepare_unlock(&id).unwrap().expect("locked");
        let wrong = ws.prepare_unlock(&id).unwrap().unwrap();
        let unlocked = std::thread::spawn(move || task.run(PW))
            .join()
            .unwrap()
            .unwrap();
        assert!(matches!(
            std::thread::spawn(move || wrong.run("nope"))
                .join()
                .unwrap(),
            Err(WorkspaceError::Key(KeyError::WrongPassword))
        ));
        let generation = ws.generation;
        ws.finish_unlock(unlocked).unwrap();
        assert!(ws.generation > generation);
        assert!(matches!(ws.key(&id).unwrap().state, KeyState::Ready(_)));
        assert!(
            ws.prepare_unlock(&id).unwrap().is_none(),
            "unlocked already"
        );

        // Another encrypted key replaces the file while its old key is being unlocked.
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        put_key(root, "keys/enc.key", &raw_fixture("m3/p256-enc-aes256.key"));
        ws.rescan();
        let id = ws.keys[0].id;
        let unlocked = ws.prepare_unlock(&id).unwrap().unwrap().run(PW).unwrap();
        put_key(root, "keys/enc.key", &raw_fixture("m3/p256-enc-scrypt.key"));
        ws.rescan();
        assert_eq!(
            ws.finish_unlock(unlocked).unwrap_err().to_string(),
            "This key's file changed while it was being unlocked. Unlock it again."
        );
        assert!(ws.keys.iter().all(|k| matches!(k.state, KeyState::Locked)));
    }

    #[test]
    fn unlock_is_session_only() {
        let (dir, mut ws) = new_ws();
        let root = dir.path();
        let encrypted = raw_fixture("m3/p256-enc-aes256.key");
        put_key(root, "keys/enc.key", &encrypted);
        ws.rescan();
        let id = ws.keys[0].id;
        assert!(matches!(
            ws.unlock(&id, "nope"),
            Err(WorkspaceError::Key(KeyError::WrongPassword))
        ));
        assert!(matches!(ws.keys[0].state, KeyState::Locked));
        let generation = ws.generation;
        ws.unlock(&id, PW).unwrap();
        assert!(ws.generation > generation);
        let k = ws.key(&id).unwrap();
        assert!(matches!(k.state, KeyState::Ready(_)));
        assert!(k.spki.is_some());
        assert_eq!(k.format, KeyFormat::EncryptedPkcs8);
        assert_eq!(fs::read(root.join("keys/enc.key")).unwrap(), encrypted);
        // Still unlocked after a rescan; the id is the one from the scan.
        assert!(ws.rescan().is_empty());
        assert!(matches!(ws.key(&id).unwrap().state, KeyState::Ready(_)));
        let spki = ws.key(&id).unwrap().spki.clone().unwrap();
        assert_eq!(ws.key_for_spki(&spki).unwrap().id, id);
        // A new session starts locked.
        let (again, _) = Workspace::open(root).unwrap();
        assert!(matches!(again.key(&id).unwrap().state, KeyState::Locked));
    }
}
