//! Scanning a workspace folder: what each file holds, cached by length,
//! modification time and mode so unchanged files aren't parsed again, then
//! deduplicated by id and linked.
//!
//! Notices are given when a file is first seen or has changed, so a
//! rescan of an unchanged folder is quiet.
//!
//! Names and comments of items that are gone are dropped only after a
//! complete scan: every folder listed in full, every file read in full.
//! Otherwise a missing item may just be unreadable for now. Trust and CA
//! revocation records are never dropped by a scan.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use asn1_core::input::MAX_INPUT_BYTES;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::meta;
use super::{
    ItemId, KeyState, SUBFOLDERS, SignedData, Slot, Workspace, WsCert, WsCrl, WsCsr, WsFile, WsKey,
    WsTemplate,
};
use crate::cert::Certificate;
use crate::crl::Crl;
use crate::csr::Csr;
use crate::import::{self, Found};
use crate::key::Spki;
use crate::pem::{self, PemBlock};
use crate::privkey::{KeyFormat, PrivateKey};
use crate::source::PkiObject;
use crate::spec::template::Template;

/// Files read per folder.
const MAX_FILES: usize = 10_000;

/// What the last scan read.
#[derive(Debug)]
pub(super) struct Cache {
    /// Files read per folder: `MAX_FILES`, lower in tests.
    pub(super) max_files: usize,
    files: BTreeMap<PathBuf, Scanned>,
    /// The notice last given about each folder (too many files, unreadable).
    folder_notes: BTreeMap<&'static str, String>,
    /// The notice last given about each file that couldn't be looked at.
    stat_notes: BTreeMap<PathBuf, String>,
    /// The notice last given about metadata kept after an incomplete scan.
    held_note: Option<String>,
    /// Whether a certificate's key verifies a CRL, by (CRL, certificate).
    /// Ids are content hashes, so an answer never goes stale.
    crl_signers: HashMap<(ItemId, ItemId), bool>,
}

impl Default for Cache {
    fn default() -> Cache {
        Cache {
            max_files: MAX_FILES,
            files: BTreeMap::new(),
            folder_notes: BTreeMap::new(),
            stat_notes: BTreeMap::new(),
            held_note: None,
            crl_signers: HashMap::new(),
        }
    }
}

/// Identifies a version of a file without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    mode: Option<u32>,
}

impl Stamp {
    fn of(stat: &fs::Metadata) -> Stamp {
        Stamp {
            len: stat.len(),
            modified: stat.modified().ok(),
            mode: mode_bits(stat),
        }
    }
}

#[cfg(unix)]
fn mode_bits(stat: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(stat.mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_bits(_: &fs::Metadata) -> Option<u32> {
    None
}

#[derive(Debug)]
struct Scanned {
    stamp: Stamp,
    pem: bool,
    /// The file couldn't be read in full, or may be half-written (empty,
    /// changed while read, or holding something that couldn't be read).
    partial: bool,
    content: Content,
}

#[derive(Debug)]
enum Content {
    /// Too large, unreadable, or nothing usable (a notice said why).
    Nothing,
    Template(Box<Template>),
    /// Everything in the file, in file order.
    Items(Vec<Entry>),
}

#[derive(Debug)]
enum Entry {
    Key {
        id: ItemId,
        key: Arc<PrivateKey>,
        spki: Option<Spki>,
        format: KeyFormat,
    },
    /// An encrypted key, and the key itself once unlocked this session.
    Locked {
        id: ItemId,
        format: KeyFormat,
        block: PemBlock,
        unlocked: Option<(Arc<PrivateKey>, Option<Spki>)>,
    },
    Cert(ItemId, Arc<Certificate>),
    Csr(ItemId, Arc<Csr>),
    Crl(ItemId, Arc<Crl>),
    /// A PKCS#12 file: it counts as an object but needs a password.
    Pfx,
}

impl Entry {
    fn id(&self) -> Option<ItemId> {
        match self {
            Entry::Key { id, .. } | Entry::Locked { id, .. } => Some(*id),
            Entry::Cert(id, _) | Entry::Csr(id, _) | Entry::Crl(id, _) => Some(*id),
            Entry::Pfx => None,
        }
    }

    fn is_key(&self) -> bool {
        matches!(self, Entry::Key { .. } | Entry::Locked { .. })
    }
}

impl Cache {
    /// The encrypted block of the locked key at `index` in `path`.
    pub(super) fn locked_block(&self, path: &Path, index: usize) -> Option<&PemBlock> {
        match self.entry(path, index)? {
            Entry::Locked { block, .. } => Some(block),
            _ => None,
        }
    }

    /// Keeps `key`, decrypted from `block`, for the session (until the file
    /// changes). False when the key at `index` in `path` is no longer that
    /// locked block: the file changed meanwhile.
    pub(super) fn set_unlocked(
        &mut self,
        path: &Path,
        index: usize,
        block: &PemBlock,
        key: Arc<PrivateKey>,
        spki: Option<Spki>,
    ) -> bool {
        let entry = self.files.get_mut(path).and_then(|f| match &mut f.content {
            Content::Items(entries) => entries.get_mut(index),
            _ => None,
        });
        match entry {
            Some(Entry::Locked {
                block: held,
                unlocked,
                ..
            }) if held == block => {
                *unlocked = Some((key, spki));
                true
            }
            _ => false,
        }
    }

    fn entry(&self, path: &Path, index: usize) -> Option<&Entry> {
        match &self.files.get(path)?.content {
            Content::Items(entries) => entries.get(index),
            _ => None,
        }
    }
}

impl Workspace {
    /// Reads `workspace.json` again if it changed, reads the folders,
    /// rebuilds the lists and links, and drops metadata of items that are
    /// gone. Returns notices.
    pub(super) fn scan(&mut self) -> Vec<String> {
        let mut notices = Vec::new();
        let mut changed = self.reload_meta(&mut notices);
        let mut previous = std::mem::take(&mut self.cache.files);
        let mut stat_notes = BTreeMap::new();
        let mut complete = true;
        for sub in SUBFOLDERS {
            let (names, listed) = self.list_folder(sub, &mut notices);
            complete &= listed;
            for name in names {
                let rel = Path::new(sub).join(&name);
                let path = self.root.join(&rel);
                // File names are file text: escaped for notices.
                let shown = format!("{sub}/{}", crate::escape_text(&name.to_string_lossy()));
                // Follows symlinks: a link counts as the file it points to.
                let stat = match fs::metadata(&path) {
                    Ok(stat) if stat.is_file() => stat,
                    // Folders, devices, FIFOs, links to nothing, and files
                    // deleted since the listing.
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        let note = format!("{shown} couldn't be read: {e}.");
                        if self.cache.stat_notes.get(&rel) != Some(&note) {
                            notices.push(note.clone());
                        }
                        stat_notes.insert(rel, note);
                        complete = false;
                        continue;
                    }
                };
                let stamp = Stamp::of(&stat);
                if let Some(old) = previous.remove(&rel)
                    && old.stamp == stamp
                {
                    self.cache.files.insert(rel, old);
                    continue;
                }
                changed = true;
                let scanned = read_file(&path, sub, &shown, stamp, &mut notices);
                self.cache.files.insert(rel, scanned);
            }
        }
        self.cache.stat_notes = stat_notes;
        // Whatever is left was deleted.
        changed |= !previous.is_empty();
        complete &= self.cache.files.values().all(|f| !f.partial);
        self.rebuild();
        changed |= self.prune_meta(complete, &mut notices);
        if changed {
            self.generation += 1;
        }
        notices
    }

    /// Replaces `meta` with `workspace.json` when the file isn't the version
    /// last read or saved (a missing file is one version). When it can't be
    /// read, `meta` stays as it was, a notice says why (once), and saves are
    /// refused until it can be. Returns whether `meta` was replaced.
    fn reload_meta(&mut self, notices: &mut Vec<String>) -> bool {
        let (stamp, loaded) = meta::read(&self.root);
        if stamp == self.meta_seen {
            self.meta_blocked = None;
            return false;
        }
        match loaded {
            Ok(meta) => {
                self.meta = meta.unwrap_or_default();
                self.meta_seen = stamp;
                self.meta_blocked = None;
                true
            }
            Err(e) => {
                let why = e.to_string();
                if self.meta_blocked.as_ref() != Some(&why) {
                    notices.push(why.clone());
                }
                self.meta_blocked = Some(why);
                false
            }
        }
    }

    /// The names in `sub`, sorted, without dot files: at most `max_files`.
    /// Also whether every name was listed; a missing folder counts as not,
    /// since the whole workspace may be on a volume that is away.
    fn list_folder(
        &mut self,
        sub: &'static str,
        notices: &mut Vec<String>,
    ) -> (Vec<OsString>, bool) {
        let mut names = Vec::new();
        let mut listed = false;
        let max_files = self.cache.max_files;
        let note = match fs::read_dir(self.root.join(sub)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => Some(format!("The folder {sub}/ couldn't be read: {e}.")),
            Ok(entries) => {
                let mut full = false;
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name.as_encoded_bytes().starts_with(b".") {
                        continue;
                    }
                    if names.len() == max_files {
                        full = true;
                        break;
                    }
                    names.push(name);
                }
                listed = !full;
                full.then(|| format!("Only the first {max_files} files in {sub}/ were read."))
            }
        };
        names.sort();
        match note {
            Some(note) => {
                if self.cache.folder_notes.get(sub) != Some(&note) {
                    notices.push(note.clone());
                    self.cache.folder_notes.insert(sub, note);
                }
            }
            None => {
                self.cache.folder_notes.remove(sub);
            }
        }
        (names, listed)
    }

    /// The lists from the cache: files in sorted path order, each id once.
    fn rebuild(&mut self) {
        let (mut keys, mut certs, mut requests, mut crls) = (vec![], vec![], vec![], vec![]);
        let mut templates = vec![];
        let mut seen = HashSet::new();
        for (path, scanned) in &self.cache.files {
            let entries = match &scanned.content {
                Content::Nothing => continue,
                Content::Template(template) => {
                    templates.push(WsTemplate {
                        path: path.clone(),
                        template: (**template).clone(),
                    });
                    continue;
                }
                Content::Items(entries) => entries,
            };
            let file = |index| WsFile {
                path: path.clone(),
                index,
                objects_in_file: entries.len(),
                modified: scanned.stamp.modified.map(DateTime::<Utc>::from),
            };
            for (index, entry) in entries.iter().enumerate() {
                let Some(id) = entry.id() else { continue };
                if !seen.insert(id) {
                    continue;
                }
                let key = |state, spki, format, kind_label| WsKey {
                    id,
                    file: file(index),
                    state,
                    format,
                    spki,
                    kind_label,
                    mode: scanned.stamp.mode,
                    pem: scanned.pem,
                };
                match entry {
                    Entry::Key {
                        key: k,
                        spki,
                        format,
                        ..
                    } => keys.push(key(
                        KeyState::Ready(k.clone()),
                        spki.clone(),
                        *format,
                        k.describe(),
                    )),
                    Entry::Locked {
                        format, unlocked, ..
                    } => {
                        let (state, spki) = match unlocked {
                            Some((k, spki)) => (KeyState::Ready(k.clone()), spki.clone()),
                            None => (KeyState::Locked, None),
                        };
                        keys.push(key(state, spki, *format, "Encrypted key".into()));
                    }
                    Entry::Cert(_, cert) => certs.push(WsCert {
                        id,
                        file: file(index),
                        cert: cert.clone(),
                        key: None,
                    }),
                    Entry::Csr(_, csr) => requests.push(WsCsr {
                        id,
                        file: file(index),
                        csr: csr.clone(),
                        key: None,
                    }),
                    Entry::Crl(_, crl) => crls.push(WsCrl {
                        id,
                        file: file(index),
                        crl: crl.clone(),
                        issuer: None,
                    }),
                    Entry::Pfx => {}
                }
            }
        }
        self.keys = keys;
        self.certs = certs;
        self.requests = requests;
        self.crls = crls;
        self.templates = templates;
        self.link();
    }

    /// Recomputes the id index and every link: certificates and requests
    /// to the key with their public key, CRLs to the certificate that
    /// signed them.
    pub(super) fn link(&mut self) {
        let mut index = HashMap::new();
        index.extend(
            self.keys
                .iter()
                .enumerate()
                .map(|(i, k)| (k.id, Slot::Key(i))),
        );
        index.extend(
            self.certs
                .iter()
                .enumerate()
                .map(|(i, c)| (c.id, Slot::Cert(i))),
        );
        index.extend(
            self.requests
                .iter()
                .enumerate()
                .map(|(i, r)| (r.id, Slot::Csr(i))),
        );
        index.extend(
            self.crls
                .iter()
                .enumerate()
                .map(|(i, c)| (c.id, Slot::Crl(i))),
        );
        self.index = index;

        // The first key with each public key, unless a later one is ready.
        let mut by_spki: HashMap<&[u8], &WsKey> = HashMap::new();
        for k in &self.keys {
            let Some(spki) = &k.spki else { continue };
            let slot = by_spki.entry(&spki.der).or_insert(k);
            if matches!(slot.state, KeyState::Locked) && matches!(k.state, KeyState::Ready(_)) {
                *slot = k;
            }
        }
        let key_of = |spki: &Spki| by_spki.get(spki.der.as_slice()).map(|k| k.id);
        let cert_keys: Vec<_> = self.certs.iter().map(|c| key_of(&c.cert.spki)).collect();
        let csr_keys: Vec<_> = self.requests.iter().map(|r| key_of(&r.csr.spki)).collect();

        let mut checks = std::mem::take(&mut self.cache.crl_signers);
        let live: HashSet<ItemId> = self.crls.iter().map(|c| c.id).collect();
        checks.retain(|(crl, _), _| live.contains(crl));
        let crl_issuers: Vec<_> = self
            .crls
            .iter()
            .map(|w| {
                let signed = SignedData::of_crl(&w.crl);
                self.find_issuers(&w.crl.issuer, |c| {
                    *checks
                        .entry((w.id, c.id))
                        .or_insert_with(|| signed.verified_by(&c.cert.spki))
                })
                .first()
                .copied()
            })
            .collect();
        self.cache.crl_signers = checks;

        for (c, key) in self.certs.iter_mut().zip(cert_keys) {
            c.key = key;
        }
        for (r, key) in self.requests.iter_mut().zip(csr_keys) {
            r.key = key;
        }
        for (c, issuer) in self.crls.iter_mut().zip(crl_issuers) {
            c.issuer = issuer;
        }
    }

    /// Removes names and comments of items that are gone, from memory
    /// only, after a `complete` scan; after an incomplete one they are kept
    /// and a notice says so. `trusted` and `cas` are left alone: only an
    /// explicit action removes them, so a CRL never loses a revocation
    /// because a certificate file went missing. Returns whether anything
    /// was removed.
    fn prune_meta(&mut self, complete: bool, notices: &mut Vec<String>) -> bool {
        let gone: Vec<String> = self
            .meta
            .items
            .keys()
            .filter(|id| ItemId::from_hex(id).is_none_or(|id| !self.index.contains_key(&id)))
            .cloned()
            .collect();
        if !complete {
            let held = match gone.len() {
                0 => None,
                1 => Some(
                    "1 item whose file wasn't found keeps its name and comment, because not \
                     every file could be read."
                        .to_string(),
                ),
                n => Some(format!(
                    "{n} items whose files weren't found keep their names and comments, \
                     because not every file could be read."
                )),
            };
            if let Some(note) = &held
                && self.cache.held_note.as_ref() != Some(note)
            {
                notices.push(note.clone());
            }
            self.cache.held_note = held;
            return false;
        }
        self.cache.held_note = None;
        for id in &gone {
            self.meta.items.remove(id);
        }
        // A generated CRL whose file is gone is forgotten; if the file comes back, it counts as an
        // imported CRL, which validation always uses.
        let generated_before = self.meta.generated_crls.len();
        let index = &self.index;
        self.meta.generated_crls.retain(|id, _| {
            ItemId::from_hex(id).is_some_and(|id| matches!(index.get(&id), Some(Slot::Crl(_))))
        });
        let pruned_generated = self.meta.generated_crls.len() != generated_before;
        match gone.len() {
            0 => {}
            1 => {
                notices.push("Names and comments of 1 item whose file is gone were removed.".into())
            }
            n => notices.push(format!(
                "Names and comments of {n} items whose files are gone were removed."
            )),
        }
        !gone.is_empty() || pruned_generated
    }
}

/// Reads and classifies one file. `shown` names it in notices.
fn read_file(
    path: &Path,
    sub: &str,
    shown: &str,
    stamp: Stamp,
    notices: &mut Vec<String>,
) -> Scanned {
    let mut scanned = Scanned {
        stamp,
        pem: false,
        // Until the file has been read in full.
        partial: true,
        content: Content::Nothing,
    };
    let too_large = || format!("{shown} is larger than 16 MiB and was skipped.");
    if stamp.len > MAX_INPUT_BYTES as u64 {
        notices.push(too_large());
        return scanned;
    }
    let raw = match read_capped(path, stamp.len) {
        Ok(Some(raw)) => raw,
        // It grew since it was measured.
        Ok(None) => {
            notices.push(too_large());
            return scanned;
        }
        Err(e) => {
            notices.push(format!("{shown} couldn't be read: {e}."));
            return scanned;
        }
    };
    scanned.pem = pem::is_pem(&raw);
    // An editor may be writing it: empty, or not the length measured.
    scanned.partial = raw.is_empty() || raw.len() as u64 != stamp.len;
    let json = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    if sub == "templates" && json {
        match Template::from_json(&raw) {
            Ok(template) => scanned.content = Content::Template(Box::new(template)),
            Err(e) => notices.push(format!("{shown}: {e}")),
        }
        return scanned;
    }
    let classified = match import::classify(&raw) {
        Ok(classified) => classified,
        Err(e) => {
            notices.push(format!("{shown}: {e}"));
            return scanned;
        }
    };
    // Keys whose public key the file doesn't show, so far.
    let mut hidden_keys = 0;
    let entries: Vec<Entry> = classified
        .items
        .into_iter()
        .map(|found| match found {
            Found::Key(parsed) => {
                let spki = parsed.key.spki();
                Entry::Key {
                    id: spki
                        .as_ref()
                        .map_or_else(|| file_id(&raw, &mut hidden_keys), |s| ItemId(s.sha256())),
                    key: Arc::new(parsed.key),
                    spki,
                    format: parsed.format,
                }
            }
            // What the file shows without a password: its bytes.
            Found::EncryptedKey { format, block } => Entry::Locked {
                id: file_id(&raw, &mut hidden_keys),
                format,
                block,
                unlocked: None,
            },
            Found::Object(PkiObject::Certificate(c)) => {
                Entry::Cert(ItemId(c.fingerprint_sha256()), c)
            }
            Found::Object(PkiObject::Csr(c)) => {
                Entry::Csr(ItemId(Sha256::digest(&c.der).into()), c)
            }
            Found::Object(PkiObject::Crl(c)) => Entry::Crl(ItemId(c.fingerprint_sha256()), c),
            Found::Pfx(_) => {
                notices.push(format!(
                    "{shown} is a PKCS#12 file, which needs its password. Import it to add \
                     what it holds to the workspace."
                ));
                Entry::Pfx
            }
        })
        .collect();
    notices.extend(classified.problems.iter().map(|p| format!("{shown}: {p}")));
    scanned.partial |= !classified.problems.is_empty();
    if entries.is_empty() {
        notices.push(format!("{shown}: nothing Rusty ASN.1 can read was found."));
    }
    if entries.iter().any(Entry::is_key) && stamp.mode.is_some_and(|m| m & 0o077 != 0) {
        notices.push(format!(
            "{shown} can be read by other users. Rusty ASN.1 keeps key files owner-only (0600)."
        ));
    }
    scanned.content = Content::Items(entries);
    scanned
}

/// The id of a key whose public key the file doesn't show (PF6): SHA-256
/// of the file's bytes for the first such key, and of the bytes followed by
/// the key's ordinal (as a big-endian u64) for each later one.
fn file_id(raw: &[u8], hidden_keys: &mut u64) -> ItemId {
    let mut h = Sha256::new();
    h.update(raw);
    if *hidden_keys > 0 {
        h.update(hidden_keys.to_be_bytes());
    }
    *hidden_keys += 1;
    ItemId(h.finalize().into())
}

/// The file's bytes, or `None` when it holds more than 16 MiB. Key files
/// are read into a buffer that is wiped when dropped.
fn read_capped(path: &Path, len: u64) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let file = fs::File::open(path)?;
    // Room for the whole file, so the buffer isn't reallocated (which would
    // leave unwiped copies).
    let mut raw = Zeroizing::new(Vec::with_capacity(
        len.min(MAX_INPUT_BYTES as u64) as usize + 1,
    ));
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    Ok((raw.len() <= MAX_INPUT_BYTES).then_some(raw))
}
