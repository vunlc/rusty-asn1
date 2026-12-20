//! Operations that change a workspace: adding keys, making requests,
//! issuing, renewing and revoking certificates, CRLs, import, export,
//! trust, deletion and templates.
//!
//! Every new object is made (and checked) in memory first, then written to
//! a new file, then named in `workspace.json`, then picked up by a rescan.
//! A failure before the metadata is saved leaves nothing behind.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use const_oid::ObjectIdentifier;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::meta;
use super::meta::{ItemMeta, Meta, Revocation, ca_id};
use super::{
    ItemId, KeyState, NOT_HERE, SignedData, Slot, Workspace, WorkspaceError, delete_file,
    name_or_dn, save_meta, slug, write_new,
};
use crate::alg::{SigHash, sig_hash_of};
use crate::cert::{Certificate, colon_hex};
use crate::create::{self, CertParams, CreateError, RevokedEntry, Signer};
use crate::crl::RevocationReason;
use crate::escape_text;
use crate::ext::ext_name;
use crate::import::Imported;
use crate::key::Spki;
use crate::oids;
use crate::pbe::PBES2_ITERATIONS;
use crate::pem;
use crate::pkcs7;
use crate::pkcs12;
use crate::privkey::{PrivateKey, secret_pem};
use crate::spec::extensions::{BasicConstraintsSpec, ExtContext, ExtensionSpec, encode_extensions};
use crate::spec::subject::{SubjectInput, common_name};
use crate::spec::template::{TEMPLATE_FORMAT, Template, ValiditySpec};

const ENTER_NAME: &str = "Enter a name.";
const ENTER_PASSWORD: &str = "Enter a password.";
const SELF_SIGNED_NEEDS_KEY: &str =
    "Self-signed certificates need the private key. Choose a key from this workspace.";
const REMOVE_FROM_CRL: &str =
    "Remove from CRL is only for delta CRLs, which Rusty ASN.1 doesn't make.";
const CHANGED_OUTSIDE: &str = "workspace.json was changed outside the app. The workspace has been \
                              reloaded; do that again.";
const TEMPLATE_GONE: &str = "This template isn't in the workspace any more.";
/// Longest chain `chain_of` follows.
const MAX_CHAIN: usize = 16;
/// Longest time to a CRL's next update.
const MAX_CRL_DAYS: u32 = 3650;
const PEM_EXT: &str = ".pem";

/// What a new certificate request says.
#[derive(Debug, Clone)]
pub struct RequestInput {
    pub name: String,
    pub key: ItemId,
    pub subject: SubjectInput,
    pub extensions: ExtensionSpec,
    /// `None`: the key's default hash.
    pub hash: Option<SigHash>,
}

/// Where a new certificate's subject public key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueSubjectKey {
    Key(ItemId),
    Request {
        csr: ItemId,
        /// Add the request's extensions after the form's, skipping any the
        /// form already sets.
        use_request_extensions: bool,
    },
}

/// What a new certificate says, and who signs it.
#[derive(Debug, Clone)]
pub struct IssueInput {
    pub name: String,
    pub from: IssueSubjectKey,
    pub subject: SubjectInput,
    pub extensions: ExtensionSpec,
    pub validity: ValiditySpec,
    pub start: DateTime<Utc>,
    /// `None`: self-signed.
    pub signer: Option<ItemId>,
    /// `None`: the signing key's default hash.
    pub hash: Option<SigHash>,
    /// `None`: a random serial.
    pub serial: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Pem,
    Der,
    PemChain,
    Pkcs7,
    Pkcs12 { legacy: bool },
    KeyPem,
    KeyDer,
    KeyEncrypted,
    PublicKeyPem,
    PublicKeyDer,
}

impl ExportFormat {
    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Pem => "PEM",
            ExportFormat::Der => "DER",
            ExportFormat::PemChain => "PEM with chain",
            ExportFormat::Pkcs7 => "PKCS#7 (.p7b)",
            ExportFormat::Pkcs12 { legacy: false } => "PKCS#12 (.p12)",
            ExportFormat::Pkcs12 { legacy: true } => "PKCS#12, compatible with older systems",
            ExportFormat::KeyPem => "Private key (PKCS#8 PEM)",
            ExportFormat::KeyDer => "Private key (PKCS#8 DER)",
            ExportFormat::KeyEncrypted => "Encrypted private key (PKCS#8 PEM)",
            ExportFormat::PublicKeyPem => "Public key (PEM)",
            ExportFormat::PublicKeyDer => "Public key (DER)",
        }
    }

    /// The file name extension, with its dot.
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Pem | ExportFormat::PemChain => ".pem",
            ExportFormat::Der => ".der",
            ExportFormat::Pkcs7 => ".p7b",
            ExportFormat::Pkcs12 { .. } => ".p12",
            ExportFormat::KeyPem | ExportFormat::KeyEncrypted => ".key.pem",
            ExportFormat::KeyDer => ".key.der",
            ExportFormat::PublicKeyPem => ".pub.pem",
            ExportFormat::PublicKeyDer => ".pub.der",
        }
    }

    pub fn needs_password(self) -> bool {
        matches!(
            self,
            ExportFormat::Pkcs12 { .. } | ExportFormat::KeyEncrypted
        )
    }

    /// Whether the file can hold a private key.
    pub fn is_private(self) -> bool {
        matches!(
            self,
            ExportFormat::Pkcs12 { .. }
                | ExportFormat::KeyPem
                | ExportFormat::KeyDer
                | ExportFormat::KeyEncrypted
        )
    }
}

/// What an import added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub added: usize,
    /// Items already in the workspace, not written again.
    pub duplicates: usize,
    pub notices: Vec<String>,
}

/// An export taken out of the workspace by `Workspace::prepare_export`:
/// the bytes, or what the formats that encrypt need to make them. It can
/// move to another thread.
pub struct ExportTask(Task);

enum Task {
    /// A format without a password: the bytes are made already.
    Done(Zeroizing<Vec<u8>>),
    /// An encrypted PKCS#8 private key.
    EncryptedKey(Arc<PrivateKey>),
    /// A PKCS#12 file: the certificate's chain, its key when the workspace
    /// holds it unlocked, and its name.
    Pkcs12 {
        key: Option<Arc<PrivateKey>>,
        chain: Vec<Arc<Certificate>>,
        name: String,
        legacy: bool,
    },
}

impl ExportTask {
    /// The exported bytes, which may be a private key: wiped when dropped.
    /// `password` is needed by the formats that encrypt, and ignored by the
    /// others.
    pub fn run(self, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>, WorkspaceError> {
        self.run_with(password, PBES2_ITERATIONS)
    }

    /// `run` with a chosen number of PBKDF2 rounds for PBES2.
    pub(crate) fn run_with(
        self,
        password: Option<&str>,
        iterations: u32,
    ) -> Result<Zeroizing<Vec<u8>>, WorkspaceError> {
        let password = match (&self.0, password) {
            (Task::Done(_), _) => "",
            (_, Some(p)) if !p.is_empty() => p,
            _ => return Err(refused(ENTER_PASSWORD)),
        };
        Ok(match self.0 {
            Task::Done(bytes) => bytes,
            Task::EncryptedKey(key) => Zeroizing::new(
                pem::encode(
                    "ENCRYPTED PRIVATE KEY",
                    &key.to_encrypted_pkcs8_der_with(password, iterations)?,
                )
                .into_bytes(),
            ),
            Task::Pkcs12 {
                key,
                chain,
                name,
                legacy,
            } => Zeroizing::new(pkcs12::write_pfx_with(
                key.as_deref(),
                &chain,
                &name,
                password,
                legacy,
                iterations,
            )?),
        })
    }
}

/// One item of an import, ready to write.
struct Pending {
    id: ItemId,
    sub: &'static str,
    stem: String,
    contents: Zeroizing<Vec<u8>>,
    /// The PKCS#12 friendlyName; empty for none.
    name: String,
    /// Already in the workspace.
    known: bool,
}

fn refused(text: impl Into<String>) -> WorkspaceError {
    WorkspaceError::Refused(text.into())
}

fn not_here() -> WorkspaceError {
    refused(NOT_HERE)
}

/// The trimmed name, or a refusal when nothing is left.
fn item_name(name: &str) -> Result<&str, WorkspaceError> {
    let name = name.trim();
    if name.is_empty() {
        Err(refused(ENTER_NAME))
    } else {
        Ok(name)
    }
}

/// INTEGER content bytes without leading zero bytes, so `00 80` and `80`
/// compare equal.
fn strip_zeros(serial: &[u8]) -> &[u8] {
    let start = serial.iter().position(|&b| b != 0).unwrap_or(serial.len());
    &serial[start..]
}

/// Whether `ca` and a CA certificate with `subject` and `spki` are one
/// issuer as far as revocation goes: the same public key (however encoded)
/// and subjects that match as RFC 5280 compares names.
fn same_issuer(ca: &Certificate, subject: &crate::name::Name, spki: &Spki) -> bool {
    ca.spki.same_key(spki) && ca.subject.matches(subject)
}

/// Whether a stored hex serial is `serial`.
fn same_serial(stored: &str, serial: &[u8]) -> bool {
    hex::decode(stored).is_ok_and(|s| strip_zeros(&s) == strip_zeros(serial))
}

/// A key's id as a scan gives it: SHA-256 of its public key, else of the
/// file's bytes.
fn key_id(key: &PrivateKey, file: &[u8]) -> ItemId {
    key.spki().map_or_else(
        || ItemId(Sha256::digest(file).into()),
        |spki| ItemId(spki.sha256()),
    )
}

/// What a certificate issued from a request may take from the request: its
/// names, and its key purposes when the form sets none. Anything else (being
/// a CA, key usage, name constraints, unknown critical extensions …) is the
/// issuer's choice, made in the form.
fn copied_from_request(oid: &ObjectIdentifier) -> bool {
    *oid == oids::SUBJECT_ALT_NAME || *oid == oids::EXT_KEY_USAGE
}

/// "basic constraints, key usage and 1.2.3": extension names in a sentence.
fn extension_list(list: &[ObjectIdentifier]) -> String {
    let names: Vec<String> = list
        .iter()
        .map(|oid| match ext_name(oid) {
            // "Key usage" → "key usage"; "CRL distribution points" stays.
            Some(name) if name.chars().nth(1).is_some_and(|c| c.is_lowercase()) => {
                let mut chars = name.chars();
                chars
                    .next()
                    .map(|c| c.to_lowercase().chain(chars).collect())
                    .unwrap_or_default()
            }
            Some(name) => name.to_string(),
            // Read from the request.
            None => escape_text(&oid.to_string()),
        })
        .collect();
    match names.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn self_signed(cert: &Certificate) -> bool {
    cert.is_self_issued() && SignedData::of_cert(cert).verified_by(&cert.spki)
}

const NO_CRL_NUMBERS: &str = "This CA has run out of CRL numbers: a CRL of it already has the \
     highest number Rusty ASN.1 can count to.";

/// A CRL number that fits in the CA's counter.
fn crl_number_u64(be: &[u8]) -> Option<u64> {
    if be.len() > 8 {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes[8 - be.len()..].copy_from_slice(be);
    Some(u64::from_be_bytes(bytes))
}

/// Each serial once, in first-seen order, with its earliest revocation and
/// that revocation's reason; on equal dates the first one seen wins.
fn merge_revocations(all: impl Iterator<Item = RevokedEntry>) -> Vec<RevokedEntry> {
    let mut out: Vec<RevokedEntry> = Vec::new();
    let mut at: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();
    for e in all {
        let key = crate::crl::normalize_serial(&e.serial).to_vec();
        match at.get(&key) {
            Some(&i) if out[i].date <= e.date => {}
            Some(&i) => out[i] = e,
            None => {
                at.insert(key, out.len());
                out.push(e);
            }
        }
    }
    out
}

/// A revocation from `workspace.json` for a new CRL. Anything unreadable
/// refuses the CRL rather than leave the revocation out.
fn revoked_entry(r: &Revocation) -> Result<RevokedEntry, WorkspaceError> {
    let fix = "Fix it in workspace.json, then generate the CRL again.";
    let Some(serial) = hex::decode(&r.serial).ok().filter(|s| !s.is_empty()) else {
        return Err(refused(format!(
            "A revocation in workspace.json has a serial number Rusty ASN.1 can't read \
             (\"{}\"). {fix}",
            escape_text(&r.serial)
        )));
    };
    let Some(reason) = RevocationReason::from_rfc_name(&r.reason) else {
        return Err(refused(format!(
            "The revocation of serial {} in workspace.json has a reason Rusty ASN.1 can't \
             read (\"{}\"). {fix}",
            colon_hex(&serial),
            escape_text(&r.reason)
        )));
    };
    Ok(RevokedEntry {
        serial,
        date: r.date,
        reason,
        invalidity_date: r.invalidity_date,
    })
}

/// Replaces `rel` with `contents`: a hidden temporary file in the same
/// folder, written and synced, is renamed over it.
fn replace_file(root: &Path, rel: &Path, contents: &[u8]) -> Result<(), WorkspaceError> {
    let not_saved =
        |e: &io::Error| WorkspaceError::Io(format!("{} couldn't be saved: {e}.", rel.display()));
    let target = root.join(rel);
    let folder = target.parent().unwrap_or(root);
    let mut attempt = 0;
    let (tmp, mut file) = loop {
        let tmp = folder.join(format!(".save.{}-{attempt}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => attempt += 1,
            Err(e) => return Err(not_saved(&e)),
        }
    };
    let written = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, &target)
        });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(not_saved(&e));
    }
    Ok(())
}

impl Workspace {
    /// Writes a new key file (0600) and names it.
    pub fn add_key(
        &mut self,
        name: &str,
        key: PrivateKey,
        now: DateTime<Utc>,
    ) -> Result<ItemId, WorkspaceError> {
        let name = item_name(name)?;
        // An encrypted copy, once unlocked, has another id but the same key.
        if let Some(spki) = key.spki()
            && let Some(existing) = self.key_for_spki(&spki)
        {
            return Err(self.already_here("key", &existing.id));
        }
        let pem = key.storage_pem()?;
        let id = key_id(&key, pem.as_bytes());
        self.add_file(id, "keys", name, pem.as_bytes(), name, now, |_| {})
    }

    /// Makes a PKCS#10 request signed by a workspace key.
    pub fn create_request(
        &mut self,
        input: &RequestInput,
        now: DateTime<Utc>,
    ) -> Result<ItemId, WorkspaceError> {
        let name = item_name(&input.name)?;
        let key = self.unlocked_key(&input.key)?;
        // Fails as `create_csr` would for a key that can't sign, before the
        // public key is needed.
        key.signature_algorithm(input.hash)
            .map_err(|e| CreateError::Refused(e.to_string()))?;
        let spki = key.spki().ok_or_else(|| {
            refused(format!(
                "{} doesn't show its public key, so it can't sign a request.",
                self.shown(&input.key)
            ))
        })?;
        // A request has no issuer yet, so it can't name the issuer's key.
        let mut spec = input.extensions.clone();
        spec.authority_key_id = false;
        let extensions = encode_extensions(
            &spec,
            &ExtContext {
                subject_cn: common_name(&input.subject),
                subject_spki: &spki,
                issuer: None,
            },
        )
        .map_err(CreateError::from)?;
        let csr = create::create_csr(&input.subject, &key, &extensions, input.hash)?;
        let id = ItemId(Sha256::digest(&csr.der).into());
        let pem = pem::encode("CERTIFICATE REQUEST", &csr.der);
        self.add_file(id, "requests", name, pem.as_bytes(), name, now, |_| {})
    }

    /// Issues a certificate, self-signed or signed by a workspace CA. A
    /// self-signed CA certificate is trusted.
    pub fn issue(
        &mut self,
        input: &IssueInput,
        now: DateTime<Utc>,
    ) -> Result<ItemId, WorkspaceError> {
        let name = item_name(&input.name)?;
        let (spki, subject_key, request_extensions) = match input.from {
            IssueSubjectKey::Key(id) => {
                let k = self.key(&id).ok_or_else(not_here)?;
                let spki = k.spki.clone().ok_or_else(|| {
                    refused(format!(
                        "{} is locked. Unlock it to use its public key.",
                        self.shown(&id)
                    ))
                })?;
                (spki, Some(id), Vec::new())
            }
            IssueSubjectKey::Request {
                csr,
                use_request_extensions,
            } => {
                let w = self.csr(&csr).ok_or_else(not_here)?;
                let (spki, _) = create::csr_spki_and_subject(&w.csr)?;
                let extensions = if use_request_extensions {
                    w.csr.requested_extensions().map_err(|e| {
                        refused(format!("{e} Issue it without the request's extensions."))
                    })?
                } else {
                    Vec::new()
                };
                (spki, w.key, extensions)
            }
        };
        let (not_before, not_after) = input
            .validity
            .range(input.start)
            .map_err(CreateError::from)?;
        let (key, ca, ca_name) = match input.signer {
            None => {
                let key = subject_key
                    .and_then(|k| self.ready_key(&k))
                    .filter(|k| k.can_sign())
                    .ok_or_else(|| refused(SELF_SIGNED_NEEDS_KEY))?;
                // Typed by the user: shown as typed.
                (key, None, name.to_string())
            }
            Some(ca) => {
                let w = self.cert(&ca).ok_or_else(not_here)?;
                let key = self.cert_key(&ca).ok_or_else(|| self.no_ca_key(&ca))?;
                (key, Some(w.cert.clone()), self.shown(&ca))
            }
        };
        let mut spec = input.extensions.clone();
        if matches!(input.from, IssueSubjectKey::Request { .. })
            && spec.basic_constraints == BasicConstraintsSpec::Omit
        {
            // Someone else's key never becomes a CA by omission. Critical,
            // as the built-in templates write it (the CA/B Forum baseline
            // allows either for subscriber certificates).
            spec.basic_constraints = BasicConstraintsSpec::NotCa;
            spec.basic_constraints_critical = true;
        }
        let mut extensions = encode_extensions(
            &spec,
            &ExtContext {
                subject_cn: common_name(&input.subject),
                subject_spki: &spki,
                issuer: ca.as_deref(),
            },
        )
        .map_err(CreateError::from)?;
        // Only names and key purposes come from the request, and the form
        // wins; each extension appears once.
        let mut left_out = Vec::new();
        for e in request_extensions {
            if !copied_from_request(&e.oid) {
                if !left_out.contains(&e.oid) {
                    left_out.push(e.oid);
                }
            } else if !extensions.iter().any(|x| x.oid == e.oid) {
                extensions.push(e);
            }
        }
        let serial = match &input.serial {
            Some(serial) => serial.clone(),
            None => create::random_serial()?,
        };
        let params = CertParams {
            subject: input.subject.clone(),
            spki,
            serial,
            not_before,
            not_after,
            extensions,
            hash: input.hash,
        };
        let signer = match &ca {
            None => Signer::SelfSigned(&key),
            Some(ca) => Signer::Ca {
                cert: ca,
                key: &key,
            },
        };
        let cert = create::create_certificate(&params, signer)?;
        self.check_serial_unused(&cert, ca.as_deref().unwrap_or(&cert), &ca_name)?;
        let trusted =
            input.signer.is_none() && matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.ca);
        let id = self.add_cert(&cert, name, now, trusted)?;
        if !left_out.is_empty() {
            let were = if left_out.len() == 1 { "was" } else { "were" };
            self.notices.push(format!(
                "The request for {name} also asked for {}, which {were} left out of the \
                 certificate. Only subject alternative names and extended key usage are taken \
                 from a request; set anything else in the form.",
                extension_list(&left_out)
            ));
        }
        Ok(id)
    }

    /// A certificate like `cert` with new dates and a random serial, signed
    /// by the same issuer, named "… (renewed)". The old one stays. A trusted
    /// self-signed certificate's renewal is trusted too.
    pub fn renew(
        &mut self,
        cert: &ItemId,
        validity: &ValiditySpec,
        start: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<ItemId, WorkspaceError> {
        let old = self.cert(cert).ok_or_else(not_here)?.cert.clone();
        let name = self.display_name(cert);
        let cant = || {
            refused(format!(
                "The issuer of {} and its key must be in this workspace to renew it.",
                escape_text(&name)
            ))
        };
        let (key, ca, issuer) = match self.issuer_of(cert) {
            Some(ca) => (
                self.cert_key(&ca).ok_or_else(cant)?,
                Some(self.cert(&ca).ok_or_else(not_here)?.cert.clone()),
                ca,
            ),
            None if self_signed(&old) => (self.cert_key(cert).ok_or_else(cant)?, None, *cert),
            // A key rollover link: signing it with its own key would make
            // it something else.
            None if old.is_self_issued() => {
                return Err(refused(format!(
                    "{} was signed by another key of its CA. Add that CA's certificate and \
                     key to this workspace to renew it.",
                    escape_text(&name)
                )));
            }
            None => return Err(cant()),
        };
        let (not_before, not_after) = validity.range(start).map_err(CreateError::from)?;
        // The same hash as before, when this key signs with it.
        let hash = sig_hash_of(&old.signature_alg).filter(|h| key.hashes().contains(h));
        let params =
            create::renew_params(&old, not_before, not_after, create::random_serial()?, hash);
        let signer = match &ca {
            None => Signer::SelfSigned(&key),
            Some(ca) => Signer::Ca {
                cert: ca,
                key: &key,
            },
        };
        let new = create::create_certificate(&params, signer)?;
        self.check_serial_unused(&new, ca.as_deref().unwrap_or(&new), &self.shown(&issuer))?;
        let trusted = self.is_trusted(cert) && self_signed(&new);
        self.add_cert(&new, &format!("{name} (renewed)"), now, trusted)
    }

    /// The workspace certificate that issued `cert`: its subject matches
    /// and its key verifies the signature. Never `cert` itself, nor a twin
    /// with the same subject and public key (a same-key renewal), so a
    /// self-signed certificate has no issuer.
    pub fn issuer_of(&self, cert: &ItemId) -> Option<ItemId> {
        let c = &self.cert(cert)?.cert;
        self.issuer_candidates(&c.issuer, SignedData::of_cert(c))
            .into_iter()
            .find(|id| {
                self.cert(id).is_some_and(|w| {
                    !(w.cert.subject.matches(&c.subject) && w.cert.spki.der == c.spki.der)
                })
            })
    }

    /// The revocation recorded for `cert` by its issuer: by any CA that is
    /// one issuer with it (`same_issuer_ids`), as any of their CRLs lists it.
    pub fn revocation(&self, cert: &ItemId) -> Option<Revocation> {
        let c = &self.cert(cert)?.cert;
        let issuer = self.linked_issuer(cert).ok()?;
        self.revocations_by(issuer)
            .into_iter()
            .find(|r| same_serial(&r.serial, &c.serial))
    }

    /// The revocations recorded by `ca` and every CA that is one issuer with
    /// it (`same_issuer_ids`): what its next CRL lists from `workspace.json`.
    /// Each serial once, with its earliest date and that record's reason.
    pub fn revocations_by(&self, ca: &Certificate) -> Vec<Revocation> {
        self.records_of(&self.same_issuer_ids(ca))
    }

    /// The `ca_id`s of the CAs that are one issuer with `ca` as far as
    /// revocation goes: CAs with the same public key (however encoded) and a
    /// subject that matches `ca`'s as RFC 5280 compares names. A CRL from any
    /// of them is a CRL for the certificates of all of them, so each one's
    /// CRLs list all their revocations. The set is `ca`'s own id, those of
    /// the workspace certificates that qualify, and the CA of every CRL such
    /// a CA generated here (its certificate may be gone; its records stay).
    pub(crate) fn same_issuer_ids(&self, ca: &Certificate) -> BTreeSet<String> {
        let mut ids = BTreeSet::from([ca_id(ca)]);
        ids.extend(
            self.certs
                .iter()
                .filter(|w| same_issuer(ca, &w.cert.subject, &w.cert.spki))
                .map(|w| ca_id(&w.cert)),
        );
        ids.extend(
            self.crls_signed_by(ca)
                .into_iter()
                .filter_map(|c| self.generated_by(c)),
        );
        ids
    }

    /// The revocation records of the CAs `ids`, each serial once with its
    /// earliest date (and that record's reason).
    fn records_of(&self, ids: &BTreeSet<String>) -> Vec<Revocation> {
        let mut out: Vec<Revocation> = Vec::new();
        let mut at: HashMap<Vec<u8>, usize> = HashMap::new();
        let records = ids
            .iter()
            .filter_map(|id| self.meta.cas.get(id))
            .flat_map(|state| &state.revoked);
        for r in records {
            // An unreadable serial is kept on its own: generate_crl refuses it.
            let key = hex::decode(&r.serial).map_or_else(
                |_| r.serial.as_bytes().to_vec(),
                |s| strip_zeros(&s).to_vec(),
            );
            match at.get(&key) {
                Some(&i) if out[i].date <= r.date => {}
                Some(&i) => out[i] = r.clone(),
                None => {
                    at.insert(key, out.len());
                    out.push(r.clone());
                }
            }
        }
        out
    }

    /// Records a revocation with the issuing CA, for its next CRL.
    pub fn revoke(
        &mut self,
        cert: &ItemId,
        reason: RevocationReason,
        date: DateTime<Utc>,
    ) -> Result<(), WorkspaceError> {
        if reason == RevocationReason::RemoveFromCrl {
            return Err(refused(REMOVE_FROM_CRL));
        }
        let (ca, serial) = self.ca_and_serial(cert)?;
        if self.revocation(cert).is_some() {
            return Err(refused(format!("{} is already revoked.", self.shown(cert))));
        }
        let mut meta = self.meta.clone();
        meta.cas.entry(ca).or_default().revoked.push(Revocation {
            serial: hex::encode(serial),
            date,
            reason: reason.rfc_name().to_string(),
            invalidity_date: None,
        });
        self.commit_meta(meta)
    }

    /// Takes `cert`'s revocation back: from the records of every CA that is
    /// one issuer with its issuer (`same_issuer_ids`), so no CRL from any of
    /// them lists it again.
    pub fn unrevoke(&mut self, cert: &ItemId) -> Result<(), WorkspaceError> {
        let (_, serial) = self.ca_and_serial(cert)?;
        let ids = self.same_issuer_ids(self.linked_issuer(cert)?);
        let mut meta = self.meta.clone();
        let mut removed = false;
        for id in &ids {
            if let Some(state) = meta.cas.get_mut(id) {
                let before = state.revoked.len();
                state.revoked.retain(|r| !same_serial(&r.serial, &serial));
                removed |= state.revoked.len() != before;
            }
        }
        if !removed {
            return Err(refused(format!("{} isn't revoked.", self.shown(cert))));
        }
        self.commit_meta(meta)
    }

    /// A CRL from `ca` listing its revocations, valid from `now` for
    /// `next_update_days`. The CA's CRLs here are every CRL its key signed
    /// under a matching issuer name, whichever certificate the scan linked
    /// it to. The new CRL lists the revocations in `workspace.json` of `ca`
    /// and of every CA that is one issuer with it (`same_issuer_ids`), and
    /// every revocation in those CRLs none of these CAs generated (imported
    /// ones), each serial once with its earliest date. Its number is one above both the CA's counter
    /// and every CRL number of those CRLs, so it never ties with or falls
    /// below one of them.
    pub fn generate_crl(
        &mut self,
        ca: &ItemId,
        next_update_days: u32,
        hash: Option<SigHash>,
        now: DateTime<Utc>,
    ) -> Result<ItemId, WorkspaceError> {
        if !(1..=MAX_CRL_DAYS).contains(&next_update_days) {
            return Err(refused(format!(
                "Choose a next update between 1 and {MAX_CRL_DAYS} days."
            )));
        }
        let ca_cert = self.cert(ca).ok_or_else(not_here)?.cert.clone();
        let key = self.cert_key(ca).ok_or_else(|| self.no_ca_key(ca))?;
        let ca_key = ca_id(&ca_cert);
        let mut state = self.meta.cas.get(&ca_key).cloned().unwrap_or_default();
        let same_issuer = self.same_issuer_ids(&ca_cert);
        let recorded = self
            .records_of(&same_issuer)
            .iter()
            .map(revoked_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let linked = self.crls_signed_by(&ca_cert);
        // A CRL these CAs generated lists their records, read above: an
        // Unrevoke must not come back from it.
        let imported = linked
            .iter()
            .filter(|c| {
                self.generated_by(c)
                    .is_none_or(|ca| !same_issuer.contains(&ca))
            })
            .flat_map(|c| c.crl.entries.iter())
            // removeFromCRL (delta CRLs) takes a revocation back: it isn't one.
            .filter(|e| e.reason() != Some(RevocationReason::RemoveFromCrl))
            .map(|e| RevokedEntry {
                serial: e.serial.clone(),
                date: e.revocation_date,
                reason: e.reason().unwrap_or(RevocationReason::Unspecified),
                invalidity_date: e.invalidity_date(),
            });
        let entries = merge_revocations(recorded.into_iter().chain(imported));
        let mut highest = state.crl_number;
        for c in &linked {
            if let Some(n) = super::crl_number_value(&c.crl) {
                let n = crl_number_u64(&n).ok_or_else(|| refused(NO_CRL_NUMBERS))?;
                highest = highest.max(n);
            }
        }
        state.crl_number = highest
            .checked_add(1)
            .ok_or_else(|| refused(NO_CRL_NUMBERS))?;
        let next_update = now
            .checked_add_signed(Duration::days(i64::from(next_update_days)))
            .ok_or(CreateError::Refused(
                "The CRL's next update is too far in the future.".into(),
            ))?;
        let crl = create::create_crl(
            &ca_cert,
            &key,
            &entries,
            state.crl_number,
            now,
            next_update,
            hash,
        )?;
        let number = state.crl_number;
        let ca_name = self.display_name(ca);
        let ca_hex = ca.hex();
        let id = ItemId(crl.fingerprint_sha256());
        let pem = pem::encode("X509 CRL", &crl.der);
        self.add_file(
            id,
            "crls",
            &format!("{}-crl-{number}", slug(&ca_name)),
            pem.as_bytes(),
            &format!("CRL {number} from {ca_name}"),
            now,
            |meta| {
                meta.cas.insert(ca_key, state);
                meta.generated_crls.insert(id.hex(), ca_hex);
            },
        )
    }

    /// The workspace CRLs `ca`'s key signed with an issuer name that
    /// matches its subject (as RFC 5280 compares names), whichever
    /// certificate the scan linked them to.
    fn crls_signed_by(&self, ca: &Certificate) -> Vec<&super::WsCrl> {
        self.crls
            .iter()
            .filter(|c| ca.subject.matches(&c.crl.issuer))
            .filter(|c| {
                // The linked certificate's key verified it already.
                let linked = c.issuer.and_then(|id| self.cert(&id));
                linked.is_some_and(|w| same_issuer(ca, &c.crl.issuer, &w.cert.spki))
                    || SignedData::of_crl(&c.crl).verified_by(&ca.spki)
            })
            .collect()
    }

    /// Writes what was read from a file into the workspace folders. Items
    /// already here count as duplicates and aren't written. The source file
    /// isn't touched.
    pub fn import(
        &mut self,
        imported: Imported,
        now: DateTime<Utc>,
    ) -> Result<ImportSummary, WorkspaceError> {
        let Imported {
            keys,
            certs,
            csrs,
            crls,
            notices,
        } = imported;
        // Before anything is written, so nothing is left unnamed.
        self.check_meta()?;
        let mut pending = Vec::new();
        for (parsed, name) in &keys {
            let key = &parsed.key;
            let pem = key.storage_pem()?;
            let spki = key.spki();
            // Named like its certificate when the file names only that.
            let stem = name.clone().or_else(|| {
                let spki = spki.as_ref()?;
                certs
                    .iter()
                    .find(|(c, _)| c.spki.der == spki.der)
                    .map(|(c, n)| n.clone().unwrap_or_else(|| c.display_name_raw()))
            });
            let id = key_id(key, pem.as_bytes());
            pending.push(Pending {
                id,
                sub: "keys",
                stem: stem.unwrap_or_else(|| "key".into()),
                contents: Zeroizing::new(pem.as_bytes().to_vec()),
                name: name.clone().unwrap_or_default(),
                known: self.slot(&id).is_some()
                    || spki.is_some_and(|s| self.key_for_spki(&s).is_some()),
            });
        }
        for (cert, name) in &certs {
            pending.push(self.pending(
                ItemId(cert.fingerprint_sha256()),
                "certs",
                name.clone().unwrap_or_else(|| cert.display_name_raw()),
                pem::encode("CERTIFICATE", &cert.der),
                name.clone(),
            ));
        }
        for csr in &csrs {
            pending.push(self.pending(
                ItemId(Sha256::digest(&csr.der).into()),
                "requests",
                name_or_dn(&csr.subject),
                pem::encode("CERTIFICATE REQUEST", &csr.der),
                None,
            ));
        }
        for crl in &crls {
            pending.push(self.pending(
                ItemId(crl.fingerprint_sha256()),
                "crls",
                format!("CRL from {}", name_or_dn(&crl.issuer)),
                pem::encode("X509 CRL", &crl.der),
                None,
            ));
        }

        let mut summary = ImportSummary {
            notices,
            ..ImportSummary::default()
        };
        let mut meta = self.meta.clone();
        let mut seen = HashSet::new();
        let mut failed = None;
        for p in pending {
            if p.known || !seen.insert(p.id) {
                summary.duplicates += 1;
                continue;
            }
            if let Err(e) = write_new(
                &self.root,
                p.sub,
                &p.stem,
                PEM_EXT,
                &p.contents,
                p.sub == "keys",
            ) {
                failed = Some(e);
                break;
            }
            meta.items.insert(
                p.id.hex(),
                ItemMeta {
                    name: p.name,
                    comment: String::new(),
                    created: Some(now),
                },
            );
            summary.added += 1;
        }
        // What was written stays, named, even when a later item failed.
        if summary.added > 0 {
            match self.store_meta(meta) {
                Ok(()) => self.generation += 1,
                Err(e) => failed = failed.or(Some(e)),
            }
        }
        summary.notices.extend(self.rescan());
        match failed {
            Some(e) => Err(e),
            None => Ok(summary),
        }
    }

    /// `cert` and its issuers, leaf first, found with `issuer_of`: at most
    /// 16, ending at a self-issued certificate or one whose issuer isn't
    /// here.
    pub fn chain_of(&self, cert: &ItemId) -> Vec<Arc<Certificate>> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut next = Some(*cert);
        while let Some(id) = next {
            if chain.len() == MAX_CHAIN || !seen.insert(id) {
                break;
            }
            let Some(w) = self.cert(&id) else { break };
            chain.push(w.cert.clone());
            if w.cert.is_self_issued() {
                break;
            }
            next = self.issuer_of(&id);
        }
        chain
    }

    /// The bytes of `id` in `format`, wiped when dropped. `password` is
    /// needed by the formats that encrypt.
    pub fn export(
        &self,
        id: &ItemId,
        format: ExportFormat,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, WorkspaceError> {
        self.export_with(id, format, password, PBES2_ITERATIONS)
    }

    /// `export` with a chosen number of PBKDF2 rounds for the formats that
    /// encrypt with PBES2.
    pub(crate) fn export_with(
        &self,
        id: &ItemId,
        format: ExportFormat,
        password: Option<&str>,
        iterations: u32,
    ) -> Result<Zeroizing<Vec<u8>>, WorkspaceError> {
        self.prepare_export(id, format)?
            .run_with(password, iterations)
    }

    /// Everything an export of `id` in `format` needs, taken from the
    /// workspace, so the export can run without it: on another thread for
    /// the formats that encrypt, whose key derivation takes a while.
    /// `export` is `prepare_export` followed by `ExportTask::run`.
    pub fn prepare_export(
        &self,
        id: &ItemId,
        format: ExportFormat,
    ) -> Result<ExportTask, WorkspaceError> {
        use ExportFormat::*;
        let slot = self.slot(id).ok_or_else(not_here)?;
        let applies = match slot {
            Slot::Key(_) => matches!(
                format,
                KeyPem | KeyDer | KeyEncrypted | PublicKeyPem | PublicKeyDer
            ),
            Slot::Cert(_) => matches!(
                format,
                Pem | Der | PemChain | Pkcs7 | Pkcs12 { .. } | PublicKeyPem | PublicKeyDer
            ),
            Slot::Csr(_) => matches!(format, Pem | Der | PublicKeyPem | PublicKeyDer),
            Slot::Crl(_) => matches!(format, Pem | Der),
        };
        if !applies {
            return Err(refused(format!(
                "This item can't be exported as {}.",
                format.label()
            )));
        }
        let public = |spki: &Spki| match format {
            PublicKeyPem => pem::encode("PUBLIC KEY", &spki.der).into_bytes(),
            _ => spki.der.clone(),
        };
        let pem_or_der = |label: &str, der: &[u8]| match format {
            Pem => pem::encode(label, der).into_bytes(),
            _ => der.to_vec(),
        };
        let done = |bytes: Vec<u8>| Ok(ExportTask(Task::Done(Zeroizing::new(bytes))));
        match slot {
            Slot::Key(i) => {
                let k = &self.keys[i];
                if matches!(format, PublicKeyPem | PublicKeyDer) {
                    let spki = k.spki.as_ref().ok_or_else(|| self.locked(id))?;
                    return done(public(spki));
                }
                let KeyState::Ready(key) = &k.state else {
                    return Err(self.locked(id));
                };
                match format {
                    KeyEncrypted => Ok(ExportTask(Task::EncryptedKey(key.clone()))),
                    KeyPem => done(
                        secret_pem("PRIVATE KEY", &key.export_pkcs8_der()?)
                            .as_bytes()
                            .to_vec(),
                    ),
                    _ => done(key.export_pkcs8_der()?.to_vec()),
                }
            }
            Slot::Cert(i) => {
                let cert = &self.certs[i].cert;
                match format {
                    PemChain => done(
                        self.chain_of(id)
                            .iter()
                            .map(|c| pem::encode("CERTIFICATE", &c.der))
                            .collect::<String>()
                            .into_bytes(),
                    ),
                    Pkcs7 => done(pkcs7::certs_only(&self.chain_of(id))),
                    Pkcs12 { legacy } => Ok(ExportTask(Task::Pkcs12 {
                        key: self.cert_key(id),
                        chain: self.chain_of(id),
                        name: self.display_name(id),
                        legacy,
                    })),
                    PublicKeyPem | PublicKeyDer => done(public(&cert.spki)),
                    _ => done(pem_or_der("CERTIFICATE", &cert.der)),
                }
            }
            Slot::Csr(i) => {
                let csr = &self.requests[i].csr;
                match format {
                    PublicKeyPem | PublicKeyDer => done(public(&csr.spki)),
                    _ => done(pem_or_der("CERTIFICATE REQUEST", &csr.der)),
                }
            }
            Slot::Crl(i) => done(pem_or_der("X509 CRL", &self.crls[i].crl.der)),
        }
    }

    /// Trusts a certificate as an anchor for validation, or stops.
    pub fn set_trusted(&mut self, cert: &ItemId, trusted: bool) -> Result<(), WorkspaceError> {
        match self.slot(cert) {
            Some(Slot::Cert(_)) => {}
            Some(_) => return Err(refused("Only certificates can be trusted.")),
            None => return Err(not_here()),
        }
        let mut meta = self.meta.clone();
        let changed = if trusted {
            meta.trusted.insert(cert.hex())
        } else {
            meta.trusted.remove(&cert.hex())
        };
        if !changed {
            return Ok(());
        }
        self.commit_meta(meta)
    }

    /// Deletes the item's file and its name, comment and trust. Asking
    /// first is the app's job; there is no undo.
    pub fn delete(&mut self, id: &ItemId) -> Result<(), WorkspaceError> {
        // Before the file goes, so its name and trust can be removed with it.
        self.check_meta()?;
        let file = match self.slot(id).ok_or_else(not_here)? {
            Slot::Key(i) => &self.keys[i].file,
            Slot::Cert(i) => &self.certs[i].file,
            Slot::Csr(i) => &self.requests[i].file,
            Slot::Crl(i) => &self.crls[i].file,
        };
        if file.objects_in_file > 1 {
            return Err(refused(format!(
                "{} holds {} items. Remove this one in the workbench, or delete the file \
                 yourself.",
                escape_text(&file.path.to_string_lossy()),
                file.objects_in_file
            )));
        }
        let path = file.path.clone();
        delete_file(&self.root, &path)?;
        let mut meta = self.meta.clone();
        meta.items.remove(&id.hex());
        meta.trusted.remove(&id.hex());
        meta.generated_crls.remove(&id.hex());
        let saved = self.store_meta(meta);
        self.generation += 1;
        self.rescan_noting();
        saved
    }

    /// Saves a template as `templates/{slug(name)}.json`. `existing` is the
    /// template being edited: saved under the same name it is replaced,
    /// under a new name the old file is removed once the new one is
    /// written. Returns the path relative to the workspace.
    pub fn save_template(
        &mut self,
        template: &Template,
        existing: Option<&Path>,
    ) -> Result<PathBuf, WorkspaceError> {
        let name = item_name(&template.name)?;
        if let Some(old) = existing
            && !self.templates.iter().any(|t| t.path == old)
        {
            return Err(refused(TEMPLATE_GONE));
        }
        let mut template = template.clone();
        template.format = TEMPLATE_FORMAT.to_string();
        template.name = name.to_string();
        let json = template.to_json();
        // It must read back as the template it is.
        Template::from_json(&json).map_err(CreateError::from)?;
        let file_name = format!("{}.json", slug(name));
        let path = match existing {
            Some(old) if old.file_name().is_some_and(|n| *n == *file_name) => {
                replace_file(&self.root, old, &json)?;
                old.to_path_buf()
            }
            Some(old) => {
                let path = write_new(&self.root, "templates", name, ".json", &json, false)?;
                if let Err(e) = delete_file(&self.root, old) {
                    self.rescan_noting();
                    return Err(e);
                }
                path
            }
            None => write_new(&self.root, "templates", name, ".json", &json, false)?,
        };
        self.rescan_noting();
        Ok(path)
    }

    pub fn delete_template(&mut self, path: &Path) -> Result<(), WorkspaceError> {
        if !self.templates.iter().any(|t| t.path == path) {
            return Err(refused(TEMPLATE_GONE));
        }
        delete_file(&self.root, path)?;
        self.rescan_noting();
        Ok(())
    }

    /// A workspace item's name for a message, escaped once. Names read back
    /// from the workspace (`workspace.json`, which also holds imported
    /// friendlyNames, or defaults taken from the files) count as file text;
    /// a name typed for the operation at hand is used as typed instead.
    fn shown(&self, id: &ItemId) -> String {
        escape_text(&self.display_name(id))
    }

    fn already_here(&self, what: &str, id: &ItemId) -> WorkspaceError {
        refused(format!(
            "This {what} is already in the workspace as {}.",
            self.shown(id)
        ))
    }

    fn locked(&self, key: &ItemId) -> WorkspaceError {
        refused(format!("{} is locked. Unlock it first.", self.shown(key)))
    }

    fn no_ca_key(&self, ca: &ItemId) -> WorkspaceError {
        refused(format!(
            "The private key of {} isn't in this workspace (or is locked).",
            self.shown(ca)
        ))
    }

    fn ready_key(&self, key: &ItemId) -> Option<Arc<PrivateKey>> {
        match &self.key(key)?.state {
            KeyState::Ready(k) => Some(k.clone()),
            KeyState::Locked => None,
        }
    }

    /// A workspace key that is unlocked.
    fn unlocked_key(&self, key: &ItemId) -> Result<Arc<PrivateKey>, WorkspaceError> {
        self.key(key).ok_or_else(not_here)?;
        self.ready_key(key).ok_or_else(|| self.locked(key))
    }

    /// The unlocked private key of a certificate.
    fn cert_key(&self, cert: &ItemId) -> Option<Arc<PrivateKey>> {
        self.cert(cert)?.key.and_then(|k| self.ready_key(&k))
    }

    /// The certificate the scan linked as `cert`'s issuer: its subject
    /// matches `cert`'s issuer name and its key verifies `cert`.
    fn linked_issuer(&self, cert: &ItemId) -> Result<&Certificate, WorkspaceError> {
        let issuer = self.issuer_of(cert).ok_or_else(|| {
            refused(format!(
                "The CA that issued {} isn't in this workspace.",
                self.shown(cert)
            ))
        })?;
        Ok(&self.cert(&issuer).ok_or_else(not_here)?.cert)
    }

    /// The `ca_id` a revocation of `cert` is filed under, and `cert`'s
    /// serial. That CA is the one whose subject is exactly `cert`'s issuer
    /// name (the same DER) and whose key verifies `cert`'s signature; when no
    /// workspace certificate is exactly that, the one the scan linked. Any CA
    /// that is one issuer with it lists the revocation too
    /// (`same_issuer_ids`).
    fn ca_and_serial(&self, cert: &ItemId) -> Result<(String, Vec<u8>), WorkspaceError> {
        let c = &self.cert(cert).ok_or_else(not_here)?.cert;
        // `linked`'s key verified `cert`'s signature.
        let linked = self.linked_issuer(cert)?;
        let exact = self
            .certs
            .iter()
            .find(|w| w.cert.subject.der == c.issuer.der && w.cert.spki.same_key(&linked.spki));
        let ca = exact.map_or_else(|| ca_id(linked), |w| ca_id(&w.cert));
        Ok((ca, c.serial.clone()))
    }

    /// Refuses a certificate whose issuer already issued its serial: one in
    /// the workspace, or one on the CA's revocation records (its
    /// certificate may be gone). `ca` is the signing CA's certificate (the
    /// new certificate itself when self-signed).
    fn check_serial_unused(
        &self,
        new: &Certificate,
        ca: &Certificate,
        ca_name: &str,
    ) -> Result<(), WorkspaceError> {
        let serial = strip_zeros(&new.serial);
        let revoked = self
            .revocations_by(ca)
            .iter()
            .any(|r| same_serial(&r.serial, serial));
        let taken = revoked
            || self.certs.iter().any(|c| {
                c.cert.issuer.matches(&new.issuer) && strip_zeros(&c.cert.serial) == serial
            });
        if taken {
            return Err(refused(format!(
                "{ca_name} already issued serial {}. Choose another serial number.",
                new.serial_hex()
            )));
        }
        Ok(())
    }

    fn add_cert(
        &mut self,
        cert: &Certificate,
        name: &str,
        now: DateTime<Utc>,
        trusted: bool,
    ) -> Result<ItemId, WorkspaceError> {
        let id = ItemId(cert.fingerprint_sha256());
        let pem = pem::encode("CERTIFICATE", &cert.der);
        self.add_file(id, "certs", name, pem.as_bytes(), name, now, |meta| {
            if trusted {
                meta.trusted.insert(id.hex());
            }
        })
    }

    /// One import item: duplicate when its id is already here.
    fn pending(
        &self,
        id: ItemId,
        sub: &'static str,
        stem: String,
        pem: String,
        name: Option<String>,
    ) -> Pending {
        Pending {
            id,
            sub,
            stem,
            contents: Zeroizing::new(pem.into_bytes()),
            name: name.unwrap_or_default(),
            known: self.slot(&id).is_some(),
        }
    }

    /// Writes a new object as `sub/{slug(stem)}.pem` (0600 in `keys/`),
    /// names it in `workspace.json` with `also` applied to the metadata, and
    /// rescans. When the metadata can't be saved the file is removed again,
    /// except a key's, which is kept (unnamed).
    #[allow(clippy::too_many_arguments)]
    fn add_file(
        &mut self,
        id: ItemId,
        sub: &'static str,
        stem: &str,
        contents: &[u8],
        name: &str,
        now: DateTime<Utc>,
        also: impl FnOnce(&mut Meta),
    ) -> Result<ItemId, WorkspaceError> {
        if self.slot(&id).is_some() {
            return Err(self.already_here("item", &id));
        }
        // Before the file is written, so a key is never left unnamed.
        self.check_meta()?;
        let rel = write_new(&self.root, sub, stem, PEM_EXT, contents, sub == "keys")?;
        let mut meta = self.meta.clone();
        meta.items.insert(
            id.hex(),
            ItemMeta {
                name: name.to_string(),
                comment: String::new(),
                created: Some(now),
            },
        );
        also(&mut meta);
        if let Err(e) = self.store_meta(meta) {
            if sub == "keys" {
                // Never lose a key over its name: the file is the truth.
                self.rescan_noting();
                return Err(WorkspaceError::Io(format!(
                    "The key was saved as {}, but its name wasn't, because {e}",
                    rel.display()
                )));
            }
            let _ = delete_file(&self.root, &rel);
            // A refused save rescans, which may have listed the file.
            self.rescan_noting();
            return Err(e);
        }
        self.generation += 1;
        self.rescan_noting();
        if self.slot(&id).is_none() {
            return Err(WorkspaceError::Io(format!(
                "{} was written, but the workspace didn't find it when reading it back.",
                rel.display()
            )));
        }
        Ok(id)
    }

    /// Rescans after a change, keeping the notices for `take_notices`.
    fn rescan_noting(&mut self) {
        let notices = self.rescan();
        self.notices.extend(notices);
    }

    /// Saves `meta` and makes it current.
    fn commit_meta(&mut self, meta: Meta) -> Result<(), WorkspaceError> {
        self.store_meta(meta)?;
        self.generation += 1;
        Ok(())
    }

    /// Saves `meta` as `workspace.json` and makes it current, after
    /// `check_meta`. `generation` is the caller's to change.
    pub(super) fn store_meta(&mut self, meta: Meta) -> Result<(), WorkspaceError> {
        self.check_meta()?;
        self.meta_seen = save_meta(&self.root, &meta)?;
        self.meta = meta;
        Ok(())
    }

    /// Refuses when `workspace.json` isn't the version last read or saved:
    /// it changed outside the app, and saving would overwrite that. The
    /// workspace is reloaded with a rescan first; a file that can't be read
    /// is refused with why, and isn't saved over until it can be.
    pub(super) fn check_meta(&mut self) -> Result<(), WorkspaceError> {
        if meta::read(&self.root).0 == self.meta_seen {
            self.meta_blocked = None;
            return Ok(());
        }
        self.rescan_noting();
        match self.meta_blocked.clone() {
            Some(why) => {
                // Said by the refusal; not twice.
                self.notices.retain(|n| *n != why);
                Err(refused(why))
            }
            None => Err(refused(CHANGED_OUTSIDE)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{Certificate, Extension};
    use crate::ext::GeneralName;
    use crate::import::{ImportOutcome, import_bytes};
    use crate::oids;
    use crate::pem::parse_blocks;
    use crate::pkcs12::read_pfx;
    use crate::privkey::KeyAlgorithm;
    use crate::spec::extensions::{BasicConstraintsSpec, KeyUsageBit};
    use crate::spec::subject::SubjectRow;
    use crate::spec::template::{TEMPLATE_FORMAT, ValidityUnit, builtin_templates};
    use crate::test_util::{fixture, raw_fixture};
    use crate::workspace::KeyState;
    use chrono::{Duration, TimeZone};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::sync::OnceLock;
    use zeroize::Zeroizing;

    const PW: &str = "rusty-test";

    /// 2026-06-01T00:00:00Z.
    fn t() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap()
    }

    fn template(name: &str) -> Template {
        builtin_templates()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
    }

    fn cn(name: &str) -> SubjectInput {
        SubjectInput::Rows(vec![SubjectRow::new("CN", name)])
    }

    fn id_of(name: &str) -> ItemId {
        ItemId(Sha256::digest(fixture(name)).into())
    }

    fn refusal<T: std::fmt::Debug>(r: Result<T, WorkspaceError>) -> String {
        match r {
            Err(
                WorkspaceError::Refused(text) | WorkspaceError::Create(CreateError::Refused(text)),
            ) => text,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn done(outcome: ImportOutcome) -> Imported {
        match outcome {
            ImportOutcome::Done(imported) => imported,
            ImportOutcome::NeedsPassword { what } => panic!("needs a password for {what}"),
        }
    }

    /// One RSA 2048 key for every test: generating it is slow in debug builds.
    fn rsa_2048() -> PrivateKey {
        static DER: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
        let der = DER.get_or_init(|| {
            PrivateKey::generate(KeyAlgorithm::Rsa(2048))
                .unwrap()
                .to_pkcs8_der()
                .unwrap()
        });
        PrivateKey::from_der(der).unwrap().key
    }

    fn issue_input(
        name: &str,
        from: IssueSubjectKey,
        subject: &str,
        template_name: &str,
        signer: Option<ItemId>,
    ) -> IssueInput {
        let t_ = template(template_name);
        IssueInput {
            name: name.into(),
            from,
            subject: cn(subject),
            extensions: t_.extensions,
            validity: t_.validity,
            start: t(),
            signer,
            hash: None,
            serial: None,
        }
    }

    fn files_in(root: &Path, sub: &str) -> usize {
        fs::read_dir(root.join(sub)).unwrap().count()
    }

    /// A temp workspace with "Test Root" (P-256, self-signed CA) and
    /// "api.example.test" (RSA 2048, TLS server) signed by it.
    struct Pki {
        dir: tempfile::TempDir,
        ws: Workspace,
        root: ItemId,
        root_key: ItemId,
        leaf: ItemId,
        leaf_key: ItemId,
    }

    fn pki() -> Pki {
        let dir = tempfile::tempdir().unwrap();
        let (mut ws, notices) = Workspace::open(dir.path()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        let root_key = ws
            .add_key(
                "root",
                PrivateKey::generate(KeyAlgorithm::P256).unwrap(),
                t(),
            )
            .unwrap();
        let root = ws
            .issue(
                &issue_input(
                    "Test Root",
                    IssueSubjectKey::Key(root_key),
                    "Test Root",
                    "CA",
                    None,
                ),
                t(),
            )
            .unwrap();
        let leaf_key = ws.add_key("api", rsa_2048(), t()).unwrap();
        let leaf = ws
            .issue(
                &issue_input(
                    "api.example.test",
                    IssueSubjectKey::Key(leaf_key),
                    "api.example.test",
                    "TLS server",
                    Some(root),
                ),
                t(),
            )
            .unwrap();
        Pki {
            dir,
            ws,
            root,
            root_key,
            leaf,
            leaf_key,
        }
    }

    impl Pki {
        fn cert(&self, id: &ItemId) -> Arc<Certificate> {
            self.ws.cert(id).unwrap().cert.clone()
        }
    }

    /// Writes `crl` into the workspace's crls folder as `name` and rescans.
    fn drop_crl(p: &mut Pki, name: &str, crl: &crate::crl::Crl) {
        let path = p.dir.path().join("crls").join(name);
        fs::write(path, pem::encode("X509 CRL", &crl.der)).unwrap();
        p.ws.rescan();
    }

    fn ders(crls: &[Arc<crate::crl::Crl>]) -> Vec<Vec<u8>> {
        crls.iter().map(|c| c.der.clone()).collect()
    }

    /// A CRL of Test Root with `entries`, as an outside copy of the CA would make it.
    fn root_crl(
        p: &Pki,
        entries: &[RevokedEntry],
        number: u64,
        this_update: DateTime<Utc>,
    ) -> crate::crl::Crl {
        create::create_crl(
            &p.cert(&p.root),
            &p.ws.cert_key(&p.root).unwrap(),
            entries,
            number,
            this_update,
            this_update + Duration::days(30),
            None,
        )
        .unwrap()
    }

    fn revoked(serial: &[u8], date: DateTime<Utc>, reason: RevocationReason) -> RevokedEntry {
        RevokedEntry {
            serial: serial.to_vec(),
            date,
            reason,
            invalidity_date: None,
        }
    }

    /// The leaf's badge when validated against the workspace's CAs, certificates and current CRLs.
    fn leaf_badge(p: &Pki) -> crate::validate::CertBadge {
        use crate::store::{CertSource, TrustAnchors};
        use crate::validate::{PolicyInput, Purpose, RevocationMode, ValidationInput, validate};
        let anchors = TrustAnchors::new("workspace CAs", p.ws.trusted_cas());
        let pool = p.ws.cert_pool();
        let input = ValidationInput {
            target: p.cert(&p.leaf),
            anchors: &anchors,
            sources: vec![&pool as &dyn CertSource],
            crls: p.ws.current_crls(),
            ocsp: Vec::new(),
            time: t() + Duration::days(3),
            purpose: Purpose::TlsServer,
            hostname: None,
            revocation: RevocationMode::BestEffort,
            policy: PolicyInput::default(),
        };
        validate(&input).certs[0].badge()
    }

    fn numbers(crls: &[Arc<crate::crl::Crl>]) -> Vec<Option<String>> {
        crls.iter().map(|c| c.crl_number()).collect()
    }

    #[test]
    fn generated_crl_supersedes_an_older_generated_one() {
        let mut p = pki();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let crl1 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        p.ws.unrevoke(&p.leaf).unwrap();
        let crl2 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(p.ws.crl_list().len(), 2, "both CRLs stay in the workspace");
        let generated = &p.ws.meta.generated_crls;
        assert_eq!(generated.get(&crl1.hex()), Some(&p.root.hex()));
        assert_eq!(generated.get(&crl2.hex()), Some(&p.root.hex()));
        assert_eq!(numbers(&p.ws.current_crls()), [Some("2".to_string())]);
        assert_ne!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        // On disk too.
        let on_disk: super::super::Meta =
            serde_json::from_slice(&fs::read(p.dir.path().join("workspace.json")).unwrap())
                .unwrap();
        assert_eq!(on_disk.generated_crls.len(), 2);
    }

    #[test]
    fn imported_higher_numbered_crl_cant_hide_a_generated_revocation() {
        // Reviewer probe 1: an imported, current, empty CRL 50 of the same CA.
        let mut p = pki();
        let imported = root_crl(&p, &[], 50, t());
        drop_crl(&mut p, "imported.pem", &imported);
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let id = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(
            p.ws.crl(&id).unwrap().crl.crl_number().as_deref(),
            Some("51"),
            "numbered above every CRL of the CA"
        );
        assert_eq!(p.ws.meta.cas[&ca_id(&p.cert(&p.root))].crl_number, 51);
        assert_eq!(
            numbers(&p.ws.current_crls()),
            [Some("50".to_string()), Some("51".to_string())],
            "the imported CRL counts, and the generated one isn't superseded by it"
        );
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
    }

    #[test]
    fn imported_revocation_survives_a_later_generated_crl() {
        // Reviewer probe 2: an imported CRL 1 lists the leaf; the workspace never recorded it.
        let mut p = pki();
        let serial = p.cert(&p.leaf).serial.clone();
        let entry = revoked(&serial, t(), RevocationReason::KeyCompromise);
        let imported = root_crl(&p, &[entry], 1, t());
        drop_crl(&mut p, "imported.pem", &imported);
        assert!(p.ws.revocation(&p.leaf).is_none());
        let id =
            p.ws.generate_crl(&p.root, 30, None, t() + Duration::days(1))
                .unwrap();
        let generated = p.ws.crl(&id).unwrap().crl.clone();
        assert_eq!(generated.crl_number().as_deref(), Some("2"), "never a tie");
        let carried = generated
            .find(&serial)
            .expect("the imported revocation is carried");
        assert_eq!(carried.reason(), Some(RevocationReason::KeyCompromise));
        assert_eq!(carried.revocation_date, t());
        assert_eq!(
            p.ws.current_crls().len(),
            2,
            "an imported CRL always counts"
        );
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
    }

    #[test]
    fn carried_revocations_merge_by_serial() {
        let mut p = pki();
        let serial = p.cert(&p.leaf).serial.clone();
        // The same serial, written with a redundant leading zero, revoked earlier in the imported CRL.
        let mut padded = vec![0u8];
        padded.extend(&serial);
        let other = vec![0x7a, 0x01];
        let imported = root_crl(
            &p,
            &[
                revoked(
                    &padded,
                    t() - Duration::days(2),
                    RevocationReason::CaCompromise,
                ),
                revoked(&other, t(), RevocationReason::Superseded),
            ],
            7,
            t(),
        );
        drop_crl(&mut p, "imported.pem", &imported);
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let id = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        let crl = p.ws.crl(&id).unwrap().crl.clone();
        assert_eq!(crl.crl_number().as_deref(), Some("8"));
        assert_eq!(crl.entries.len(), 2, "each serial once");
        let leaf = crl.find(&serial).unwrap();
        assert_eq!(
            leaf.revocation_date,
            t() - Duration::days(2),
            "the earliest date"
        );
        assert_eq!(
            leaf.reason(),
            Some(RevocationReason::CaCompromise),
            "with its reason"
        );
        assert_eq!(
            crl.find(&other).unwrap().reason(),
            Some(RevocationReason::Superseded)
        );
        // Unrevoke removes only the workspace's record; the imported revocation stays until that CRL goes.
        p.ws.unrevoke(&p.leaf).unwrap();
        let id = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert!(p.ws.crl(&id).unwrap().crl.find(&serial).is_some());
    }

    #[test]
    fn crl_numbers_never_wrap() {
        let mut p = pki();
        let imported = root_crl(&p, &[], u64::MAX, t());
        drop_crl(&mut p, "imported.pem", &imported);
        let crls = files_in(p.dir.path(), "crls");
        assert_eq!(
            refusal(p.ws.generate_crl(&p.root, 30, None, t())),
            NO_CRL_NUMBERS
        );
        assert_eq!(files_in(p.dir.path(), "crls"), crls);
        assert_eq!(crl_number_u64(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(crl_number_u64(&[1, 0]), Some(256));
        assert_eq!(crl_number_u64(&[]), Some(0));
    }

    #[test]
    fn unlinked_crls_always_count() {
        let mut p = pki();
        let serial = p.cert(&p.leaf).serial.clone();
        p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        // Another "Test Root", outside this workspace, lists the leaf's serial.
        let other = pki();
        let foreign = root_crl(
            &other,
            &[revoked(&serial, t(), RevocationReason::KeyCompromise)],
            9,
            t() + Duration::days(1),
        );
        drop_crl(&mut p, "foreign.pem", &foreign);
        let w = p.ws.crls.iter().find(|c| c.crl.der == foreign.der).unwrap();
        assert_eq!(
            w.issuer, None,
            "its signature doesn't verify with Test Root's key"
        );
        let current = p.ws.current_crls();
        assert_eq!(current.len(), 2);
        assert!(
            current.iter().any(|c| c.find(&serial).is_some()),
            "an unlinked CRL can't hide a revocation"
        );
    }

    #[test]
    fn generated_crls_with_equal_numbers_latest_this_update_wins() {
        let mut p = pki();
        let (earlier, later) = (
            root_crl(&p, &[], 5, t() + Duration::days(1)),
            root_crl(&p, &[], 5, t() + Duration::days(2)),
        );
        drop_crl(&mut p, "later.pem", &later);
        drop_crl(&mut p, "earlier.pem", &earlier);
        assert!(p.ws.crls.iter().all(|c| c.issuer == Some(p.root)));
        assert_eq!(p.ws.current_crls().len(), 2, "imported: both count");
        // As if this workspace had generated both.
        for c in [&earlier, &later] {
            p.ws.meta
                .generated_crls
                .insert(ItemId(c.fingerprint_sha256()).hex(), p.root.hex());
        }
        assert_eq!(ders(&p.ws.current_crls()), std::slice::from_ref(&later.der));
    }

    #[test]
    fn old_workspace_json_without_generated_crls_keeps_every_crl() {
        let mut p = pki();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        p.ws.unrevoke(&p.leaf).unwrap();
        p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(p.ws.current_crls().len(), 1);
        let path = p.dir.path().join("workspace.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            json.as_object_mut()
                .unwrap()
                .remove("generated_crls")
                .is_some()
        );
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        let (ws, _) = Workspace::open(p.dir.path()).unwrap();
        assert!(ws.meta.generated_crls.is_empty());
        assert_eq!(
            ws.current_crls().len(),
            2,
            "nothing is known generated, so both count"
        );
        p.ws = ws;
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
    }

    /// FW-5, the round-2 reviewer's probe: "test root" has Test Root's key and a subject that matches
    /// it under RFC 5280 but differs in DER, so the scan links both CAs' CRLs to Test Root. The twin's
    /// CRLs are numbered above Test Root's and never supersede them.
    #[test]
    fn a_same_key_twin_ca_cant_hide_a_revocation() {
        let mut p = pki();
        let twin =
            p.ws.issue(
                &issue_input(
                    "twin",
                    IssueSubjectKey::Key(p.root_key),
                    "test root",
                    "CA",
                    None,
                ),
                t(),
            )
            .unwrap();
        assert_ne!(ca_id(&p.cert(&twin)), ca_id(&p.cert(&p.root)));
        let serial = p.cert(&p.leaf).serial.clone();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let first = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert!(p.ws.crl(&first).unwrap().crl.find(&serial).is_some());
        let later = t() + Duration::hours(1);
        let twin1 = p.ws.generate_crl(&twin, 30, None, later).unwrap();
        let twin2 = p.ws.generate_crl(&twin, 30, None, later).unwrap();
        assert!(
            p.ws.crls.iter().all(|c| c.issuer == Some(p.root)),
            "the scan links all three to Test Root"
        );
        assert_eq!(p.ws.meta.generated_crls[&twin1.hex()], twin.hex());
        let number = |id: &ItemId| p.ws.crl(id).unwrap().crl.crl_number();
        assert_eq!(number(&first).as_deref(), Some("1"));
        assert_eq!(number(&twin1).as_deref(), Some("2"), "above Test Root's");
        assert_eq!(number(&twin2).as_deref(), Some("3"));
        // Test Root's revocation is carried into the twin's CRLs: it isn't the twin's to lift.
        assert!(p.ws.crl(&twin2).unwrap().crl.find(&serial).is_some());
        assert_eq!(
            numbers(&p.ws.current_crls()),
            [Some("1".to_string()), Some("3".to_string())],
            "each CA's newest"
        );
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
    }

    /// FW-6: a same-key twin whose subject only matches Test Root's (other case) and whose
    /// file sorts first is what the scan links the leaf to. The revocation is still filed
    /// under Test Root, whose exact subject is the leaf's issuer name: its CRL lists the
    /// leaf, its records show it, and Unrevoke finds it there.
    #[test]
    fn a_revocation_is_filed_under_the_ca_that_really_issued_the_certificate() {
        let mut p = pki();
        let twin =
            p.ws.issue(
                &issue_input(
                    "a twin",
                    IssueSubjectKey::Key(p.root_key),
                    "test root",
                    "CA",
                    None,
                ),
                t(),
            )
            .unwrap();
        assert_ne!(p.cert(&twin).subject.der, p.cert(&p.root).subject.der);
        assert_eq!(
            p.ws.issuer_of(&p.leaf),
            Some(twin),
            "the twin sorts first, so the scan links the leaf to it"
        );
        let serial = p.cert(&p.leaf).serial.clone();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let root = ca_id(&p.cert(&p.root));
        let listed = |p: &Pki| {
            p.ws.meta
                .cas
                .get(&root)
                .is_some_and(|s| s.revoked.iter().any(|r| same_serial(&r.serial, &serial)))
        };
        assert!(listed(&p), "Test Root's records list the serial");
        assert!(!p.ws.meta.cas.contains_key(&ca_id(&p.cert(&twin))));
        assert!(p.ws.revocation(&p.leaf).is_some());
        let crl = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert!(p.ws.crl(&crl).unwrap().crl.find(&serial).is_some());
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        p.ws.unrevoke(&p.leaf).unwrap();
        assert!(!listed(&p));
        assert!(p.ws.revocation(&p.leaf).is_none());
    }

    /// A self-signed CA `name` on Test Root's key whose subject is `cn` (matching "Test Root" in
    /// another case: another DER), trusted.
    fn same_key_twin(p: &mut Pki, name: &str, cn: &str) -> ItemId {
        let twin =
            p.ws.issue(
                &issue_input(name, IssueSubjectKey::Key(p.root_key), cn, "CA", None),
                t(),
            )
            .unwrap();
        p.ws.set_trusted(&twin, true).unwrap();
        twin
    }

    /// Whether `ca`'s records (the CRLs screen's list) hold `serial`.
    fn lists(p: &Pki, ca: &ItemId, serial: &[u8]) -> bool {
        p.ws.revocations_by(&p.cert(ca))
            .iter()
            .any(|r| same_serial(&r.serial, serial))
    }

    /// FW-7: CAs with one key and matching names are one issuer for revocation. For both file
    /// orders, revoking while Test Root or the twin is linked, and a CRL from either CA: the CRL
    /// lists the leaf, it validates as Revoked, and both CAs' records show it; after Unrevoke and a
    /// new CRL from each CA, neither lists it and the leaf is Valid.
    #[test]
    fn cas_sharing_a_key_and_name_share_their_revocations() {
        for twin_first in [true, false] {
            for revoke_with_twin in [false, true] {
                for crl_from_twin in [false, true] {
                    let case = format!(
                        "twin first {twin_first}, revoked with the twin here {revoke_with_twin}, \
                         CRL from the twin {crl_from_twin}"
                    );
                    let mut p = pki();
                    let name = if twin_first { "a twin" } else { "z twin" };
                    let serial = p.cert(&p.leaf).serial.clone();
                    let mut twin = None;
                    if revoke_with_twin {
                        twin = Some(same_key_twin(&mut p, name, "test root"));
                    }
                    let linked = p.ws.issuer_of(&p.leaf);
                    p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
                        .unwrap();
                    let twin = twin.unwrap_or_else(|| same_key_twin(&mut p, name, "test root"));
                    let expect_linked = if revoke_with_twin && twin_first {
                        twin
                    } else {
                        p.root
                    };
                    assert_eq!(linked, Some(expect_linked), "{case}");
                    assert!(p.ws.revocation(&p.leaf).is_some(), "{case}: the pill");
                    for ca in [p.root, twin] {
                        assert!(lists(&p, &ca, &serial), "{case}: records of {ca:?}");
                    }
                    let from = if crl_from_twin { twin } else { p.root };
                    let crl = p.ws.generate_crl(&from, 30, None, t()).unwrap();
                    assert!(
                        p.ws.crl(&crl).unwrap().crl.find(&serial).is_some(),
                        "{case}: the CRL lists the leaf"
                    );
                    assert_eq!(
                        leaf_badge(&p),
                        crate::validate::CertBadge::Revoked,
                        "{case}"
                    );

                    p.ws.unrevoke(&p.leaf).unwrap();
                    assert!(p.ws.revocation(&p.leaf).is_none(), "{case}");
                    for ca in [p.root, twin] {
                        assert!(!lists(&p, &ca, &serial), "{case}: records of {ca:?}");
                        let crl = p.ws.generate_crl(&ca, 30, None, t()).unwrap();
                        assert!(
                            p.ws.crl(&crl).unwrap().crl.find(&serial).is_none(),
                            "{case}: a new CRL from {ca:?} omits the leaf"
                        );
                    }
                    assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid, "{case}");
                }
            }
        }
    }

    /// The FW-6 re-review's probe: with the twin first, the revocation is filed under Test Root,
    /// and a CRL from the twin (the CA the scan linked) still lists the leaf.
    #[test]
    fn a_crl_from_the_linked_twin_lists_a_revocation_filed_under_test_root() {
        let mut p = pki();
        let twin = same_key_twin(&mut p, "a twin", "test root");
        assert_eq!(p.ws.issuer_of(&p.leaf), Some(twin));
        let serial = p.cert(&p.leaf).serial.clone();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let crl = p.ws.generate_crl(&twin, 30, None, t()).unwrap();
        assert!(p.ws.crl(&crl).unwrap().crl.find(&serial).is_some());
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        assert!(p.ws.revocation(&p.leaf).is_some());
    }

    /// The scan-link fallback: neither same-key CA has the leaf's exact issuer DER (Test Root is
    /// gone). The record goes to the linked one; a CRL from the other lists it, and Unrevoke takes it
    /// back from both.
    #[test]
    fn without_the_exact_issuer_same_key_cas_still_share_revocations() {
        let mut p = pki();
        let first = same_key_twin(&mut p, "a twin", "test root");
        let second = same_key_twin(&mut p, "b twin", "TEST ROOT");
        p.ws.delete(&p.root).unwrap();
        assert_eq!(p.ws.issuer_of(&p.leaf), Some(first));
        let serial = p.cert(&p.leaf).serial.clone();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        assert!(p.ws.meta.cas.contains_key(&ca_id(&p.cert(&first))));
        let crl = p.ws.generate_crl(&second, 30, None, t()).unwrap();
        assert!(p.ws.crl(&crl).unwrap().crl.find(&serial).is_some());
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        p.ws.unrevoke(&p.leaf).unwrap();
        for ca in [first, second] {
            assert!(!lists(&p, &ca, &serial));
            p.ws.generate_crl(&ca, 30, None, t()).unwrap();
        }
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid);
    }

    /// Two records of one serial under same-key CAs list once, with the earliest date and its reason,
    /// and Unrevoke removes both.
    #[test]
    fn same_issuer_records_merge_by_serial() {
        let mut p = pki();
        let twin = same_key_twin(&mut p, "a twin", "test root");
        let serial = hex::encode(&p.cert(&p.leaf).serial);
        let record = |date, reason: &str| Revocation {
            serial: serial.clone(),
            date,
            reason: reason.into(),
            invalidity_date: None,
        };
        let mut meta = p.ws.meta.clone();
        let later = t() + Duration::hours(2);
        meta.cas
            .entry(ca_id(&p.cert(&p.root)))
            .or_default()
            .revoked
            .push(record(later, "superseded"));
        meta.cas
            .entry(ca_id(&p.cert(&twin)))
            .or_default()
            .revoked
            .push(record(t(), "keyCompromise"));
        p.ws.commit_meta(meta).unwrap();
        for ca in [p.root, twin] {
            let all = p.ws.revocations_by(&p.cert(&ca));
            assert_eq!(all.len(), 1);
            assert_eq!(
                (all[0].date, all[0].reason.as_str()),
                (t(), "keyCompromise")
            );
        }
        let crl = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        let w = p.ws.crl(&crl).unwrap();
        assert_eq!(w.crl.entries.len(), 1);
        assert_eq!(
            w.crl.entries[0].reason(),
            Some(RevocationReason::KeyCompromise)
        );
        // Unrevoke takes back both records: neither CA's next CRL lists it.
        p.ws.unrevoke(&p.leaf).unwrap();
        for ca in [p.root, twin] {
            assert!(p.ws.revocations_by(&p.cert(&ca)).is_empty());
            let crl = p.ws.generate_crl(&ca, 30, None, t()).unwrap();
            assert!(p.ws.crl(&crl).unwrap().crl.entries.is_empty());
        }
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid);
    }

    /// With one CA (and its renewal, the same CA), Unrevoke and a new CRL still make the leaf valid.
    #[test]
    fn unrevoke_with_one_ca_ends_valid() {
        let mut p = pki();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        p.ws.unrevoke(&p.leaf).unwrap();
        p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid);
        // A renewal is the same CA: its CRL supersedes the old certificate's.
        let renewed =
            p.ws.renew(&p.root, &template("CA").validity, t(), t())
                .unwrap();
        p.ws.revoke(&p.leaf, RevocationReason::Superseded, t())
            .unwrap();
        p.ws.generate_crl(&renewed, 30, None, t()).unwrap();
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Revoked);
        p.ws.unrevoke(&p.leaf).unwrap();
        let last = p.ws.generate_crl(&renewed, 30, None, t()).unwrap();
        assert_eq!(
            ders(&p.ws.current_crls()),
            [p.ws.crl(&last).unwrap().crl.der.clone()]
        );
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid);
    }

    /// A workspace.json written by 638fb7a lists generated CRLs without their CA: each counts as
    /// generated by the CA it is linked to. A value that can't be read counts as none.
    #[test]
    fn generated_crls_as_a_list_still_load() {
        let mut p = pki();
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let crl1 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        p.ws.unrevoke(&p.leaf).unwrap();
        let crl2 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        let path = p.dir.path().join("workspace.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        json["generated_crls"] = serde_json::json!([crl1.hex(), crl2.hex()]);
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        let (ws, notices) = Workspace::open(p.dir.path()).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(ws.meta.generated_crls.len(), 2);
        assert_eq!(ws.meta.generated_crls[&crl1.hex()], "");
        p.ws = ws;
        assert_eq!(numbers(&p.ws.current_crls()), [Some("2".to_string())]);
        assert_eq!(leaf_badge(&p), crate::validate::CertBadge::Valid);
        // Generating again records the CA, and numbers on.
        let crl3 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(p.ws.meta.generated_crls[&crl3.hex()], p.root.hex());
        assert_eq!(numbers(&p.ws.current_crls()), [Some("3".to_string())]);

        // Unreadable: nothing is known generated, so every CRL counts.
        json["generated_crls"] = serde_json::json!(5);
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        let (ws, _) = Workspace::open(p.dir.path()).unwrap();
        assert!(ws.meta.generated_crls.is_empty());
        assert_eq!(ws.current_crls().len(), 3);
    }

    #[test]
    fn a_deleted_generated_crl_is_forgotten() {
        let mut p = pki();
        let crl1 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        let crl2 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        // Deleted in the app.
        p.ws.delete(&crl1).unwrap();
        assert!(!p.ws.meta.generated_crls.contains_key(&crl1.hex()));
        // Deleted outside the app: pruned at the next complete scan.
        let file = p.ws.abs_path(&p.ws.crl(&crl2).unwrap().file);
        fs::remove_file(file).unwrap();
        p.ws.rescan();
        assert!(p.ws.meta.generated_crls.is_empty());
    }

    #[test]
    fn issue_self_signed_ca_and_leaf() {
        let mut p = pki();
        let root = p.dir.path();
        assert!(root.join("certs/test-root.pem").exists());
        assert!(root.join("keys/root.pem").exists());
        assert_eq!(
            p.ws.cert(&p.root).unwrap().file.path,
            Path::new("certs/test-root.pem")
        );
        assert!(p.ws.is_trusted(&p.root));
        assert!(!p.ws.is_trusted(&p.leaf));
        assert_eq!(p.ws.cert(&p.root).unwrap().key, Some(p.root_key));
        assert_eq!(p.ws.cert(&p.leaf).unwrap().key, Some(p.leaf_key));
        assert_eq!(p.ws.display_name(&p.root), "Test Root");
        assert_eq!(p.ws.display_name(&p.root_key), "root");
        assert_eq!(p.ws.created(&p.root), Some(t()));
        assert_eq!(p.ws.created(&p.leaf_key), Some(t()));
        assert_eq!(p.ws.issuer_of(&p.leaf), Some(p.root));
        assert_eq!(p.ws.issuer_of(&p.root), None);
        let chain: Vec<_> =
            p.ws.chain_of(&p.leaf)
                .iter()
                .map(|c| c.der.clone())
                .collect();
        assert_eq!(
            chain,
            vec![p.cert(&p.leaf).der.clone(), p.cert(&p.root).der.clone()]
        );
        assert_eq!(p.ws.chain_of(&p.root).len(), 1);
        let leaf = p.cert(&p.leaf);
        assert_eq!(
            leaf.subject.common_name().as_deref(),
            Some("api.example.test")
        );
        assert_eq!(
            leaf.subject_alt_names().unwrap(),
            Some(vec![GeneralName::Dns("api.example.test".into())])
        );
        assert_eq!(leaf.serial.len(), 16);
        assert_eq!(leaf.not_before, t());
        assert_eq!(leaf.not_after, t() + Duration::days(365));
        // Written to disk and named in workspace.json.
        let (again, _) = Workspace::open(root).unwrap();
        assert_eq!(again.display_name(&p.leaf), "api.example.test");
        assert!(again.is_trusted(&p.root));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root.join("keys/api.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Refusals write nothing.
        let mut blank = issue_input(
            "  ",
            IssueSubjectKey::Key(p.leaf_key),
            "x",
            "TLS server",
            Some(p.root),
        );
        assert_eq!(refusal(p.ws.issue(&blank, t())), "Enter a name.");
        assert_eq!(
            refusal(p.ws.add_key(" ", PrivateKey::generate(KeyAlgorithm::P256).unwrap(), t())),
            "Enter a name."
        );
        blank.name = "x".into();
        fs::write(root.join("certs/fixture-root.pem"), raw_fixture("root.pem")).unwrap();
        p.ws.rescan();
        let other = id_of("root.pem");
        blank.signer = Some(other);
        assert_eq!(
            refusal(p.ws.issue(&blank, t())),
            "The private key of Rusty Test Root CA isn't in this workspace (or is locked)."
        );
        // Self-signed needs the subject's private key.
        let csr_der = raw_fixture("req.csr");
        p.ws.import(done(import_bytes(&csr_der, None).unwrap()), t())
            .unwrap();
        let csr = p.ws.requests[0].id;
        let mut self_signed = issue_input(
            "x",
            IssueSubjectKey::Request {
                csr,
                use_request_extensions: false,
            },
            "x",
            "CA",
            None,
        );
        assert_eq!(
            refusal(p.ws.issue(&self_signed, t())),
            "Self-signed certificates need the private key. Choose a key from this workspace."
        );
        self_signed.from = IssueSubjectKey::Key(ItemId([7; 32]));
        assert_eq!(
            refusal(p.ws.issue(&self_signed, t())),
            "This item isn't in the workspace any more."
        );
        assert_eq!(files_in(root, "certs"), 3);
        // The same key twice is refused.
        assert_eq!(
            refusal(p.ws.add_key("again", rsa_2048(), t())),
            "This key is already in the workspace as api."
        );
        assert_eq!(files_in(root, "keys"), 2);
    }

    #[test]
    fn create_request_writes_a_verified_csr() {
        let mut p = pki();
        let mut ext = template("TLS server").extensions;
        ext.basic_constraints = crate::spec::extensions::BasicConstraintsSpec::Omit;
        let input = RequestInput {
            name: "api request".into(),
            key: p.leaf_key,
            subject: cn("api.example.test"),
            extensions: ext,
            hash: None,
        };
        let id = p.ws.create_request(&input, t()).unwrap();
        let w = p.ws.csr(&id).unwrap();
        assert_eq!(w.file.path, Path::new("requests/api-request.pem"));
        assert_eq!(w.key, Some(p.leaf_key));
        assert_eq!(p.ws.display_name(&id), "api request");
        let exts = w.csr.requested_extensions().unwrap();
        assert!(exts.iter().any(|e| e.oid == oids::SUBJECT_ALT_NAME));
        // A request has no issuer yet.
        assert!(!exts.iter().any(|e| e.oid == oids::AUTHORITY_KEY_IDENTIFIER));
        let mut blank = input.clone();
        blank.name = String::new();
        assert_eq!(refusal(p.ws.create_request(&blank, t())), "Enter a name.");
    }

    #[test]
    fn issue_from_request() {
        let mut p = pki();
        let summary =
            p.ws.import(
                done(import_bytes(&raw_fixture("req.csr"), None).unwrap()),
                t(),
            )
            .unwrap();
        assert_eq!((summary.added, summary.duplicates), (1, 0));
        let csr_id = p.ws.requests[0].id;
        let csr = p.ws.csr(&csr_id).unwrap().csr.clone();
        // The TLS client template sets no subjectAltName: it comes from the request.
        let mut input = issue_input(
            "req",
            IssueSubjectKey::Request {
                csr: csr_id,
                use_request_extensions: true,
            },
            "ignored",
            "TLS client",
            Some(p.root),
        );
        input.subject = SubjectInput::Der(csr.subject.der.clone());
        let id = p.ws.issue(&input, t()).unwrap();
        let cert = p.cert(&id);
        assert_eq!(cert.subject.der, csr.subject.der);
        assert_eq!(cert.spki, csr.spki);
        assert!(
            cert.subject_alt_names()
                .unwrap()
                .unwrap()
                .contains(&GeneralName::Dns("req.example.test".into()))
        );
        // Each extension once.
        let mut seen: Vec<_> = cert.extensions.iter().map(|e| e.oid).collect();
        let total = seen.len();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), total);
        assert_eq!(p.ws.issuer_of(&id), Some(p.root));
        // The request asks only for a SAN: nothing was left out.
        assert!(p.ws.take_notices().is_empty());

        // Without the request's extensions there is no SAN.
        input.name = "req 2".into();
        input.from = IssueSubjectKey::Request {
            csr: csr_id,
            use_request_extensions: false,
        };
        let id = p.ws.issue(&input, t()).unwrap();
        assert_eq!(p.cert(&id).subject_alt_names().unwrap(), None);
    }

    #[test]
    fn duplicate_serial_refused() {
        let mut p = pki();
        let root = p.dir.path().to_path_buf();
        let mut input = issue_input(
            "one",
            IssueSubjectKey::Key(p.leaf_key),
            "one.example.test",
            "TLS server",
            Some(p.root),
        );
        input.serial = Some(vec![0x10, 0x01]);
        let one = p.ws.issue(&input, t()).unwrap();
        assert_eq!(p.cert(&one).serial, vec![0x10, 0x01]);
        let (files, certs) = (files_in(&root, "certs"), p.ws.certs.len());
        input.name = "two".into();
        input.subject = cn("two.example.test");
        assert_eq!(
            refusal(p.ws.issue(&input, t())),
            "Test Root already issued serial 10:01. Choose another serial number."
        );
        assert_eq!(files_in(&root, "certs"), files);
        assert_eq!(p.ws.certs.len(), certs);
        // Another CA may use the same serial.
        let mut other = issue_input(
            "Other Root",
            IssueSubjectKey::Key(p.leaf_key),
            "Other Root",
            "CA",
            None,
        );
        other.serial = Some(vec![0x10, 0x01]);
        p.ws.issue(&other, t()).unwrap();
        // A self-signed certificate's issuer is itself, named as typed.
        other.name = r"Other\Root".into();
        assert_eq!(
            refusal(p.ws.issue(&other, t())),
            r"Other\Root already issued serial 10:01. Choose another serial number."
        );

        // A revoked serial stays taken after its certificate is deleted.
        p.ws.revoke(&one, RevocationReason::Superseded, t())
            .unwrap();
        p.ws.delete(&one).unwrap();
        input.name = "three".into();
        input.subject = cn("three.example.test");
        assert_eq!(
            refusal(p.ws.issue(&input, t())),
            "Test Root already issued serial 10:01. Choose another serial number."
        );
    }

    #[test]
    fn issue_from_request_copies_only_names_and_purposes() {
        let mut p = pki();
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let spki = key.spki().unwrap();
        // A request asking to be a name-constrained CA.
        let asked = ExtensionSpec {
            basic_constraints: BasicConstraintsSpec::Ca { path_len: None },
            basic_constraints_critical: true,
            key_usage: vec![KeyUsageBit::KeyCertSign, KeyUsageBit::CrlSign],
            extended_key_usage: vec!["clientAuth".into()],
            subject_alt_names: vec!["DNS:evil.example.test".into()],
            permitted_subtrees: vec!["DNS:example.test".into()],
            ..ExtensionSpec::default()
        };
        let mut extensions = encode_extensions(
            &asked,
            &ExtContext {
                subject_cn: None,
                subject_spki: &spki,
                issuer: None,
            },
        )
        .unwrap();
        let unknown = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1");
        extensions.push(Extension {
            oid: unknown,
            critical: true,
            value: vec![0x05, 0x00],
            range: 0..0,
        });
        let csr = create::create_csr(&cn("evil.example.test"), &key, &extensions, None).unwrap();
        let imported = Imported {
            csrs: vec![Arc::new(csr.clone())],
            ..Imported::default()
        };
        p.ws.import(imported, t()).unwrap();
        let csr_id = p.ws.requests[0].id;
        p.ws.take_notices();

        // A form that leaves basic constraints out.
        let mut input = IssueInput {
            name: "evil".into(),
            from: IssueSubjectKey::Request {
                csr: csr_id,
                use_request_extensions: true,
            },
            subject: SubjectInput::Der(csr.subject.der.clone()),
            extensions: ExtensionSpec::default(),
            validity: ValiditySpec::default(),
            start: t(),
            signer: Some(p.root),
            hash: None,
            serial: None,
        };
        let id = p.ws.issue(&input, t()).unwrap();
        let cert = p.cert(&id);
        assert!(matches!(cert.basic_constraints(), Ok(Some(bc)) if !bc.ca));
        assert!(cert.extension(&oids::BASIC_CONSTRAINTS).unwrap().critical);
        assert_eq!(cert.key_usage().unwrap(), None);
        assert!(cert.extension(&oids::NAME_CONSTRAINTS).is_none());
        assert!(cert.extension(&unknown).is_none());
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            Some(vec![GeneralName::Dns("evil.example.test".into())])
        );
        assert_eq!(
            cert.ext_key_usage().unwrap(),
            Some(vec![oids::EKU_CLIENT_AUTH])
        );
        let mut present: Vec<_> = cert.extensions.iter().map(|e| e.oid).collect();
        present.sort();
        let mut expected = vec![
            oids::BASIC_CONSTRAINTS,
            oids::EXT_KEY_USAGE,
            oids::SUBJECT_ALT_NAME,
        ];
        expected.sort();
        assert_eq!(present, expected);
        assert_eq!(
            p.ws.take_notices(),
            vec![
                "The request for evil also asked for basic constraints, key usage, name \
                 constraints and 1.3.6.1.4.1.55555.1, which were left out of the certificate. \
                 Only subject alternative names and extended key usage are taken from a \
                 request; set anything else in the form."
                    .to_string()
            ]
        );
        assert!(p.ws.take_notices().is_empty());

        // The form's own choices win over the request's.
        input.name = "evil 2".into();
        input.extensions.extended_key_usage = vec!["serverAuth".into()];
        input.extensions.basic_constraints = BasicConstraintsSpec::NotCa;
        let id = p.ws.issue(&input, t()).unwrap();
        let cert = p.cert(&id);
        assert_eq!(
            cert.ext_key_usage().unwrap(),
            Some(vec![oids::EKU_SERVER_AUTH])
        );
        assert!(!cert.extension(&oids::BASIC_CONSTRAINTS).unwrap().critical);
    }

    #[test]
    fn revoke_and_crl() {
        let mut p = pki();
        let root = p.dir.path().to_path_buf();
        let leaf_serial = p.cert(&p.leaf).serial.clone();
        assert!(p.ws.revocation(&p.leaf).is_none());
        p.ws.revoke(&p.leaf, RevocationReason::KeyCompromise, t())
            .unwrap();
        let r = p.ws.revocation(&p.leaf).unwrap();
        assert_eq!(r.reason, "keyCompromise");
        assert_eq!(r.date, t());
        assert_eq!(r.serial, hex::encode(&leaf_serial));
        assert_eq!(
            refusal(p.ws.revoke(&p.leaf, RevocationReason::Superseded, t())),
            "api.example.test is already revoked."
        );
        assert_eq!(
            refusal(p.ws.revoke(&p.root, RevocationReason::Superseded, t())),
            "The CA that issued Test Root isn't in this workspace."
        );

        let crl1 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(p.ws.display_name(&crl1), "CRL 1 from Test Root");
        assert_eq!(p.ws.created(&crl1), Some(t()));
        let w = p.ws.crl(&crl1).unwrap();
        assert_eq!(w.file.path, Path::new("crls/test-root-crl-1.pem"));
        assert_eq!(w.issuer, Some(p.root));
        assert_eq!(w.crl.crl_number().as_deref(), Some("1"));
        assert_eq!(w.crl.this_update, t());
        assert_eq!(w.crl.next_update, Some(t() + Duration::days(30)));
        let entry = w.crl.find(&leaf_serial).unwrap();
        assert_eq!(entry.reason(), Some(RevocationReason::KeyCompromise));
        assert_eq!(entry.revocation_date, t());

        let crl2 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert_eq!(p.ws.display_name(&crl2), "CRL 2 from Test Root");
        assert_eq!(
            p.ws.crl(&crl2).unwrap().crl.crl_number().as_deref(),
            Some("2")
        );

        p.ws.unrevoke(&p.leaf).unwrap();
        assert!(p.ws.revocation(&p.leaf).is_none());
        assert_eq!(
            refusal(p.ws.unrevoke(&p.leaf)),
            "api.example.test isn't revoked."
        );
        let crl3 = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        assert!(p.ws.crl(&crl3).unwrap().crl.entries.is_empty());

        for days in [0, 3651] {
            assert_eq!(
                refusal(p.ws.generate_crl(&p.root, days, None, t())),
                "Choose a next update between 1 and 3650 days."
            );
        }
        // Only the CA's own key signs its CRLs.
        assert_eq!(
            refusal(p.ws.generate_crl(&p.leaf, 30, None, t())),
            "api.example.test isn't allowed to sign CRLs (its key usage has no CRL signing)."
        );

        // A revocation whose reason can't be read stops the CRL (PF19).
        p.ws.revoke(&p.leaf, RevocationReason::Superseded, t())
            .unwrap();
        let ca = super::super::ca_id(&p.cert(&p.root));
        p.ws.meta.cas.get_mut(&ca).unwrap().revoked[0].reason = "bogus".into();
        let crls = files_in(&root, "crls");
        let err = refusal(p.ws.generate_crl(&p.root, 30, None, t()));
        assert!(err.contains(&crate::cert::colon_hex(&leaf_serial)), "{err}");
        assert!(err.contains("bogus"), "{err}");
        assert_eq!(files_in(&root, "crls"), crls);
        assert_eq!(p.ws.meta.cas[&ca].crl_number, 3);
        let on_disk: super::super::Meta =
            serde_json::from_slice(&fs::read(root.join("workspace.json")).unwrap()).unwrap();
        assert_eq!(on_disk.cas[&ca].crl_number, 3);
    }

    #[test]
    fn renew_writes_new_cert() {
        let mut p = pki();
        let validity = ValiditySpec {
            amount: 365,
            unit: ValidityUnit::Days,
            ..Default::default()
        };
        let old = p.cert(&p.leaf);
        let new = p.ws.renew(&p.leaf, &validity, t(), t()).unwrap();
        assert_eq!(p.ws.display_name(&new), "api.example.test (renewed)");
        let renewed = p.cert(&new);
        assert_eq!(renewed.spki, old.spki);
        assert_eq!(renewed.subject.der, old.subject.der);
        assert_eq!(renewed.extensions.len(), old.extensions.len());
        assert_ne!(renewed.serial, old.serial);
        assert_eq!(renewed.signature_alg, old.signature_alg);
        assert_eq!(p.ws.issuer_of(&new), Some(p.root));
        assert!(p.ws.cert(&p.leaf).is_some());
        assert!(!p.ws.is_trusted(&new));

        // A trusted self-signed CA stays trusted when renewed (PF29).
        let new_root = p.ws.renew(&p.root, &validity, t(), t()).unwrap();
        assert_eq!(p.ws.display_name(&new_root), "Test Root (renewed)");
        assert!(p.ws.is_trusted(&new_root));
        assert!(p.cert(&new_root).is_self_issued());
        // A twin with the same name and key isn't the other's issuer.
        assert_eq!(p.ws.issuer_of(&p.root), None);
        assert_eq!(p.ws.issuer_of(&new_root), None);
        assert_eq!(p.ws.chain_of(&p.root).len(), 1);
        assert_eq!(
            refusal(p.ws.revoke(&p.root, RevocationReason::KeyCompromise, t())),
            "The CA that issued Test Root isn't in this workspace."
        );

        // Without the issuer and its key, nothing is renewed.
        fs::write(p.dir.path().join("certs/x.pem"), raw_fixture("leaf.pem")).unwrap();
        p.ws.rescan();
        let leaf = id_of("leaf.pem");
        assert_eq!(
            refusal(p.ws.renew(&leaf, &validity, t(), t())),
            format!(
                "The issuer of {} and its key must be in this workspace to renew it.",
                p.ws.display_name(&leaf)
            )
        );
    }

    /// Names read from files are escaped exactly once in messages; a name
    /// typed for this operation is shown as typed.
    #[test]
    fn messages_escape_file_text_once() {
        let mut p = pki();
        let hostile = "x\\\u{202e}y";
        let mut input = issue_input(
            r"typed\name",
            IssueSubjectKey::Key(p.leaf_key),
            hostile,
            "TLS client",
            None,
        );
        input.serial = Some(vec![0x42]);
        input.from = IssueSubjectKey::Key(p.root_key);
        let id = p.ws.issue(&input, t()).unwrap();
        assert_eq!(
            refusal(p.ws.issue(&input, t())),
            r"typed\name already issued serial 42. Choose another serial number."
        );
        // Re-imported without a name, it is named by its hostile CN.
        let cert = p.cert(&id);
        p.ws.delete(&id).unwrap();
        let imported = Imported {
            certs: vec![(cert, None)],
            ..Imported::default()
        };
        p.ws.import(imported, t()).unwrap();
        assert_eq!(p.ws.display_name(&id), hostile);
        assert_eq!(
            refusal(p.ws.export(&id, ExportFormat::KeyPem, None)),
            "This item can't be exported as Private key (PKCS#8 PEM)."
        );
        let leaf =
            p.ws.issue(
                &issue_input(
                    "leaf",
                    IssueSubjectKey::Key(p.leaf_key),
                    "leaf",
                    "TLS client",
                    Some(id),
                ),
                t(),
            )
            .unwrap_err();
        assert_eq!(
            leaf.to_string(),
            r"x\\\E2\80\AEy isn't a CA certificate, so it can't sign certificates."
        );
        assert_eq!(
            refusal(p.ws.revoke(&id, RevocationReason::Superseded, t())),
            r"The CA that issued x\\\E2\80\AEy isn't in this workspace."
        );
    }

    #[test]
    fn renewing_a_key_rollover_link_needs_its_issuer() {
        let mut p = pki();
        // Self-issued (issuer and subject "Test Root"), but signed by the
        // root's key, not its own.
        let link =
            p.ws.issue(
                &issue_input(
                    "Link",
                    IssueSubjectKey::Key(p.leaf_key),
                    "Test Root",
                    "CA",
                    Some(p.root),
                ),
                t(),
            )
            .unwrap();
        assert!(p.cert(&link).is_self_issued());
        assert_eq!(p.ws.issuer_of(&link), Some(p.root));
        let validity = ValiditySpec::default();
        let renewed = p.ws.renew(&link, &validity, t(), t()).unwrap();
        assert_eq!(p.ws.issuer_of(&renewed), Some(p.root));
        // Without the root, renewal doesn't re-sign it with its own key.
        p.ws.delete(&p.root).unwrap();
        assert_eq!(
            refusal(p.ws.renew(&link, &validity, t(), t())),
            "Link was signed by another key of its CA. Add that CA's certificate and key to \
             this workspace to renew it."
        );
    }

    #[cfg(unix)]
    #[test]
    fn key_is_kept_when_its_name_cant_be_saved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (mut ws, _) = Workspace::open(root).unwrap();
        let mode = |m| fs::set_permissions(root, fs::Permissions::from_mode(m)).unwrap();
        // workspace.json is replaced through a new file in the root folder.
        mode(0o555);
        if fs::File::create(root.join("probe")).is_ok() {
            // Root ignores permissions.
            mode(0o755);
            return;
        }
        let key = ws.add_key(
            "kept",
            PrivateKey::generate(KeyAlgorithm::P256).unwrap(),
            t(),
        );
        let key_id = ws.keys.first().map(|k| k.id);
        let cert = key_id.map(|k| {
            ws.issue(
                &issue_input("Blocked", IssueSubjectKey::Key(k), "Blocked", "CA", None),
                t(),
            )
        });
        mode(0o755);
        let err = key.unwrap_err().to_string();
        assert!(
            err.starts_with(
                "The key was saved as keys/kept.pem, but its name wasn't, because \
                 workspace.json couldn't be saved: "
            ),
            "{err}"
        );
        assert!(root.join("keys/kept.pem").exists());
        assert_eq!(ws.keys.len(), 1);
        assert_eq!(ws.display_name(&ws.keys[0].id), "kept");
        // Anything else is removed again: nothing is left half done.
        let cert = cert.unwrap().unwrap_err().to_string();
        assert!(
            cert.starts_with("workspace.json couldn't be saved: "),
            "{cert}"
        );
        assert_eq!(files_in(root, "certs"), 0);
        assert!(ws.certs.is_empty());
    }

    #[test]
    fn import_pfx_matches_key() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ws, _) = Workspace::open(dir.path()).unwrap();
        let raw = raw_fixture("m3/int.p12");
        let summary = ws
            .import(done(import_bytes(&raw, Some(PW)).unwrap()), t())
            .unwrap();
        assert_eq!((summary.added, summary.duplicates), (3, 0));
        assert!(summary.notices.is_empty(), "{:?}", summary.notices);
        assert_eq!(ws.keys.len(), 1);
        assert_eq!(ws.certs.len(), 2);
        let key = ws.keys[0].id;
        assert!(matches!(ws.keys[0].state, KeyState::Ready(_)));
        let int = id_of("int.pem");
        assert_eq!(ws.cert(&int).unwrap().key, Some(key));
        assert_eq!(ws.display_name(&int), "Rusty Test Issuing CA");
        assert_eq!(ws.display_name(&key), "Rusty Test Issuing CA");
        assert_eq!(ws.display_name(&id_of("root.pem")), "Rusty Test Root CA");
        assert_eq!(ws.created(&id_of("root.pem")), Some(t()));
        #[cfg(unix)]
        assert_eq!(ws.keys[0].mode, Some(0o600));
        let again = ws
            .import(done(import_bytes(&raw, Some(PW)).unwrap()), t())
            .unwrap();
        assert_eq!((again.added, again.duplicates), (0, 3));
        assert_eq!(
            files_in(dir.path(), "keys") + files_in(dir.path(), "certs"),
            3
        );
    }

    #[test]
    fn prepared_exports_run_without_the_workspace() {
        fn sendable<T: Send + 'static>(_: &T) {}
        let p = pki();
        // A format without a password: the same bytes as `export`.
        let task =
            p.ws.prepare_export(&p.leaf, ExportFormat::PemChain)
                .unwrap();
        sendable(&task);
        let chain = p.ws.export(&p.leaf, ExportFormat::PemChain, None).unwrap();
        // Bytes that may be a private key are wiped when dropped.
        let bytes: Zeroizing<Vec<u8>> = task.run(None).unwrap();
        assert_eq!(bytes, chain);
        // A format that encrypts runs on another thread, after the workspace
        // is gone.
        let task =
            p.ws.prepare_export(&p.leaf, ExportFormat::Pkcs12 { legacy: true })
                .unwrap();
        let task_without_password =
            p.ws.prepare_export(&p.leaf, ExportFormat::Pkcs12 { legacy: true })
                .unwrap();
        let spki = p.cert(&p.leaf).spki.der.clone();
        drop(p);
        let pfx = std::thread::spawn(move || task.run(Some("pw")))
            .join()
            .unwrap()
            .unwrap();
        let read = read_pfx(&pfx, "pw").unwrap();
        assert_eq!(read.keys[0].0.key.spki().unwrap().der, spki);
        assert_eq!(read.certs.len(), 2);
        assert_eq!(
            refusal(task_without_password.run(None)),
            "Enter a password."
        );
    }

    #[test]
    fn exports() {
        let mut p = pki();
        let leaf = p.cert(&p.leaf);
        let root = p.cert(&p.root);
        let spki = leaf.spki.der.clone();

        let pem = p.ws.export(&p.leaf, ExportFormat::Pem, None).unwrap();
        let blocks = parse_blocks(&pem).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert_eq!(*blocks[0].der, leaf.der);
        assert_eq!(
            *p.ws.export(&p.leaf, ExportFormat::Der, None).unwrap(),
            leaf.der
        );

        let chain =
            parse_blocks(&p.ws.export(&p.leaf, ExportFormat::PemChain, None).unwrap()).unwrap();
        let ders: Vec<_> = chain.iter().map(|b| b.der.to_vec()).collect();
        assert_eq!(ders, vec![leaf.der.clone(), root.der.clone()]);

        let p7b = p.ws.export(&p.leaf, ExportFormat::Pkcs7, None).unwrap();
        assert_eq!(done(import_bytes(&p7b, None).unwrap()).certs.len(), 2);

        let legacy =
            p.ws.export(&p.leaf, ExportFormat::Pkcs12 { legacy: true }, Some("pw"))
                .unwrap();
        let pfx = read_pfx(&legacy, "pw").unwrap();
        assert_eq!(pfx.keys.len(), 1);
        assert_eq!(pfx.keys[0].0.key.spki().unwrap().der, spki);
        assert_eq!(pfx.certs.len(), 2);
        assert_eq!(pfx.certs[0].1.as_deref(), Some("api.example.test"));
        let modern =
            p.ws.export_with(
                &p.leaf,
                ExportFormat::Pkcs12 { legacy: false },
                Some("pw"),
                1000,
            )
            .unwrap();
        assert_eq!(read_pfx(&modern, "pw").unwrap().keys.len(), 1);

        // The one full-strength (600,000-round) case in this file.
        let encrypted =
            p.ws.export(&p.leaf_key, ExportFormat::KeyEncrypted, Some("pw"))
                .unwrap();
        let block = &parse_blocks(&encrypted).unwrap()[0];
        assert_eq!(block.label, "ENCRYPTED PRIVATE KEY");
        let key = PrivateKey::from_pem_block_with_password(block, "pw")
            .unwrap()
            .key;
        assert_eq!(key.spki().unwrap().der, spki);

        let plain =
            p.ws.export(&p.leaf_key, ExportFormat::KeyDer, None)
                .unwrap();
        assert_eq!(
            PrivateKey::from_der(&plain)
                .unwrap()
                .key
                .spki()
                .unwrap()
                .der,
            spki
        );
        let plain =
            p.ws.export(&p.leaf_key, ExportFormat::KeyPem, None)
                .unwrap();
        let block = &parse_blocks(&plain).unwrap()[0];
        assert_eq!(block.label, "PRIVATE KEY");
        assert_eq!(
            PrivateKey::from_pem_block(block)
                .unwrap()
                .key
                .spki()
                .unwrap()
                .der,
            spki
        );

        assert_eq!(
            *p.ws
                .export(&p.leaf_key, ExportFormat::PublicKeyDer, None)
                .unwrap(),
            spki
        );
        assert_eq!(
            *p.ws
                .export(&p.leaf, ExportFormat::PublicKeyDer, None)
                .unwrap(),
            spki
        );
        let public = parse_blocks(
            &p.ws
                .export(&p.leaf, ExportFormat::PublicKeyPem, None)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (public[0].label.as_str(), &*public[0].der),
            ("PUBLIC KEY", &spki)
        );

        assert_eq!(
            refusal(p.ws.export(&p.leaf, ExportFormat::Pkcs12 { legacy: false }, None)),
            "Enter a password."
        );
        assert_eq!(
            refusal(p.ws.export(&p.leaf_key, ExportFormat::KeyEncrypted, Some(""))),
            "Enter a password."
        );
        let crl = p.ws.generate_crl(&p.root, 30, None, t()).unwrap();
        let crl_pem = parse_blocks(&p.ws.export(&crl, ExportFormat::Pem, None).unwrap()).unwrap();
        assert_eq!(crl_pem[0].label, "X509 CRL");
        assert_eq!(
            refusal(p.ws.export(&crl, ExportFormat::KeyPem, None)),
            "This item can't be exported as Private key (PKCS#8 PEM)."
        );
        assert_eq!(
            refusal(p.ws.export(&p.leaf_key, ExportFormat::Pem, None)),
            "This item can't be exported as PEM."
        );

        use ExportFormat::*;
        let all = [
            Pem,
            Der,
            PemChain,
            Pkcs7,
            Pkcs12 { legacy: false },
            Pkcs12 { legacy: true },
            KeyPem,
            KeyDer,
            KeyEncrypted,
            PublicKeyPem,
            PublicKeyDer,
        ];
        let labels: Vec<_> = all.iter().map(|f| f.label()).collect();
        assert_eq!(
            labels,
            [
                "PEM",
                "DER",
                "PEM with chain",
                "PKCS#7 (.p7b)",
                "PKCS#12 (.p12)",
                "PKCS#12, compatible with older systems",
                "Private key (PKCS#8 PEM)",
                "Private key (PKCS#8 DER)",
                "Encrypted private key (PKCS#8 PEM)",
                "Public key (PEM)",
                "Public key (DER)",
            ]
        );
        let extensions: Vec<_> = all.iter().map(|f| f.extension()).collect();
        assert_eq!(
            extensions,
            [
                ".pem", ".der", ".pem", ".p7b", ".p12", ".p12", ".key.pem", ".key.der", ".key.pem",
                ".pub.pem", ".pub.der",
            ]
        );
        let passwords: Vec<_> = all.iter().map(|f| f.needs_password()).collect();
        assert_eq!(
            passwords,
            [
                false, false, false, false, true, true, false, false, true, false, false
            ]
        );
        let private: Vec<_> = all.iter().map(|f| f.is_private()).collect();
        assert_eq!(
            private,
            [
                false, false, false, false, true, true, true, true, true, false, false
            ]
        );
    }

    #[test]
    fn delete_refuses_shared_files() {
        let mut p = pki();
        let root = p.dir.path().to_path_buf();
        fs::write(root.join("certs/bundle.pem"), raw_fixture("bundle.pem")).unwrap();
        p.ws.rescan();
        assert_eq!(
            refusal(p.ws.delete(&id_of("root.pem"))),
            "certs/bundle.pem holds 4 items. Remove this one in the workbench, or delete the \
             file yourself."
        );
        assert!(root.join("certs/bundle.pem").exists());

        p.ws.set_trusted(&p.leaf, true).unwrap();
        assert!(p.ws.is_trusted(&p.leaf));
        let path = root.join(&p.ws.cert(&p.leaf).unwrap().file.path);
        p.ws.delete(&p.leaf).unwrap();
        assert!(!path.exists());
        assert!(p.ws.cert(&p.leaf).is_none());
        assert!(!p.ws.meta.items.contains_key(&p.leaf.hex()));
        assert!(!p.ws.is_trusted(&p.leaf));
        let (again, notices) = Workspace::open(&root).unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        assert!(again.cert(&p.leaf).is_none());
        assert!(!again.meta.items.contains_key(&p.leaf.hex()));
        assert!(!again.meta.trusted.contains(&p.leaf.hex()));
        assert_eq!(
            refusal(p.ws.delete(&p.leaf)),
            "This item isn't in the workspace any more."
        );

        // Trust can be taken back, and only certificates are trusted.
        p.ws.set_trusted(&p.root, false).unwrap();
        assert!(!p.ws.is_trusted(&p.root));
        assert_eq!(
            refusal(p.ws.set_trusted(&p.root_key, true)),
            "Only certificates can be trusted."
        );
    }

    #[test]
    fn templates_saved_and_rescanned() {
        let dir = tempfile::tempdir().unwrap();
        let (mut ws, _) = Workspace::open(dir.path()).unwrap();
        let mut web = template("TLS server");
        web.name = "Web".into();
        let path = ws.save_template(&web, None).unwrap();
        assert_eq!(path, Path::new("templates/web.json"));
        assert_eq!(ws.templates.len(), 1);
        assert_eq!(ws.templates[0].path, path);
        assert_eq!(ws.templates[0].template, web);

        // Saving over the template being edited keeps its file.
        web.comment = "Edited".into();
        let edited = ws.save_template(&web, Some(&path)).unwrap();
        assert_eq!(edited, path);
        assert_eq!(ws.templates.len(), 1);
        assert_eq!(ws.templates[0].template.comment, "Edited");
        // A new name moves it.
        web.name = "Web server".into();
        let moved = ws.save_template(&web, Some(&path)).unwrap();
        assert_eq!(moved, Path::new("templates/web-server.json"));
        assert!(!dir.path().join(&path).exists());
        assert_eq!(ws.templates.len(), 1);

        // A template made from scratch gets the format (PF23).
        let blank = Template {
            name: "Blank".into(),
            ..Template::default()
        };
        let blank_path = ws.save_template(&blank, None).unwrap();
        assert_eq!(blank_path, Path::new("templates/blank.json"));
        let read = Template::from_json(&fs::read(dir.path().join(&blank_path)).unwrap()).unwrap();
        assert_eq!(read.format, TEMPLATE_FORMAT);
        assert_eq!(ws.templates.len(), 2);

        let nameless = Template {
            name: " ".into(),
            ..Template::default()
        };
        assert_eq!(refusal(ws.save_template(&nameless, None)), "Enter a name.");

        ws.delete_template(&moved).unwrap();
        assert!(!dir.path().join(&moved).exists());
        assert_eq!(ws.templates.len(), 1);
        assert_eq!(ws.templates[0].path, blank_path);
        for gone in [Path::new("certs/x.json"), &moved] {
            assert_eq!(
                refusal(ws.delete_template(gone)),
                "This template isn't in the workspace any more."
            );
        }
    }
}
