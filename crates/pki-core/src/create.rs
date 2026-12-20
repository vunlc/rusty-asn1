//! Creating certificates, requests and CRLs, and re-signing them.
//!
//! Everything made here fails closed: the new object is read back with the
//! same parser that reads opened files, and its signature is checked with
//! [`sig::verify`], before it is returned.

use crate::ParseError;
use crate::alg::{AlgorithmId, SigHash, sig_hash_of, signature_algorithm_name};
use crate::cert::{Certificate, Extension, MAX_SERIAL_OCTETS, top_sequence};
use crate::crl::{Crl, RevocationReason, normalize_serial};
use crate::csr::Csr;
use crate::der_util::{DerReader, Tlv};
use crate::der_write;
use crate::key::Spki;
use crate::oids;
use crate::privkey::{KeyError, PrivateKey};
use crate::sig::{self, SigOutcome};
use crate::spec::SpecError;
use crate::spec::extensions::extensions_der;
use crate::spec::subject::{SubjectInput, subject_der};
use crate::time::{encode_generalized_time, encode_time};
use chrono::{DateTime, Utc};
use const_oid::ObjectIdentifier;

/// What a new certificate says, before a key signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertParams {
    pub subject: SubjectInput,
    pub spki: Spki,
    /// INTEGER content bytes: positive, not zero, 1 to 20 bytes.
    pub serial: Vec<u8>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub extensions: Vec<Extension>,
    /// `None`: the key's default hash.
    pub hash: Option<SigHash>,
}

/// Who signs a new certificate.
#[derive(Debug, Clone, Copy)]
pub enum Signer<'a> {
    SelfSigned(&'a PrivateKey),
    Ca {
        cert: &'a Certificate,
        key: &'a PrivateKey,
    },
}

/// One revoked certificate for a new CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedEntry {
    /// INTEGER content bytes, as in [`Certificate::serial`].
    pub serial: Vec<u8>,
    pub date: DateTime<Utc>,
    pub reason: RevocationReason,
    pub invalidity_date: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CreateError {
    #[error(transparent)]
    Spec(#[from] SpecError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("{0}")]
    Refused(String),
    #[error("The new {0} didn't pass its own signature check, so nothing was written.")]
    SelfCheck(&'static str),
}

const CA_KEY_MISMATCH: &str = "The CA's key doesn't match its certificate.";
const SERIAL_RULE: &str = "A serial number is 1 to 20 bytes of hex, and not zero.";
const BACKWARDS: &str = "The certificate would end before it starts.";
const CRL_BACKWARDS: &str = "The CRL's next update must come after this update.";
const REMOVE_FROM_CRL: &str =
    "Remove from CRL is only for delta CRLs, which Rusty ASN.1 doesn't make.";
const CSR_UNVERIFIED: &str = "This request's signature doesn't verify, so it can't be signed.";

/// keyUsage bits (RFC 5280 §4.2.1.3).
const KEY_CERT_SIGN: u8 = 5;
const CRL_SIGN: u8 = 6;

fn refused(text: impl Into<String>) -> CreateError {
    CreateError::Refused(text.into())
}

/// The AlgorithmIdentifier `key` signs with for `hash`. A key that can only
/// verify is refused in the words of [`KeyError::CantSign`].
fn algorithm(key: &PrivateKey, hash: Option<SigHash>) -> Result<AlgorithmId, CreateError> {
    key.signature_algorithm(hash).map_err(|e| match e {
        KeyError::CantSign(_) => refused(e.to_string()),
        e => CreateError::Key(e),
    })
}

/// A time as DER, refused when its year can't be written.
fn time(t: DateTime<Utc>) -> Result<Vec<u8>, CreateError> {
    encode_time(t).map_err(|e| refused(e.to_string()))
}

fn check_ca_key(ca: &Certificate, key: &PrivateKey) -> Result<(), CreateError> {
    match key.spki() {
        Some(spki) if spki.der == ca.spki.der => Ok(()),
        _ => Err(refused(CA_KEY_MISMATCH)),
    }
}

/// Whether the CA's key usage allows `bit`. No keyUsage allows everything;
/// an unreadable one allows nothing.
fn key_usage_allows(ca: &Certificate, bit: u8) -> bool {
    match ca.key_usage() {
        Ok(None) => true,
        Ok(Some(ku)) => ku.has(bit),
        Err(_) => false,
    }
}

/// `SEQUENCE { tbs, algorithm, BIT STRING signature }`, signed by `key`.
/// `algorithm` is what the TBS already names; a key that signs with anything
/// else fails the self-check of `what`.
fn sign_tbs(
    tbs: &[u8],
    key: &PrivateKey,
    hash: Option<SigHash>,
    algorithm: &AlgorithmId,
    what: &'static str,
) -> Result<Vec<u8>, CreateError> {
    let signed = key.sign(tbs, hash)?;
    if signed.algorithm != *algorithm {
        return Err(CreateError::SelfCheck(what));
    }
    Ok(der_write::seq(&[
        tbs,
        &algorithm.to_der(),
        &der_write::bit_string(0, &signed.signature),
    ]))
}

/// `Valid` from [`sig::verify`], or the self-check failure of `what`.
fn verified(
    algorithm: &AlgorithmId,
    message: &[u8],
    signature: &[u8],
    unused_bits: u8,
    spki: &Spki,
    what: &'static str,
) -> Result<(), CreateError> {
    if unused_bits == 0
        && sig::verify(algorithm, message, signature, spki, None) == SigOutcome::Valid
    {
        Ok(())
    } else {
        Err(CreateError::SelfCheck(what))
    }
}

/// 16 random bytes, positive and with the top bits `01`, so the serial is
/// always 16 bytes long.
pub fn random_serial() -> Result<Vec<u8>, KeyError> {
    let mut bytes = vec![0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| KeyError::Rng)?;
    bytes[0] = (bytes[0] & 0x7F) | 0x40;
    Ok(bytes)
}

/// A serial number typed as hex, with optional `0x`, colons and spaces, as
/// positive INTEGER content bytes (a leading zero byte when the top bit is
/// set).
pub fn parse_serial(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let mut digits: String = text
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if digits.len() % 2 == 1 {
        digits.insert(0, '0');
    }
    let bytes = hex::decode(&digits).map_err(|_| SERIAL_RULE.to_string())?;
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .ok_or_else(|| SERIAL_RULE.to_string())?;
    let mut serial = Vec::with_capacity(bytes.len() - start + 1);
    if bytes[start] & 0x80 != 0 {
        serial.push(0);
    }
    serial.extend_from_slice(&bytes[start..]);
    if serial.len() > 20 {
        return Err(SERIAL_RULE.to_string());
    }
    Ok(serial)
}

/// RFC 5280 §4.1.2.2: positive, at most 20 content bytes. Zero is refused.
fn check_serial(serial: &[u8]) -> Result<(), CreateError> {
    let ok =
        (1..=20).contains(&serial.len()) && serial[0] & 0x80 == 0 && serial.iter().any(|&b| b != 0);
    if ok {
        Ok(())
    } else {
        Err(refused(SERIAL_RULE))
    }
}

/// A v3 certificate. The issuer is the CA's subject byte for byte (or the
/// new subject when self-signed).
pub fn create_certificate(p: &CertParams, signer: Signer) -> Result<Certificate, CreateError> {
    let key = match signer {
        Signer::SelfSigned(key) | Signer::Ca { key, .. } => key,
    };
    let algorithm = algorithm(key, p.hash)?;
    if let Signer::Ca { cert: ca, key } = signer {
        check_ca_key(ca, key)?;
        if !matches!(ca.basic_constraints(), Ok(Some(bc)) if bc.ca) {
            return Err(refused(format!(
                "{} isn't a CA certificate, so it can't sign certificates.",
                ca.display_name()
            )));
        }
        if !key_usage_allows(ca, KEY_CERT_SIGN) {
            return Err(refused(format!(
                "{} isn't allowed to sign certificates (its key usage has no certificate signing).",
                ca.display_name()
            )));
        }
    }
    if p.not_after.timestamp() <= p.not_before.timestamp() {
        return Err(refused(BACKWARDS));
    }
    check_serial(&p.serial)?;
    let validity = der_write::seq(&[&time(p.not_before)?, &time(p.not_after)?]);
    let subject = subject_der(&p.subject)?;
    let issuer = match signer {
        Signer::SelfSigned(_) => subject.clone(),
        Signer::Ca { cert, .. } => cert.subject.der.clone(),
    };
    let version = der_write::context(0, true, &der_write::uint_u64(2));
    let serial = der_write::uint(&p.serial);
    let alg = algorithm.to_der();
    let extensions = (!p.extensions.is_empty())
        .then(|| der_write::context(3, true, &extensions_der(&p.extensions)));
    let mut parts: Vec<&[u8]> = vec![
        &version,
        &serial,
        &alg,
        &issuer,
        &validity,
        &subject,
        &p.spki.der,
    ];
    if let Some(e) = &extensions {
        parts.push(e);
    }
    let tbs = der_write::seq(&parts);
    let der = sign_tbs(&tbs, key, p.hash, &algorithm, "certificate")?;

    let cert = Certificate::from_der(&der).map_err(|_| CreateError::SelfCheck("certificate"))?;
    let signer_spki = match signer {
        Signer::SelfSigned(_) => &cert.spki,
        Signer::Ca { cert: ca, .. } => &ca.spki,
    };
    verified(
        &cert.signature_alg,
        cert.tbs(),
        &cert.signature,
        cert.signature_unused_bits,
        signer_spki,
        "certificate",
    )?;
    Ok(cert)
}

/// A PKCS#10 request. The attributes are always present; extensions go in
/// one extensionRequest attribute.
pub fn create_csr(
    subject: &SubjectInput,
    key: &PrivateKey,
    extensions: &[Extension],
    hash: Option<SigHash>,
) -> Result<Csr, CreateError> {
    const WHAT: &str = "certificate request";
    let algorithm = algorithm(key, hash)?;
    let spki = key.spki().ok_or(CreateError::SelfCheck(WHAT))?;
    let attributes = if extensions.is_empty() {
        Vec::new()
    } else {
        der_write::seq(&[
            &der_write::oid(&oids::AT_EXTENSION_REQUEST),
            &der_write::set_of(&[&extensions_der(extensions)]),
        ])
    };
    let info = der_write::seq(&[
        &der_write::uint_u64(0),
        &subject_der(subject)?,
        &spki.der,
        &der_write::context(0, true, &attributes),
    ]);
    let der = sign_tbs(&info, key, hash, &algorithm, WHAT)?;
    let csr = Csr::from_der(&der).map_err(|_| CreateError::SelfCheck(WHAT))?;
    if csr.verify_self_signature() != SigOutcome::Valid {
        return Err(CreateError::SelfCheck(WHAT));
    }
    Ok(csr)
}

fn reason_code(reason: RevocationReason) -> u8 {
    match reason {
        RevocationReason::Unspecified => 0,
        RevocationReason::KeyCompromise => 1,
        RevocationReason::CaCompromise => 2,
        RevocationReason::AffiliationChanged => 3,
        RevocationReason::Superseded => 4,
        RevocationReason::CessationOfOperation => 5,
        RevocationReason::CertificateHold => 6,
        RevocationReason::RemoveFromCrl => 8,
        RevocationReason::PrivilegeWithdrawn => 9,
        RevocationReason::AaCompromise => 10,
    }
}

fn extension(oid: ObjectIdentifier, value: Vec<u8>) -> Extension {
    Extension {
        oid,
        critical: false,
        value,
        range: 0..0,
    }
}

/// One revokedCertificates entry. The serial is written as given (in
/// minimal form), so that it matches the certificate's even when that
/// certificate's serial is negative.
fn crl_entry(e: &RevokedEntry) -> Result<Vec<u8>, CreateError> {
    if e.serial.is_empty() || e.serial.len() > MAX_SERIAL_OCTETS {
        return Err(refused(format!(
            "A revoked serial number must be 1 to {MAX_SERIAL_OCTETS} bytes long."
        )));
    }
    let mut exts = Vec::new();
    if e.reason != RevocationReason::Unspecified {
        exts.push(extension(
            oids::REASON_CODE,
            der_write::enumerated(reason_code(e.reason)),
        ));
    }
    if let Some(d) = e.invalidity_date {
        // RFC 5280 §5.3.2: always a GeneralizedTime.
        let when = encode_generalized_time(d).map_err(|e| refused(e.to_string()))?;
        exts.push(extension(oids::INVALIDITY_DATE, when));
    }
    let serial = der_write::tlv(0x02, normalize_serial(&e.serial));
    let date = time(e.date)?;
    let entry_exts = (!exts.is_empty()).then(|| extensions_der(&exts));
    let mut parts: Vec<&[u8]> = vec![&serial, &date];
    if let Some(x) = &entry_exts {
        parts.push(x);
    }
    Ok(der_write::seq(&parts))
}

/// A v2 CRL issued by `ca`, with authorityKeyIdentifier and cRLNumber.
pub fn create_crl(
    ca: &Certificate,
    key: &PrivateKey,
    entries: &[RevokedEntry],
    crl_number: u64,
    this_update: DateTime<Utc>,
    next_update: DateTime<Utc>,
    hash: Option<SigHash>,
) -> Result<Crl, CreateError> {
    const WHAT: &str = "CRL";
    let algorithm = algorithm(key, hash)?;
    check_ca_key(ca, key)?;
    if !key_usage_allows(ca, CRL_SIGN) {
        return Err(refused(format!(
            "{} isn't allowed to sign CRLs (its key usage has no CRL signing).",
            ca.display_name()
        )));
    }
    if entries
        .iter()
        .any(|e| e.reason == RevocationReason::RemoveFromCrl)
    {
        return Err(refused(REMOVE_FROM_CRL));
    }
    if next_update.timestamp() <= this_update.timestamp() {
        return Err(refused(CRL_BACKWARDS));
    }
    let key_id = ca
        .subject_key_id()
        .unwrap_or_else(|| ca.spki.key_sha1().to_vec());
    let crl_exts = extensions_der(&[
        extension(
            oids::AUTHORITY_KEY_IDENTIFIER,
            der_write::seq(&[&der_write::context(0, false, &key_id)]),
        ),
        extension(oids::CRL_NUMBER, der_write::uint_u64(crl_number)),
    ]);
    let version = der_write::uint_u64(1);
    let alg = algorithm.to_der();
    let this = time(this_update)?;
    let next = time(next_update)?;
    let revoked = entries
        .iter()
        .map(crl_entry)
        .collect::<Result<Vec<_>, _>>()?;
    let revoked: Vec<&[u8]> = revoked.iter().map(Vec::as_slice).collect();
    let revoked = (!revoked.is_empty()).then(|| der_write::seq(&revoked));
    let crl_exts = der_write::context(0, true, &crl_exts);
    let mut parts: Vec<&[u8]> = vec![&version, &alg, &ca.subject.der, &this, &next];
    if let Some(r) = &revoked {
        parts.push(r);
    }
    parts.push(&crl_exts);
    let tbs = der_write::seq(&parts);
    let der = sign_tbs(&tbs, key, hash, &algorithm, WHAT)?;

    let crl = Crl::from_der(&der).map_err(|_| CreateError::SelfCheck(WHAT))?;
    verified(
        &crl.signature_alg,
        crl.tbs(),
        &crl.signature,
        crl.signature_unused_bits,
        &ca.spki,
        WHAT,
    )?;
    Ok(crl)
}

/// Parameters for a certificate like `old`: the same subject bytes, public
/// key and extensions, with new dates, serial and hash.
pub fn renew_params(
    old: &Certificate,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    serial: Vec<u8>,
    hash: Option<SigHash>,
) -> CertParams {
    CertParams {
        subject: SubjectInput::Der(old.subject.der.clone()),
        spki: old.spki.clone(),
        serial,
        not_before,
        not_after,
        extensions: old.extensions.clone(),
        hash,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Certificate,
    Crl,
    Csr,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Certificate => "certificate",
            Kind::Crl => "CRL",
            Kind::Csr => "certificate request",
        }
    }

    /// What a signed structure is, from the tags of its TBS fields:
    /// a request is `INTEGER, SEQUENCE, SEQUENCE, [0]`; a CRL has a time
    /// after its issuer; anything else is read as a certificate.
    fn of(tbs: &Tlv) -> Result<Kind, ParseError> {
        let mut r = DerReader::sub(tbs);
        let mut tags = Vec::new();
        while !r.is_empty() && tags.len() < 4 {
            tags.push(r.read()?.tag);
        }
        Ok(match tags.as_slice() {
            [0x02, 0x30, 0x30, 0xA0] if r.is_empty() => Kind::Csr,
            [0x30, 0x30, 0x17 | 0x18, ..] | [0x02, 0x30, 0x30, 0x17 | 0x18] => Kind::Crl,
            _ => Kind::Certificate,
        })
    }
}

/// Signs `der`'s TBS again with `key`, keeping the TBS bytes verbatim. A
/// certificate or CRL keeps the algorithm its TBS names, so the key must
/// make exactly that one; a request takes the key's algorithm with its old
/// hash when the key supports it.
pub fn resign(der: &[u8], key: &PrivateKey) -> Result<Vec<u8>, CreateError> {
    let unreadable = |kind: &str, e: ParseError| {
        refused(format!(
            "This {kind} can't be read, so it can't be re-signed: {}.",
            e.detail
        ))
    };
    algorithm(key, None)?;
    let split = || -> Result<(Tlv<'_>, Kind), ParseError> {
        let outer = top_sequence(der)?;
        let mut o = DerReader::sub(&outer);
        let tbs = o.read_tag(0x30)?;
        o.read_tag(0x30)?;
        o.read_tag(0x03)?;
        o.expect_end()?;
        let kind = Kind::of(&tbs)?;
        Ok((tbs, kind))
    };
    let (tbs, kind) = split().map_err(|e| unreadable("DER data", e))?;
    let what = kind.name();

    if kind == Kind::Csr {
        let csr = Csr::from_der(der).map_err(|e| unreadable(what, e))?;
        let hash = sig_hash_of(&csr.signature_alg).filter(|h| key.hashes().contains(h));
        let algorithm = algorithm(key, hash)?;
        let out = sign_tbs(tbs.raw, key, hash, &algorithm, what)?;
        let csr = Csr::from_der(&out).map_err(|_| CreateError::SelfCheck(what))?;
        if csr.verify_self_signature() != SigOutcome::Valid {
            return Err(CreateError::SelfCheck(what));
        }
        return Ok(out);
    }

    let current = match kind {
        Kind::Crl => Crl::from_der(der).map(|c| c.tbs_signature_alg),
        _ => Certificate::from_der(der).map(|c| c.tbs_signature_alg),
    }
    .map_err(|e| unreadable(what, e))?;
    let field = signature_field(&tbs, kind).map_err(|e| unreadable(what, e))?;
    let hash = sig_hash_of(&current);
    let mismatch = || {
        let usable = hash.filter(|h| key.hashes().contains(h));
        let name = key
            .signature_algorithm(usable)
            .map(|a| signature_algorithm_name(&a))
            .unwrap_or_else(|_| key.describe());
        refused(format!(
            "The {what}'s signature algorithm is {}, but this key signs with {name}. \
             Choose a matching key, or edit the algorithm in the workbench first.",
            signature_algorithm_name(&current)
        ))
    };
    let algorithm = key.signature_algorithm(hash).map_err(|_| mismatch())?;
    if algorithm.to_der() != field {
        return Err(mismatch());
    }
    let out = sign_tbs(tbs.raw, key, hash, &algorithm, what)?;
    let spki = key.spki().ok_or(CreateError::SelfCheck(what))?;
    let self_check = |alg: &AlgorithmId, tbs: &[u8], sig: &[u8], unused: u8| {
        verified(alg, tbs, sig, unused, &spki, what)
    };
    let reread = |_| CreateError::SelfCheck(what);
    if kind == Kind::Crl {
        let c = Crl::from_der(&out).map_err(reread)?;
        self_check(
            &c.signature_alg,
            c.tbs(),
            &c.signature,
            c.signature_unused_bits,
        )?;
    } else {
        let c = Certificate::from_der(&out).map_err(reread)?;
        self_check(
            &c.signature_alg,
            c.tbs(),
            &c.signature,
            c.signature_unused_bits,
        )?;
    }
    Ok(out)
}

/// The signature AlgorithmIdentifier inside a certificate's or CRL's TBS,
/// as written.
fn signature_field<'a>(tbs: &Tlv<'a>, kind: Kind) -> Result<&'a [u8], ParseError> {
    let mut t = DerReader::sub(tbs);
    if kind == Kind::Crl {
        t.read_optional(0x02)?;
    } else {
        t.read_optional(0xA0)?;
        t.read_tag(0x02)?;
    }
    Ok(t.read_tag(0x30)?.raw)
}

/// The public key and subject bytes of a request whose signature verifies.
pub fn csr_spki_and_subject(csr: &Csr) -> Result<(Spki, Vec<u8>), CreateError> {
    if csr.verify_self_signature() != SigOutcome::Valid {
        return Err(refused(CSR_UNVERIFIED));
    }
    Ok((csr.spki.clone(), csr.subject.der.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext::{BasicConstraints, GeneralName, KeyUsage};
    use crate::privkey::KeyAlgorithm;
    use crate::spec::extensions::{
        BasicConstraintsSpec, ExtContext, ExtensionSpec, KeyUsageBit, encode_extensions,
    };
    use crate::spec::subject::SubjectRow;
    use crate::spec::template::builtin_templates;
    use crate::store::TrustAnchors;
    use crate::test_util::fixture;
    use crate::validate::{
        CertBadge, Purpose, RevocationMode, ValidationInput, ValidationResult, Verdict, validate,
    };
    use chrono::{Duration, TimeZone};
    use std::sync::Arc;

    /// 2026-06-01T00:00:00Z.
    fn t() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap()
    }

    fn template(name: &str) -> ExtensionSpec {
        builtin_templates()
            .into_iter()
            .find(|t| t.name == name)
            .unwrap()
            .extensions
    }

    fn cn(name: &str) -> SubjectInput {
        SubjectInput::Rows(vec![SubjectRow::new("CN", name)])
    }

    /// Parameters for `name` with `spec`'s extensions, valid from a day
    /// before `t()` for a year.
    fn params(
        name: &str,
        key: &PrivateKey,
        spec: &ExtensionSpec,
        issuer: Option<&Certificate>,
    ) -> CertParams {
        let spki = key.spki().unwrap();
        let extensions = encode_extensions(
            spec,
            &ExtContext {
                subject_cn: Some(name.to_string()),
                subject_spki: &spki,
                issuer,
            },
        )
        .unwrap();
        CertParams {
            subject: cn(name),
            spki,
            serial: random_serial().unwrap(),
            not_before: t() - Duration::days(1),
            not_after: t() + Duration::days(365),
            extensions,
            hash: None,
        }
    }

    fn self_signed(name: &str, key: &PrivateKey, spec: &ExtensionSpec) -> Certificate {
        create_certificate(&params(name, key, spec, None), Signer::SelfSigned(key)).unwrap()
    }

    fn rsa2048() -> PrivateKey {
        PrivateKey::from_der(&fixture("m3/rsa2048.key"))
            .unwrap()
            .key
    }

    struct Pki {
        root_key: PrivateKey,
        root: Certificate,
        leaf_key: PrivateKey,
        leaf: Certificate,
    }

    /// A P-256 root from the CA template and an RSA 2048 leaf for
    /// `api.example.test` from the TLS server template, signed by the root.
    fn pki() -> Pki {
        let root_key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let root = self_signed("Rusty Create Root", &root_key, &template("CA"));
        let leaf_key = rsa2048();
        let leaf = create_certificate(
            &params(
                "api.example.test",
                &leaf_key,
                &template("TLS server"),
                Some(&root),
            ),
            Signer::Ca {
                cert: &root,
                key: &root_key,
            },
        )
        .unwrap();
        Pki {
            root_key,
            root,
            leaf_key,
            leaf,
        }
    }

    fn check(
        leaf: &Certificate,
        root: &Certificate,
        hostname: &str,
        crls: Vec<Arc<Crl>>,
        revocation: RevocationMode,
    ) -> ValidationResult {
        validate(&ValidationInput {
            target: Arc::new(leaf.clone()),
            anchors: &TrustAnchors::new("t", vec![Arc::new(root.clone())]),
            sources: vec![],
            crls,
            ocsp: vec![],
            time: t(),
            purpose: Purpose::TlsServer,
            hostname: Some(hostname.into()),
            revocation,
            policy: Default::default(),
        })
    }

    fn refusal(r: Result<impl std::fmt::Debug, CreateError>) -> String {
        match r.unwrap_err() {
            CreateError::Refused(text) => text,
            other => panic!("not a refusal: {other:?}"),
        }
    }

    fn triples(exts: &[Extension]) -> Vec<(const_oid::ObjectIdentifier, bool, Vec<u8>)> {
        exts.iter()
            .map(|e| (e.oid, e.critical, e.value.clone()))
            .collect()
    }

    #[test]
    fn issued_chain_validates() {
        let Pki { root, leaf, .. } = pki();
        assert_eq!(leaf.issuer.der, root.subject.der);
        assert_eq!(leaf.version, 3);
        assert_eq!(leaf.tbs_signature_alg, leaf.signature_alg);
        assert_eq!(
            signature_algorithm_name(&leaf.signature_alg),
            "ecdsa-with-SHA256"
        );
        assert_eq!(leaf.spki.describe(), "RSA 2048");

        // Task 4's extension DER, read back through M2's decoders.
        assert_eq!(
            root.basic_constraints().unwrap(),
            Some(BasicConstraints {
                ca: true,
                path_len: None
            })
        );
        assert!(root.extension(&oids::BASIC_CONSTRAINTS).unwrap().critical);
        assert_eq!(root.key_usage().unwrap(), Some(KeyUsage(1 << 5 | 1 << 6)));
        assert!(root.extension(&oids::KEY_USAGE).unwrap().critical);
        let root_ski = root.subject_key_id().unwrap();
        assert_eq!(root_ski, root.spki.key_sha1());
        assert_eq!(root.authority_key_id(), Some(root_ski.clone()));
        assert_eq!(root.verify_self_signature(), SigOutcome::Valid);

        assert_eq!(
            leaf.basic_constraints().unwrap(),
            Some(BasicConstraints {
                ca: false,
                path_len: None
            })
        );
        assert_eq!(
            leaf.key_usage().unwrap(),
            Some(KeyUsage(1 << 0 | 1 << 1 | 1 << 2 | 1 << 4))
        );
        assert_eq!(
            leaf.ext_key_usage().unwrap(),
            Some(vec![oids::EKU_SERVER_AUTH])
        );
        assert_eq!(
            leaf.subject_alt_names().unwrap(),
            Some(vec![GeneralName::Dns("api.example.test".into())])
        );
        assert_eq!(leaf.subject_key_id(), Some(leaf.spki.key_sha1().to_vec()));
        assert_eq!(leaf.authority_key_id(), Some(root_ski));
        assert_eq!(leaf.display_name(), "api.example.test");

        let ok = check(
            &leaf,
            &root,
            "api.example.test",
            vec![],
            RevocationMode::BestEffort,
        );
        assert_eq!(ok.verdict, Verdict::Valid);
        let wrong_host = check(
            &leaf,
            &root,
            "other.example.test",
            vec![],
            RevocationMode::BestEffort,
        );
        assert_ne!(wrong_host.verdict, Verdict::Valid);
    }

    #[test]
    fn each_key_type_self_signs() {
        for (alg, sig_name) in [
            (KeyAlgorithm::P384, "ecdsa-with-SHA384"),
            (KeyAlgorithm::P521, "ecdsa-with-SHA512"),
            (KeyAlgorithm::Secp256k1, "ecdsa-with-SHA256"),
            (KeyAlgorithm::Ed25519, "Ed25519"),
        ] {
            let key = PrivateKey::generate(alg).unwrap();
            let cert = self_signed("Self", &key, &template("CA"));
            let reparsed = Certificate::from_der(&cert.der).unwrap();
            assert_eq!(
                reparsed.verify_self_signature(),
                SigOutcome::Valid,
                "{}",
                key.describe()
            );
            assert_eq!(signature_algorithm_name(&reparsed.signature_alg), sig_name);
            assert_eq!(reparsed.issuer.der, reparsed.subject.der);
        }
        // An explicit hash is used.
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let mut p = params("Self", &key, &template("CA"), None);
        p.hash = Some(SigHash::Sha512);
        let cert = create_certificate(&p, Signer::SelfSigned(&key)).unwrap();
        assert_eq!(
            signature_algorithm_name(&cert.signature_alg),
            "ecdsa-with-SHA512"
        );
    }

    #[test]
    fn refusals_are_explained() {
        let Pki {
            root_key,
            root,
            leaf_key,
            ..
        } = pki();
        let leaf_params =
            |key: &PrivateKey| params("x.example.test", key, &template("TLS server"), Some(&root));

        // A CA certificate that says it isn't one.
        let not_ca_key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let not_ca = self_signed("Not A CA", &not_ca_key, &template("TLS client"));
        assert_eq!(
            refusal(create_certificate(
                &leaf_params(&leaf_key),
                Signer::Ca {
                    cert: &not_ca,
                    key: &not_ca_key
                }
            )),
            "Not A CA isn't a CA certificate, so it can't sign certificates."
        );

        // A CA whose key usage leaves out certificate signing.
        let crl_only_key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let crl_only = self_signed(
            "CRL Only",
            &crl_only_key,
            &ExtensionSpec {
                basic_constraints: BasicConstraintsSpec::Ca { path_len: None },
                key_usage: vec![KeyUsageBit::CrlSign],
                ..Default::default()
            },
        );
        assert_eq!(
            refusal(create_certificate(
                &leaf_params(&leaf_key),
                Signer::Ca {
                    cert: &crl_only,
                    key: &crl_only_key
                }
            )),
            "CRL Only isn't allowed to sign certificates (its key usage has no certificate signing)."
        );

        // The leaf's key passed as the CA's.
        assert_eq!(
            refusal(create_certificate(
                &leaf_params(&leaf_key),
                Signer::Ca {
                    cert: &root,
                    key: &leaf_key
                }
            )),
            "The CA's key doesn't match its certificate."
        );

        // A key that can only verify.
        let dsa = PrivateKey::from_der(&fixture("m3/dsa2048.key"))
            .unwrap()
            .key;
        assert_eq!(
            refusal(create_certificate(
                &leaf_params(&leaf_key),
                Signer::SelfSigned(&dsa)
            )),
            "Rusty ASN.1 can only verify with DSA keys, not sign."
        );

        let ca = Signer::Ca {
            cert: &root,
            key: &root_key,
        };
        let mut backwards = leaf_params(&leaf_key);
        backwards.not_after = backwards.not_before - Duration::days(1);
        assert_eq!(
            refusal(create_certificate(&backwards, ca)),
            "The certificate would end before it starts."
        );
        backwards.not_after = backwards.not_before;
        assert_eq!(
            refusal(create_certificate(&backwards, ca)),
            "The certificate would end before it starts."
        );

        let serial_text = "A serial number is 1 to 20 bytes of hex, and not zero.";
        for serial in [vec![0x00], vec![], vec![0x80], vec![0x01; 21], vec![0, 0]] {
            let mut p = leaf_params(&leaf_key);
            p.serial = serial.clone();
            assert_eq!(
                refusal(create_certificate(&p, ca)),
                serial_text,
                "{serial:02X?}"
            );
        }

        // A huge validity is refused before any time is encoded.
        let mut far = leaf_params(&leaf_key);
        far.not_after = Utc.with_ymd_and_hms(10000, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(
            refusal(create_certificate(&far, ca)),
            "A date in the year 10000 can't be written. Choose a date between the years 0000 and 9999."
        );

        // A hash the key can't use is the key's own error.
        let mut ed_params = leaf_params(&leaf_key);
        ed_params.hash = Some(SigHash::Sha256);
        let ed = PrivateKey::generate(KeyAlgorithm::Ed25519).unwrap();
        assert!(matches!(
            create_certificate(&ed_params, Signer::SelfSigned(&ed)),
            Err(CreateError::Key(KeyError::Unsupported(_)))
        ));

        // A self-signed certificate for another key fails its own check.
        let other = leaf_params(&leaf_key);
        assert_eq!(
            create_certificate(&other, Signer::SelfSigned(&root_key)).unwrap_err(),
            CreateError::SelfCheck("certificate")
        );
        assert_eq!(
            CreateError::SelfCheck("certificate").to_string(),
            "The new certificate didn't pass its own signature check, so nothing was written."
        );
    }

    #[test]
    fn serials() {
        for _ in 0..32 {
            let b = random_serial().unwrap();
            assert_eq!(b.len(), 16);
            assert_eq!(b[0] & 0xC0, 0x40);
        }
        assert_ne!(random_serial().unwrap(), random_serial().unwrap());
        assert_eq!(parse_serial("0x1001"), Ok(vec![0x10, 0x01]));
        assert_eq!(parse_serial("80"), Ok(vec![0x00, 0x80]));
        assert_eq!(parse_serial("4F:1C 93"), Ok(vec![0x4F, 0x1C, 0x93]));
        assert_eq!(parse_serial("0X0001"), Ok(vec![0x01]));
        assert_eq!(parse_serial("abc"), Ok(vec![0x0A, 0xBC]));
        let max = "7F".repeat(20);
        assert_eq!(parse_serial(&max).unwrap().len(), 20);
        let err = Err("A serial number is 1 to 20 bytes of hex, and not zero.".to_string());
        for bad in [
            "00",
            "0x",
            "",
            "xyz",
            &"01".repeat(21),
            // 20 bytes with the top bit set need a 21st sign byte.
            &"FF".repeat(20),
        ] {
            assert_eq!(parse_serial(bad), err, "{bad}");
        }
    }

    #[test]
    fn csr_round_trip() {
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let spki = key.spki().unwrap();
        let exts = encode_extensions(
            &ExtensionSpec {
                subject_alt_names: vec!["DNS:req.example.test".into(), "IP:192.0.2.1".into()],
                ..Default::default()
            },
            &ExtContext {
                subject_cn: Some("req.example.test".into()),
                subject_spki: &spki,
                issuer: None,
            },
        )
        .unwrap();
        let csr = create_csr(&cn("req.example.test"), &key, &exts, None).unwrap();
        assert_eq!(csr.verify_self_signature(), SigOutcome::Valid);
        assert_eq!(
            csr.subject.common_name().as_deref(),
            Some("req.example.test")
        );
        assert_eq!(csr.spki, spki);
        assert_eq!(csr.attributes.len(), 1);
        assert_eq!(csr.attributes[0].oid, oids::AT_EXTENSION_REQUEST);
        let requested = csr.requested_extensions().unwrap();
        assert_eq!(triples(&requested), triples(&exts));
        assert!(requested.iter().any(|e| e.oid == oids::SUBJECT_ALT_NAME));

        // Signing the request carries the SAN through to a certificate that
        // M2's decoder reads back.
        let (req_spki, subject) = csr_spki_and_subject(&csr).unwrap();
        assert_eq!(subject, csr.subject.der);
        let ca_key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let ca = self_signed("Request CA", &ca_key, &template("CA"));
        let cert = create_certificate(
            &CertParams {
                subject: SubjectInput::Der(subject),
                spki: req_spki,
                serial: vec![0x01],
                not_before: t(),
                not_after: t() + Duration::days(1),
                extensions: requested,
                hash: None,
            },
            Signer::Ca {
                cert: &ca,
                key: &ca_key,
            },
        )
        .unwrap();
        assert_eq!(
            cert.subject_alt_names().unwrap(),
            Some(vec![
                GeneralName::Dns("req.example.test".into()),
                GeneralName::Ip(vec![192, 0, 2, 1]),
            ])
        );
        assert_eq!(cert.serial, [0x01]);

        // No extensions: the attributes are present and empty.
        let bare = create_csr(&cn("bare"), &key, &[], None).unwrap();
        assert!(bare.attributes.is_empty());
        assert!(bare.info().ends_with(&[0xA0, 0x00]));
        assert_eq!(bare.verify_self_signature(), SigOutcome::Valid);

        let mut der = csr.der.clone();
        *der.last_mut().unwrap() ^= 0x01;
        let tampered = Csr::from_der(&der).unwrap();
        assert_eq!(
            refusal(csr_spki_and_subject(&tampered)),
            "This request's signature doesn't verify, so it can't be signed."
        );
    }

    #[test]
    fn crl_marks_revoked() {
        let Pki {
            root_key,
            root,
            leaf_key,
            leaf,
        } = pki();
        let entry = RevokedEntry {
            serial: leaf.serial.clone(),
            date: t() - Duration::days(1),
            reason: RevocationReason::KeyCompromise,
            invalidity_date: None,
        };
        let crl = create_crl(
            &root,
            &root_key,
            std::slice::from_ref(&entry),
            1,
            t(),
            t() + Duration::days(30),
            None,
        )
        .unwrap();
        assert_eq!(
            crl.find(&leaf.serial).unwrap().reason(),
            Some(RevocationReason::KeyCompromise)
        );
        assert_eq!(crl.crl_number(), Some("1".into()));
        assert_eq!(crl.version, 2);
        assert_eq!(crl.issuer.der, root.subject.der);
        assert_eq!(crl.this_update, t());
        assert_eq!(crl.next_update, Some(t() + Duration::days(30)));
        assert_eq!(crl.authority_key_id(), root.subject_key_id());
        assert_eq!(crl.tbs_signature_alg, crl.signature_alg);
        assert!(!crl.is_delta());

        let result = check(
            &leaf,
            &root,
            "api.example.test",
            vec![Arc::new(crl)],
            RevocationMode::Require,
        );
        assert_ne!(result.verdict, Verdict::Valid);
        let leaf_report = result
            .certs
            .iter()
            .find(|r| r.cert.der == leaf.der)
            .unwrap();
        assert_eq!(leaf_report.badge(), CertBadge::Revoked);

        // Entries in order, reasonCode only when not unspecified, and a
        // GeneralizedTime invalidityDate even before 2050.
        let held = Utc.with_ymd_and_hms(2026, 5, 20, 12, 0, 0).unwrap();
        let entries = [
            RevokedEntry {
                serial: vec![0x05],
                date: t() - Duration::days(2),
                reason: RevocationReason::Unspecified,
                invalidity_date: None,
            },
            RevokedEntry {
                serial: vec![0x00, 0x80],
                date: t() - Duration::days(1),
                reason: RevocationReason::CertificateHold,
                invalidity_date: Some(held),
            },
            entry,
        ];
        let crl = create_crl(
            &root,
            &root_key,
            &entries,
            300,
            t(),
            t() + Duration::days(7),
            Some(SigHash::Sha384),
        )
        .unwrap();
        assert_eq!(crl.crl_number(), Some("300".into()));
        assert_eq!(
            signature_algorithm_name(&crl.signature_alg),
            "ecdsa-with-SHA384"
        );
        let serials: Vec<&[u8]> = crl.entries.iter().map(|e| e.serial.as_slice()).collect();
        assert_eq!(serials, [&[0x05][..], &[0x00, 0x80], &leaf.serial]);
        assert!(crl.entries[0].extensions.is_empty());
        assert_eq!(crl.entries[0].reason(), None);
        assert_eq!(
            crl.entries[1].reason(),
            Some(RevocationReason::CertificateHold)
        );
        assert_eq!(crl.entries[1].invalidity_date(), Some(held));
        let invalidity = crl.entries[1]
            .extensions
            .iter()
            .find(|e| e.oid == oids::INVALIDITY_DATE)
            .unwrap();
        assert_eq!(invalidity.value, b"\x18\x0f20260520120000Z");

        // No entries: revokedCertificates is left out.
        let empty =
            create_crl(&root, &root_key, &[], 2, t(), t() + Duration::days(7), None).unwrap();
        assert!(empty.entries.is_empty());

        let remove = RevokedEntry {
            serial: vec![0x05],
            date: t(),
            reason: RevocationReason::RemoveFromCrl,
            invalidity_date: None,
        };
        let next = t() + Duration::days(7);
        assert_eq!(
            refusal(create_crl(&root, &root_key, &[remove], 3, t(), next, None)),
            "Remove from CRL is only for delta CRLs, which Rusty ASN.1 doesn't make."
        );
        let no_serial = RevokedEntry {
            serial: vec![],
            date: t(),
            reason: RevocationReason::Superseded,
            invalidity_date: None,
        };
        assert_eq!(
            refusal(create_crl(
                &root,
                &root_key,
                &[no_serial],
                3,
                t(),
                next,
                None
            )),
            "A revoked serial number must be 1 to 64 bytes long."
        );
        assert_eq!(
            refusal(create_crl(&root, &leaf_key, &[], 3, t(), next, None)),
            "The CA's key doesn't match its certificate."
        );
        let signer_only_key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let signer_only = self_signed(
            "Cert Signer",
            &signer_only_key,
            &ExtensionSpec {
                basic_constraints: BasicConstraintsSpec::Ca { path_len: None },
                key_usage: vec![KeyUsageBit::KeyCertSign],
                ..Default::default()
            },
        );
        assert_eq!(
            refusal(create_crl(
                &signer_only,
                &signer_only_key,
                &[],
                3,
                t(),
                next,
                None
            )),
            "Cert Signer isn't allowed to sign CRLs (its key usage has no CRL signing)."
        );
        assert_eq!(
            refusal(create_crl(&root, &root_key, &[], 3, t(), t(), None)),
            "The CRL's next update must come after this update."
        );
    }

    #[test]
    fn renew_keeps_subject_key_and_extensions() {
        let Pki {
            root_key,
            root,
            leaf,
            ..
        } = pki();
        let not_before = t() + Duration::days(300);
        let not_after = t() + Duration::days(700);
        let serial = random_serial().unwrap();
        let p = renew_params(&leaf, not_before, not_after, serial.clone(), None);
        assert_eq!(p.subject, SubjectInput::Der(leaf.subject.der.clone()));
        let renewed = create_certificate(
            &p,
            Signer::Ca {
                cert: &root,
                key: &root_key,
            },
        )
        .unwrap();
        assert_eq!(renewed.subject.der, leaf.subject.der);
        assert_eq!(renewed.spki.der, leaf.spki.der);
        assert_eq!(triples(&renewed.extensions), triples(&leaf.extensions));
        assert_eq!(renewed.serial, serial);
        assert_ne!(renewed.serial, leaf.serial);
        assert_eq!(renewed.not_before, not_before);
        assert_eq!(renewed.not_after, not_after);
        assert_eq!(renewed.issuer.der, root.subject.der);
    }

    /// The DER with the last occurrence of `from` replaced by `to` (in a
    /// self-signed certificate, the subject's rather than the issuer's).
    fn replace(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = der.windows(from.len()).rposition(|w| w == from).unwrap();
        let mut out = der.to_vec();
        out[at..at + from.len()].copy_from_slice(to);
        out
    }

    #[test]
    fn resign_keeps_tbs() {
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let cert = self_signed("rsg.example.test", &key, &template("CA"));
        let edited = replace(&cert.der, b"rsg.example", b"rsh.example");
        let edited_cert = Certificate::from_der(&edited).unwrap();
        assert_eq!(edited_cert.verify_self_signature(), SigOutcome::Invalid);
        let out = Certificate::from_der(&resign(&edited, &key).unwrap()).unwrap();
        assert_eq!(out.verify_self_signature(), SigOutcome::Valid);
        assert_eq!(out.tbs(), edited_cert.tbs());
        assert_eq!(
            out.subject.common_name().as_deref(),
            Some("rsh.example.test")
        );

        // RSA-signed, re-signed with an Ed25519 key.
        let rsa_signed = fixture("root.pem");
        assert_eq!(
            signature_algorithm_name(&Certificate::from_der(&rsa_signed).unwrap().signature_alg),
            "sha256WithRSAEncryption"
        );
        let ed = PrivateKey::generate(KeyAlgorithm::Ed25519).unwrap();
        assert_eq!(
            refusal(resign(&rsa_signed, &ed)),
            "The certificate's signature algorithm is sha256WithRSAEncryption, but this key \
             signs with Ed25519. Choose a matching key, or edit the algorithm in the workbench first."
        );
        // Another key that makes the same algorithm signs it as is.
        let p384 = PrivateKey::generate(KeyAlgorithm::P384).unwrap();
        let other = Certificate::from_der(&resign(&cert.der, &p384).unwrap()).unwrap();
        assert_eq!(other.tbs(), cert.tbs());
        assert_eq!(
            crate::sig::verify(
                &other.signature_alg,
                other.tbs(),
                &other.signature,
                &p384.spki().unwrap(),
                None
            ),
            SigOutcome::Valid
        );

        // A CRL and a request.
        let Pki { root_key, root, .. } = pki();
        let crl = create_crl(&root, &root_key, &[], 1, t(), t() + Duration::days(1), None).unwrap();
        let out = Crl::from_der(&resign(&crl.der, &root_key).unwrap()).unwrap();
        assert_eq!(out.tbs(), crl.tbs());
        let rsa = rsa2048();
        let csr = create_csr(&cn("resign"), &rsa, &[], Some(SigHash::Sha384)).unwrap();
        let edited = replace(&csr.der, b"resign", b"resigN");
        let out = Csr::from_der(&resign(&edited, &rsa).unwrap()).unwrap();
        assert_eq!(out.verify_self_signature(), SigOutcome::Valid);
        assert_eq!(
            signature_algorithm_name(&out.signature_alg),
            "sha384WithRSAEncryption"
        );
        assert_eq!(out.info(), Csr::from_der(&edited).unwrap().info());
        // A request re-signed with another key fails its own check.
        assert_eq!(
            resign(&csr.der, &key).unwrap_err(),
            CreateError::SelfCheck("certificate request")
        );

        assert_eq!(
            refusal(resign(b"\x30\x03\x02\x01\x01", &key)),
            "This DER data can't be read, so it can't be re-signed: it has tag 0x02 where 0x30 was expected."
        );
        // Splits into TBS, algorithm and signature, but the TBS is no certificate.
        let broken = der_write::seq(&[
            &der_write::seq(&[
                &der_write::context(0, true, &der_write::uint_u64(2)),
                &der_write::uint(&[1]),
            ]),
            &der_write::seq(&[&der_write::oid(&oids::ECDSA_WITH_SHA256)]),
            &der_write::bit_string(0, &[1]),
        ]);
        let text = refusal(resign(&broken, &key));
        assert!(
            text.starts_with("This certificate can't be read, so it can't be re-signed: "),
            "{text}"
        );
    }
}
