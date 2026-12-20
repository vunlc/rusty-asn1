//! PKCS#12 (RFC 7292): read and write `.p12` / `.pfx` files.
//!
//! Reading checks the work a file asks for before doing any of it: MAC and
//! encryption key derivations are capped, BER is normalised with a nesting
//! limit and nested SafeContents stop at four levels.

use std::sync::Arc;

use const_oid::ObjectIdentifier;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Digest;

use crate::alg::{AlgorithmId, read_algorithm};
use crate::ber;
use crate::cert::Certificate;
use crate::crl::Crl;
use crate::der_util::{self, DerReader, Tlv};
use crate::der_write::{context, null, octet_string, oid, seq, set_of, uint_u64};
use crate::oids;
use crate::pbe::{self, Pkcs12Hash};
use crate::privkey::{KeyError, ParsedKey, PrivateKey};

/// The most MAC key-derivation rounds a file may ask for.
pub const MAX_MAC_ITERATIONS: u32 = 10_000_000;

/// SafeContents nested inside SafeContents are read this many levels deep.
const MAX_BAG_DEPTH: usize = 4;

/// Key-derivation rounds of a legacy file, as OpenSSL writes them.
const LEGACY_ITERATIONS: u32 = 2048;

const fn o(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

const ENCRYPTED_DATA: ObjectIdentifier = o("1.2.840.113549.1.7.6");
const PBMAC1: ObjectIdentifier = o("1.2.840.113549.1.5.14");
const KEY_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.2");
const CERT_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.3");
const CRL_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.4");
const SECRET_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.5");
const SAFE_CONTENTS_BAG: ObjectIdentifier = o("1.2.840.113549.1.12.10.1.6");
const X509_CERTIFICATE: ObjectIdentifier = o("1.2.840.113549.1.9.22.1");
const X509_CRL: ObjectIdentifier = o("1.2.840.113549.1.9.23.1");
const FRIENDLY_NAME: ObjectIdentifier = o("1.2.840.113549.1.9.20");
const LOCAL_KEY_ID: ObjectIdentifier = o("1.2.840.113549.1.9.21");

const NO_MAC: &str = "This PKCS#12 file has no integrity check (MAC).";
const OTHER_CERT: &str = "A certificate of a type Rusty ASN.1 can't read was skipped.";
const OTHER_CRL: &str = "A CRL of a type Rusty ASN.1 can't read was skipped.";
const SECRET: &str = "A secret stored in the file was skipped.";
const OTHER_BAG: &str = "An item of a type Rusty ASN.1 can't read was skipped.";
const OTHER_CONTENT: &str =
    "A part of the file protected in a way Rusty ASN.1 can't open was skipped.";
const TOO_DEEP: &str = "Items nested more than 4 levels deep were skipped.";

/// What a PKCS#12 file holds. Names are the items' friendlyName attributes.
#[derive(Debug, Default)]
pub struct PfxContents {
    pub keys: Vec<(ParsedKey, Option<String>)>,
    pub certs: Vec<(Arc<Certificate>, Option<String>)>,
    pub crls: Vec<Arc<Crl>>,
    pub notices: Vec<String>,
}

fn damaged(detail: &str) -> KeyError {
    KeyError::Unsupported(format!("This PKCS#12 file can't be read: {detail}."))
}

/// The parser's detail is raw (M2 escapes it where it is shown); here it
/// becomes part of a display-ready message.
fn parse_err(e: crate::ParseError) -> KeyError {
    damaged(&crate::escape_text(&e.detail))
}

/// Most key-derivation work one file may ask for in all, summed over its
/// MAC, encrypted parts and encrypted keys (PBKDF2 and PKCS#12 rounds,
/// scrypt counted as N·r·p): three derivations at the per-derivation cap.
pub const MAX_PFX_ROUNDS: u64 = 30_000_000;

/// Most encrypted parts and encrypted keys one file may hold.
pub const MAX_PFX_ENCRYPTED_ITEMS: usize = 1024;

/// The key-derivation work a file has asked for so far.
#[derive(Default)]
struct Budget {
    rounds: u128,
    items: usize,
}

impl Budget {
    /// One more encrypted part or key.
    fn item(&mut self) -> Result<(), KeyError> {
        self.items += 1;
        if self.items > MAX_PFX_ENCRYPTED_ITEMS {
            return Err(KeyError::Unsupported(format!(
                "This PKCS#12 file holds more than {MAX_PFX_ENCRYPTED_ITEMS} encrypted parts and keys; Rusty ASN.1 stops there."
            )));
        }
        Ok(())
    }

    /// Work for one more derivation, accounted for before it is done.
    fn rounds(&mut self, rounds: u128) -> Result<(), KeyError> {
        self.rounds = self.rounds.saturating_add(rounds);
        if self.rounds > u128::from(MAX_PFX_ROUNDS) {
            return Err(KeyError::Unsupported(format!(
                "This PKCS#12 file asks for more than {MAX_PFX_ROUNDS} key-derivation rounds in all; Rusty ASN.1 stops there."
            )));
        }
        Ok(())
    }
}

/// State while the bags of one file are read.
struct Context<'p> {
    password: &'p str,
    out: PfxContents,
    budget: Budget,
}

/// A part of the AuthenticatedSafe.
enum Part<'a> {
    Data(&'a [u8]),
    Encrypted(AlgorithmId, Vec<u8>),
    Other,
}

/// Reads a PKCS#12 file (DER or BER) with its password: the MAC is checked
/// first, then every part is decrypted and read. Keys are matched to
/// certificates by their public keys, not by localKeyId.
///
/// Every key derivation is checked against its own cap and against the
/// file's total (`MAX_PFX_ROUNDS`, `MAX_PFX_ENCRYPTED_ITEMS`) before it is
/// done; the MAC and the encrypted parts are all accounted for before the
/// first derivation.
pub fn read_pfx(bytes: &[u8], password: &str) -> Result<PfxContents, KeyError> {
    // A `data` part may hold unencrypted keys, so these buffers are wiped.
    let der = ber::to_der_zeroizing(bytes).map_err(parse_err)?;
    let mut r = DerReader::new(&der);
    let pfx = r.read_tag(0x30).map_err(parse_err)?;
    let mut p = DerReader::sub(&pfx);
    let version = der_util::integer_u32(&p.read().map_err(parse_err)?).map_err(parse_err)?;
    if version != 3 {
        return Err(KeyError::Unsupported(format!(
            "This PKCS#12 file has version {version}; Rusty ASN.1 reads version 3."
        )));
    }
    let (content_type, content) = content_info(&p.read_tag(0x30).map_err(parse_err)?)?;
    match content_type {
        oids::PKCS7_DATA => {}
        oids::PKCS7_SIGNED_DATA => {
            return Err(KeyError::Unsupported(
                "This PKCS#12 file is protected with a public key, which Rusty ASN.1 can't open."
                    .into(),
            ));
        }
        _ => return Err(damaged("its contents are of an unknown type")),
    }
    // The MAC covers these octets as stored: after `to_der` they are the
    // chunks of a constructed OCTET STRING concatenated, not yet normalised.
    let auth_safe = data_octets(content)?;
    let mac = p.read_optional(0x30).map_err(parse_err)?;
    p.expect_end().map_err(parse_err)?;
    let mac = mac.map(|m| read_mac(&m)).transpose()?;

    let auth_safe_der = ber::to_der_zeroizing(auth_safe).map_err(parse_err)?;
    let seq = DerReader::new(&auth_safe_der)
        .read_tag(0x30)
        .map_err(parse_err)?;
    let mut reader = DerReader::sub(&seq);
    let mut parts = Vec::new();
    while !reader.is_empty() {
        let (content_type, content) = content_info(&reader.read().map_err(parse_err)?)?;
        parts.push(match content_type {
            oids::PKCS7_DATA => Part::Data(data_octets(content)?),
            ENCRYPTED_DATA => {
                let (algorithm, ciphertext) = encrypted_content(content)?;
                Part::Encrypted(algorithm, ciphertext)
            }
            _ => Part::Other,
        });
    }

    let mut cx = Context {
        password,
        out: PfxContents::default(),
        budget: Budget::default(),
    };
    if let Some(mac) = &mac {
        cx.budget.rounds(u128::from(mac.iterations))?;
    }
    for part in &parts {
        if let Part::Encrypted(algorithm, _) = part {
            cx.budget.item()?;
            cx.budget.rounds(pbe::derivation_work(algorithm)?)?;
        }
    }
    match &mac {
        Some(mac) => verify_mac(mac, password, auth_safe)?,
        None => cx.out.notices.push(NO_MAC.into()),
    }
    for part in parts {
        match part {
            Part::Data(octets) => {
                let safe = ber::to_der_zeroizing(octets).map_err(parse_err)?;
                read_safe_contents(&safe, &mut cx, 0)?;
            }
            Part::Encrypted(algorithm, ciphertext) => {
                // It may hold unencrypted keys, so it is only copied when it
                // must be rewritten, and then into a wiped buffer.
                let plain = pbe::decrypt(&algorithm, password, &ciphertext)?;
                let safe = if ber::is_der(&plain) {
                    plain
                } else {
                    // Noise from a wrong password that happened to pad correctly.
                    ber::to_der_zeroizing(&plain).map_err(|_| KeyError::WrongPassword)?
                };
                read_safe_contents(&safe, &mut cx, 0)?;
            }
            Part::Other => cx.out.notices.push(OTHER_CONTENT.into()),
        }
    }
    Ok(cx.out)
}

/// ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY OPTIONAL }
fn content_info<'a>(tlv: &Tlv<'a>) -> Result<(ObjectIdentifier, Option<Tlv<'a>>), KeyError> {
    if tlv.tag != 0x30 {
        return Err(damaged("a ContentInfo isn't a SEQUENCE"));
    }
    let mut r = DerReader::sub(tlv);
    let content_type = der_util::oid(&r.read().map_err(parse_err)?).map_err(parse_err)?;
    let content = match r.read_optional(0xa0).map_err(parse_err)? {
        Some(explicit) => {
            let mut e = DerReader::sub(&explicit);
            let inner = e.read().map_err(parse_err)?;
            e.expect_end().map_err(parse_err)?;
            Some(inner)
        }
        None => None,
    };
    r.expect_end().map_err(parse_err)?;
    Ok((content_type, content))
}

/// The octets of a `data` ContentInfo's OCTET STRING.
fn data_octets<'a>(content: Option<Tlv<'a>>) -> Result<&'a [u8], KeyError> {
    match content {
        Some(t) if t.tag == 0x04 => Ok(t.value),
        _ => Err(damaged("a data part holds no OCTET STRING")),
    }
}

/// An unsigned INTEGER, saturating at `u128::MAX`.
fn uint_saturating(tlv: &Tlv) -> Option<u128> {
    let v = tlv.value;
    if tlv.tag != 0x02 || v.is_empty() || v[0] & 0x80 != 0 {
        return None;
    }
    let digits = &v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..];
    if digits.len() > 16 {
        return Some(u128::MAX);
    }
    Some(digits.iter().fold(0, |a, &b| (a << 8) | u128::from(b)))
}

fn mac_hash(oid: ObjectIdentifier) -> Option<(Pkcs12Hash, usize)> {
    Some(match oid {
        oids::SHA1 => (Pkcs12Hash::Sha1, 20),
        oids::SHA224 => (Pkcs12Hash::Sha224, 28),
        oids::SHA256 => (Pkcs12Hash::Sha256, 32),
        oids::SHA384 => (Pkcs12Hash::Sha384, 48),
        oids::SHA512 => (Pkcs12Hash::Sha512, 64),
        _ => return None,
    })
}

/// HMAC of `data` with the hash a PKCS#12 MAC names.
fn hmac(hash: Pkcs12Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    fn run<D: hmac::EagerHash>(key: &[u8], data: &[u8]) -> Vec<u8>
    where
        Hmac<D>: KeyInit + Mac,
    {
        let mut mac =
            <Hmac<D> as KeyInit>::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }
    match hash {
        Pkcs12Hash::Sha1 => run::<sha1::Sha1>(key, data),
        Pkcs12Hash::Sha224 => run::<sha2::Sha224>(key, data),
        Pkcs12Hash::Sha256 => run::<sha2::Sha256>(key, data),
        Pkcs12Hash::Sha384 => run::<sha2::Sha384>(key, data),
        Pkcs12Hash::Sha512 => run::<sha2::Sha512>(key, data),
    }
}

/// Equal lengths and contents, in time that doesn't depend on where they differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A MAC's parameters, checked.
struct MacParams<'a> {
    hash: Pkcs12Hash,
    len: usize,
    salt: &'a [u8],
    iterations: u32,
    expected: &'a [u8],
}

/// MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING,
/// iterations INTEGER DEFAULT 1 }, with its parameters checked: PBMAC1, the
/// round cap and the digest are refused before any key is derived.
fn read_mac<'a>(mac: &Tlv<'a>) -> Result<MacParams<'a>, KeyError> {
    let mut m = DerReader::sub(mac);
    let digest_info = m.read_tag(0x30).map_err(parse_err)?;
    let salt = m.read_tag(0x04).map_err(parse_err)?.value;
    let iterations = match m.read_optional(0x02).map_err(parse_err)? {
        Some(t) => uint_saturating(&t).ok_or_else(|| damaged("its MAC is malformed"))?,
        None => 1,
    };
    m.expect_end().map_err(parse_err)?;
    let mut d = DerReader::sub(&digest_info);
    let algorithm = read_algorithm(&d.read().map_err(parse_err)?).map_err(parse_err)?;
    let expected = d.read_tag(0x04).map_err(parse_err)?.value;
    d.expect_end().map_err(parse_err)?;

    if algorithm.oid == PBMAC1 {
        return Err(KeyError::Unsupported(
            "This PKCS#12 file uses PBMAC1, which Rusty ASN.1 can't check yet.".into(),
        ));
    }
    if iterations > u128::from(MAX_MAC_ITERATIONS) {
        return Err(KeyError::Unsupported(format!(
            "This file asks for {iterations} key-derivation rounds; Rusty ASN.1 stops at {MAX_MAC_ITERATIONS}."
        )));
    }
    let (hash, len) = mac_hash(algorithm.oid).ok_or_else(|| {
        KeyError::Unsupported(format!(
            "This PKCS#12 file's integrity check uses {}, which Rusty ASN.1 can't check.",
            crate::escape_text(&algorithm.oid.to_string())
        ))
    })?;
    Ok(MacParams {
        hash,
        len,
        salt,
        iterations: iterations as u32,
        expected,
    })
}

fn verify_mac(mac: &MacParams, password: &str, data: &[u8]) -> Result<(), KeyError> {
    let key = pbe::pkcs12_kdf(mac.hash, password, mac.salt, 3, mac.iterations, mac.len);
    if !constant_time_eq(&hmac(mac.hash, &key, data), mac.expected) {
        return Err(KeyError::WrongPassword);
    }
    Ok(())
}

/// EncryptedData ::= SEQUENCE { version INTEGER, encryptedContentInfo
/// SEQUENCE { contentType, contentEncryptionAlgorithm,
/// encryptedContent [0] IMPLICIT OCTET STRING OPTIONAL }, ... }, as its
/// algorithm and ciphertext.
fn encrypted_content(content: Option<Tlv>) -> Result<(AlgorithmId, Vec<u8>), KeyError> {
    let content = content.ok_or_else(|| damaged("an encrypted part is empty"))?;
    let mut r = DerReader::sub(&content);
    r.read_tag(0x02).map_err(parse_err)?;
    let info = r.read_tag(0x30).map_err(parse_err)?;
    let mut i = DerReader::sub(&info);
    i.read_tag(0x06).map_err(parse_err)?;
    let algorithm = read_algorithm(&i.read().map_err(parse_err)?).map_err(parse_err)?;
    // BER writers may split the implicitly tagged OCTET STRING into chunks.
    let ciphertext = match i.read().map_err(parse_err)? {
        t if t.tag == 0x80 => t.value.to_vec(),
        t if t.tag == 0xa0 => {
            let mut chunks = DerReader::sub(&t);
            let mut out = Vec::with_capacity(t.value.len());
            while !chunks.is_empty() {
                out.extend_from_slice(chunks.read_tag(0x04).map_err(parse_err)?.value);
            }
            out
        }
        _ => return Err(damaged("an encrypted part holds no ciphertext")),
    };
    Ok((algorithm, ciphertext))
}

/// The algorithm of an EncryptedPrivateKeyInfo, if it reads as one.
fn key_encryption(der: &[u8]) -> Option<AlgorithmId> {
    let seq = DerReader::new(der).read_tag(0x30).ok()?;
    read_algorithm(&DerReader::sub(&seq).read().ok()?).ok()
}

/// SafeContents ::= SEQUENCE OF SafeBag, already DER.
fn read_safe_contents(der: &[u8], cx: &mut Context, depth: usize) -> Result<(), KeyError> {
    let seq = DerReader::new(der).read_tag(0x30).map_err(parse_err)?;
    let mut bags = DerReader::sub(&seq);
    while !bags.is_empty() {
        read_bag(&bags.read_tag(0x30).map_err(parse_err)?, cx, depth)?;
    }
    Ok(())
}

/// SafeBag ::= SEQUENCE { bagId OID, bagValue [0] EXPLICIT ANY,
/// bagAttributes SET OF Attribute OPTIONAL }
fn read_bag(bag: &Tlv, cx: &mut Context, depth: usize) -> Result<(), KeyError> {
    let mut r = DerReader::sub(bag);
    let bag_id = der_util::oid(&r.read().map_err(parse_err)?).map_err(parse_err)?;
    let explicit = r.read_tag(0xa0).map_err(parse_err)?;
    let mut e = DerReader::sub(&explicit);
    let value = e.read().map_err(parse_err)?;
    e.expect_end().map_err(parse_err)?;
    let attrs = r.read_optional(0x31).map_err(parse_err)?;
    r.expect_end().map_err(parse_err)?;
    let name = attrs.and_then(|attrs| friendly_name(&attrs));
    let out = &mut cx.out;
    let skip_key = |e: KeyError| format!("A private key in the file was skipped. {e}");
    match bag_id {
        KEY_BAG => match PrivateKey::from_der(value.raw) {
            Ok(key) => out.keys.push((key, name)),
            Err(e) => out.notices.push(skip_key(e)),
        },
        SHROUDED_KEY_BAG => {
            if let Some(algorithm) = key_encryption(value.raw) {
                cx.budget.item()?;
                // A scheme over its own cap is refused by the decryption,
                // which says why.
                cx.budget
                    .rounds(pbe::derivation_work(&algorithm).unwrap_or(0))?;
            }
            match PrivateKey::from_der_with_password(value.raw, cx.password) {
                Ok(key) => out.keys.push((key, name)),
                Err(KeyError::WrongPassword) => return Err(KeyError::WrongPassword),
                Err(e) => out.notices.push(skip_key(e)),
            }
        }
        CERT_BAG => match typed_octets(&value)? {
            (X509_CERTIFICATE, der) => match Certificate::from_der(der) {
                Ok(c) => out.certs.push((Arc::new(c), name)),
                Err(e) => out.notices.push(crate::escape_text(&e.to_string())),
            },
            _ => out.notices.push(OTHER_CERT.into()),
        },
        CRL_BAG => match typed_octets(&value)? {
            (X509_CRL, der) => match Crl::from_der(der) {
                Ok(c) => out.crls.push(Arc::new(c)),
                Err(e) => out.notices.push(crate::escape_text(&e.to_string())),
            },
            _ => out.notices.push(OTHER_CRL.into()),
        },
        SECRET_BAG => out.notices.push(SECRET.into()),
        SAFE_CONTENTS_BAG if depth < MAX_BAG_DEPTH => {
            read_safe_contents(value.raw, cx, depth + 1)?;
        }
        SAFE_CONTENTS_BAG => out.notices.push(TOO_DEEP.into()),
        _ => out.notices.push(OTHER_BAG.into()),
    }
    Ok(())
}

/// CertBag and CRLBag: SEQUENCE { type OID, value [0] EXPLICIT OCTET STRING }.
fn typed_octets<'a>(tlv: &Tlv<'a>) -> Result<(ObjectIdentifier, &'a [u8]), KeyError> {
    if tlv.tag != 0x30 {
        return Err(damaged("a certificate or CRL entry is malformed"));
    }
    let mut r = DerReader::sub(tlv);
    let kind = der_util::oid(&r.read().map_err(parse_err)?).map_err(parse_err)?;
    let explicit = r.read_tag(0xa0).map_err(parse_err)?;
    r.expect_end().map_err(parse_err)?;
    let mut e = DerReader::sub(&explicit);
    let octets = e.read_tag(0x04).map_err(parse_err)?;
    e.expect_end().map_err(parse_err)?;
    Ok((kind, octets.value))
}

/// The friendlyName attribute's BMPString, if the bag has one.
fn friendly_name(attrs: &Tlv) -> Option<String> {
    let mut r = DerReader::sub(attrs);
    while !r.is_empty() {
        let attr = r.read().ok()?;
        let mut a = DerReader::sub(&attr);
        if der_util::oid(&a.read().ok()?).ok()? != FRIENDLY_NAME {
            continue;
        }
        let values = a.read_tag(0x31).ok()?;
        let bmp = DerReader::sub(&values).read_tag(0x1e).ok()?;
        let (units, rest) = bmp.value.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        let units: Vec<u16> = units.iter().map(|u| u16::from_be_bytes(*u)).collect();
        return Some(String::from_utf16_lossy(&units));
    }
    None
}

/// Writes a PKCS#12 file. The first certificate is the leaf; it and the key
/// carry `name` as friendlyName and, when the key is the leaf's, the leaf's
/// SHA-1 as localKeyId.
/// Modern files use PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) with 600,000
/// rounds and an HMAC-SHA256 MAC; legacy files use PKCS#12 3DES and an
/// HMAC-SHA1 MAC with 2048 rounds, for software that reads nothing newer.
pub fn write_pfx(
    key: Option<&PrivateKey>,
    certs: &[Arc<Certificate>],
    name: &str,
    password: &str,
    legacy: bool,
) -> Result<Vec<u8>, KeyError> {
    write_pfx_with(
        key,
        certs,
        name,
        password,
        legacy,
        crate::pbe::PBES2_ITERATIONS,
    )
}

/// `write_pfx` with a chosen number of rounds for a modern file; a legacy
/// file always uses 2048.
pub(crate) fn write_pfx_with(
    key: Option<&PrivateKey>,
    certs: &[Arc<Certificate>],
    name: &str,
    password: &str,
    legacy: bool,
    iterations: u32,
) -> Result<Vec<u8>, KeyError> {
    if key.is_none() && certs.is_empty() {
        return Err(KeyError::Unsupported(
            "Choose a key or a certificate to put in the PKCS#12 file.".into(),
        ));
    }
    let rounds = if legacy {
        LEGACY_ITERATIONS
    } else {
        iterations
    };
    let encrypt = |plain: &[u8]| {
        if legacy {
            pbe::encrypt_pkcs12_3des(password, plain, rounds)
        } else {
            pbe::encrypt_pbes2(password, plain, rounds)
        }
    };
    // localKeyId tells other software the key and the leaf belong together,
    // so it is only written when they do.
    let paired = match (key, certs.first()) {
        (Some(key), Some(leaf)) => key.spki().is_some_and(|spki| spki.der == leaf.spki.der),
        _ => false,
    };
    let local_key_id = certs
        .first()
        .filter(|_| paired)
        .map(|leaf| sha1::Sha1::digest(&leaf.der).to_vec());
    let attributes = bag_attributes(name, local_key_id.as_deref());

    let mut parts = Vec::new();
    if !certs.is_empty() {
        let bags: Vec<Vec<u8>> = certs
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let cert_bag = seq(&[
                    &oid(&X509_CERTIFICATE),
                    &context(0, true, &octet_string(&c.der)),
                ]);
                safe_bag(
                    &CERT_BAG,
                    &cert_bag,
                    attributes.as_deref().filter(|_| i == 0),
                )
            })
            .collect();
        let bags: Vec<&[u8]> = bags.iter().map(Vec::as_slice).collect();
        let (algorithm, ciphertext) = encrypt(&seq(&bags))?;
        let encrypted_data = seq(&[
            &uint_u64(0),
            &seq(&[
                &oid(&oids::PKCS7_DATA),
                &algorithm.to_der(),
                &context(0, false, &ciphertext),
            ]),
        ]);
        parts.push(seq(&[
            &oid(&ENCRYPTED_DATA),
            &context(0, true, &encrypted_data),
        ]));
    }
    if let Some(key) = key {
        let (algorithm, ciphertext) = encrypt(&key.export_pkcs8_der()?)?;
        let shrouded = seq(&[&algorithm.to_der(), &octet_string(&ciphertext)]);
        let bag = safe_bag(&SHROUDED_KEY_BAG, &shrouded, attributes.as_deref());
        parts.push(data_content_info(&seq(&[&bag])));
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let auth_safe = seq(&parts);

    let mut salt = [0u8; 8];
    getrandom::fill(&mut salt).map_err(|_| KeyError::Rng)?;
    let (hash, digest, len) = if legacy {
        (Pkcs12Hash::Sha1, oids::SHA1, 20)
    } else {
        (Pkcs12Hash::Sha256, oids::SHA256, 32)
    };
    let mac_key = pbe::pkcs12_kdf(hash, password, &salt, 3, rounds, len);
    let mac_data = seq(&[
        &seq(&[
            &seq(&[&oid(&digest), &null()]),
            &octet_string(&hmac(hash, &mac_key, &auth_safe)),
        ]),
        &octet_string(&salt),
        &uint_u64(u64::from(rounds)),
    ]);
    Ok(seq(&[
        &uint_u64(3),
        &data_content_info(&auth_safe),
        &mac_data,
    ]))
}

fn data_content_info(content: &[u8]) -> Vec<u8> {
    seq(&[
        &oid(&oids::PKCS7_DATA),
        &context(0, true, &octet_string(content)),
    ])
}

fn safe_bag(bag_id: &ObjectIdentifier, value: &[u8], attributes: Option<&[u8]>) -> Vec<u8> {
    let id = oid(bag_id);
    let value = context(0, true, value);
    match attributes {
        Some(attrs) => seq(&[&id, &value, attrs]),
        None => seq(&[&id, &value]),
    }
}

/// SET OF { friendlyName, localKeyId }, without whichever is missing. A
/// BMPString can't hold characters outside the BMP, so each becomes U+FFFD.
fn bag_attributes(name: &str, local_key_id: Option<&[u8]>) -> Option<Vec<u8>> {
    let attribute = |id: &ObjectIdentifier, value: &[u8]| seq(&[&oid(id), &set_of(&[value])]);
    let mut attrs = Vec::new();
    if !name.is_empty() {
        let bmp_only: String = name
            .chars()
            .map(|c| if u32::from(c) > 0xFFFF { '\u{FFFD}' } else { c })
            .collect();
        attrs.push(attribute(&FRIENDLY_NAME, &crate::der_write::bmp(&bmp_only)));
    }
    if let Some(id) = local_key_id {
        attrs.push(attribute(&LOCAL_KEY_ID, &octet_string(id)));
    }
    if attrs.is_empty() {
        return None;
    }
    let attrs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    Some(set_of(&attrs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::AlgorithmId;
    use crate::der_util::DerReader;
    use crate::der_write;
    use crate::test_util::{fixture, indefinite_pfx, raw_fixture};
    use const_oid::ObjectIdentifier;
    use std::time::{Duration, Instant};

    /// A parser's detail (raw, as M2 keeps it) is escaped exactly once in
    /// the message it becomes part of. Nothing else in a PKCS#12 message
    /// quotes file text except OIDs, which are digits and dots.
    #[test]
    fn messages_escape_file_text_once() {
        let e = parse_err(crate::ParseError {
            what: "certificate",
            detail: "x\\\u{202e}y".into(),
        });
        assert_eq!(
            e.to_string(),
            r"This PKCS#12 file can't be read: x\\\E2\80\AEy."
        );
    }

    const PW: &str = "rusty-test";
    const NAME: &str = "Rusty Test Issuing CA";

    fn cert(name: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(name)).unwrap())
    }

    fn int_key() -> PrivateKey {
        let raw = raw_fixture("int.key");
        let block = &crate::pem::parse_blocks(&raw).unwrap()[0];
        PrivateKey::from_pem_block(block).unwrap().key
    }

    fn read(name: &str, password: &str) -> Result<PfxContents, KeyError> {
        read_pfx(&raw_fixture(name), password)
    }

    fn name_of(c: &PfxContents, der: &[u8]) -> Option<String> {
        c.certs
            .iter()
            .find(|(cert, _)| cert.der == der)
            .unwrap_or_else(|| panic!("certificate missing"))
            .1
            .clone()
    }

    /// The contents of the OpenSSL bundles of the M2 intermediate CA.
    fn assert_int_contents(c: &PfxContents) {
        let int = cert("int.pem");
        let root = cert("root.pem");
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].0.key.spki().unwrap().der, int.spki.der);
        assert_eq!(c.keys[0].1.as_deref(), Some(NAME));
        assert_eq!(c.certs.len(), 2);
        assert_eq!(name_of(c, &int.der).as_deref(), Some(NAME));
        assert_eq!(name_of(c, &root.der), None);
        assert!(c.crls.is_empty());
    }

    #[test]
    fn reads_windows_sample_pfx() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../assets/samples/PKCS12.pfx");
        let c = read_pfx(&std::fs::read(path).unwrap(), "test").unwrap();
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].0.key.describe(), "RSA 1024");
        assert_eq!(c.certs.len(), 1);
        assert_eq!(c.keys[0].0.key.spki().unwrap().der, c.certs[0].0.spki.der);
        assert!(c.notices.is_empty(), "{:?}", c.notices);
    }

    #[test]
    fn reads_openssl_modern_pfx() {
        let c = read("m3/int.p12", PW).unwrap();
        assert_int_contents(&c);
        assert!(c.notices.is_empty(), "{:?}", c.notices);
    }

    #[test]
    fn reads_openssl_legacy_pfx() {
        for name in ["m3/int-legacy.p12", "m3/int-3des.p12"] {
            let c = read(name, PW).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_int_contents(&c);
        }
    }

    #[test]
    fn nomac_pfx_imports_with_notice() {
        let c = read("m3/int-nomac.p12", PW).unwrap();
        assert_int_contents(&c);
        assert_eq!(
            c.notices,
            ["This PKCS#12 file has no integrity check (MAC)."]
        );
    }

    #[test]
    fn certs_only_pfx() {
        let c = read("m3/certs-only.p12", PW).unwrap();
        assert!(c.keys.is_empty());
        assert_eq!(c.certs.len(), 2);
    }

    #[test]
    fn wrong_pfx_password_is_explained() {
        assert_eq!(
            read("m3/int.p12", "nope").unwrap_err(),
            KeyError::WrongPassword
        );
        // Without a MAC, decryption is what notices.
        assert_eq!(
            read("m3/int-nomac.p12", "nope").unwrap_err(),
            KeyError::WrongPassword
        );
    }

    #[test]
    fn pbmac1_is_named() {
        assert_eq!(
            read("m3/int-pbmac1.p12", PW).unwrap_err(),
            KeyError::Unsupported(
                "This PKCS#12 file uses PBMAC1, which Rusty ASN.1 can't check yet.".into()
            )
        );
    }

    /// The PFX's version, authSafe and MacData as raw TLVs.
    fn pfx_parts(der: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let pfx = DerReader::new(der).read_tag(0x30).unwrap();
        let mut r = DerReader::sub(&pfx);
        let version = r.read_tag(0x02).unwrap().raw.to_vec();
        let auth_safe = r.read_tag(0x30).unwrap().raw.to_vec();
        let mac = r.read_tag(0x30).unwrap().raw.to_vec();
        (version, auth_safe, mac)
    }

    /// The MAC's digest algorithm and iteration count.
    fn mac_info(der: &[u8]) -> (ObjectIdentifier, u32) {
        let (_, _, mac) = pfx_parts(der);
        let mac = DerReader::new(&mac).read().unwrap();
        let mut m = DerReader::sub(&mac);
        let digest_info = m.read_tag(0x30).unwrap();
        let alg = DerReader::sub(&digest_info).read_tag(0x30).unwrap();
        let oid = crate::der_util::oid(&DerReader::sub(&alg).read().unwrap()).unwrap();
        m.read_tag(0x04).unwrap();
        let n = crate::der_util::integer_u32(&m.read().unwrap()).unwrap();
        (oid, n)
    }

    #[test]
    fn refuses_excessive_mac_iterations() {
        let (version, auth_safe, mac) = pfx_parts(&raw_fixture("m3/int.p12"));
        let mac = DerReader::new(&mac).read().unwrap();
        let mut m = DerReader::sub(&mac);
        let digest_info = m.read_tag(0x30).unwrap();
        let salt = m.read_tag(0x04).unwrap();
        let mac = der_write::seq(&[
            digest_info.raw,
            salt.raw,
            &der_write::uint_u64(2_000_000_000),
        ]);
        let pfx = der_write::seq(&[&version, &auth_safe, &mac]);
        let started = Instant::now();
        assert_eq!(
            read_pfx(&pfx, PW).unwrap_err(),
            KeyError::Unsupported(
                "This file asks for 2000000000 key-derivation rounds; Rusty ASN.1 stops at 10000000."
                    .into()
            )
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn public_key_pfx_is_explained() {
        let signed = der_write::seq(&[
            &der_write::oid(&crate::oids::PKCS7_SIGNED_DATA),
            &der_write::context(0, true, &der_write::seq(&[])),
        ]);
        let pfx = der_write::seq(&[&der_write::uint_u64(3), &signed]);
        assert_eq!(
            read_pfx(&pfx, PW).unwrap_err(),
            KeyError::Unsupported(
                "This PKCS#12 file is protected with a public key, which Rusty ASN.1 can't open."
                    .into()
            )
        );
        let v2 = der_write::seq(&[&der_write::uint_u64(2), &signed]);
        assert!(matches!(read_pfx(&v2, PW), Err(KeyError::Unsupported(_))));
        for bad in [&b""[..], b"\x30\x00", b"\x30\x03\x02\x01\x03"] {
            assert!(
                matches!(read_pfx(bad, PW), Err(KeyError::Unsupported(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn reads_ber_indefinite_pfx() {
        let ber = indefinite_pfx(&raw_fixture("m3/int.p12"));
        let c = read_pfx(&ber, PW).unwrap();
        assert_int_contents(&c);
        assert!(c.notices.is_empty(), "{:?}", c.notices);
    }

    fn o(s: &str) -> Vec<u8> {
        der_write::oid(&ObjectIdentifier::new_unwrap(s))
    }

    fn bag(oid: &str, value: &[u8]) -> Vec<u8> {
        der_write::seq(&[&o(oid), &der_write::context(0, true, value)])
    }

    fn typed(oid: &str, octets: &[u8]) -> Vec<u8> {
        der_write::seq(&[
            &o(oid),
            &der_write::context(0, true, &der_write::octet_string(octets)),
        ])
    }

    /// A PFX without a MAC whose one `data` ContentInfo holds `bags`.
    fn unprotected(bags: &[&[u8]]) -> Vec<u8> {
        let data = |content: &[u8]| {
            der_write::seq(&[
                &der_write::oid(&crate::oids::PKCS7_DATA),
                &der_write::context(0, true, &der_write::octet_string(content)),
            ])
        };
        let auth_safe = der_write::seq(&[&data(&der_write::seq(bags))]);
        der_write::seq(&[&der_write::uint_u64(3), &data(&auth_safe)])
    }

    #[test]
    fn reads_every_bag_type() {
        let root = fixture("root.pem");
        let crl = fixture("root.crl");
        let key = raw_fixture("m3/p256.der");
        let nested = bag(
            "1.2.840.113549.1.12.10.1.6",
            &der_write::seq(&[
                &bag("1.2.840.113549.1.12.10.1.1", &key),
                &bag(
                    "1.2.840.113549.1.12.10.1.4",
                    &typed("1.2.840.113549.1.9.23.1", &crl),
                ),
            ]),
        );
        let pfx = unprotected(&[
            &bag(
                "1.2.840.113549.1.12.10.1.3",
                &typed("1.2.840.113549.1.9.22.1", &root),
            ),
            &bag(
                "1.2.840.113549.1.12.10.1.3",
                &typed("1.2.840.113549.1.9.22.2", b"sdsi"),
            ),
            &bag("1.2.840.113549.1.12.10.1.5", &typed("1.2.3.4", b"secret")),
            &nested,
        ]);
        let c = read_pfx(&pfx, PW).unwrap();
        assert_eq!(c.certs.len(), 1);
        assert_eq!(c.certs[0].0.der, root);
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].0.key.describe(), "EC P-256");
        assert_eq!(c.crls.len(), 1);
        assert_eq!(
            c.notices,
            [
                "This PKCS#12 file has no integrity check (MAC).",
                "A certificate of a type Rusty ASN.1 can't read was skipped.",
                "A secret stored in the file was skipped.",
            ]
        );
    }

    #[test]
    fn deep_nesting_is_refused() {
        let mut inner = bag(
            "1.2.840.113549.1.12.10.1.3",
            &typed("1.2.840.113549.1.9.22.1", &fixture("root.pem")),
        );
        for _ in 0..6 {
            inner = bag("1.2.840.113549.1.12.10.1.6", &der_write::seq(&[&inner]));
        }
        let c = read_pfx(&unprotected(&[&inner]), PW);
        assert!(
            matches!(&c, Ok(c) if c.certs.is_empty() && c.notices.len() == 2),
            "{c:?}"
        );
    }

    /// PBES2 parameters (PBKDF2-HMAC-SHA256, then `cipher`) that are never
    /// used to encrypt anything.
    fn pbes2(iterations: u64, cipher: &str) -> AlgorithmId {
        let kdf = der_write::seq(&[
            &o("1.2.840.113549.1.5.12"),
            &der_write::seq(&[
                &der_write::octet_string(&[1; 8]),
                &der_write::uint_u64(iterations),
                &der_write::seq(&[&o("1.2.840.113549.2.9"), &der_write::null()]),
            ]),
        ]);
        let cipher = der_write::seq(&[&o(cipher), &der_write::octet_string(&[0; 16])]);
        AlgorithmId {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13"),
            params: Some(der_write::seq(&[&kdf, &cipher])),
        }
    }

    /// A PFX without a MAC made of `count` encryptedData parts.
    fn encrypted_parts(count: usize, algorithm: &AlgorithmId) -> Vec<u8> {
        let part = der_write::seq(&[
            &der_write::oid(&ENCRYPTED_DATA),
            &der_write::context(
                0,
                true,
                &der_write::seq(&[
                    &der_write::uint_u64(0),
                    &der_write::seq(&[
                        &der_write::oid(&crate::oids::PKCS7_DATA),
                        &algorithm.to_der(),
                        &der_write::context(0, false, &[0; 16]),
                    ]),
                ]),
            ),
        ]);
        let parts = vec![part.as_slice(); count];
        let auth_safe = der_write::seq(&parts);
        der_write::seq(&[
            &der_write::uint_u64(3),
            &der_write::seq(&[
                &der_write::oid(&crate::oids::PKCS7_DATA),
                &der_write::context(0, true, &der_write::octet_string(&auth_safe)),
            ]),
        ])
    }

    const AES_256_CBC: &str = "2.16.840.1.101.3.4.1.42";
    const RC5_CBC: &str = "1.2.840.113549.3.9";

    #[test]
    fn total_derivation_work_is_capped_before_any_derivation() {
        // Four parts, each under the 10,000,000-round cap, 36,000,000 in all.
        let pfx = encrypted_parts(4, &pbes2(9_000_000, AES_256_CBC));
        let started = Instant::now();
        assert_eq!(
            read_pfx(&pfx, PW).unwrap_err(),
            KeyError::Unsupported(
                "This PKCS#12 file asks for more than 30000000 key-derivation rounds in all; Rusty ASN.1 stops there."
                    .into()
            )
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // A part within the budget is decrypted (its noise fails).
        let pfx = encrypted_parts(1, &pbes2(1, AES_256_CBC));
        assert_eq!(read_pfx(&pfx, PW).unwrap_err(), KeyError::WrongPassword);
    }

    #[test]
    fn encrypted_items_are_capped() {
        let too_many = KeyError::Unsupported(
            "This PKCS#12 file holds more than 1024 encrypted parts and keys; Rusty ASN.1 stops there."
                .into(),
        );
        let pfx = encrypted_parts(1025, &pbes2(1, AES_256_CBC));
        assert_eq!(read_pfx(&pfx, PW).unwrap_err(), too_many);
        // Encrypted keys count too, even ones whose cipher can't be read.
        let shrouded = bag(
            "1.2.840.113549.1.12.10.1.2",
            &der_write::seq(&[
                &pbes2(1, RC5_CBC).to_der(),
                &der_write::octet_string(&[0; 16]),
            ]),
        );
        let c = read_pfx(&unprotected(&[shrouded.as_slice(); 3]), PW).unwrap();
        assert_eq!(c.notices.len(), 4, "{:?}", c.notices);
        let bags = vec![shrouded.as_slice(); 1025];
        assert_eq!(read_pfx(&unprotected(&bags), PW).unwrap_err(), too_many);
    }

    #[test]
    fn local_key_id_only_pairs_a_matching_key() {
        let key = int_key();
        let local_key_id = der_write::oid(&LOCAL_KEY_ID);
        let has_id = |certs: &[Arc<Certificate>]| {
            let der = write_pfx_with(Some(&key), certs, "k", "pw", false, 1).unwrap();
            // The key's bag is stored unencrypted; the certificates' aren't.
            der.windows(local_key_id.len()).any(|w| w == local_key_id)
        };
        assert!(has_id(&[cert("int.pem"), cert("root.pem")]));
        assert!(!has_id(&[cert("root.pem"), cert("int.pem")]));
    }

    #[test]
    fn pfx_round_trip() {
        let key = int_key();
        let certs = [cert("int.pem"), cert("root.pem")];
        for legacy in [false, true] {
            let der = write_pfx_with(Some(&key), &certs, "leaf", "pw", legacy, 2048).unwrap();
            let c = read_pfx(&der, "pw").unwrap();
            assert_eq!(c.keys.len(), 1, "legacy {legacy}");
            assert_eq!(c.keys[0].0.key.spki(), key.spki());
            assert_eq!(c.keys[0].1.as_deref(), Some("leaf"));
            assert_eq!(c.certs.len(), 2);
            assert_eq!(name_of(&c, &certs[0].der).as_deref(), Some("leaf"));
            assert_eq!(name_of(&c, &certs[1].der), None);
            assert!(c.notices.is_empty(), "{:?}", c.notices);
            let digest = if legacy {
                crate::oids::SHA1
            } else {
                crate::oids::SHA256
            };
            assert_eq!(mac_info(&der), (digest, 2048));
            assert_eq!(read_pfx(&der, "nope").unwrap_err(), KeyError::WrongPassword);
        }
        // The public form, at the default 600,000 rounds.
        let der = write_pfx(Some(&key), &certs, "leaf", "pw", false).unwrap();
        assert_eq!(mac_info(&der), (crate::oids::SHA256, 600_000));
        assert_eq!(read_pfx(&der, "pw").unwrap().keys.len(), 1);
    }

    #[test]
    fn writes_certs_only_and_bmp_names() {
        let der = write_pfx_with(None, &[cert("root.pem")], "a😀b", "pw", false, 2048).unwrap();
        let c = read_pfx(&der, "pw").unwrap();
        assert!(c.keys.is_empty());
        assert_eq!(c.certs[0].1.as_deref(), Some("a\u{FFFD}b"));
        assert!(matches!(
            write_pfx_with(None, &[], "x", "pw", false, 2048),
            Err(KeyError::Unsupported(_))
        ));
    }

    #[test]
    fn reads_key_only_pfx() {
        let key = int_key();
        let der = write_pfx_with(Some(&key), &[], "k", "pw", true, 2048).unwrap();
        let c = read_pfx(&der, "pw").unwrap();
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].1.as_deref(), Some("k"));
        assert!(c.certs.is_empty());
    }
}
