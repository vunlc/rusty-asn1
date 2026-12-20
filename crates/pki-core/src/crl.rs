//! Certificate revocation lists.

use crate::ParseError;
use crate::alg::{AlgorithmId, read_algorithm};
use crate::cert::{
    Extension, check_serial, read_extensions, read_signature, relabel, top_sequence,
};
use crate::der_util::{self, DerReader, Tlv};
use crate::name::Name;
use crate::oids;
use crate::time::read_time;
use chrono::{DateTime, Utc};
use const_oid::ObjectIdentifier;
use sha2::{Digest, Sha256};
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    Unspecified,
    KeyCompromise,
    CaCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
    CertificateHold,
    RemoveFromCrl,
    PrivilegeWithdrawn,
    AaCompromise,
}

impl RevocationReason {
    pub fn label(self) -> &'static str {
        match self {
            RevocationReason::Unspecified => "unspecified",
            RevocationReason::KeyCompromise => "key compromise",
            RevocationReason::CaCompromise => "CA compromise",
            RevocationReason::AffiliationChanged => "affiliation changed",
            RevocationReason::Superseded => "superseded",
            RevocationReason::CessationOfOperation => "cessation of operation",
            RevocationReason::CertificateHold => "certificate hold",
            RevocationReason::RemoveFromCrl => "remove from CRL",
            RevocationReason::PrivilegeWithdrawn => "privilege withdrawn",
            RevocationReason::AaCompromise => "AA compromise",
        }
    }

    /// The RFC 5280 name, as stored in `workspace.json` ("keyCompromise").
    pub fn rfc_name(self) -> &'static str {
        match self {
            RevocationReason::Unspecified => "unspecified",
            RevocationReason::KeyCompromise => "keyCompromise",
            RevocationReason::CaCompromise => "cACompromise",
            RevocationReason::AffiliationChanged => "affiliationChanged",
            RevocationReason::Superseded => "superseded",
            RevocationReason::CessationOfOperation => "cessationOfOperation",
            RevocationReason::CertificateHold => "certificateHold",
            RevocationReason::RemoveFromCrl => "removeFromCRL",
            RevocationReason::PrivilegeWithdrawn => "privilegeWithdrawn",
            RevocationReason::AaCompromise => "aACompromise",
        }
    }

    /// The reason an RFC 5280 name stands for; `None` for any other text.
    pub fn from_rfc_name(name: &str) -> Option<RevocationReason> {
        (0..=10)
            .filter_map(RevocationReason::from_code)
            .find(|r| r.rfc_name() == name)
    }

    pub(crate) fn from_code(code: u8) -> Option<RevocationReason> {
        Some(match code {
            0 => RevocationReason::Unspecified,
            1 => RevocationReason::KeyCompromise,
            2 => RevocationReason::CaCompromise,
            3 => RevocationReason::AffiliationChanged,
            4 => RevocationReason::Superseded,
            5 => RevocationReason::CessationOfOperation,
            6 => RevocationReason::CertificateHold,
            8 => RevocationReason::RemoveFromCrl,
            9 => RevocationReason::PrivilegeWithdrawn,
            10 => RevocationReason::AaCompromise,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlEntry {
    pub serial: Vec<u8>,
    pub revocation_date: DateTime<Utc>,
    pub extensions: Vec<Extension>,
    /// The entry's SEQUENCE within the CRL's DER.
    pub range: Range<usize>,
}

impl CrlEntry {
    fn extension(&self, oid: &ObjectIdentifier) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.oid == *oid)
    }

    /// The reasonCode extension, if present and well formed.
    pub fn reason(&self) -> Option<RevocationReason> {
        let e = self.extension(&oids::REASON_CODE)?;
        let mut r = DerReader::new(&e.value);
        let t = r.read_tag(0x0a).ok()?;
        r.expect_end().ok()?;
        match t.value {
            [code] => RevocationReason::from_code(*code),
            _ => None,
        }
    }

    pub fn invalidity_date(&self) -> Option<DateTime<Utc>> {
        let e = self.extension(&oids::INVALIDITY_DATE)?;
        let mut r = DerReader::new(&e.value);
        let t = r.read().ok()?;
        r.expect_end().ok()?;
        read_time(&t).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crl {
    pub der: Vec<u8>,
    pub tbs_range: Range<usize>,
    pub version: u8,
    pub tbs_signature_alg: AlgorithmId,
    pub issuer: Name,
    pub this_update: DateTime<Utc>,
    pub next_update: Option<DateTime<Utc>>,
    pub entries: Vec<CrlEntry>,
    pub extensions: Vec<Extension>,
    pub signature_alg: AlgorithmId,
    pub signature: Vec<u8>,
    /// The signature BIT STRING's unused-bits count. Anything but 0 is a
    /// malformed signature that never verifies.
    pub signature_unused_bits: u8,
    /// Entry indices sorted by serial bytes, for `find`.
    index: Vec<u32>,
    /// Per entry, how many redundant leading serial bytes to skip (at most 63).
    skips: Vec<u8>,
    /// SHA-256 of `der`, computed once at parse time.
    sha256: [u8; 32],
    /// Some entry has a certificateIssuer extension.
    indirect_entries: bool,
    /// Some entry has a critical extension Rusty ASN.1 doesn't understand.
    unknown_critical_entry_ext: bool,
}

/// Entry extensions the revocation checks understand.
const UNDERSTOOD_ENTRY_EXTENSIONS: [ObjectIdentifier; 4] = [
    oids::REASON_CODE,
    oids::INVALIDITY_DATE,
    oids::CERTIFICATE_ISSUER,
    oids::HOLD_INSTRUCTION_CODE,
];

fn read_entry(tlv: &Tlv) -> Result<CrlEntry, ParseError> {
    let mut r = DerReader::sub(tlv);
    let serial = r.read_tag(0x02)?;
    check_serial(serial.value)?;
    let revocation_date = read_time(&r.read()?)?;
    let extensions = match r.read_optional(0x30)? {
        Some(seq) => read_extensions(&seq)?,
        None => Vec::new(),
    };
    r.expect_end()?;
    Ok(CrlEntry {
        serial: serial.value.to_vec(),
        revocation_date,
        extensions,
        range: tlv.offset..tlv.end(),
    })
}

fn parse_crl(der: &[u8]) -> Result<Crl, ParseError> {
    let outer = top_sequence(der)?;
    let mut o = DerReader::sub(&outer);
    let tbs = o.read_tag(0x30)?;
    let signature_alg = read_algorithm(&o.read_tag(0x30)?)?;
    let (signature, signature_unused_bits) = read_signature(&o.read()?)?;
    o.expect_end()?;

    let mut t = DerReader::sub(&tbs);
    let version = match t.read_optional(0x02)? {
        None => 1,
        Some(v) => match der_util::integer_u32(&v)? {
            0 => 1,
            1 => 2,
            n => {
                return Err(ParseError {
                    what: "DER data",
                    detail: format!("it has an unknown version {n}"),
                });
            }
        },
    };
    let tbs_signature_alg = read_algorithm(&t.read_tag(0x30)?)?;
    let issuer = Name::from_tlv(&t.read_tag(0x30)?)?;
    let this_update = read_time(&t.read()?)?;
    let next_update = match t.peek_tag() {
        Some(0x17 | 0x18) => Some(read_time(&t.read()?)?),
        _ => None,
    };
    let mut entries = Vec::new();
    if let Some(list) = t.read_optional(0x30)? {
        let mut r = DerReader::sub(&list);
        while !r.is_empty() {
            entries.push(read_entry(&r.read_tag(0x30)?)?);
        }
    }
    let extensions = match t.read_optional(0xa0)? {
        Some(wrapper) => {
            let mut r = DerReader::sub(&wrapper);
            let seq = r.read_tag(0x30)?;
            r.expect_end()?;
            read_extensions(&seq)?
        }
        None => Vec::new(),
    };
    t.expect_end()?;

    let count = u32::try_from(entries.len()).map_err(|_| ParseError {
        what: "DER data",
        detail: "it lists too many revoked certificates".into(),
    })?;
    let mut index: Vec<u32> = (0..count).collect();
    // Normalise once: the serial length is capped, so the skip fits in a u8.
    let skips: Vec<u8> = entries
        .iter()
        .map(|e| (e.serial.len() - normalize_serial(&e.serial).len()) as u8)
        .collect();
    let key = |i: u32| &entries[i as usize].serial[usize::from(skips[i as usize])..];
    index.sort_by(|&a, &b| key(a).cmp(key(b)));
    // Computed once here, so revocation checks never rescan the entries.
    let entry_exts = || entries.iter().flat_map(|e| &e.extensions);
    let indirect_entries = entry_exts().any(|e| e.oid == oids::CERTIFICATE_ISSUER);
    let unknown_critical_entry_ext =
        entry_exts().any(|e| e.critical && !UNDERSTOOD_ENTRY_EXTENSIONS.contains(&e.oid));

    Ok(Crl {
        der: der.to_vec(),
        tbs_range: tbs.offset..tbs.end(),
        version,
        tbs_signature_alg,
        issuer,
        this_update,
        next_update,
        entries,
        extensions,
        signature_alg,
        signature,
        signature_unused_bits,
        index,
        skips,
        sha256: Sha256::digest(der).into(),
        indirect_entries,
        unknown_critical_entry_ext,
    })
}

impl Crl {
    pub fn from_der(der: &[u8]) -> Result<Crl, ParseError> {
        parse_crl(der).map_err(relabel("CRL"))
    }

    /// The original TBSCertList bytes, which the signature covers.
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs_range.clone()]
    }

    pub fn extension(&self, oid: &ObjectIdentifier) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.oid == *oid)
    }

    /// The CRL number as a decimal string.
    pub fn crl_number(&self) -> Option<String> {
        let e = self.extension(&oids::CRL_NUMBER)?;
        let mut r = DerReader::new(&e.value);
        let t = r.read_tag(0x02).ok()?;
        r.expect_end().ok()?;
        Some(crl_number_text(t.value))
    }

    /// Looks up a revoked serial (INTEGER content bytes) by binary search.
    /// Serials are compared in minimal two's-complement form, so redundant
    /// leading 0x00 or 0xFF bytes on either side do not hide a revocation.
    /// When a serial is listed more than once, the earliest revocation wins.
    pub fn find(&self, serial: &[u8]) -> Option<&CrlEntry> {
        let want = normalize_serial(serial);
        let key = |i: &u32| {
            let i = *i as usize;
            &self.entries[i].serial[usize::from(self.skips[i])..]
        };
        let start = self.index.partition_point(|i| key(i) < want);
        self.index[start..]
            .iter()
            .take_while(|i| key(i) == want)
            .map(|&i| &self.entries[i as usize])
            .min_by_key(|e| e.revocation_date)
    }

    /// The SHA-256 of the CRL as parsed. Like the serial index, it is
    /// computed at parse time: a parsed CRL is treated as immutable.
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// The ExpiredCertsOnCRL extension (RFC 5280 §5.2.7): from this time on,
    /// the CRL keeps listing revoked certificates after they expire.
    pub fn expired_certs_on_crl(&self) -> Result<Option<DateTime<Utc>>, ParseError> {
        let Some(e) = self.extension(&oids::EXPIRED_CERTS_ON_CRL) else {
            return Ok(None);
        };
        let mut r = DerReader::new(&e.value);
        let t = r.read_tag(0x18)?;
        r.expect_end()?;
        read_time(&t).map(Some)
    }

    /// Whether some entry has a certificateIssuer extension, which makes this
    /// an indirect CRL.
    pub fn has_certificate_issuer_entries(&self) -> bool {
        self.indirect_entries
    }

    /// Whether some entry has a critical extension other than reasonCode,
    /// invalidityDate, certificateIssuer and holdInstructionCode.
    pub fn has_unknown_critical_entry_extension(&self) -> bool {
        self.unknown_critical_entry_ext
    }
}

/// A serial's INTEGER content in minimal two's-complement form: redundant
/// leading 0x00 (before a byte below 0x80) and 0xFF (before a byte of 0x80 or
/// more) are dropped.
pub(crate) fn normalize_serial(mut s: &[u8]) -> &[u8] {
    while let [first, second, ..] = s {
        let redundant =
            (*first == 0x00 && second & 0x80 == 0) || (*first == 0xff && second & 0x80 != 0);
        if !redundant {
            break;
        }
        s = &s[1..];
    }
    s
}

/// RFC 5280 section 5.2.3 limits a CRLNumber to 20 octets.
const MAX_CRL_NUMBER_OCTETS: usize = 20;

/// Decimal text for a CRL number of up to 20 octets (negative values get a
/// minus sign); anything longer is shown as colon-separated hex, never converted.
pub(crate) fn crl_number_text(value: &[u8]) -> String {
    if value.len() > MAX_CRL_NUMBER_OCTETS {
        return crate::cert::colon_hex(value);
    }
    match value.first() {
        Some(&b) if b & 0x80 != 0 => {
            // Two's complement magnitude: invert and add one.
            let mut mag: Vec<u8> = value.iter().map(|b| !b).collect();
            for b in mag.iter_mut().rev() {
                let (v, carry) = b.overflowing_add(1);
                *b = v;
                if !carry {
                    break;
                }
            }
            format!("-{}", bytes_to_decimal(&mag))
        }
        _ => bytes_to_decimal(value),
    }
}

/// Decimal form of a big-endian unsigned integer of any length.
fn bytes_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in digits.iter_mut() {
            let v = u32::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{fixture, sample};

    #[test]
    fn revocation_reason_rfc_names_round_trip() {
        let all: Vec<RevocationReason> = (0..=10).filter_map(RevocationReason::from_code).collect();
        assert_eq!(all.len(), 10);
        for reason in all {
            assert_eq!(
                RevocationReason::from_rfc_name(reason.rfc_name()),
                Some(reason)
            );
        }
        assert_eq!(RevocationReason::KeyCompromise.rfc_name(), "keyCompromise");
        assert_eq!(RevocationReason::CaCompromise.rfc_name(), "cACompromise");
        assert_eq!(RevocationReason::RemoveFromCrl.rfc_name(), "removeFromCRL");
        assert_eq!(RevocationReason::AaCompromise.rfc_name(), "aACompromise");
        assert_eq!(RevocationReason::from_rfc_name("key compromise"), None);
        assert_eq!(RevocationReason::from_rfc_name("KeyCompromise"), None);
        assert_eq!(RevocationReason::from_rfc_name(""), None);
    }

    #[test]
    fn crl_entries_and_reason() {
        let crl = Crl::from_der(&fixture("int.crl")).unwrap();
        assert_eq!(crl.entries.len(), 1);
        let e = crl.find(&[0x10, 0x01]).unwrap();
        assert_eq!(e.reason(), Some(RevocationReason::KeyCompromise));
        assert!(crl.find(&[0x10, 0x02]).is_none());
        assert_eq!(crl.version, 2);
        assert_eq!(
            crl.issuer.common_name().as_deref(),
            Some("Rusty Test Issuing CA")
        );
        assert!(crl.next_update.is_some());
        assert!(crl.crl_number().is_some());
        assert_eq!(&crl.der[crl.tbs_range.clone()], crl.tbs());
        assert_eq!(RevocationReason::KeyCompromise.label(), "key compromise");
    }

    #[test]
    fn crl_sample_parses() {
        let t = std::time::Instant::now();
        let crl = Crl::from_der(&sample("X509_CRL.crl")).unwrap();
        assert_eq!(crl.entries.len(), 21_849);
        for e in &crl.entries {
            assert!(crl.find(&e.serial).is_some());
        }
        assert!(t.elapsed().as_secs_f64() < 1.0, "{:?}", t.elapsed());
    }

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if c.len() < 0x80 {
            v.push(c.len() as u8);
        } else {
            v.extend([0x82, (c.len() >> 8) as u8, c.len() as u8]);
        }
        v.extend_from_slice(c);
        v
    }

    /// A v1 CRL listing `(serial bytes, UTCTime)` entries in the given order.
    fn synthetic(entries: &[(&[u8], &str)]) -> Vec<u8> {
        let alg = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let name = crate::name::encode_for_test(&[&[("2.5.4.3", 0x0c, "x")]]);
        let list: Vec<u8> = entries
            .iter()
            .flat_map(|(s, d)| tlv(0x30, &[tlv(0x02, s), tlv(0x17, d.as_bytes())].concat()))
            .collect();
        let tbs = tlv(
            0x30,
            &[
                alg.clone(),
                name,
                tlv(0x17, b"250101000000Z"),
                tlv(0x30, &list),
            ]
            .concat(),
        );
        tlv(
            0x30,
            &[tbs, alg, tlv(0x03, &[&[0u8][..], &[1u8; 64]].concat())].concat(),
        )
    }

    #[test]
    fn find_matches_serials_with_redundant_padding() {
        let crl = Crl::from_der(&synthetic(&[
            (&[0x00, 0x10, 0x01], "250101000000Z"),
            (&[0xff, 0x80], "250101000000Z"),
            (&[0x00, 0x00, 0x05], "250101000000Z"),
        ]))
        .unwrap();
        assert!(crl.find(&[0x10, 0x01]).is_some());
        assert!(crl.find(&[0x00, 0x00, 0x10, 0x01]).is_some());
        assert!(crl.find(&[0x80]).is_some());
        assert!(crl.find(&[0x05]).is_some());
        // 128 and -128 are different serials.
        assert!(crl.find(&[0x00, 0x80]).is_none());
        assert!(crl.find(&[0x10, 0x02]).is_none());
    }

    #[test]
    fn duplicate_serials_return_the_earliest_revocation() {
        let crl = Crl::from_der(&synthetic(&[
            (&[0x07], "260301000000Z"),
            (&[0x00, 0x07], "250601000000Z"),
            (&[0x07], "270101000000Z"),
        ]))
        .unwrap();
        let e = crl.find(&[0x07]).unwrap();
        assert_eq!(
            crate::time::display(e.revocation_date),
            "2025-06-01 00:00:00 UTC"
        );
    }

    #[test]
    fn serials_over_64_bytes_are_rejected() {
        let ok = vec![0x7fu8; 64];
        let crl = Crl::from_der(&synthetic(&[(&ok, "250101000000Z")])).unwrap();
        assert!(crl.find(&ok).is_some());
        let long = vec![0x7fu8; 65];
        let e = Crl::from_der(&synthetic(&[(&long, "250101000000Z")])).unwrap_err();
        assert_eq!(e.what, "CRL");
        assert_eq!(e.detail, "its serial number is longer than 64 bytes");
    }

    #[test]
    fn crl_number_text_bounds_and_sign() {
        assert_eq!(crl_number_text(&[0x01, 0x00]), "256");
        assert_eq!(crl_number_text(&[0xff]), "-1");
        assert_eq!(crl_number_text(&[0x80]), "-128");
        assert_eq!(crl_number_text(&[0xff, 0x00]), "-256");
        assert_eq!(crl_number_text(&[0x7f; 20]).len(), 48);
        let long = [0x01u8; 21];
        assert_eq!(crl_number_text(&long), crate::cert::colon_hex(&long));
        let huge = vec![0x01u8; 100_000];
        assert!(crl_number_text(&huge).starts_with("01:01"));
    }

    #[test]
    fn decimal_conversion() {
        assert_eq!(bytes_to_decimal(&[]), "0");
        assert_eq!(bytes_to_decimal(&[0, 0]), "0");
        assert_eq!(bytes_to_decimal(&[0x01, 0x00]), "256");
        assert_eq!(bytes_to_decimal(&[0xff; 9]), "4722366482869645213695");
    }
}
