//! X.509 certificates.

use crate::ParseError;
use crate::alg::{AlgorithmId, read_algorithm};
use crate::der_util::{self, DerReader, Tlv};
use crate::ext::first_san_dns;
use crate::key::Spki;
use crate::name::{Name, sanitize_text};
use crate::oids;
use crate::time::read_time;
use chrono::{DateTime, Utc};
use const_oid::ObjectIdentifier;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ops::Range;

/// Uppercase, colon-separated hex: `4F:1C:93`.
pub fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}

/// Relabels a parse error so the message names the structure being read.
pub(crate) fn relabel(what: &'static str) -> impl Fn(ParseError) -> ParseError {
    move |e| ParseError {
        what,
        detail: e.detail,
    }
}

/// Reads the single top-level SEQUENCE of `der`, with nothing after it.
pub(crate) fn top_sequence(der: &[u8]) -> Result<Tlv<'_>, ParseError> {
    let mut r = DerReader::new(der);
    let seq = r.read_tag(0x30)?;
    r.expect_end()?;
    Ok(seq)
}

/// Reads a signature BIT STRING: its bytes and its unused-bits count.
///
/// A signature with unused bits is malformed, but it is read so that the
/// object can still be shown; every signature check on it fails. Unlike
/// [`der_util::bit_string`], the padding bits aren't required to be zero,
/// since the value is never interpreted bit by bit.
pub(crate) fn read_signature(tlv: &Tlv) -> Result<(Vec<u8>, u8), ParseError> {
    let err = |detail: &str| ParseError {
        what: "DER data",
        detail: detail.into(),
    };
    if tlv.tag != 0x03 {
        return Err(err("a BIT STRING was expected"));
    }
    let (&unused, bytes) = tlv
        .value
        .split_first()
        .ok_or_else(|| err("a BIT STRING is empty"))?;
    if unused > 7 || (bytes.is_empty() && unused != 0) {
        return Err(err("a BIT STRING has an invalid unused-bits count"));
    }
    Ok((bytes.to_vec(), unused))
}

/// One X.509 extension. `value` is the content of the extnValue OCTET STRING.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub oid: ObjectIdentifier,
    pub critical: bool,
    pub value: Vec<u8>,
    /// The Extension TLV within the owning object's DER.
    pub range: Range<usize>,
}

/// Longest serial number accepted. RFC 5280 allows 20 octets; 64 still
/// tolerates non-compliant issuers.
pub(crate) const MAX_SERIAL_OCTETS: usize = 64;

pub(crate) fn check_serial(value: &[u8]) -> Result<(), ParseError> {
    let detail = if value.is_empty() {
        "its serial number is empty".to_string()
    } else if value.len() > MAX_SERIAL_OCTETS {
        format!("its serial number is longer than {MAX_SERIAL_OCTETS} bytes")
    } else {
        return Ok(());
    };
    Err(ParseError {
        what: "DER data",
        detail,
    })
}

/// The most extensions one certificate, CRL, CRL entry or request may carry.
const MAX_EXTENSIONS: usize = 1024;

/// Reads a SEQUENCE OF Extension; a repeated OID is an error.
pub(crate) fn read_extensions(seq: &Tlv) -> Result<Vec<Extension>, ParseError> {
    if seq.tag != 0x30 {
        return Err(ParseError {
            what: "DER data",
            detail: "the extensions must be a SEQUENCE".into(),
        });
    }
    let mut out: Vec<Extension> = Vec::new();
    let mut seen: HashSet<ObjectIdentifier> = HashSet::new();
    let mut r = DerReader::sub(seq);
    while !r.is_empty() {
        if out.len() >= MAX_EXTENSIONS {
            return Err(ParseError {
                what: "DER data",
                detail: format!("it has more than {MAX_EXTENSIONS} extensions"),
            });
        }
        let e = r.read_tag(0x30)?;
        let mut f = DerReader::sub(&e);
        let oid = der_util::oid(&f.read()?)?;
        let critical = match f.read_optional(0x01)? {
            Some(b) => der_util::boolean(&b)?,
            None => false,
        };
        let value = f.read_tag(0x04)?.value.to_vec();
        f.expect_end()?;
        if !seen.insert(oid) {
            return Err(ParseError {
                what: "DER data",
                detail: format!("it has two {oid} extensions"),
            });
        }
        out.push(Extension {
            oid,
            critical,
            value,
            range: e.offset..e.end(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
    pub tbs_range: Range<usize>,
    /// 1 to 3.
    pub version: u8,
    /// INTEGER content bytes exactly as encoded.
    pub serial: Vec<u8>,
    pub tbs_signature_alg: AlgorithmId,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub spki: Spki,
    pub extensions: Vec<Extension>,
    pub signature_alg: AlgorithmId,
    pub signature: Vec<u8>,
    /// The signature BIT STRING's unused-bits count. Anything but 0 is a
    /// malformed signature that never verifies.
    pub signature_unused_bits: u8,
    /// The SHA-256 of `der` as parsed.
    sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertRole {
    RootCa,
    IntermediateCa,
    EndEntity,
    SelfSigned,
}

impl CertRole {
    pub fn icon(self) -> &'static str {
        match self {
            CertRole::RootCa => "cert-root-ca",
            CertRole::IntermediateCa => "cert-intermediate-ca",
            CertRole::EndEntity => "cert-end-entity",
            CertRole::SelfSigned => "cert-self-signed",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CertRole::RootCa => "Root CA",
            CertRole::IntermediateCa => "Intermediate CA",
            CertRole::EndEntity => "End entity",
            CertRole::SelfSigned => "Self-signed",
        }
    }
}

fn parse_certificate(der: &[u8]) -> Result<Certificate, ParseError> {
    let outer = top_sequence(der)?;
    let mut o = DerReader::sub(&outer);
    let tbs = o.read_tag(0x30)?;
    let signature_alg = read_algorithm(&o.read_tag(0x30)?)?;
    let (signature, signature_unused_bits) = read_signature(&o.read()?)?;
    o.expect_end()?;

    let mut t = DerReader::sub(&tbs);
    let version = match t.read_optional(0xa0)? {
        None => 1,
        Some(v) => {
            let mut r = DerReader::sub(&v);
            let n = der_util::integer_u32(&r.read()?)?;
            r.expect_end()?;
            if n > 2 {
                return Err(ParseError {
                    what: "DER data",
                    detail: format!("it has an unknown version {n}"),
                });
            }
            n as u8 + 1
        }
    };
    let serial_tlv = t.read_tag(0x02)?;
    check_serial(serial_tlv.value)?;
    let tbs_signature_alg = read_algorithm(&t.read_tag(0x30)?)?;
    let issuer = Name::from_tlv(&t.read_tag(0x30)?)?;
    let validity = t.read_tag(0x30)?;
    let mut v = DerReader::sub(&validity);
    let not_before = read_time(&v.read()?)?;
    let not_after = read_time(&v.read()?)?;
    v.expect_end()?;
    let subject = Name::from_tlv(&t.read_tag(0x30)?)?;
    let spki = Spki::from_tlv(&t.read_tag(0x30)?)?;
    // issuerUniqueID [1] and subjectUniqueID [2] are skipped.
    t.read_optional(0x81)?;
    t.read_optional(0x82)?;
    let extensions = match t.read_optional(0xa3)? {
        Some(wrapper) => {
            let mut r = DerReader::sub(&wrapper);
            let seq = r.read_tag(0x30)?;
            r.expect_end()?;
            read_extensions(&seq)?
        }
        None => Vec::new(),
    };
    t.expect_end()?;

    Ok(Certificate {
        sha256: Sha256::digest(der).into(),
        der: der.to_vec(),
        tbs_range: tbs.offset..tbs.end(),
        version,
        serial: serial_tlv.value.to_vec(),
        tbs_signature_alg,
        issuer,
        subject,
        not_before,
        not_after,
        spki,
        extensions,
        signature_alg,
        signature,
        signature_unused_bits,
    })
}

const UNNAMED: &str = "Unnamed certificate";

/// Where a certificate's display name comes from.
enum NameSource {
    /// A common name or dNSName.
    Text(String),
    Subject,
    Unnamed,
}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Certificate, ParseError> {
        parse_certificate(der).map_err(relabel("certificate"))
    }

    /// The original TBSCertificate bytes, which signatures cover.
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs_range.clone()]
    }

    pub fn extension(&self, oid: &ObjectIdentifier) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.oid == *oid)
    }

    pub fn is_self_issued(&self) -> bool {
        self.subject.matches(&self.issuer)
    }

    /// The SHA-256 of the certificate as parsed. Like a CRL's, it is
    /// computed at parse time: a parsed certificate is treated as immutable
    /// (lookups, caches and deduplication all key on it).
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Tests that alter `der` to make a distinct certificate call this to
    /// give it a fingerprint of its own.
    #[cfg(test)]
    pub(crate) fn rehash(&mut self) {
        self.sha256 = Sha256::digest(&self.der).into();
    }

    pub fn fingerprint_sha1(&self) -> [u8; 20] {
        Sha1::digest(&self.der).into()
    }

    pub fn serial_hex(&self) -> String {
        colon_hex(&self.serial)
    }

    /// The common name, else the first SAN dNSName, else the subject, else a
    /// placeholder. Text from the certificate is escaped for display.
    pub fn display_name(&self) -> String {
        match self.name_source() {
            NameSource::Text(text) => sanitize_text(&text),
            NameSource::Subject => self.subject.display(),
            NameSource::Unnamed => UNNAMED.to_string(),
        }
    }

    /// `display_name` with the text as read, for callers that escape it
    /// themselves.
    pub fn display_name_raw(&self) -> String {
        match self.name_source() {
            NameSource::Text(text) => text,
            NameSource::Subject => self.subject.display_raw(),
            NameSource::Unnamed => UNNAMED.to_string(),
        }
    }

    fn name_source(&self) -> NameSource {
        if let Some(cn) = self.subject.common_name() {
            return NameSource::Text(cn);
        }
        if let Some(dns) = self
            .extension(&oids::SUBJECT_ALT_NAME)
            .and_then(|e| first_san_dns(&e.value))
        {
            return NameSource::Text(dns);
        }
        if self.subject.is_empty() {
            NameSource::Unnamed
        } else {
            NameSource::Subject
        }
    }

    /// What the certificate is, judged from its basicConstraints and whether it
    /// is self-issued. An unreadable basicConstraints counts as "not a CA".
    pub fn role(&self) -> CertRole {
        let ca = matches!(self.basic_constraints(), Ok(Some(bc)) if bc.ca);
        match (self.is_self_issued(), ca) {
            (true, true) => CertRole::RootCa,
            (true, false) => CertRole::SelfSigned,
            (false, true) => CertRole::IntermediateCa,
            (false, false) => CertRole::EndEntity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::signature_algorithm_name;
    use crate::crl::Crl;
    use crate::csr::Csr;
    use crate::test_util::{fixture, fixture_path};

    #[test]
    fn display_name_raw_matches_display_name_unescaped() {
        let c = Certificate::from_der(&fixture("leaf.pem")).unwrap();
        assert_eq!(c.display_name_raw(), "api.example.test");
        assert_eq!(c.display_name_raw(), c.display_name());
    }

    #[test]
    fn leaf_fields() {
        let c = Certificate::from_der(&fixture("leaf.pem")).unwrap();
        assert_eq!(c.version, 3);
        assert_eq!(c.serial_hex(), "4F:1C:93:0A:7E:22:D1:08");
        assert_eq!(c.subject.common_name().as_deref(), Some("api.example.test"));
        assert_eq!(
            c.issuer.common_name().as_deref(),
            Some("Rusty Test Issuing CA")
        );
        assert_eq!(
            crate::time::display(c.not_before),
            "2025-01-01 00:00:00 UTC"
        );
        assert_eq!(c.spki.describe(), "EC P-256");
        assert_eq!(
            signature_algorithm_name(&c.signature_alg),
            "ecdsa-with-SHA384"
        );
        let want = std::fs::read_to_string(fixture_path("leaf.sha256")).unwrap();
        assert!(want.trim().ends_with(&colon_hex(&c.fingerprint_sha256())));
        let want1 = std::fs::read_to_string(fixture_path("leaf.sha1")).unwrap();
        assert!(want1.trim().ends_with(&colon_hex(&c.fingerprint_sha1())));
        assert_eq!(&c.der[c.tbs_range.clone()], c.tbs());
        assert_eq!(c.tbs()[0], 0x30);
        assert_eq!(c.display_name(), "api.example.test");
        assert!(!c.is_self_issued());
    }

    #[test]
    fn root_is_self_issued_and_extensions_have_ranges() {
        let c = Certificate::from_der(&fixture("root.pem")).unwrap();
        assert!(c.is_self_issued());
        let e = c.extension(&crate::oids::BASIC_CONSTRAINTS).unwrap();
        assert!(e.critical);
        assert_eq!(c.der[e.range.clone()][0], 0x30);
        assert!(c.extension(&crate::oids::EXT_KEY_USAGE).is_none());
    }

    #[test]
    fn parses_1950_utctime() {
        let c = Certificate::from_der(&fixture("old-1950.pem")).unwrap();
        assert_eq!(
            crate::time::display(c.not_before),
            "1950-01-01 12:01:00 UTC"
        );
    }

    #[test]
    fn key_descriptions() {
        for (f, want) in [
            ("root.pem", "RSA 2048"),
            ("int.pem", "EC P-384"),
            ("sig-ed25519.pem", "Ed25519"),
            ("sig-ed448.pem", "Ed448"),
            ("sig-dsa.pem", "DSA 2048"),
            ("sig-brainpool256.pem", "EC brainpoolP256r1"),
        ] {
            assert_eq!(
                Certificate::from_der(&fixture(f)).unwrap().spki.describe(),
                want,
                "{f}"
            );
        }
    }

    #[test]
    fn duplicate_extension_is_rejected() {
        let c = Certificate::from_der(&fixture("leaf.pem")).unwrap();
        let first = &c.extensions[0];
        let ext = c.der[first.range.clone()].to_vec();
        let mut seq = Vec::new();
        seq.extend(&ext);
        seq.extend(&ext);
        let der = tlv(0x30, &seq);
        let mut r = crate::der_util::DerReader::new(&der);
        let e = read_extensions(&r.read().unwrap()).unwrap_err();
        assert!(e.detail.starts_with("it has two "), "{}", e.detail);
        assert!(e.detail.ends_with(" extensions"), "{}", e.detail);
    }

    /// An Extension whose OID is 1.2.3.n and whose value is an empty OCTET STRING.
    fn numbered_extension(n: u32) -> Vec<u8> {
        let mut arc = vec![(n & 0x7f) as u8];
        if n >= 0x80 {
            arc.insert(0, 0x80 | (n >> 7) as u8);
        }
        let oid = tlv(0x06, &[&[0x2a, 0x03][..], &arc].concat());
        tlv(0x30, &[oid, tlv(0x04, &[])].concat())
    }

    #[test]
    fn extension_count_is_capped_at_1024() {
        let build = |n: u32| {
            let body: Vec<u8> = (0..n).flat_map(numbered_extension).collect();
            tlv(0x30, &body)
        };
        let ok = build(1024);
        let mut r = crate::der_util::DerReader::new(&ok);
        assert_eq!(read_extensions(&r.read().unwrap()).unwrap().len(), 1024);
        let too_many = build(1025);
        let mut r = crate::der_util::DerReader::new(&too_many);
        let e = read_extensions(&r.read().unwrap()).unwrap_err();
        assert_eq!(e.detail, "it has more than 1024 extensions");
    }

    pub(crate) fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if c.len() < 0x80 {
            v.push(c.len() as u8);
        } else {
            v.extend([0x82, (c.len() >> 8) as u8, c.len() as u8]);
        }
        v.extend_from_slice(c);
        v
    }

    /// A minimal v3 certificate with the given serial bytes and UTCTime strings.
    fn synthetic(serial: &[u8], nb: &str, na: &str) -> Vec<u8> {
        let sig_alg = tlv(
            0x30,
            &[0x06, 0x03, 0x2b, 0x65, 0x70], // Ed25519
        );
        let name = crate::name::encode_for_test(&[&[("2.5.4.3", 0x0c, "x")]]);
        let validity = tlv(
            0x30,
            &[tlv(0x17, nb.as_bytes()), tlv(0x17, na.as_bytes())].concat(),
        );
        let spki = tlv(
            0x30,
            &[
                sig_alg.clone(),
                tlv(0x03, &[&[0u8][..], &[7u8; 32]].concat()),
            ]
            .concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x02, &[2])),
                tlv(0x02, serial),
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]
            .concat(),
        );
        tlv(
            0x30,
            &[tbs, sig_alg, tlv(0x03, &[&[0u8][..], &[1u8; 64]].concat())].concat(),
        )
    }

    #[test]
    fn tbs_keeps_a_non_minimal_length_header() {
        let base = synthetic(&[1], "250101000000Z", "350101000000Z");
        let c = Certificate::from_der(&base).unwrap();
        let mut r = crate::der_util::DerReader::new(c.tbs());
        let content = r.read().unwrap().value.to_vec();
        let alg = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        for header in [
            vec![0x30, 0x81, content.len() as u8],
            vec![0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8],
        ] {
            let tbs: Vec<u8> = [header.clone(), content.clone()].concat();
            let sig = tlv(0x03, &[&[0u8][..], &[1u8; 64]].concat());
            let body: Vec<u8> = [tbs.clone(), alg.clone(), sig].concat();
            let der = tlv(0x30, &body);
            let parsed = Certificate::from_der(&der).unwrap();
            let start = der.len() - body.len();
            assert_eq!(&der[start..start + tbs.len()], parsed.tbs());
            assert_eq!(parsed.tbs(), &tbs[..]);
            assert_eq!(parsed.tbs()[..header.len()], header[..]);
        }
    }

    #[test]
    fn serials_over_64_bytes_are_rejected() {
        let d = |n: usize| synthetic(&vec![0x7f; n], "250101000000Z", "350101000000Z");
        assert!(Certificate::from_der(&d(MAX_SERIAL_OCTETS)).is_ok());
        let e = Certificate::from_der(&d(MAX_SERIAL_OCTETS + 1)).unwrap_err();
        assert_eq!(MAX_SERIAL_OCTETS, 64);
        assert_eq!(e.detail, "its serial number is longer than 64 bytes");
    }

    #[test]
    fn negative_and_long_serials_parse_as_encoded() {
        let c = Certificate::from_der(&synthetic(&[0x80, 0x01], "250101000000Z", "350101000000Z"))
            .unwrap();
        assert_eq!(c.serial, vec![0x80, 0x01]);
        assert_eq!(c.serial_hex(), "80:01");
        let long = [0x7fu8; 21];
        let c = Certificate::from_der(&synthetic(&long, "500101120100Z", "350101000000Z")).unwrap();
        assert_eq!(c.serial.len(), 21);
        assert_eq!(
            crate::time::display(c.not_before),
            "1950-01-01 12:01:00 UTC"
        );
        assert_eq!(c.display_name(), "x");
    }

    #[test]
    fn empty_serial_trailing_bytes_and_indefinite_length_are_errors() {
        assert!(Certificate::from_der(&synthetic(&[], "250101000000Z", "350101000000Z")).is_err());
        let mut d = synthetic(&[1], "250101000000Z", "350101000000Z");
        d.push(0);
        let e = Certificate::from_der(&d).unwrap_err();
        assert_eq!(e.what, "certificate");
        assert!(Certificate::from_der(&[0x30, 0x80, 0, 0]).is_err());
        assert!(Certificate::from_der(&[]).is_err());
    }

    #[test]
    fn the_fingerprint_is_computed_once_at_parse_time() {
        // Final review M10: like a CRL's, it isn't re-hashed on every call,
        // so a parsed certificate is treated as immutable.
        let mut c = Certificate::from_der(&fixture("leaf.pem")).unwrap();
        let fp = c.fingerprint_sha256();
        assert_eq!(fp, <[u8; 32]>::from(Sha256::digest(&c.der)));
        c.der.push(0);
        assert_eq!(c.fingerprint_sha256(), fp);
    }

    #[test]
    fn cert_parse_never_panics_on_prefix_or_flip() {
        let der = fixture("leaf.pem");
        for n in 0..der.len() {
            let _ = Certificate::from_der(&der[..n]);
            let _ = Crl::from_der(&der[..n]);
            let _ = Csr::from_der(&der[..n]);
        }
        for i in 0..der.len() {
            let mut d = der.clone();
            d[i] ^= 0xFF;
            let _ = Certificate::from_der(&d);
        }
    }

    #[test]
    fn crl_and_csr_parse_never_panic_on_prefix_or_flip() {
        let crl = fixture("int.crl");
        for n in 0..crl.len() {
            let _ = Crl::from_der(&crl[..n]);
        }
        for i in 0..crl.len() {
            let mut d = crl.clone();
            d[i] ^= 0xFF;
            if let Ok(c) = Crl::from_der(&d) {
                let _ = c.crl_number();
                let _ = c.find(&[0x10, 0x01]);
                for e in &c.entries {
                    let _ = (e.reason(), e.invalidity_date());
                }
            }
        }
        let csr = fixture("req.csr");
        for n in 0..csr.len() {
            if let Ok(c) = Csr::from_der(&csr[..n]) {
                let _ = c.requested_extensions();
            }
        }
        for i in 0..csr.len() {
            let mut d = csr.clone();
            d[i] ^= 0xFF;
            if let Ok(c) = Csr::from_der(&d) {
                let _ = c.requested_extensions();
            }
        }
    }
}
