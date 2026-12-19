//! PKCS#10 certificate requests.

use crate::ParseError;
use crate::alg::{AlgorithmId, read_algorithm};
use crate::cert::{Extension, read_extensions, read_signature, relabel, top_sequence};
use crate::der_util::{self, DerReader, Tlv};
use crate::key::Spki;
use crate::name::Name;
use crate::oids;
use const_oid::ObjectIdentifier;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub oid: ObjectIdentifier,
    /// The raw value TLVs.
    pub values: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csr {
    pub der: Vec<u8>,
    pub info_range: Range<usize>,
    pub version: u8,
    pub subject: Name,
    pub spki: Spki,
    pub attributes: Vec<Attribute>,
    pub signature_alg: AlgorithmId,
    pub signature: Vec<u8>,
}

/// Reads the attribute SET, returning each attribute with its value TLVs.
fn read_attributes<'a>(set: &Tlv<'a>) -> Result<Vec<(ObjectIdentifier, Vec<Tlv<'a>>)>, ParseError> {
    let mut out = Vec::new();
    let mut r = DerReader::sub(set);
    while !r.is_empty() {
        let attr = r.read_tag(0x30)?;
        let mut a = DerReader::sub(&attr);
        let oid = der_util::oid(&a.read()?)?;
        let values = a.read_tag(0x31)?;
        a.expect_end()?;
        let mut vr = DerReader::sub(&values);
        let mut vals = Vec::new();
        while !vr.is_empty() {
            vals.push(vr.read()?);
        }
        out.push((oid, vals));
    }
    Ok(out)
}

fn parse_csr(der: &[u8]) -> Result<Csr, ParseError> {
    let outer = top_sequence(der)?;
    let mut o = DerReader::sub(&outer);
    let info = o.read_tag(0x30)?;
    let signature_alg = read_algorithm(&o.read_tag(0x30)?)?;
    let signature = read_signature(&o.read()?)?;
    o.expect_end()?;

    let mut t = DerReader::sub(&info);
    let version = der_util::integer_u32(&t.read_tag(0x02)?)?;
    if version != 0 {
        return Err(ParseError {
            what: "DER data",
            detail: format!("it has an unknown version {version}"),
        });
    }
    let subject = Name::from_tlv(&t.read_tag(0x30)?)?;
    let spki = Spki::from_tlv(&t.read_tag(0x30)?)?;
    let set = t.read_tag(0xa0)?;
    t.expect_end()?;
    let attributes = read_attributes(&set)?
        .into_iter()
        .map(|(oid, vals)| Attribute {
            oid,
            values: vals.iter().map(|v| v.raw.to_vec()).collect(),
        })
        .collect();

    Ok(Csr {
        der: der.to_vec(),
        info_range: info.offset..info.end(),
        version: 1,
        subject,
        spki,
        attributes,
        signature_alg,
        signature,
    })
}

impl Csr {
    pub fn from_der(der: &[u8]) -> Result<Csr, ParseError> {
        parse_csr(der).map_err(relabel("certificate request"))
    }

    /// The original CertificationRequestInfo bytes, which the signature covers.
    pub fn info(&self) -> &[u8] {
        &self.der[self.info_range.clone()]
    }

    /// Extensions from the extensionRequest attribute; `range` is relative to `der`.
    pub fn requested_extensions(&self) -> Result<Vec<Extension>, ParseError> {
        let walk = || -> Result<Vec<Extension>, ParseError> {
            let outer = top_sequence(&self.der)?;
            let mut o = DerReader::sub(&outer);
            let info = o.read_tag(0x30)?;
            let mut t = DerReader::sub(&info);
            t.read_tag(0x02)?;
            t.read_tag(0x30)?;
            t.read_tag(0x30)?;
            let set = t.read_tag(0xa0)?;
            for (oid, vals) in read_attributes(&set)? {
                if oid == oids::AT_EXTENSION_REQUEST {
                    return match vals.first() {
                        Some(seq) => read_extensions(seq),
                        None => Ok(Vec::new()),
                    };
                }
            }
            Ok(Vec::new())
        };
        walk().map_err(relabel("certificate request"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::fixture;

    #[test]
    fn csr_requested_san() {
        let csr = Csr::from_der(&fixture("req.csr")).unwrap();
        assert_eq!(
            csr.subject.common_name().as_deref(),
            Some("req.example.test")
        );
        assert_eq!(csr.version, 1);
        let exts = csr.requested_extensions().unwrap();
        let san = exts
            .iter()
            .find(|e| e.oid == crate::oids::SUBJECT_ALT_NAME)
            .unwrap();
        assert_eq!(csr.der[san.range.clone()][0], 0x30);
        assert_eq!(csr.info()[0], 0x30);
        assert_eq!(&csr.der[csr.info_range.clone()], csr.info());
        assert!(!csr.signature.is_empty());
    }
}
