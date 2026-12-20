//! PKCS#10 certificate requests.

use crate::ParseError;
use crate::alg::{AlgorithmId, read_algorithm};
use crate::cert::{Extension, read_extensions, read_signature, relabel, top_sequence};
use crate::der_util::{self, DerReader, Tlv};
use crate::key::Spki;
use crate::name::Name;
use crate::oids;
use crate::sig::{self, SigOutcome};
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
    /// The signature BIT STRING's unused-bits count. Anything but 0 is a
    /// malformed signature that never verifies.
    pub signature_unused_bits: u8,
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
    let (signature, signature_unused_bits) = read_signature(&o.read()?)?;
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
    let raw_attributes = read_attributes(&set)?;
    // An extensionRequest must appear once with exactly one value; otherwise
    // different readers could pick different extensions.
    let mut requests = raw_attributes
        .iter()
        .filter(|(oid, _)| *oid == oids::AT_EXTENSION_REQUEST);
    if let Some((_, vals)) = requests.next() {
        if requests.next().is_some() {
            return Err(ParseError {
                what: "DER data",
                detail: "it has more than one extension request".into(),
            });
        }
        if vals.len() != 1 {
            return Err(ParseError {
                what: "DER data",
                detail: "its extension request does not have exactly one value".into(),
            });
        }
    }
    let attributes = raw_attributes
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
        signature_unused_bits,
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

    /// Checks the request's signature with the key it contains.
    pub fn verify_self_signature(&self) -> SigOutcome {
        if self.signature_unused_bits != 0 {
            return SigOutcome::Invalid;
        }
        sig::verify(
            &self.signature_alg,
            self.info(),
            &self.signature,
            &self.spki,
            None,
        )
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

    /// Rebuilds req.csr with the given attribute list (signature left as is).
    fn rebuild(attrs: &[Vec<u8>]) -> Vec<u8> {
        let csr = Csr::from_der(&fixture("req.csr")).unwrap();
        let info = tlv(
            0x30,
            &[
                tlv(0x02, &[0]),
                csr.subject.der.clone(),
                csr.spki.der.clone(),
                tlv(0xa0, &attrs.concat()),
            ]
            .concat(),
        );
        let alg = &csr.signature_alg;
        let mut a = tlv(0x06, alg.oid.as_bytes());
        if let Some(p) = &alg.params {
            a.extend(p);
        }
        let sig = tlv(0x03, &[&[0u8][..], &csr.signature].concat());
        tlv(0x30, &[info, tlv(0x30, &a), sig].concat())
    }

    fn ext_req(values: &[Vec<u8>]) -> Vec<u8> {
        let oid = tlv(0x06, oids::AT_EXTENSION_REQUEST.as_bytes());
        tlv(0x30, &[oid, tlv(0x31, &values.concat())].concat())
    }

    #[test]
    fn rebuild_roundtrips_a_single_extension_request() {
        let csr = Csr::from_der(&fixture("req.csr")).unwrap();
        let a = &csr.attributes[0];
        let good = rebuild(&[ext_req(&a.values)]);
        assert!(Csr::from_der(&good).unwrap().requested_extensions().is_ok());
    }

    #[test]
    fn two_extension_request_attributes_are_rejected() {
        let csr = Csr::from_der(&fixture("req.csr")).unwrap();
        let a = ext_req(&csr.attributes[0].values);
        let e = Csr::from_der(&rebuild(&[a.clone(), a])).unwrap_err();
        assert_eq!(e.what, "certificate request");
        assert!(e.detail.contains("extension request"), "{}", e.detail);
    }

    #[test]
    fn extension_request_needs_exactly_one_value() {
        let csr = Csr::from_der(&fixture("req.csr")).unwrap();
        let v = csr.attributes[0].values[0].clone();
        assert!(Csr::from_der(&rebuild(&[ext_req(&[])])).is_err());
        assert!(Csr::from_der(&rebuild(&[ext_req(&[v.clone(), v])])).is_err());
    }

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
