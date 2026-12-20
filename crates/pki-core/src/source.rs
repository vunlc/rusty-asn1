//! Finds certificates, CRLs and certificate requests inside a document's bytes.

use std::sync::Arc;

use crate::{
    cert::Certificate,
    crl::Crl,
    csr::Csr,
    der_util::{self, DerReader, Tlv},
    oids,
};

/// One PKI object found in a document.
#[derive(Debug, Clone)]
pub enum PkiObject {
    Certificate(Arc<Certificate>),
    Crl(Arc<Crl>),
    Csr(Arc<Csr>),
}

impl PkiObject {
    pub fn kind_label(&self) -> &'static str {
        match self {
            PkiObject::Certificate(_) => "Certificate",
            PkiObject::Crl(_) => "CRL",
            PkiObject::Csr(_) => "Certificate request",
        }
    }

    /// A short name for lists: a certificate's name, a CRL's issuer, a
    /// request's subject. Text from the object is escaped for display.
    pub fn display_name(&self) -> String {
        match self {
            PkiObject::Certificate(c) => c.display_name(),
            PkiObject::Crl(c) => name_or_dn(&c.issuer),
            PkiObject::Csr(c) => name_or_dn(&c.subject),
        }
    }
}

fn name_or_dn(name: &crate::name::Name) -> String {
    match name.common_name() {
        Some(cn) => crate::name::sanitize_text(&cn),
        None if name.is_empty() => "Unnamed".to_string(),
        None => name.display(),
    }
}

/// A PKI object and where its DER sits in the bytes that were searched.
#[derive(Debug, Clone)]
pub struct Item {
    pub object: PkiObject,
    pub offset: usize,
    pub len: usize,
    pub in_pkcs7: bool,
}

/// Everything found in one document, in file order. Duplicates are kept.
#[derive(Debug, Clone, Default)]
pub struct Extracted {
    pub items: Vec<Item>,
    /// A PKCS#12 file was seen. Reading it is not supported yet.
    pub pkcs12: bool,
    pub problems: Vec<String>,
}

impl Extracted {
    pub fn certificates(&self) -> impl Iterator<Item = &Arc<Certificate>> {
        self.items.iter().filter_map(|i| match &i.object {
            PkiObject::Certificate(c) => Some(c),
            _ => None,
        })
    }

    pub fn crls(&self) -> impl Iterator<Item = &Arc<Crl>> {
        self.items.iter().filter_map(|i| match &i.object {
            PkiObject::Crl(c) => Some(c),
            _ => None,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty() && !self.pkcs12
    }

    /// The tab-strip label for the PKI view of this document.
    pub fn segment_label(&self) -> Option<&'static str> {
        if self.is_empty() {
            return None;
        }
        if !self.pkcs12
            && let [only] = self.items.as_slice()
        {
            return Some(match only.object {
                PkiObject::Certificate(_) => "Certificate",
                PkiObject::Csr(_) => "Request",
                PkiObject::Crl(_) => "CRL",
            });
        }
        Some("Certificates")
    }
}

/// Decodes `raw` like an opened file (PEM, base64 or DER), then extracts.
pub fn extract_input(raw: &[u8]) -> Result<Extracted, asn1_core::input::InputError> {
    // The input may hold a private key.
    Ok(extract(&asn1_core::input::decode_input_secret(raw)?.bytes))
}

/// Walks the top-level elements of `der` and collects what it recognises.
/// Anything else is ignored. Never panics.
pub fn extract(der: &[u8]) -> Extracted {
    let mut out = Extracted::default();
    let mut r = DerReader::new(der);
    // Everything after the last non-zero byte is padding.
    let end = der.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let mut pos = 0;
    while pos < end {
        let tlv = match r.read() {
            Ok(tlv) => tlv,
            Err(e) => {
                out.problems
                    .push(format!("Reading stopped at offset {pos}: {}.", e.detail));
                break;
            }
        };
        pos = tlv.end();
        if tlv.tag == 0x30 {
            classify(&tlv, &mut out);
        }
    }
    out
}

fn classify(tlv: &Tlv, out: &mut Extracted) {
    if let Ok(c) = Certificate::from_der(tlv.raw) {
        push(out, PkiObject::Certificate(Arc::new(c)), tlv, false);
    } else if let Ok(c) = Crl::from_der(tlv.raw) {
        push(out, PkiObject::Crl(Arc::new(c)), tlv, false);
    } else if let Ok(c) = Csr::from_der(tlv.raw) {
        push(out, PkiObject::Csr(Arc::new(c)), tlv, false);
    } else if let Some(content) = pkcs7_signed_data(tlv) {
        read_signed_data(&content, out);
    } else if is_pfx(tlv) {
        out.pkcs12 = true;
    } else if let Some(error) = signed_object_error(tlv) {
        out.problems
            .push(format!("{error} (at offset {})", tlv.offset));
    }
}

/// Why `tlv` can't be read, when it has the shape of a signed object
/// (`SEQUENCE { SEQUENCE, SEQUENCE, BIT STRING }`) but no parser accepted it:
/// the error of the parser whose to-be-signed part it looks like. Other
/// SEQUENCEs aren't PKI objects and are ignored.
fn signed_object_error(tlv: &Tlv) -> Option<crate::ParseError> {
    let mut r = DerReader::sub(tlv);
    let tbs = r.read_tag(0x30).ok()?;
    r.read_tag(0x30).ok()?;
    r.read_tag(0x03).ok()?;
    if !r.is_empty() {
        return None;
    }
    // At most a handful of elements are looked at.
    let mut t = DerReader::sub(&tbs);
    let tags: Vec<u8> = std::iter::from_fn(|| t.read().ok().map(|e| e.tag))
        .take(8)
        .collect();
    Some(
        if tags.iter().take(4).any(|&tag| matches!(tag, 0x17 | 0x18)) {
            // A CRL's thisUpdate follows its issuer.
            Crl::from_der(tlv.raw).err()?
        } else if tags.len() == 4 && tags[0] == 0x02 && tags[3] == 0xa0 {
            // version, subject, subjectPKInfo, [0] attributes.
            Csr::from_der(tlv.raw).err()?
        } else {
            Certificate::from_der(tlv.raw).err()?
        },
    )
}

fn push(out: &mut Extracted, object: PkiObject, tlv: &Tlv, in_pkcs7: bool) {
    out.items.push(Item {
        object,
        offset: tlv.offset,
        len: tlv.raw.len(),
        in_pkcs7,
    });
}

/// The SignedData SEQUENCE of a PKCS#7 ContentInfo, if `tlv` is one.
fn pkcs7_signed_data<'a>(tlv: &Tlv<'a>) -> Option<Tlv<'a>> {
    let mut r = DerReader::sub(tlv);
    let oid = der_util::oid(&r.read_tag(0x06).ok()?).ok()?;
    if oid != oids::PKCS7_SIGNED_DATA {
        return None;
    }
    let explicit = r.read_tag(0xa0).ok()?;
    DerReader::sub(&explicit).read_tag(0x30).ok()
}

fn read_signed_data(sd: &Tlv, out: &mut Extracted) {
    if let Err(e) = read_signed_data_inner(sd, out) {
        out.problems.push(format!("{e} (at offset {})", sd.offset));
    }
}

fn read_signed_data_inner(sd: &Tlv, out: &mut Extracted) -> Result<(), crate::ParseError> {
    let mut r = DerReader::sub(sd);
    r.read_tag(0x02)?; // version
    r.read_tag(0x31)?; // digestAlgorithms
    r.read_tag(0x30)?; // encapContentInfo
    if let Some(certs) = r.read_optional(0xa0)? {
        let mut cr = DerReader::sub(&certs);
        while !cr.is_empty() {
            let el = cr.read()?;
            if el.tag != 0x30 {
                continue; // other CertificateChoices
            }
            match Certificate::from_der(el.raw) {
                Ok(c) => push(out, PkiObject::Certificate(Arc::new(c)), &el, true),
                Err(e) => out.problems.push(format!("{e} (at offset {})", el.offset)),
            }
        }
    }
    if let Some(crls) = r.read_optional(0xa1)? {
        let mut cr = DerReader::sub(&crls);
        while !cr.is_empty() {
            let el = cr.read()?;
            if el.tag != 0x30 {
                continue;
            }
            match Crl::from_der(el.raw) {
                Ok(c) => push(out, PkiObject::Crl(Arc::new(c)), &el, true),
                Err(e) => out.problems.push(format!("{e} (at offset {})", el.offset)),
            }
        }
    }
    Ok(())
}

/// PFX ::= SEQUENCE { version INTEGER (3), authSafe ContentInfo, ... }.
/// Any content type counts, so a file protected with a public key
/// (`signedData`) still reaches `pkcs12::read_pfx` and its explained refusal.
pub(crate) fn is_pfx(tlv: &Tlv) -> bool {
    let mut r = DerReader::sub(tlv);
    let Ok(v) = r.read_tag(0x02) else {
        return false;
    };
    if der_util::integer_u32(&v) != Ok(3) {
        return false;
    }
    let Ok(ci) = r.read_tag(0x30) else {
        return false;
    };
    let Ok(oid_tlv) = DerReader::sub(&ci).read_tag(0x06) else {
        return false;
    };
    der_util::oid(&oid_tlv).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{fixture, sample};

    #[test]
    fn pem_bundle_items_with_offsets() {
        let der = fixture("bundle.pem");
        let x = extract(&der);
        assert_eq!(x.items.len(), 4);
        assert_eq!(
            x.certificates()
                .map(|c| c.display_name())
                .collect::<Vec<_>>(),
            [
                "Rusty Test Root CA",
                "api.example.test",
                "Rusty Test Issuing CA",
                "api.example.test"
            ]
        );
        for it in &x.items {
            assert!(Certificate::from_der(&der[it.offset..it.offset + it.len]).is_ok());
        }
        assert_eq!(x.segment_label(), Some("Certificates"));
    }

    #[test]
    fn pkcs7_certs() {
        let der = fixture("chain.p7b");
        let x = extract(&der);
        assert_eq!(x.certificates().count(), 3);
        assert!(x.items.iter().all(|i| i.in_pkcs7 && der[i.offset] == 0x30));
        assert_eq!(
            extract(&sample("PKCS7_Certs.p7b")).certificates().count(),
            3
        );
    }

    #[test]
    fn single_objects_and_pkcs12() {
        assert_eq!(
            extract(&fixture("leaf.pem")).segment_label(),
            Some("Certificate")
        );
        assert_eq!(
            extract(&fixture("req.csr")).segment_label(),
            Some("Request")
        );
        assert_eq!(
            extract(&sample("X509_CRL.crl")).segment_label(),
            Some("CRL")
        );
        let p12 = extract(&sample("PKCS12.pfx"));
        assert!(p12.pkcs12 && p12.items.is_empty());
        assert_eq!(p12.segment_label(), Some("Certificates"));
        assert!(extract(&sample("PKCS8_RSA_PRIVATE.pem")).is_empty());
        assert!(extract(b"\x89PNG\r\n\x1a\n").is_empty());
        assert_eq!(extract(&[]).segment_label(), None);
    }

    #[test]
    fn kinds_names_and_trailing_padding() {
        let mut der = fixture("leaf.pem");
        let n = der.len();
        der.extend([0u8; 16]);
        let x = extract(&der);
        assert_eq!(x.items.len(), 1);
        assert_eq!((x.items[0].offset, x.items[0].len), (0, n));
        assert_eq!(x.items[0].object.kind_label(), "Certificate");
        let c = extract(&fixture("req.csr"));
        assert_eq!(c.items[0].object.kind_label(), "Certificate request");
        assert!(!c.items[0].object.display_name().is_empty());
        let l = extract(&fixture("root.crl"));
        assert_eq!(l.items[0].object.kind_label(), "CRL");
        assert_eq!(l.crls().count(), 1);
    }

    #[test]
    fn bad_pkcs7_member_is_a_problem_and_never_panics() {
        let der = fixture("chain.p7b");
        let first = extract(&der).items[0].clone();
        let mut bad = der.clone();
        // Corrupt the tag of the TBSCertificate inside the first certificate.
        bad[first.offset + 4] = 0xff;
        let x = extract(&bad);
        assert_eq!(x.items.len(), 2);
        assert_eq!(x.problems.len(), 1);
        assert!(
            x.problems[0].ends_with(&format!("(at offset {})", first.offset)),
            "{:?}",
            x.problems
        );
        for cut in 0..der.len().min(400) {
            let _ = extract(&der[..cut]);
        }
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match content.len() {
            n if n < 0x80 => v.push(n as u8),
            n if n < 0x100 => v.extend([0x81, n as u8]),
            n => v.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        v.extend(content);
        v
    }

    fn p7(signed_data_body: &[u8]) -> Vec<u8> {
        let oid = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ];
        let sd = tlv(0x30, signed_data_body);
        let mut body = oid.to_vec();
        body.extend(tlv(0xa0, &sd));
        tlv(0x30, &body)
    }

    #[test]
    fn crl_inside_pkcs7_has_absolute_offset() {
        let crl = fixture("root.crl");
        let mut body = vec![0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x00];
        body.extend(tlv(0xa1, &crl));
        let der = p7(&body);
        let x = extract(&der);
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        assert_eq!(x.items.len(), 1);
        let it = &x.items[0];
        assert!(it.in_pkcs7);
        assert_eq!(it.object.kind_label(), "CRL");
        assert_eq!(&der[it.offset..it.offset + it.len], &crl[..]);
    }

    #[test]
    fn malformed_signed_data_is_a_problem() {
        // No version INTEGER: SignedData starts with the digest set.
        let der = p7(&[0x31, 0x00, 0x30, 0x00]);
        let x = extract(&der);
        assert!(x.items.is_empty());
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("(at offset"));
    }

    #[test]
    fn cross_type_parsers_reject_each_other() {
        let cert = fixture("leaf.pem");
        let crl = fixture("root.crl");
        let csr = fixture("req.csr");
        assert!(Certificate::from_der(&crl).is_err());
        assert!(Certificate::from_der(&csr).is_err());
        assert!(Crl::from_der(&cert).is_err());
        assert!(Crl::from_der(&csr).is_err());
        assert!(Csr::from_der(&cert).is_err());
        assert!(Csr::from_der(&crl).is_err());
    }

    #[test]
    fn many_tiny_elements_then_padding_is_linear() {
        let mut der = Vec::new();
        // Empty elements with tag 0 look like padding to a naive rescan.
        for _ in 0..(1 << 19) {
            der.extend([0x00, 0x00]);
        }
        der.extend([0x05, 0x00]);
        der.extend(vec![0u8; 1024]);
        let start = std::time::Instant::now();
        let x = extract(&der);
        assert!(x.is_empty() && x.problems.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn unreadable_element_stops_the_walk_with_a_problem() {
        let a = fixture("leaf.pem");
        let mut der = a.clone();
        // An indefinite length is an unreadable header.
        der.extend([0x30, 0x80]);
        der.extend(&a);
        let x = extract(&der);
        assert_eq!(x.items.len(), 1);
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(
            x.problems[0].starts_with(&format!("Reading stopped at offset {}:", a.len())),
            "{:?}",
            x.problems
        );
        // Trailing zero padding alone is not a problem.
        let mut padded = a.clone();
        padded.extend([0u8; 8]);
        assert!(extract(&padded).problems.is_empty());
    }

    #[test]
    fn unreadable_signed_objects_are_problems() {
        for (file, what) in [
            ("leaf.pem", "certificate"),
            ("root.crl", "CRL"),
            ("req.csr", "certificate request"),
        ] {
            let mut der = fixture(file);
            // An unused-bits count over 7 makes the signature unreadable.
            let i = {
                let mut r = DerReader::new(&der);
                let outer = r.read_tag(0x30).unwrap();
                let mut o = DerReader::sub(&outer);
                o.read().unwrap();
                o.read().unwrap();
                let sig = o.read().unwrap();
                sig.offset + sig.header_len
            };
            der[i] = 8;
            let x = extract(&der);
            assert!(x.items.is_empty(), "{file}");
            assert_eq!(
                x.problems,
                vec![format!(
                    "This {what} can't be read: a BIT STRING has an invalid unused-bits count. (at offset 0)"
                )],
                "{file}"
            );
        }
        // A SEQUENCE that isn't a signed object is still ignored.
        assert!(extract(&[0x30, 0x03, 0x02, 0x01, 0x05]).problems.is_empty());
        assert!(
            extract(&sample("PKCS8_RSA_PRIVATE.pem"))
                .problems
                .is_empty()
        );
    }
}
