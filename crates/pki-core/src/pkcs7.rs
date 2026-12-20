//! PKCS#7 (CMS) certificate bundles.

use std::sync::Arc;

use crate::cert::Certificate;
use crate::der_write::{context, oid, seq, set_of, uint_u64};
use crate::oids;

/// A certs-only bundle (`.p7b`): a ContentInfo holding a SignedData with no
/// signers, its certificates sorted as a DER SET OF.
pub fn certs_only(certs: &[Arc<Certificate>]) -> Vec<u8> {
    let ders: Vec<&[u8]> = certs.iter().map(|c| c.der.as_slice()).collect();
    // `[0] IMPLICIT CertificateSet`: the SET OF with its tag replaced.
    let mut certificates = set_of(&ders);
    certificates[0] = 0xa0;
    let signed_data = seq(&[
        &uint_u64(1),
        &set_of(&[]),
        &seq(&[&oid(&oids::PKCS7_DATA)]),
        &certificates,
        &set_of(&[]),
    ]);
    seq(&[
        &oid(&oids::PKCS7_SIGNED_DATA),
        &context(0, true, &signed_data),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{self, PkiObject};
    use crate::test_util::fixture;

    fn cert(name: &str) -> Arc<Certificate> {
        Arc::new(Certificate::from_der(&fixture(name)).unwrap())
    }

    #[test]
    fn pkcs7_round_trip() {
        let input = [cert("leaf.pem"), cert("int.pem"), cert("root.pem")];
        let der = certs_only(&input);
        let x = source::extract(&der);
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        assert_eq!(x.items.len(), 3);
        assert!(x.items.iter().all(|i| i.in_pkcs7));
        let found: Vec<Vec<u8>> = x
            .items
            .iter()
            .map(|i| match &i.object {
                PkiObject::Certificate(c) => c.der.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        let mut expected: Vec<Vec<u8>> = input.iter().map(|c| c.der.clone()).collect();
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn pkcs7_shape() {
        let der = certs_only(&[cert("root.pem")]);
        let root = fixture("root.pem");
        // ContentInfo { signedData, [0] SignedData { 1, {}, { data },
        // [0] { root }, {} } }.
        let mut expected = hex::decode("06092a864886f70d010702").unwrap();
        let mut sd = hex::decode("0201013100300b06092a864886f70d010701").unwrap();
        sd.extend(crate::der_write::tlv(0xa0, &root));
        sd.extend([0x31, 0x00]);
        expected.extend(crate::der_write::tlv(
            0xa0,
            &crate::der_write::tlv(0x30, &sd),
        ));
        assert_eq!(der, crate::der_write::tlv(0x30, &expected));
        assert_eq!(crate::ber::to_der(&der).unwrap(), der);
    }
}
