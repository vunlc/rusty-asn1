//! AlgorithmIdentifier and signature algorithm names.

use crate::ParseError;
use crate::der_util::{self, DerReader, Tlv};
use crate::oids;
use const_oid::ObjectIdentifier;

/// An AlgorithmIdentifier. `params` is the full TLV of the parameters, so an
/// explicit NULL is `Some(vec![5, 0])` and absent parameters are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmId {
    pub oid: ObjectIdentifier,
    pub params: Option<Vec<u8>>,
}

impl AlgorithmId {
    /// The AlgorithmIdentifier SEQUENCE: the OID, then the raw parameters when present.
    pub fn to_der(&self) -> Vec<u8> {
        let oid = crate::der_write::oid(&self.oid);
        match &self.params {
            Some(p) => crate::der_write::seq(&[&oid, p]),
            None => crate::der_write::seq(&[&oid]),
        }
    }
}

/// A hash a key signs with, for RSA PKCS#1 v1.5 and ECDSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SigHash {
    Sha256,
    Sha384,
    Sha512,
}

impl SigHash {
    pub const ALL: [SigHash; 3] = [SigHash::Sha256, SigHash::Sha384, SigHash::Sha512];

    pub fn label(self) -> &'static str {
        match self {
            SigHash::Sha256 => "SHA-256",
            SigHash::Sha384 => "SHA-384",
            SigHash::Sha512 => "SHA-512",
        }
    }
}

/// The hash of a `sha*WithRSAEncryption` or `ecdsa-with-SHA*` algorithm this
/// app can sign with; `None` for any other algorithm.
pub fn sig_hash_of(alg: &AlgorithmId) -> Option<SigHash> {
    [
        (oids::SHA256_WITH_RSA, SigHash::Sha256),
        (oids::SHA384_WITH_RSA, SigHash::Sha384),
        (oids::SHA512_WITH_RSA, SigHash::Sha512),
        (oids::ECDSA_WITH_SHA256, SigHash::Sha256),
        (oids::ECDSA_WITH_SHA384, SigHash::Sha384),
        (oids::ECDSA_WITH_SHA512, SigHash::Sha512),
    ]
    .into_iter()
    .find(|(o, _)| *o == alg.oid)
    .map(|(_, h)| h)
}

pub fn read_algorithm(tlv: &Tlv) -> Result<AlgorithmId, ParseError> {
    if tlv.tag != 0x30 {
        return Err(ParseError {
            what: "DER data",
            detail: "an algorithm identifier must be a SEQUENCE".into(),
        });
    }
    let mut r = DerReader::sub(tlv);
    let oid = der_util::oid(&r.read()?)?;
    let params = if r.is_empty() {
        None
    } else {
        Some(r.read()?.raw.to_vec())
    };
    r.expect_end()?;
    Ok(AlgorithmId { oid, params })
}

fn hash_name(oid: &ObjectIdentifier) -> String {
    let known = [
        (&oids::SHA1, "SHA-1"),
        (&oids::SHA224, "SHA-224"),
        (&oids::SHA256, "SHA-256"),
        (&oids::SHA384, "SHA-384"),
        (&oids::SHA512, "SHA-512"),
    ];
    known
        .iter()
        .find(|(o, _)| *o == oid)
        .map_or_else(|| oid.to_string(), |(_, n)| (*n).to_string())
}

/// The hash named in RSASSA-PSS parameters (SHA-1 when absent, per RFC 4055).
fn pss_hash(params: Option<&[u8]>) -> Option<String> {
    let Some(raw) = params else {
        return Some("SHA-1".into());
    };
    let mut r = DerReader::new(raw);
    let seq = r.read_tag(0x30).ok()?;
    let mut inner = DerReader::sub(&seq);
    let Some(tagged) = inner.read_optional(0xa0).ok()? else {
        return Some("SHA-1".into());
    };
    let mut t = DerReader::sub(&tagged);
    let id = read_algorithm(&t.read().ok()?).ok()?;
    Some(hash_name(&id.oid))
}

/// A readable name for a signature algorithm; unknown ones are dotted.
pub fn signature_algorithm_name(alg: &AlgorithmId) -> String {
    let table = [
        (&oids::SHA1_WITH_RSA, "sha1WithRSAEncryption"),
        (&oids::SHA224_WITH_RSA, "sha224WithRSAEncryption"),
        (&oids::SHA256_WITH_RSA, "sha256WithRSAEncryption"),
        (&oids::SHA384_WITH_RSA, "sha384WithRSAEncryption"),
        (&oids::SHA512_WITH_RSA, "sha512WithRSAEncryption"),
        (&oids::MD5_WITH_RSA, "md5WithRSAEncryption"),
        (&oids::ECDSA_WITH_SHA1, "ecdsa-with-SHA1"),
        (&oids::ECDSA_WITH_SHA224, "ecdsa-with-SHA224"),
        (&oids::ECDSA_WITH_SHA256, "ecdsa-with-SHA256"),
        (&oids::ECDSA_WITH_SHA384, "ecdsa-with-SHA384"),
        (&oids::ECDSA_WITH_SHA512, "ecdsa-with-SHA512"),
        (&oids::ED25519, "Ed25519"),
        (&oids::ED448, "Ed448"),
        (&oids::DSA_WITH_SHA1, "dsa-with-SHA1"),
        (&oids::DSA_WITH_SHA224, "dsa-with-SHA224"),
        (&oids::DSA_WITH_SHA256, "dsa-with-SHA256"),
    ];
    if alg.oid == oids::RSASSA_PSS {
        return match pss_hash(alg.params.as_deref()) {
            Some(h) => format!("RSASSA-PSS ({h})"),
            None => "RSASSA-PSS".to_string(),
        };
    }
    table
        .iter()
        .find(|(o, _)| **o == alg.oid)
        .map_or_else(|| alg.oid.to_string(), |(_, n)| (*n).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Certificate;
    use crate::test_util::fixture;

    #[test]
    fn to_der_encodes_oid_and_params() {
        let a = AlgorithmId {
            oid: oids::SHA256_WITH_RSA,
            params: Some(vec![5, 0]),
        };
        assert_eq!(hex::encode(a.to_der()), "300d06092a864886f70d01010b0500");
        let b = AlgorithmId {
            oid: oids::ED25519,
            params: None,
        };
        assert_eq!(hex::encode(b.to_der()), "300506032b6570");
    }

    fn alg(f: &str) -> AlgorithmId {
        Certificate::from_der(&fixture(f)).unwrap().signature_alg
    }

    #[test]
    fn names_for_fixture_algorithms() {
        assert_eq!(
            signature_algorithm_name(&alg("sig-rsa-pss.pem")),
            "RSASSA-PSS (SHA-256)"
        );
        assert_eq!(
            signature_algorithm_name(&alg("sig-rsa-sha1.pem")),
            "sha1WithRSAEncryption"
        );
        assert_eq!(signature_algorithm_name(&alg("sig-ed25519.pem")), "Ed25519");
        assert_eq!(signature_algorithm_name(&alg("sig-ed448.pem")), "Ed448");
        assert_eq!(
            signature_algorithm_name(&alg("sig-p521.pem")),
            "ecdsa-with-SHA512"
        );
    }

    #[test]
    fn rsa_keeps_explicit_null_and_ed25519_has_none() {
        assert_eq!(alg("sig-rsa-sha1.pem").params, Some(vec![5, 0]));
        assert_eq!(alg("sig-ed25519.pem").params, None);
    }

    #[test]
    fn sig_hash_of_rsa_and_ecdsa() {
        let id = |oid| AlgorithmId { oid, params: None };
        assert_eq!(
            sig_hash_of(&id(oids::SHA256_WITH_RSA)),
            Some(SigHash::Sha256)
        );
        assert_eq!(
            sig_hash_of(&id(oids::SHA512_WITH_RSA)),
            Some(SigHash::Sha512)
        );
        assert_eq!(
            sig_hash_of(&id(oids::ECDSA_WITH_SHA384)),
            Some(SigHash::Sha384)
        );
        assert_eq!(sig_hash_of(&id(oids::SHA1_WITH_RSA)), None);
        assert_eq!(sig_hash_of(&id(oids::ED25519)), None);
        assert_eq!(sig_hash_of(&id(oids::RSASSA_PSS)), None);
        let labels: Vec<&str> = SigHash::ALL.iter().map(|h| h.label()).collect();
        assert_eq!(labels, ["SHA-256", "SHA-384", "SHA-512"]);
    }

    #[test]
    fn unknown_algorithm_is_dotted() {
        let a = AlgorithmId {
            oid: "1.2.3.4".parse().unwrap(),
            params: None,
        };
        assert_eq!(signature_algorithm_name(&a), "1.2.3.4");
    }
}
