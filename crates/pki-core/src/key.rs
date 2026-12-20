//! SubjectPublicKeyInfo and key descriptions.

use crate::ParseError;
use crate::alg::{AlgorithmId, read_algorithm};
use crate::der_util::{self, DerReader, Tlv};
use crate::oids;
use const_oid::ObjectIdentifier;
use sha1::{Digest, Sha1};

fn err(detail: &str) -> ParseError {
    ParseError {
        what: "public key",
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Curve {
    /// Named for display only; signatures on it are unsupported.
    P224,
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
    Other(String),
}

impl Curve {
    pub fn from_oid(oid: &ObjectIdentifier) -> Curve {
        if *oid == oids::CURVE_P224 {
            Curve::P224
        } else if *oid == oids::CURVE_P256 {
            Curve::P256
        } else if *oid == oids::CURVE_P384 {
            Curve::P384
        } else if *oid == oids::CURVE_P521 {
            Curve::P521
        } else if *oid == oids::CURVE_SECP256K1 {
            Curve::Secp256k1
        } else if *oid == oids::CURVE_BRAINPOOL_P256R1 {
            Curve::BrainpoolP256r1
        } else if *oid == oids::CURVE_BRAINPOOL_P384R1 {
            Curve::BrainpoolP384r1
        } else if *oid == oids::CURVE_BRAINPOOL_P512R1 {
            Curve::BrainpoolP512r1
        } else {
            Curve::Other(oid.to_string())
        }
    }

    pub fn name(&self) -> String {
        match self {
            Curve::P224 => "P-224".into(),
            Curve::P256 => "P-256".into(),
            Curve::P384 => "P-384".into(),
            Curve::P521 => "P-521".into(),
            Curve::Secp256k1 => "secp256k1".into(),
            Curve::BrainpoolP256r1 => "brainpoolP256r1".into(),
            Curve::BrainpoolP384r1 => "brainpoolP384r1".into(),
            Curve::BrainpoolP512r1 => "brainpoolP512r1".into(),
            Curve::Other(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    Rsa { bits: usize },
    Ec { curve: Curve },
    Ed25519,
    Ed448,
    X25519,
    X448,
    Dsa { bits: Option<usize> },
    Unknown { oid: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spki {
    /// The whole SubjectPublicKeyInfo TLV.
    pub der: Vec<u8>,
    pub algorithm: AlgorithmId,
    /// The BIT STRING content after the (zero) unused-bits byte.
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DsaParams {
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub g: Vec<u8>,
}

/// Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
fn bit_len(be: &[u8]) -> usize {
    let skip = be.iter().take_while(|&&b| b == 0).count();
    match be.get(skip) {
        None => 0,
        Some(&b) => (be.len() - skip) * 8 - b.leading_zeros() as usize,
    }
}

impl Spki {
    pub fn from_tlv(tlv: &Tlv) -> Result<Spki, ParseError> {
        if tlv.tag != 0x30 {
            return Err(err("it must be a SEQUENCE"));
        }
        let mut r = DerReader::sub(tlv);
        let algorithm = read_algorithm(&r.read()?)?;
        let (unused, bytes) = der_util::bit_string(&r.read()?)?;
        r.expect_end()?;
        if unused != 0 {
            return Err(err("its key has unused bits"));
        }
        Ok(Spki {
            der: tlv.raw.to_vec(),
            algorithm,
            key: bytes.to_vec(),
        })
    }

    pub fn kind(&self) -> KeyKind {
        let oid = &self.algorithm.oid;
        let unknown = || KeyKind::Unknown {
            oid: oid.to_string(),
        };
        if *oid == oids::RSA_ENCRYPTION {
            match rsa_modulus_bits(&self.key) {
                Some(bits) => KeyKind::Rsa { bits },
                None => unknown(),
            }
        } else if *oid == oids::EC_PUBLIC_KEY {
            let curve = self.algorithm.params.as_deref().and_then(|p| {
                let mut r = DerReader::new(p);
                let t = r.read().ok()?;
                r.expect_end().ok()?;
                der_util::oid(&t).ok()
            });
            match curve {
                Some(c) => KeyKind::Ec {
                    curve: Curve::from_oid(&c),
                },
                None => unknown(),
            }
        } else if *oid == oids::ED25519 {
            KeyKind::Ed25519
        } else if *oid == oids::ED448 {
            KeyKind::Ed448
        } else if *oid == oids::X25519 {
            KeyKind::X25519
        } else if *oid == oids::X448 {
            KeyKind::X448
        } else if *oid == oids::DSA {
            KeyKind::Dsa {
                bits: dsa_params(self).map(|p| bit_len(&p.p)),
            }
        } else {
            unknown()
        }
    }

    pub fn describe(&self) -> String {
        match self.kind() {
            KeyKind::Rsa { bits } => format!("RSA {bits}"),
            KeyKind::Ec { curve } => format!("EC {}", curve.name()),
            KeyKind::Ed25519 => "Ed25519".into(),
            KeyKind::Ed448 => "Ed448".into(),
            KeyKind::X25519 => "X25519".into(),
            KeyKind::X448 => "X448".into(),
            KeyKind::Dsa { bits: Some(b) } => format!("DSA {b}"),
            KeyKind::Dsa { bits: None } => "DSA (inherited parameters)".into(),
            KeyKind::Unknown { oid } => format!("Unknown key ({oid})"),
        }
    }

    pub fn key_sha1(&self) -> [u8; 20] {
        Sha1::digest(&self.key).into()
    }

    /// SHA-256 of the whole SubjectPublicKeyInfo DER.
    pub fn sha256(&self) -> [u8; 32] {
        sha2::Sha256::digest(&self.der).into()
    }

    /// Whether `other` is the same public key, however its
    /// SubjectPublicKeyInfo is encoded: the same algorithm OID and key BIT
    /// STRING, with the same parameters, where absent parameters and NULL
    /// are the same (RSA keys are written both ways).
    pub fn same_key(&self, other: &Spki) -> bool {
        const NULL: &[u8] = &[0x05, 0x00];
        fn params(s: &Spki) -> Option<&[u8]> {
            s.algorithm.params.as_deref().filter(|p| *p != NULL)
        }
        self.der == other.der
            || (self.algorithm.oid == other.algorithm.oid
                && self.key == other.key
                && params(self) == params(other))
    }
}

fn rsa_modulus_bits(key: &[u8]) -> Option<usize> {
    let mut r = DerReader::new(key);
    let seq = r.read_tag(0x30).ok()?;
    let mut s = DerReader::sub(&seq);
    let n = s.read_tag(0x02).ok()?;
    Some(bit_len(n.value))
}

/// The DSA domain parameters in the key's AlgorithmIdentifier, if present.
pub fn dsa_params(spki: &Spki) -> Option<DsaParams> {
    if spki.algorithm.oid != oids::DSA {
        return None;
    }
    let raw = spki.algorithm.params.as_deref()?;
    let mut r = DerReader::new(raw);
    let seq = r.read_tag(0x30).ok()?;
    let mut s = DerReader::sub(&seq);
    let p = s.read_tag(0x02).ok()?.value.to_vec();
    let q = s.read_tag(0x02).ok()?.value.to_vec();
    let g = s.read_tag(0x02).ok()?.value.to_vec();
    s.expect_end().ok()?;
    Some(DsaParams { p, q, g })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Certificate;
    use crate::test_util::fixture;

    fn spki(f: &str) -> Spki {
        Certificate::from_der(&fixture(f)).unwrap().spki
    }

    #[test]
    fn kinds_and_descriptions() {
        assert_eq!(spki("root.pem").kind(), KeyKind::Rsa { bits: 2048 });
        assert_eq!(spki("int.pem").kind(), KeyKind::Ec { curve: Curve::P384 });
        assert_eq!(
            spki("sig-dsa.pem").kind(),
            KeyKind::Dsa { bits: Some(2048) }
        );
        assert_eq!(spki("sig-p521.pem").describe(), "EC P-521");
        assert_eq!(spki("sig-secp256k1.pem").describe(), "EC secp256k1");
        assert_eq!(
            spki("sig-brainpool384.pem").describe(),
            "EC brainpoolP384r1"
        );
    }

    /// The same key with its RSA parameters NULL or absent (another SPKI encoding) is the same key;
    /// another key, algorithm or curve isn't.
    #[test]
    fn same_key_ignores_the_spki_encoding() {
        let rsa = spki("root.pem");
        assert_eq!(rsa.algorithm.params.as_deref(), Some(&[0x05, 0x00][..]));
        let mut absent = rsa.clone();
        absent.algorithm.params = None;
        absent.der = vec![0x30, 0x00];
        assert!(rsa.same_key(&absent) && absent.same_key(&rsa));
        let mut other = absent.clone();
        *other.key.last_mut().unwrap() ^= 1;
        assert!(!rsa.same_key(&other));
        let ec = spki("int.pem");
        let mut curve = ec.clone();
        curve.der = vec![0x30, 0x00];
        assert!(ec.same_key(&curve));
        curve.algorithm.params = None;
        assert!(!ec.same_key(&curve), "the curve is part of the key");
        let mut alg = ec.clone();
        alg.der = vec![0x30, 0x00];
        alg.algorithm.oid = rsa.algorithm.oid;
        assert!(!ec.same_key(&alg));
        assert!(!rsa.same_key(&ec));
    }

    #[test]
    fn dsa_params_are_extracted() {
        let p = dsa_params(&spki("sig-dsa.pem")).unwrap();
        assert_eq!(p.p.iter().skip_while(|&&b| b == 0).count() * 8, 2048);
        assert!(!p.q.is_empty() && !p.g.is_empty());
        assert!(dsa_params(&spki("root.pem")).is_none());
    }

    #[test]
    fn key_sha1_is_over_the_key_bits() {
        use sha1::{Digest, Sha1};
        let s = spki("leaf.pem");
        let want: [u8; 20] = Sha1::digest(&s.key).into();
        assert_eq!(s.key_sha1(), want);
    }

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, c.len() as u8];
        v.extend_from_slice(c);
        v
    }

    #[test]
    fn nonzero_unused_bits_and_short_rsa_modulus() {
        let alg = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let mut bad = alg.clone();
        bad.extend(tlv(0x03, &[3, 0xAA]));
        let bad = tlv(0x30, &bad);
        let mut r = crate::der_util::DerReader::new(&bad);
        assert!(Spki::from_tlv(&r.read().unwrap()).is_err());

        // RSA with modulus 0x00 0x01 0x00 (9 bits once the zero is stripped).
        let rsa_alg = tlv(
            0x30,
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 5, 0,
            ],
        );
        let key = tlv(0x30, &[tlv(0x02, &[0, 1, 0]), tlv(0x02, &[3])].concat());
        let mut body = rsa_alg;
        body.extend(tlv(0x03, &[&[0u8][..], &key].concat()));
        let der = tlv(0x30, &body);
        let mut r = crate::der_util::DerReader::new(&der);
        let s = Spki::from_tlv(&r.read().unwrap()).unwrap();
        assert_eq!(s.kind(), KeyKind::Rsa { bits: 9 });
    }
}
