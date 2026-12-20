//! Private keys: parse, generate, sign and export.
//!
//! Six key types can sign (RSA, P-256, P-384, P-521, secp256k1, Ed25519).
//! Any other key is kept as `VerifyOnly`: its original bytes, a description
//! and, when the file carries one, its public key. Key bytes this module
//! encodes are returned in `Zeroizing` buffers, and `Debug` never shows key
//! material.

use crate::alg::{AlgorithmId, SigHash, read_algorithm, sig_hash_of};
use crate::der_util::{self, DerReader, Tlv};
use crate::der_write;
use crate::key::{KeyKind, Spki};
use crate::oids;
use crate::pbe;
use crate::pem::PemBlock;
use const_oid::ObjectIdentifier;
use der::Decode;
use getrandom::SysRng;
use p256::elliptic_curve::Generate;
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::EncodePublicKey;
use std::fmt;
use zeroize::Zeroizing;

/// A key type the app can generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// RSA with this modulus size in bits, e = 65537.
    Rsa(u32),
    P256,
    P384,
    P521,
    Secp256k1,
    Ed25519,
}

impl KeyAlgorithm {
    pub const CHOICES: [KeyAlgorithm; 8] = [
        KeyAlgorithm::Rsa(2048),
        KeyAlgorithm::Rsa(3072),
        KeyAlgorithm::Rsa(4096),
        KeyAlgorithm::P256,
        KeyAlgorithm::P384,
        KeyAlgorithm::P521,
        KeyAlgorithm::Secp256k1,
        KeyAlgorithm::Ed25519,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KeyAlgorithm::Rsa(2048) => "RSA 2048",
            KeyAlgorithm::Rsa(3072) => "RSA 3072",
            KeyAlgorithm::Rsa(4096) => "RSA 4096",
            KeyAlgorithm::Rsa(_) => "RSA",
            KeyAlgorithm::P256 => "EC P-256",
            KeyAlgorithm::P384 => "EC P-384",
            KeyAlgorithm::P521 => "EC P-521",
            KeyAlgorithm::Secp256k1 => "EC secp256k1",
            KeyAlgorithm::Ed25519 => "Ed25519",
        }
    }
}

/// The container a key was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    Pkcs8,
    Pkcs1,
    Sec1,
    DsaTraditional,
    EncryptedPkcs8,
    EncryptedPem,
}

impl KeyFormat {
    pub fn label(self) -> &'static str {
        match self {
            KeyFormat::Pkcs8 => "PKCS#8",
            KeyFormat::Pkcs1 => "PKCS#1",
            KeyFormat::Sec1 => "SEC1",
            KeyFormat::DsaTraditional => "DSA (traditional)",
            KeyFormat::EncryptedPkcs8 => "Encrypted PKCS#8",
            KeyFormat::EncryptedPem => "Encrypted PEM",
        }
    }
}

pub enum PrivateKey {
    Rsa(Box<rsa::PrivateKey>),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
    Secp256k1(k256::SecretKey),
    Ed25519(ed25519_dalek::SigningKey),
    /// A key this app can't sign with, kept as read.
    VerifyOnly {
        kind: KeyKind,
        /// The public key, when the file carries it.
        spki: Option<Spki>,
        /// The PEM label to store it under.
        label: String,
        /// The key as read.
        der: Zeroizing<Vec<u8>>,
    },
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PrivateKey({})", self.describe())
    }
}

#[derive(Debug)]
pub struct ParsedKey {
    pub key: PrivateKey,
    pub format: KeyFormat,
}

/// A signature and the AlgorithmIdentifier that names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub algorithm: AlgorithmId,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("This key is encrypted. Enter its password to import it.")]
    Encrypted,
    #[error("This key can't be read: {0}.")]
    Unreadable(String),
    #[error("Rusty ASN.1 can only verify with {0} keys, not sign.")]
    CantSign(String),
    #[error("The system's random number generator failed, so nothing was created.")]
    Rng,
    #[error("The password is wrong, or the file is damaged.")]
    WrongPassword,
    #[error("{0}")]
    Unsupported(String),
}

fn unreadable(detail: &str) -> KeyError {
    KeyError::Unreadable(detail.into())
}

const ED25519_NO_HASH: &str = "Ed25519 keys sign without a separate hash.";
pub(crate) const NOT_A_KEY: &str = "it isn't a PKCS#8, PKCS#1, SEC1 or DSA private key";
const NO_CURVE: &str = "it names no curve";
const EXPLICIT_CURVE: &str =
    "it gives its curve as explicit parameters, which Rusty ASN.1 can't read";
const ENCODE_FAILED: &str = "Rusty ASN.1 couldn't encode this key.";

/// P-521 needs a hash of at least half its field size, so SHA-256 is too
/// short for it (M2's verifier refuses that pairing).
const P521_HASHES: [SigHash; 2] = [SigHash::Sha384, SigHash::Sha512];

/// "Choose SHA-256, SHA-384 or SHA-512 for this key."
fn choose_hash(hashes: &[SigHash]) -> String {
    let labels: Vec<&str> = hashes.iter().map(|h| h.label()).collect();
    let list = match labels.split_last() {
        Some((last, [])) => (*last).to_string(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    };
    format!("Choose {list} for this key.")
}

/// Signs a prehash with RFC 6979 ECDSA and returns the DER signature.
macro_rules! ecdsa_sign {
    ($curve:ty, $secret:expr, $digest:expr) => {{
        use signature::hazmat::PrehashSigner;
        let signer = ecdsa::SigningKey::<$curve>::from($secret);
        let sig: ecdsa::Signature<$curve> = signer
            .sign_prehash($digest)
            .map_err(|_| KeyError::Unsupported("This EC key couldn't sign.".into()))?;
        sig.to_der().as_bytes().to_vec()
    }};
}

impl PrivateKey {
    /// A new key from the system's random number generator.
    pub fn generate(alg: KeyAlgorithm) -> Result<PrivateKey, KeyError> {
        let rng = |_| KeyError::Rng;
        Ok(match alg {
            KeyAlgorithm::Rsa(bits) => {
                let key =
                    rsa::PrivateKey::new(&mut SysRng, bits as usize).map_err(|e| match e {
                        rsa::Error::Rng => KeyError::Rng,
                        _ => KeyError::Unsupported(format!(
                            "Rusty ASN.1 can't generate {bits}-bit RSA keys."
                        )),
                    })?;
                PrivateKey::Rsa(Box::new(key))
            }
            KeyAlgorithm::P256 => {
                PrivateKey::P256(p256::SecretKey::try_generate_from_rng(&mut SysRng).map_err(rng)?)
            }
            KeyAlgorithm::P384 => {
                PrivateKey::P384(p384::SecretKey::try_generate_from_rng(&mut SysRng).map_err(rng)?)
            }
            KeyAlgorithm::P521 => {
                PrivateKey::P521(p521::SecretKey::try_generate_from_rng(&mut SysRng).map_err(rng)?)
            }
            KeyAlgorithm::Secp256k1 => PrivateKey::Secp256k1(
                k256::SecretKey::try_generate_from_rng(&mut SysRng).map_err(rng)?,
            ),
            KeyAlgorithm::Ed25519 => PrivateKey::Ed25519(
                ed25519_dalek::SigningKey::try_generate_from_rng(&mut SysRng).map_err(rng)?,
            ),
        })
    }

    /// Reads an unencrypted key: PKCS#8 (v1 or v2), PKCS#1, SEC1 or a
    /// traditional DSA key. An EncryptedPrivateKeyInfo gives `Encrypted`.
    pub fn from_der(der: &[u8]) -> Result<ParsedKey, KeyError> {
        let parsed = |key, format| Ok(ParsedKey { key, format });
        if let Ok(info) = pkcs8::PrivateKeyInfoRef::from_der(der) {
            return parsed(from_pkcs8(&info, der)?, KeyFormat::Pkcs8);
        }
        if is_encrypted_pkcs8(der) {
            return Err(KeyError::Encrypted);
        }
        if let Ok(pkcs1) = rsa::pkcs1::RsaPrivateKeyRef::from_der(der) {
            let key = rsa::PrivateKey::try_from(pkcs1)
                .map_err(|_| unreadable("its RSA key is damaged or unsupported"))?;
            return parsed(PrivateKey::Rsa(Box::new(key)), KeyFormat::Pkcs1);
        }
        if let Some(sec1) = Sec1::read(der) {
            return parsed(from_sec1(&sec1, der)?, KeyFormat::Sec1);
        }
        if let Some(key) = from_dsa_traditional(der) {
            return parsed(key, KeyFormat::DsaTraditional);
        }
        Err(unreadable(NOT_A_KEY))
    }

    /// Reads a PEM block labelled `PRIVATE KEY`, `RSA PRIVATE KEY`,
    /// `EC PRIVATE KEY` or `DSA PRIVATE KEY`.
    pub fn from_pem_block(block: &PemBlock) -> Result<ParsedKey, KeyError> {
        if block.label == "ENCRYPTED PRIVATE KEY" || has_encrypted_header(block) {
            return Err(KeyError::Encrypted);
        }
        check_key_label(&block.label)?;
        PrivateKey::from_der(&block.der)
    }

    /// Reads an EncryptedPrivateKeyInfo with its password; any other key is
    /// read as by `from_der`.
    pub fn from_der_with_password(der: &[u8], password: &str) -> Result<ParsedKey, KeyError> {
        let Some((algorithm, ciphertext)) = encrypted_pkcs8(der) else {
            return PrivateKey::from_der(der);
        };
        let plain = pbe::decrypt(&algorithm, password, ciphertext)?;
        // A wrong password that happens to leave valid padding gives noise.
        if pkcs8::PrivateKeyInfoRef::from_der(&plain).is_err() {
            return Err(KeyError::WrongPassword);
        }
        Ok(ParsedKey {
            key: PrivateKey::from_der(&plain)?.key,
            format: KeyFormat::EncryptedPkcs8,
        })
    }

    /// Reads a PEM block with its password: `ENCRYPTED PRIVATE KEY`, or a
    /// key with `Proc-Type: 4,ENCRYPTED` and `DEK-Info` headers. Any other
    /// block is read as by `from_pem_block`.
    pub fn from_pem_block_with_password(
        block: &PemBlock,
        password: &str,
    ) -> Result<ParsedKey, KeyError> {
        if block.label == "ENCRYPTED PRIVATE KEY" {
            return PrivateKey::from_der_with_password(&block.der, password);
        }
        if !has_encrypted_header(block) {
            return PrivateKey::from_pem_block(block);
        }
        check_key_label(&block.label)?;
        let dek_info = block
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("DEK-Info"))
            .map(|(_, value)| value.as_str())
            .ok_or_else(|| unreadable("it is marked encrypted but names no cipher"))?;
        let plain = pbe::decrypt_dek_info(dek_info, password, &block.der)?;
        if !is_one_sequence(&plain) {
            return Err(KeyError::WrongPassword);
        }
        Ok(ParsedKey {
            key: PrivateKey::from_der(&plain)?.key,
            format: KeyFormat::EncryptedPem,
        })
    }

    /// An EncryptedPrivateKeyInfo under PBES2 (PBKDF2-HMAC-SHA256 with
    /// `PBES2_ITERATIONS` rounds, AES-256-CBC).
    pub fn to_encrypted_pkcs8_der(&self, password: &str) -> Result<Vec<u8>, KeyError> {
        self.to_encrypted_pkcs8_der_with(password, pbe::PBES2_ITERATIONS)
    }

    /// `to_encrypted_pkcs8_der` with a chosen number of PBKDF2 rounds. A
    /// verify-only SEC1 or traditional DSA key is wrapped in PKCS#8 first.
    pub fn to_encrypted_pkcs8_der_with(
        &self,
        password: &str,
        iterations: u32,
    ) -> Result<Vec<u8>, KeyError> {
        let plain = self.export_pkcs8_der()?;
        let (algorithm, ciphertext) = pbe::encrypt_pbes2(password, &plain, iterations)?;
        Ok(der_write::seq(&[
            &algorithm.to_der(),
            &der_write::octet_string(&ciphertext),
        ]))
    }

    /// The PrivateKeyInfo an encrypted export holds: `to_pkcs8_der`, with a
    /// verify-only SEC1 or traditional DSA key wrapped in PKCS#8 first.
    pub(crate) fn export_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        match self {
            PrivateKey::VerifyOnly { label, der, .. } if label == "EC PRIVATE KEY" => {
                sec1_to_pkcs8(der)
            }
            PrivateKey::VerifyOnly { label, der, .. } if label == "DSA PRIVATE KEY" => {
                dsa_to_pkcs8(der)
            }
            _ => self.to_pkcs8_der(),
        }
    }

    /// The public key, when known.
    pub fn spki(&self) -> Option<Spki> {
        let doc = match self {
            PrivateKey::Rsa(k) => k.to_public_key().to_public_key_der(),
            PrivateKey::P256(k) => k.public_key().to_public_key_der(),
            PrivateKey::P384(k) => k.public_key().to_public_key_der(),
            PrivateKey::P521(k) => k.public_key().to_public_key_der(),
            PrivateKey::Secp256k1(k) => k.public_key().to_public_key_der(),
            PrivateKey::Ed25519(k) => k.verifying_key().to_public_key_der(),
            PrivateKey::VerifyOnly { spki, .. } => return spki.clone(),
        };
        spki_from_der(doc.ok()?.as_bytes())
    }

    /// "RSA 2048", "EC P-256", "Ed25519", "DSA 2048", …
    pub fn describe(&self) -> String {
        match self {
            PrivateKey::Rsa(_) => self.spki().map_or_else(|| "RSA".into(), |s| s.describe()),
            PrivateKey::P256(_) => "EC P-256".into(),
            PrivateKey::P384(_) => "EC P-384".into(),
            PrivateKey::P521(_) => "EC P-521".into(),
            PrivateKey::Secp256k1(_) => "EC secp256k1".into(),
            PrivateKey::Ed25519(_) => "Ed25519".into(),
            PrivateKey::VerifyOnly {
                spki: Some(spki), ..
            } => spki.describe(),
            PrivateKey::VerifyOnly { kind, .. } => match kind {
                KeyKind::Rsa { bits } => format!("RSA {bits}"),
                KeyKind::Ec { curve } => format!("EC {}", curve.name()),
                KeyKind::Ed25519 => "Ed25519".into(),
                KeyKind::Ed448 => "Ed448".into(),
                KeyKind::X25519 => "X25519".into(),
                KeyKind::X448 => "X448".into(),
                KeyKind::Dsa { .. } => "DSA".into(),
                KeyKind::Unknown { oid } => format!("Unknown key ({oid})"),
            },
        }
    }

    /// The key family named when a verify-only key is asked to sign.
    fn family(&self) -> String {
        match self {
            PrivateKey::VerifyOnly { kind, .. } => match kind {
                KeyKind::Rsa { .. } => "RSA".into(),
                KeyKind::Ec { curve } => curve.name(),
                KeyKind::Dsa { .. } => "DSA".into(),
                KeyKind::Unknown { oid } => oid.clone(),
                _ => self.describe(),
            },
            _ => self.describe(),
        }
    }

    pub fn can_sign(&self) -> bool {
        !matches!(self, PrivateKey::VerifyOnly { .. })
    }

    pub fn default_hash(&self) -> Option<SigHash> {
        match self {
            PrivateKey::Rsa(_) | PrivateKey::P256(_) | PrivateKey::Secp256k1(_) => {
                Some(SigHash::Sha256)
            }
            PrivateKey::P384(_) => Some(SigHash::Sha384),
            PrivateKey::P521(_) => Some(SigHash::Sha512),
            PrivateKey::Ed25519(_) | PrivateKey::VerifyOnly { .. } => None,
        }
    }

    /// The hashes this key signs with; empty for Ed25519 and verify-only keys.
    pub fn hashes(&self) -> &'static [SigHash] {
        match self {
            PrivateKey::Rsa(_)
            | PrivateKey::P256(_)
            | PrivateKey::P384(_)
            | PrivateKey::Secp256k1(_) => &SigHash::ALL,
            PrivateKey::P521(_) => &P521_HASHES,
            PrivateKey::Ed25519(_) | PrivateKey::VerifyOnly { .. } => &[],
        }
    }

    /// The AlgorithmIdentifier [`PrivateKey::sign`] writes for `hash`, without
    /// signing. `None` means the key's [`PrivateKey::default_hash`]; Ed25519
    /// takes no hash, so it refuses `Some`.
    pub fn signature_algorithm(&self, hash: Option<SigHash>) -> Result<AlgorithmId, KeyError> {
        if !self.can_sign() {
            // An unknown key's family is its OID, read from the file.
            return Err(KeyError::CantSign(crate::escape_text(&self.family())));
        }
        if let PrivateKey::Ed25519(_) = self {
            if hash.is_some() {
                return Err(KeyError::Unsupported(ED25519_NO_HASH.into()));
            }
            return Ok(AlgorithmId {
                oid: oids::ED25519,
                params: None,
            });
        }
        let Some(hash) = hash
            .or(self.default_hash())
            .filter(|h| self.hashes().contains(h))
        else {
            return Err(KeyError::Unsupported(choose_hash(self.hashes())));
        };
        Ok(match self {
            PrivateKey::Rsa(_) => AlgorithmId {
                oid: match hash {
                    SigHash::Sha256 => oids::SHA256_WITH_RSA,
                    SigHash::Sha384 => oids::SHA384_WITH_RSA,
                    SigHash::Sha512 => oids::SHA512_WITH_RSA,
                },
                params: Some(der_write::null()),
            },
            _ => AlgorithmId {
                oid: match hash {
                    SigHash::Sha256 => oids::ECDSA_WITH_SHA256,
                    SigHash::Sha384 => oids::ECDSA_WITH_SHA384,
                    SigHash::Sha512 => oids::ECDSA_WITH_SHA512,
                },
                // RFC 5758 §3.2: no parameters, not even NULL.
                params: None,
            },
        })
    }

    /// Signs `message`: RSA PKCS#1 v1.5 or ECDSA with `hash` (`None`: the
    /// key's default hash), or Ed25519 (which takes no `hash`). The
    /// algorithm is the one [`PrivateKey::signature_algorithm`] gives.
    pub fn sign(&self, message: &[u8], hash: Option<SigHash>) -> Result<Signed, KeyError> {
        let algorithm = self.signature_algorithm(hash)?;
        let signed = |signature| Signed {
            algorithm: algorithm.clone(),
            signature,
        };
        if let PrivateKey::Ed25519(k) = self {
            use signature::Signer;
            return Ok(signed(k.sign(message).to_bytes().to_vec()));
        }
        let hash = sig_hash_of(&algorithm).expect("an RSA or ECDSA algorithm names its hash");
        let digest = match hash {
            SigHash::Sha256 => Sha256::digest(message).to_vec(),
            SigHash::Sha384 => Sha384::digest(message).to_vec(),
            SigHash::Sha512 => Sha512::digest(message).to_vec(),
        };
        Ok(signed(match self {
            PrivateKey::Rsa(k) => {
                use rsa::Pkcs1v15Sign;
                let scheme = match hash {
                    SigHash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
                    SigHash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
                    SigHash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
                };
                // The random number generator blinds the private-key operation.
                k.sign_with_rng(&mut SysRng, scheme, &digest)
                    .map_err(|e| match e {
                        rsa::Error::Rng => KeyError::Rng,
                        _ => KeyError::Unsupported("This RSA key couldn't sign.".into()),
                    })?
            }
            PrivateKey::P256(k) => ecdsa_sign!(p256::NistP256, k, &digest),
            PrivateKey::P384(k) => ecdsa_sign!(p384::NistP384, k, &digest),
            PrivateKey::P521(k) => ecdsa_sign!(p521::NistP521, k, &digest),
            PrivateKey::Secp256k1(k) => ecdsa_sign!(k256::Secp256k1, k, &digest),
            PrivateKey::Ed25519(_) | PrivateKey::VerifyOnly { .. } => {
                unreachable!("handled above")
            }
        }))
    }

    /// PKCS#8 PrivateKeyInfo; a verify-only key gives the DER it was read from.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let doc = match self {
            PrivateKey::Rsa(k) => k.to_pkcs8_der(),
            PrivateKey::P256(k) => k.to_pkcs8_der(),
            PrivateKey::P384(k) => k.to_pkcs8_der(),
            PrivateKey::P521(k) => k.to_pkcs8_der(),
            PrivateKey::Secp256k1(k) => k.to_pkcs8_der(),
            PrivateKey::Ed25519(k) => k.to_pkcs8_der(),
            PrivateKey::VerifyOnly { der, .. } => return Ok(der.clone()),
        };
        let doc = doc.map_err(|_| KeyError::Unsupported(ENCODE_FAILED.into()))?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    /// The PEM the key is stored as: `PRIVATE KEY` (PKCS#8), or a verify-only
    /// key's original label and bytes.
    pub fn storage_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        let label = match self {
            PrivateKey::VerifyOnly { label, .. } => label.as_str(),
            _ => "PRIVATE KEY",
        };
        Ok(secret_pem(label, &self.to_pkcs8_der()?))
    }
}

/// PEM like `pem::encode`, built in `Zeroizing` buffers sized up front so no
/// copy of the key is left behind by a reallocation.
pub(crate) fn secret_pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    use base64ct::{Base64, Encoding};
    let b64_len = Base64::encoded_len(der);
    let mut b64 = Zeroizing::new(vec![0u8; b64_len]);
    let text = Base64::encode(der, &mut b64).expect("buffer sized by encoded_len");
    let begin = format!("-----BEGIN {label}-----\n");
    let end = format!("-----END {label}-----\n");
    let capacity = begin.len() + b64_len + b64_len.div_ceil(64) + end.len();
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    out.push_str(&begin);
    for chunk in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("Base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&end);
    debug_assert_eq!(out.len(), capacity);
    out
}

fn spki_from_der(der: &[u8]) -> Option<Spki> {
    let mut r = DerReader::new(der);
    let tlv = r.read().ok()?;
    r.expect_end().ok()?;
    Spki::from_tlv(&tlv).ok()
}

/// An SPKI rebuilt from a key's own algorithm identifier and public key bits.
fn rebuild_spki(algorithm: &AlgorithmId, public_key: &[u8]) -> Option<Spki> {
    spki_from_der(&der_write::seq(&[
        &algorithm.to_der(),
        &der_write::bit_string(0, public_key),
    ]))
}

/// The kind named by an algorithm identifier alone. `Spki::kind` reads only
/// the algorithm for every key type but RSA, and RSA keys never get here.
fn kind_of(algorithm: &AlgorithmId) -> KeyKind {
    Spki {
        der: Vec::new(),
        algorithm: algorithm.clone(),
        key: Vec::new(),
    }
    .kind()
}

/// The named curve in EC parameters.
fn named_curve(params: Option<&[u8]>) -> Result<ObjectIdentifier, KeyError> {
    let raw = params.ok_or_else(|| unreadable(NO_CURVE))?;
    let mut r = DerReader::new(raw);
    let tlv = r.read().map_err(|_| unreadable(NO_CURVE))?;
    if tlv.tag == 0x30 {
        return Err(unreadable(EXPLICIT_CURVE));
    }
    r.expect_end().map_err(|_| unreadable(NO_CURVE))?;
    der_util::oid(&tlv).map_err(|_| unreadable(NO_CURVE))
}

/// The signing key on one of the four supported curves, read from a PKCS#8
/// or SEC1 document; `None` for any other curve.
fn ec_signing_key(
    curve: &ObjectIdentifier,
    der: &[u8],
    format: KeyFormat,
) -> Option<Result<PrivateKey, KeyError>> {
    macro_rules! parse {
        ($secret:ty, $variant:ident) => {{
            let key = match format {
                KeyFormat::Sec1 => <$secret>::from_sec1_der(der).ok(),
                _ => <$secret>::from_pkcs8_der(der).ok(),
            };
            key.map(PrivateKey::$variant)
                .ok_or_else(|| unreadable("its EC key is damaged"))
        }};
    }
    Some(if *curve == oids::CURVE_P256 {
        parse!(p256::SecretKey, P256)
    } else if *curve == oids::CURVE_P384 {
        parse!(p384::SecretKey, P384)
    } else if *curve == oids::CURVE_P521 {
        parse!(p521::SecretKey, P521)
    } else if *curve == oids::CURVE_SECP256K1 {
        parse!(k256::SecretKey, Secp256k1)
    } else {
        return None;
    })
}

fn from_pkcs8(info: &pkcs8::PrivateKeyInfoRef<'_>, der: &[u8]) -> Result<PrivateKey, KeyError> {
    let algorithm = pkcs8_algorithm(der).ok_or_else(|| unreadable(NOT_A_KEY))?;
    let oid = algorithm.oid;
    if oid == oids::RSA_ENCRYPTION {
        let key = rsa::PrivateKey::try_from(info.clone())
            .map_err(|_| unreadable("its RSA key is damaged or unsupported"))?;
        return Ok(PrivateKey::Rsa(Box::new(key)));
    }
    if oid == oids::ED25519 {
        let key = ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map_err(|_| unreadable("its Ed25519 key is damaged"))?;
        return Ok(PrivateKey::Ed25519(key));
    }
    let mut public_key = info.public_key.as_ref().and_then(|b| b.as_bytes());
    if oid == oids::EC_PUBLIC_KEY {
        let curve = named_curve(algorithm.params.as_deref())?;
        if let Some(result) = ec_signing_key(&curve, der, KeyFormat::Pkcs8) {
            return result;
        }
        // OpenSSL keeps the public key in the inner ECPrivateKey.
        if public_key.is_none() {
            public_key = Sec1::read(info.private_key.as_bytes()).and_then(|s| s.public_key);
        }
    }
    Ok(verify_only(&algorithm, public_key, "PRIVATE KEY", der))
}

fn verify_only(
    algorithm: &AlgorithmId,
    public_key: Option<&[u8]>,
    label: &str,
    der: &[u8],
) -> PrivateKey {
    let spki = public_key.and_then(|pk| rebuild_spki(algorithm, pk));
    PrivateKey::VerifyOnly {
        kind: spki.as_ref().map_or_else(|| kind_of(algorithm), Spki::kind),
        spki,
        label: label.into(),
        der: Zeroizing::new(der.to_vec()),
    }
}

/// The AlgorithmIdentifier of a PrivateKeyInfo, with its raw parameters.
fn pkcs8_algorithm(der: &[u8]) -> Option<AlgorithmId> {
    let mut r = DerReader::new(der);
    let seq = r.read_tag(0x30).ok()?;
    let mut s = DerReader::sub(&seq);
    s.read_tag(0x02).ok()?;
    read_algorithm(&s.read().ok()?).ok()
}

/// SEQUENCE { AlgorithmIdentifier, OCTET STRING }: an EncryptedPrivateKeyInfo,
/// as its algorithm and ciphertext.
fn encrypted_pkcs8(der: &[u8]) -> Option<(AlgorithmId, &[u8])> {
    let mut r = DerReader::new(der);
    let seq = r.read_tag(0x30).ok()?;
    r.expect_end().ok()?;
    let mut s = DerReader::sub(&seq);
    let algorithm = read_algorithm(&s.read().ok()?).ok()?;
    let ciphertext = s.read_tag(0x04).ok()?.value;
    s.expect_end().ok()?;
    Some((algorithm, ciphertext))
}

fn is_encrypted_pkcs8(der: &[u8]) -> bool {
    encrypted_pkcs8(der).is_some()
}

/// `Proc-Type: 4,ENCRYPTED`.
fn has_encrypted_header(block: &PemBlock) -> bool {
    block.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("Proc-Type")
            && value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("ENCRYPTED"))
    })
}

fn check_key_label(label: &str) -> Result<(), KeyError> {
    match label {
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => Ok(()),
        // The label is file text.
        other => Err(KeyError::Unreadable(format!(
            "a {} block isn't a private key",
            crate::escape_text(other)
        ))),
    }
}

/// Exactly one DER SEQUENCE, as every unencrypted key is.
fn is_one_sequence(der: &[u8]) -> bool {
    let mut r = DerReader::new(der);
    r.read_tag(0x30).is_ok() && r.expect_end().is_ok()
}

/// A TLV built in a `Zeroizing` buffer sized up front, for key material.
fn secret_tlv(tag: u8, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let header = asn1_core::encode::encode_length(len);
    let mut out = Zeroizing::new(Vec::with_capacity(1 + header.len() + len));
    out.push(tag);
    out.extend_from_slice(&header);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// PrivateKeyInfo v1 around a key: SEQUENCE { 0, algorithm, OCTET STRING }.
fn wrap_pkcs8(algorithm: &AlgorithmId, private_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let octets = secret_tlv(0x04, &[private_key]);
    secret_tlv(
        0x30,
        &[&der_write::uint(&[0]), &algorithm.to_der(), &octets],
    )
}

/// An RFC 5915 ECPrivateKey (with a named curve) as PKCS#8.
fn sec1_to_pkcs8(der: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let sec1 = Sec1::read(der).ok_or_else(|| KeyError::Unsupported(ENCODE_FAILED.into()))?;
    let curve = named_curve(sec1.curve.map(|t| t.value))?;
    let algorithm = AlgorithmId {
        oid: oids::EC_PUBLIC_KEY,
        params: Some(der_write::oid(&curve)),
    };
    Ok(wrap_pkcs8(&algorithm, der))
}

/// OpenSSL's traditional DSA key as PKCS#8: the parameters move to the
/// algorithm and the private key is the INTEGER x.
fn dsa_to_pkcs8(der: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let read = || {
        let mut r = DerReader::new(der);
        let seq = r.read_tag(0x30).ok()?;
        let mut s = DerReader::sub(&seq);
        s.read_tag(0x02).ok()?;
        let mut ints = Vec::with_capacity(5);
        for _ in 0..5 {
            ints.push(s.read_tag(0x02).ok()?);
        }
        Some(ints)
    };
    let ints = read().ok_or_else(|| KeyError::Unsupported(ENCODE_FAILED.into()))?;
    let algorithm = AlgorithmId {
        oid: oids::DSA,
        params: Some(der_write::seq(&[ints[0].raw, ints[1].raw, ints[2].raw])),
    };
    Ok(wrap_pkcs8(&algorithm, ints[4].raw))
}

/// The fields of an RFC 5915 ECPrivateKey this module needs.
struct Sec1<'a> {
    curve: Option<Tlv<'a>>,
    public_key: Option<&'a [u8]>,
}

impl<'a> Sec1<'a> {
    fn read(der: &'a [u8]) -> Option<Sec1<'a>> {
        let mut r = DerReader::new(der);
        let seq = r.read_tag(0x30).ok()?;
        r.expect_end().ok()?;
        let mut s = DerReader::sub(&seq);
        if s.read_tag(0x02).ok()?.value != [1] {
            return None;
        }
        s.read_tag(0x04).ok()?;
        let curve = s.read_optional(0xA0).ok()?;
        let public_key = match s.read_optional(0xA1).ok()? {
            Some(tagged) => {
                let mut t = DerReader::sub(&tagged);
                let (unused, bits) = der_util::bit_string(&t.read().ok()?).ok()?;
                t.expect_end().ok()?;
                if unused != 0 {
                    return None;
                }
                Some(bits)
            }
            None => None,
        };
        s.expect_end().ok()?;
        Some(Sec1 { curve, public_key })
    }
}

fn from_sec1(sec1: &Sec1<'_>, der: &[u8]) -> Result<PrivateKey, KeyError> {
    let curve = named_curve(sec1.curve.map(|t| t.value))?;
    if let Some(result) = ec_signing_key(&curve, der, KeyFormat::Sec1) {
        return result;
    }
    let algorithm = AlgorithmId {
        oid: oids::EC_PUBLIC_KEY,
        params: Some(der_write::oid(&curve)),
    };
    Ok(verify_only(
        &algorithm,
        sec1.public_key,
        "EC PRIVATE KEY",
        der,
    ))
}

/// OpenSSL's traditional DSA key: SEQUENCE { 0, p, q, g, y, x }.
fn from_dsa_traditional(der: &[u8]) -> Option<PrivateKey> {
    let mut r = DerReader::new(der);
    let seq = r.read_tag(0x30).ok()?;
    r.expect_end().ok()?;
    let mut s = DerReader::sub(&seq);
    if s.read_tag(0x02).ok()?.value != [0] {
        return None;
    }
    let mut ints = Vec::with_capacity(5);
    for _ in 0..5 {
        ints.push(s.read_tag(0x02).ok()?);
    }
    s.expect_end().ok()?;
    let [p, q, g, y, _x] = ints.as_slice() else {
        return None;
    };
    let algorithm = AlgorithmId {
        oid: oids::DSA,
        params: Some(der_write::seq(&[p.raw, q.raw, g.raw])),
    };
    Some(verify_only(&algorithm, Some(y.raw), "DSA PRIVATE KEY", der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::SigHash;
    use crate::der_write;
    use crate::pem;
    use crate::sig::{self, SigOutcome};
    use crate::test_util::{fixture, fixture_path};

    /// Text from a file reaches a message escaped exactly once.
    #[test]
    fn messages_escape_file_text_once() {
        let block = pem::PemBlock {
            label: "x\\\u{202e}y".into(),
            headers: Vec::new(),
            der: vec![0x30, 0x00].into(),
        };
        assert_eq!(
            PrivateKey::from_pem_block(&block).unwrap_err().to_string(),
            r"This key can't be read: a x\\\E2\80\AEy block isn't a private key."
        );
    }

    fn raw(name: &str) -> Vec<u8> {
        std::fs::read(fixture_path(&format!("m3/{name}"))).unwrap()
    }

    fn load(name: &str) -> Result<ParsedKey, KeyError> {
        let bytes = raw(name);
        if name.ends_with(".der") {
            PrivateKey::from_der(&bytes)
        } else {
            let blocks = pem::parse_blocks(&bytes).unwrap();
            PrivateKey::from_pem_block(&blocks[0])
        }
    }

    fn signs_and_verifies(key: &PrivateKey, hash: Option<SigHash>) {
        let s = key.sign(b"tbs", hash).unwrap();
        let spki = key.spki().unwrap();
        assert_eq!(
            sig::verify(&s.algorithm, b"tbs", &s.signature, &spki, None),
            SigOutcome::Valid,
            "{} with {hash:?}",
            key.describe()
        );
    }

    #[test]
    fn generate_each_algorithm_signs_and_verifies() {
        let cases = [
            (KeyAlgorithm::Rsa(2048), "RSA 2048"),
            (KeyAlgorithm::P256, "EC P-256"),
            (KeyAlgorithm::P384, "EC P-384"),
            (KeyAlgorithm::P521, "EC P-521"),
            (KeyAlgorithm::Secp256k1, "EC secp256k1"),
            (KeyAlgorithm::Ed25519, "Ed25519"),
        ];
        for (alg, description) in cases {
            let key = PrivateKey::generate(alg).unwrap();
            assert_eq!(key.describe(), description);
            assert!(key.can_sign());
            signs_and_verifies(&key, key.default_hash());
        }
        let p256 = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        signs_and_verifies(&p256, Some(SigHash::Sha512));
    }

    #[test]
    #[ignore = "RSA 4096 generation is slow in debug builds; run in Task 16"]
    fn generate_rsa_4096_signs() {
        let key = PrivateKey::generate(KeyAlgorithm::Rsa(4096)).unwrap();
        assert_eq!(key.describe(), "RSA 4096");
        signs_and_verifies(&key, Some(SigHash::Sha512));
    }

    #[test]
    fn every_hash_a_key_offers_verifies() {
        let rsa = load("rsa2048.key").unwrap().key;
        let p521 = load("p521.key").unwrap().key;
        for key in [&rsa, &p521] {
            for &h in key.hashes() {
                signs_and_verifies(key, Some(h));
            }
        }
        assert_eq!(rsa.hashes(), &SigHash::ALL);
        assert_eq!(p521.hashes(), &[SigHash::Sha384, SigHash::Sha512]);
    }

    #[test]
    fn parses_openssl_keys() {
        let cases = [
            ("rsa2048.key", "rsa2048.pub", KeyFormat::Pkcs8),
            ("rsa2048-pkcs1.key", "rsa2048.pub", KeyFormat::Pkcs1),
            ("p256.key", "p256.pub", KeyFormat::Pkcs8),
            ("p256-sec1.key", "p256.pub", KeyFormat::Sec1),
            ("p256.der", "p256.pub", KeyFormat::Pkcs8),
            ("p384.key", "p384.pub", KeyFormat::Pkcs8),
            ("p521.key", "p521.pub", KeyFormat::Pkcs8),
            ("secp256k1.key", "secp256k1.pub", KeyFormat::Pkcs8),
            ("ed25519.key", "ed25519.pub", KeyFormat::Pkcs8),
        ];
        for (key_file, pub_file, format) in cases {
            let parsed = load(key_file).unwrap_or_else(|e| panic!("{key_file}: {e}"));
            assert_eq!(parsed.format, format, "{key_file}");
            assert_eq!(
                parsed.key.spki().unwrap().der,
                fixture(&format!("m3/{pub_file}")),
                "{key_file}"
            );
            assert!(parsed.key.can_sign(), "{key_file}");
            signs_and_verifies(&parsed.key, parsed.key.default_hash());
        }
    }

    #[test]
    fn verify_only_keys() {
        let dsa = load("dsa2048.key").unwrap();
        assert_eq!(dsa.format, KeyFormat::Pkcs8);
        assert!(!dsa.key.can_sign());
        assert_eq!(dsa.key.describe(), "DSA");
        assert!(dsa.key.hashes().is_empty());
        assert_eq!(dsa.key.default_hash(), None);
        let e = dsa.key.sign(b"tbs", Some(SigHash::Sha256)).unwrap_err();
        assert_eq!(e, KeyError::CantSign("DSA".into()));
        assert_eq!(
            e.to_string(),
            "Rusty ASN.1 can only verify with DSA keys, not sign."
        );

        let bp = load("brainpool256-sec1.key").unwrap();
        assert_eq!(bp.format, KeyFormat::Sec1);
        assert_eq!(bp.key.describe(), "EC brainpoolP256r1");
        assert!(bp.key.spki().is_some());
        assert_eq!(
            bp.key.sign(b"tbs", None).unwrap_err(),
            KeyError::CantSign("brainpoolP256r1".into())
        );
        assert!(
            bp.key
                .storage_pem()
                .unwrap()
                .starts_with("-----BEGIN EC PRIVATE KEY-----\n")
        );
        assert_eq!(
            *bp.key.to_pkcs8_der().unwrap(),
            pem_der("brainpool256-sec1.key")
        );

        // The PKCS#8 form carries the public key inside its ECPrivateKey.
        let bp8 = load("brainpool256.key").unwrap();
        assert_eq!(bp8.format, KeyFormat::Pkcs8);
        assert_eq!(bp8.key.spki(), bp.key.spki());

        let ed448 = load("ed448.key").unwrap();
        assert_eq!(ed448.key.describe(), "Ed448");
        assert_eq!(
            ed448.key.sign(b"tbs", None).unwrap_err(),
            KeyError::CantSign("Ed448".into())
        );
    }

    fn pem_der(name: &str) -> Vec<u8> {
        pem::parse_blocks(&raw(name))
            .unwrap()
            .remove(0)
            .der
            .to_vec()
    }

    #[test]
    fn dsa_traditional_keys_are_verify_only() {
        let mut p = vec![0xC5u8; 256];
        p[255] = 0x01;
        let ints = [
            der_write::uint(&[0]),
            der_write::uint(&p),
            der_write::uint(&[0x9B; 32]),
            der_write::uint(&[0x47; 256]),
            der_write::uint(&[0x31; 256]),
            der_write::uint(&[0x2A; 32]),
        ];
        let parts: Vec<&[u8]> = ints.iter().map(Vec::as_slice).collect();
        let der = der_write::seq(&parts);
        let block = pem::PemBlock {
            label: "DSA PRIVATE KEY".into(),
            headers: vec![],
            der: der.clone().into(),
        };
        let parsed = PrivateKey::from_pem_block(&block).unwrap();
        assert_eq!(parsed.format, KeyFormat::DsaTraditional);
        assert!(!parsed.key.can_sign());
        assert_eq!(parsed.key.describe(), "DSA 2048");
        assert_eq!(*parsed.key.to_pkcs8_der().unwrap(), der);
        assert!(
            parsed
                .key
                .storage_pem()
                .unwrap()
                .starts_with("-----BEGIN DSA PRIVATE KEY-----\n")
        );
    }

    #[test]
    fn pkcs8_round_trip() {
        for alg in [KeyAlgorithm::P256, KeyAlgorithm::Ed25519] {
            let key = PrivateKey::generate(alg).unwrap();
            let der = key.to_pkcs8_der().unwrap();
            let back = PrivateKey::from_der(&der).unwrap();
            assert_eq!(back.format, KeyFormat::Pkcs8);
            assert_eq!(back.key.spki(), key.spki());
            let pem_text = key.storage_pem().unwrap();
            assert!(pem_text.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let blocks = pem::parse_blocks(pem_text.as_bytes()).unwrap();
            assert_eq!(blocks[0].der, der);
        }
    }

    #[test]
    fn encrypted_input_is_reported() {
        for name in [
            "p256-enc-aes256.key",
            "p256-enc-des3-sha1.key",
            "p256-enc-scrypt.key",
            "p256-enc-pbe-sha1-3des.key",
            "rsa2048-dekinfo.key",
        ] {
            assert_eq!(load(name).err(), Some(KeyError::Encrypted), "{name}");
        }
        // Without its PEM label, the encrypted shape is still recognised.
        assert_eq!(
            PrivateKey::from_der(&pem_der("p256-enc-aes256.key")).err(),
            Some(KeyError::Encrypted)
        );
        assert_eq!(
            KeyError::Encrypted.to_string(),
            "This key is encrypted. Enter its password to import it."
        );
    }

    const ENCRYPTED: [&str; 5] = [
        "p256-enc-aes256.key",
        "p256-enc-des3-sha1.key",
        "p256-enc-scrypt.key",
        "p256-enc-pbe-sha1-3des.key",
        "rsa2048-dekinfo.key",
    ];

    fn load_with_password(name: &str, password: &str) -> Result<ParsedKey, KeyError> {
        let blocks = pem::parse_blocks(&raw(name)).unwrap();
        PrivateKey::from_pem_block_with_password(&blocks[0], password)
    }

    #[test]
    fn decrypts_openssl_encrypted_keys() {
        for name in ENCRYPTED {
            let parsed =
                load_with_password(name, "rusty-test").unwrap_or_else(|e| panic!("{name}: {e}"));
            let (public, format) = if name.starts_with("rsa") {
                ("rsa2048.pub", KeyFormat::EncryptedPem)
            } else {
                ("p256.pub", KeyFormat::EncryptedPkcs8)
            };
            assert_eq!(parsed.format, format, "{name}");
            assert_eq!(
                parsed.key.spki().unwrap().der,
                fixture(&format!("m3/{public}")),
                "{name}"
            );
        }
        // The DER of an EncryptedPrivateKeyInfo, without its PEM label.
        let parsed =
            PrivateKey::from_der_with_password(&pem_der("p256-enc-aes256.key"), "rusty-test")
                .unwrap();
        assert_eq!(parsed.format, KeyFormat::EncryptedPkcs8);
        // An unencrypted key needs no password.
        let plain = PrivateKey::from_der_with_password(&raw("p256.der"), "ignored").unwrap();
        assert_eq!(plain.format, KeyFormat::Pkcs8);
    }

    #[test]
    fn wrong_password_is_reported() {
        for name in ENCRYPTED {
            assert_eq!(
                load_with_password(name, "nope").err(),
                Some(KeyError::WrongPassword),
                "{name}"
            );
        }
    }

    /// An EncryptedPrivateKeyInfo under PBES2 with these KDF parameters.
    fn pbes2_info(kdf: &[u8]) -> Vec<u8> {
        let o = |s| der_write::oid(&ObjectIdentifier::new_unwrap(s));
        let aes = der_write::seq(&[
            &o("2.16.840.1.101.3.4.1.42"),
            &der_write::octet_string(&[0; 16]),
        ]);
        let alg = der_write::seq(&[&o("1.2.840.113549.1.5.13"), &der_write::seq(&[kdf, &aes])]);
        der_write::seq(&[&alg, &der_write::octet_string(&[0; 32])])
    }

    fn pbkdf2_kdf(iterations: u64) -> Vec<u8> {
        let o = |s| der_write::oid(&ObjectIdentifier::new_unwrap(s));
        der_write::seq(&[
            &o("1.2.840.113549.1.5.12"),
            &der_write::seq(&[
                &der_write::octet_string(&[1]),
                &der_write::uint_u64(iterations),
                &der_write::seq(&[&o("1.2.840.113549.2.9"), &der_write::null()]),
            ]),
        ])
    }

    fn scrypt_kdf(log_n: u32, r: u64, p: u64) -> Vec<u8> {
        der_write::seq(&[
            &der_write::oid(&ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11591.4.11")),
            &der_write::seq(&[
                &der_write::octet_string(&[1]),
                &der_write::uint_u64(1 << log_n),
                &der_write::uint_u64(r),
                &der_write::uint_u64(p),
            ]),
        ])
    }

    /// The refusal comes before any derivation: a slow derivation would
    /// blow the (generous) bound by hours.
    fn refused_at_once(der: &[u8]) -> String {
        let started = std::time::Instant::now();
        let e = PrivateKey::from_der_with_password(der, "pw").unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        match e {
            KeyError::Unsupported(m) => m,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn refuses_excessive_iterations_before_work() {
        assert_eq!(
            refused_at_once(&pbes2_info(&pbkdf2_kdf(2_000_000_000))),
            "This file asks for 2000000000 key-derivation rounds; Rusty ASN.1 stops at 10000000."
        );
        assert_eq!(
            refused_at_once(&pbes2_info(&pbkdf2_kdf(1 << 31))),
            "This file asks for 2147483648 key-derivation rounds; Rusty ASN.1 stops at 10000000."
        );
    }

    #[test]
    fn refuses_huge_scrypt() {
        const MEMORY: &str =
            "This file asks for more memory to derive its key than Rusty ASN.1 allows (256 MiB).";
        assert_eq!(refused_at_once(&pbes2_info(&scrypt_kdf(30, 8, 1))), MEMORY);
        // 128·r·N one step past 256 MiB, and p above 16.
        assert_eq!(refused_at_once(&pbes2_info(&scrypt_kdf(19, 8, 1))), MEMORY);
        assert_eq!(refused_at_once(&pbes2_info(&scrypt_kdf(10, 8, 17))), MEMORY);
    }

    #[test]
    fn encrypted_export_round_trip() {
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let der = key.to_encrypted_pkcs8_der("pw").unwrap();
        let back = PrivateKey::from_der_with_password(&der, "pw").unwrap();
        assert_eq!(back.format, KeyFormat::EncryptedPkcs8);
        assert_eq!(back.key.spki(), key.spki());

        let mut r = DerReader::new(&der);
        let mut info = DerReader::sub(&r.read_tag(0x30).unwrap());
        let alg = read_algorithm(&info.read().unwrap()).unwrap();
        assert_eq!(alg.oid.to_string(), "1.2.840.113549.1.5.13");
        let params = pkcs5::pbes2::Parameters::from_der(&alg.params.unwrap()).unwrap();
        assert_eq!(params.kdf.pbkdf2().unwrap().iteration_count, 600_000);
        assert_eq!(
            params.kdf.pbkdf2().unwrap().prf,
            pkcs5::pbes2::Pbkdf2Prf::HmacWithSha256
        );
        assert!(matches!(
            params.encryption,
            pkcs5::pbes2::EncryptionScheme::Aes256Cbc { .. }
        ));
    }

    #[test]
    fn verify_only_keys_export_encrypted() {
        // SEC1 and traditional DSA keys are wrapped in PKCS#8 first.
        let bp = load("brainpool256-sec1.key").unwrap().key;
        let der = bp.to_encrypted_pkcs8_der_with("pw", 1000).unwrap();
        let back = PrivateKey::from_der_with_password(&der, "pw").unwrap();
        assert_eq!(back.key.describe(), "EC brainpoolP256r1");
        assert_eq!(back.key.spki(), bp.spki());

        let dsa8 = load("dsa2048.key").unwrap().key;
        let der = dsa8.to_encrypted_pkcs8_der_with("pw", 1000).unwrap();
        let back = PrivateKey::from_der_with_password(&der, "pw").unwrap();
        assert_eq!(*back.key.to_pkcs8_der().unwrap(), pem_der("dsa2048.key"));

        let mut p = vec![0xC5u8; 256];
        p[255] = 0x01;
        let ints = [
            der_write::uint(&[0]),
            der_write::uint(&p),
            der_write::uint(&[0x9B; 32]),
            der_write::uint(&[0x47; 256]),
            der_write::uint(&[0x31; 256]),
            der_write::uint(&[0x2A; 32]),
        ];
        let parts: Vec<&[u8]> = ints.iter().map(Vec::as_slice).collect();
        let traditional = PrivateKey::from_der(&der_write::seq(&parts)).unwrap().key;
        let der = traditional.to_encrypted_pkcs8_der_with("pw", 1000).unwrap();
        let back = PrivateKey::from_der_with_password(&der, "pw").unwrap();
        assert_eq!(back.format, KeyFormat::EncryptedPkcs8);
        assert_eq!(back.key.describe(), "DSA");
        let expected = der_write::seq(&[
            &der_write::uint(&[0]),
            &der_write::seq(&[
                &der_write::oid(&oids::DSA),
                &der_write::seq(&[&ints[1], &ints[2], &ints[3]]),
            ]),
            &der_write::octet_string(&ints[5]),
        ]);
        assert_eq!(*back.key.to_pkcs8_der().unwrap(), expected);
    }

    #[test]
    fn encrypted_pem_needs_its_headers() {
        let mut block = pem::parse_blocks(&raw("rsa2048-dekinfo.key"))
            .unwrap()
            .remove(0);
        block.headers.retain(|(name, _)| name != "DEK-Info");
        assert!(matches!(
            PrivateKey::from_pem_block_with_password(&block, "rusty-test"),
            Err(KeyError::Unreadable(_))
        ));
        block.label = "CERTIFICATE".into();
        assert!(matches!(
            PrivateKey::from_pem_block_with_password(&block, "rusty-test"),
            Err(KeyError::Unreadable(_))
        ));
    }

    #[test]
    fn other_input_is_unreadable() {
        let cert = pem::PemBlock {
            label: "CERTIFICATE".into(),
            headers: vec![],
            der: vec![0x30, 0x00].into(),
        };
        let e = PrivateKey::from_pem_block(&cert).unwrap_err();
        assert_eq!(
            e,
            KeyError::Unreadable("a CERTIFICATE block isn't a private key".into())
        );
        assert_eq!(
            e.to_string(),
            "This key can't be read: a CERTIFICATE block isn't a private key."
        );

        let no_curve =
            der_write::seq(&[&der_write::uint(&[1]), &der_write::octet_string(&[7; 32])]);
        assert_eq!(
            PrivateKey::from_der(&no_curve).err(),
            Some(KeyError::Unreadable("it names no curve".into()))
        );
        assert!(matches!(
            PrivateKey::from_der(b"not a key"),
            Err(KeyError::Unreadable(_))
        ));
    }

    #[test]
    fn hash_choice_is_checked() {
        let ed = PrivateKey::generate(KeyAlgorithm::Ed25519).unwrap();
        assert!(ed.hashes().is_empty());
        assert_eq!(ed.default_hash(), None);
        assert_eq!(
            ed.sign(b"tbs", Some(SigHash::Sha256)).unwrap_err(),
            KeyError::Unsupported("Ed25519 keys sign without a separate hash.".into())
        );
        let p256 = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        // `None` is the key's default hash.
        assert_eq!(
            p256.signature_algorithm(None).unwrap().oid,
            oids::ECDSA_WITH_SHA256
        );
        signs_and_verifies(&p256, None);
        let p521 = load("p521.key").unwrap().key;
        assert_eq!(p521.default_hash(), Some(SigHash::Sha512));
        assert_eq!(
            p521.sign(b"tbs", Some(SigHash::Sha256)).unwrap_err(),
            KeyError::Unsupported("Choose SHA-384 or SHA-512 for this key.".into())
        );
    }

    #[test]
    fn algorithm_ids() {
        let rsa = load("rsa2048.key").unwrap().key;
        let s = rsa.sign(b"tbs", Some(SigHash::Sha256)).unwrap();
        assert_eq!(
            hex::encode(s.algorithm.to_der()),
            "300d06092a864886f70d01010b0500"
        );
        let p384 = load("p384.key").unwrap().key;
        let s = p384.sign(b"tbs", Some(SigHash::Sha384)).unwrap();
        assert_eq!(
            hex::encode(s.algorithm.to_der()),
            "300a06082a8648ce3d040303"
        );
        let ed = load("ed25519.key").unwrap().key;
        let s = ed.sign(b"tbs", None).unwrap();
        assert_eq!(hex::encode(s.algorithm.to_der()), "300506032b6570");
    }

    #[test]
    fn signature_algorithm_matches_sign() {
        let rsa = load("rsa2048.key").unwrap().key;
        let p521 = load("p521.key").unwrap().key;
        let ed = load("ed25519.key").unwrap().key;
        for (key, hash) in [
            (&rsa, None),
            (&rsa, Some(SigHash::Sha512)),
            (&p521, None),
            (&p521, Some(SigHash::Sha384)),
            (&ed, None),
        ] {
            assert_eq!(
                key.signature_algorithm(hash).unwrap(),
                key.sign(b"tbs", hash).unwrap().algorithm,
                "{} with {hash:?}",
                key.describe()
            );
        }
        assert_eq!(
            rsa.signature_algorithm(None).unwrap().oid,
            oids::SHA256_WITH_RSA
        );
        assert_eq!(
            p521.signature_algorithm(None).unwrap().oid,
            oids::ECDSA_WITH_SHA512
        );
        assert_eq!(
            p521.signature_algorithm(Some(SigHash::Sha256)).unwrap_err(),
            KeyError::Unsupported("Choose SHA-384 or SHA-512 for this key.".into())
        );
        let dsa = load("dsa2048.key").unwrap().key;
        assert!(matches!(
            dsa.signature_algorithm(None),
            Err(KeyError::CantSign(_))
        ));
    }

    #[test]
    fn key_parse_never_panics() {
        let der = raw("p256.der");
        for n in 0..der.len() {
            assert!(
                PrivateKey::from_der(&der[..n]).is_err(),
                "a {n}-byte prefix was read as a key"
            );
        }
        for i in 0..der.len() {
            let mut d = der.clone();
            d[i] ^= 0xFF;
            // Whatever a damaged key reads as must survive export and re-import.
            if let Ok(parsed) = PrivateKey::from_der(&d) {
                let exported = parsed.key.to_pkcs8_der().unwrap();
                let back = PrivateKey::from_der(&exported)
                    .unwrap_or_else(|e| panic!("byte {i}: re-import failed: {e}"));
                assert_eq!(back.key.spki(), parsed.key.spki(), "byte {i}");
            }
        }
    }

    #[test]
    fn debug_hides_key_material() {
        let key = PrivateKey::generate(KeyAlgorithm::P256).unwrap();
        let PrivateKey::P256(sk) = &key else {
            panic!("not P-256")
        };
        let scalar = hex::encode(sk.to_bytes());
        let shown = format!("{key:?}");
        assert_eq!(shown, "PrivateKey(EC P-256)");
        assert!(!shown.to_lowercase().contains(&scalar));
        let parsed = load("ed25519.key").unwrap();
        let shown = format!("{parsed:?}");
        assert!(shown.contains("PrivateKey(Ed25519)"), "{shown}");
    }

    #[test]
    fn labels() {
        let labels: Vec<&str> = KeyAlgorithm::CHOICES.iter().map(|a| a.label()).collect();
        assert_eq!(
            labels,
            [
                "RSA 2048",
                "RSA 3072",
                "RSA 4096",
                "EC P-256",
                "EC P-384",
                "EC P-521",
                "EC secp256k1",
                "Ed25519"
            ]
        );
        assert_eq!(KeyFormat::Pkcs8.label(), "PKCS#8");
        assert_eq!(KeyFormat::DsaTraditional.label(), "DSA (traditional)");
        assert_eq!(KeyFormat::EncryptedPem.label(), "Encrypted PEM");
    }
}
