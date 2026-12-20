//! Signature verification over the original signed bytes.
//!
//! Every path fails closed: a key that doesn't fit the algorithm, a malformed
//! key or signature, or unexpected algorithm parameters give `Invalid`, and an
//! algorithm or key this module can't check gives `Unsupported`. Only a
//! completed cryptographic check gives `Valid`.

use crate::alg::{AlgorithmId, read_algorithm, signature_algorithm_name};
use crate::cert::Certificate;
use crate::der_util::{self, DerReader};
use crate::key::{Curve, DsaParams, Spki, dsa_params};
use crate::oids;
use const_oid::ObjectIdentifier;
use crypto_bigint::BoxedUint;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use signature::hazmat::PrehashVerifier;

/// The result of checking one signature. `Unsupported` is never a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigOutcome {
    Valid,
    Invalid,
    Unsupported(String),
}

const BROKEN_HASH: &str = "MD5 and MD2 signatures are broken, so Rusty ASN.1 doesn't accept them.";
const DSA_NO_PARAMS: &str =
    "The DSA key has no parameters and none were inherited from its issuer.";
const DSA_SIZES: &str = "Rusty ASN.1 can check DSA keys only in the standard sizes \
     (1024/160, 2048/224, 2048/256 and 3072/256 bits).";
const RSA_TOO_SHORT: &str =
    "RSA keys shorter than 1024 bits are too weak, so Rusty ASN.1 doesn't accept them.";
const RSA_TOO_LONG: &str = "Rusty ASN.1 can't check RSA keys longer than 16384 bits.";
const RSA_BIG_EXPONENT: &str =
    "Rusty ASN.1 can't check RSA keys with a public exponent this large.";
const PSS_MGF_HASH: &str =
    "Rusty ASN.1 can't check RSASSA-PSS signatures whose mask uses a different hash.";
const EC_EXPLICIT: &str =
    "Rusty ASN.1 can't check signatures by EC keys with explicit curve parameters.";

/// Accepted RSA modulus sizes in bits. The upper bound keeps a crafted key
/// from making verification slow.
const RSA_MIN_BITS: usize = 1024;
const RSA_MAX_BITS: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: &ObjectIdentifier) -> Option<Hash> {
        [
            (oids::SHA1, Hash::Sha1),
            (oids::SHA224, Hash::Sha224),
            (oids::SHA256, Hash::Sha256),
            (oids::SHA384, Hash::Sha384),
            (oids::SHA512, Hash::Sha512),
        ]
        .into_iter()
        .find(|(o, _)| o == oid)
        .map(|(_, h)| h)
    }

    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(message).to_vec(),
            Hash::Sha224 => Sha224::digest(message).to_vec(),
            Hash::Sha256 => Sha256::digest(message).to_vec(),
            Hash::Sha384 => Sha384::digest(message).to_vec(),
            Hash::Sha512 => Sha512::digest(message).to_vec(),
        }
    }

    fn bits(self) -> usize {
        match self {
            Hash::Sha1 => 160,
            Hash::Sha224 => 224,
            Hash::Sha256 => 256,
            Hash::Sha384 => 384,
            Hash::Sha512 => 512,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Hash::Sha1 => "SHA-1",
            Hash::Sha224 => "SHA-224",
            Hash::Sha256 => "SHA-256",
            Hash::Sha384 => "SHA-384",
            Hash::Sha512 => "SHA-512",
        }
    }
}

fn outcome(ok: bool) -> SigOutcome {
    if ok {
        SigOutcome::Valid
    } else {
        SigOutcome::Invalid
    }
}

fn unsupported_alg(alg: &AlgorithmId) -> SigOutcome {
    SigOutcome::Unsupported(format!(
        "Rusty ASN.1 can't check {} signatures.",
        signature_algorithm_name(alg)
    ))
}

/// Parameters that must be NULL or absent (RSA and hash AlgorithmIdentifiers).
fn null_or_absent(params: Option<&[u8]>) -> bool {
    matches!(params, None | Some([5, 0]))
}

/// An unsigned big-endian number without leading zeros; `None` when it is zero.
fn magnitude(be: &[u8]) -> Option<&[u8]> {
    let skip = be.iter().take_while(|&&b| b == 0).count();
    let rest = &be[skip..];
    (!rest.is_empty()).then_some(rest)
}

/// The magnitude of a non-negative INTEGER's content octets.
/// `None` for a negative, empty or zero value.
fn positive(value: &[u8]) -> Option<&[u8]> {
    if value.first()? & 0x80 != 0 {
        return None;
    }
    magnitude(value)
}

/// Bit length of a big-endian magnitude without leading zeros.
fn bit_len(be: &[u8]) -> usize {
    match be.first() {
        None => 0,
        Some(&b) => be.len() * 8 - b.leading_zeros() as usize,
    }
}

/// The most certificate signatures one validation verifies: path building's
/// ranking, every candidate path and the paths of separate CRL signers
/// together (ruling F-h). RSA-16384 with the largest accepted exponent costs
/// about 3 ms per verification in a release build, so this keeps the worst
/// case near 3 seconds. Results are cached, so a validation needs one per
/// distinct (certificate, issuer key) and real chains stay far below it.
pub const MAX_CERT_SIGNATURE_CHECKS: usize = 1024;

/// (certificate fingerprint, issuer SubjectPublicKeyInfo DER, inherited DSA
/// parameters).
type SignatureKey = ([u8; 32], Vec<u8>, Option<DsaParams>);

/// Certificate signature verifications shared by one validation. Each
/// (certificate, issuer key, DSA parameters) is verified at most once, and
/// every real verification counts against a budget; once it is spent,
/// [`SignatureCache::verify_cert`] answers `None`, which callers treat as a
/// limit, never a pass.
pub(crate) struct SignatureCache {
    outcomes: std::cell::RefCell<std::collections::HashMap<SignatureKey, SigOutcome>>,
    spent: std::cell::Cell<usize>,
    budget: usize,
}

impl Default for SignatureCache {
    fn default() -> Self {
        SignatureCache::with_budget(MAX_CERT_SIGNATURE_CHECKS)
    }
}

impl SignatureCache {
    pub(crate) fn with_budget(budget: usize) -> Self {
        SignatureCache {
            outcomes: Default::default(),
            spent: Default::default(),
            budget,
        }
    }

    /// Real verifications made so far.
    #[cfg(test)]
    pub(crate) fn spent(&self) -> usize {
        self.spent.get()
    }

    fn key(cert: &Certificate, key: &Spki, dsa: Option<&DsaParams>) -> SignatureKey {
        (cert.fingerprint_sha256(), key.der.clone(), dsa.cloned())
    }

    /// The outcome already known for `cert` under `key`, without verifying.
    pub(crate) fn known(
        &self,
        cert: &Certificate,
        key: &Spki,
        dsa: Option<&DsaParams>,
    ) -> Option<SigOutcome> {
        self.outcomes
            .borrow()
            .get(&Self::key(cert, key, dsa))
            .cloned()
    }

    /// Whether `key` (with `dsa`) verifies `cert`'s signature over its
    /// original TBS bytes, or `None` once the budget is spent.
    pub(crate) fn verify_cert(
        &self,
        cert: &Certificate,
        key: &Spki,
        dsa: Option<&DsaParams>,
    ) -> Option<SigOutcome> {
        let k = Self::key(cert, key, dsa);
        if let Some(known) = self.outcomes.borrow().get(&k) {
            return Some(known.clone());
        }
        if self.spent.get() >= self.budget {
            return None;
        }
        self.spent.set(self.spent.get() + 1);
        let outcome = verify(&cert.signature_alg, cert.tbs(), &cert.signature, key, dsa);
        self.outcomes.borrow_mut().insert(k, outcome.clone());
        Some(outcome)
    }
}

#[cfg(test)]
thread_local! {
    /// Calls to [`verify`] on this thread, for tests that count real
    /// verifications.
    static VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Calls to [`verify`] so far on this thread.
#[cfg(test)]
pub(crate) fn verify_calls() -> usize {
    VERIFY_CALLS.with(std::cell::Cell::get)
}

/// Verifies `signature` over `message` (the original signed bytes) with `key`.
/// `inherited` supplies DSA domain parameters when the key has none.
pub fn verify(
    alg: &AlgorithmId,
    message: &[u8],
    signature: &[u8],
    key: &Spki,
    inherited: Option<&DsaParams>,
) -> SigOutcome {
    #[cfg(test)]
    VERIFY_CALLS.with(|n| n.set(n.get() + 1));
    let oid = &alg.oid;
    let rsa = [
        (oids::SHA1_WITH_RSA, Hash::Sha1),
        (oids::SHA224_WITH_RSA, Hash::Sha224),
        (oids::SHA256_WITH_RSA, Hash::Sha256),
        (oids::SHA384_WITH_RSA, Hash::Sha384),
        (oids::SHA512_WITH_RSA, Hash::Sha512),
    ];
    let ecdsa = [
        (oids::ECDSA_WITH_SHA1, Hash::Sha1),
        (oids::ECDSA_WITH_SHA224, Hash::Sha224),
        (oids::ECDSA_WITH_SHA256, Hash::Sha256),
        (oids::ECDSA_WITH_SHA384, Hash::Sha384),
        (oids::ECDSA_WITH_SHA512, Hash::Sha512),
    ];
    let dsa = [
        (oids::DSA_WITH_SHA1, Hash::Sha1),
        (oids::DSA_WITH_SHA224, Hash::Sha224),
        (oids::DSA_WITH_SHA256, Hash::Sha256),
    ];
    let find =
        |table: &[(ObjectIdentifier, Hash)]| table.iter().find(|(o, _)| o == oid).map(|(_, h)| *h);

    if *oid == oids::MD5_WITH_RSA || *oid == oids::MD2_WITH_RSA {
        SigOutcome::Unsupported(BROKEN_HASH.into())
    } else if let Some(hash) = find(&rsa) {
        verify_rsa_pkcs1(hash, alg, message, signature, key)
    } else if *oid == oids::RSASSA_PSS {
        verify_rsa_pss(alg, message, signature, key)
    } else if let Some(hash) = find(&ecdsa) {
        verify_ecdsa(hash, alg, message, signature, key)
    } else if *oid == oids::ED25519 {
        verify_ed25519(alg, message, signature, key)
    } else if let Some(hash) = find(&dsa) {
        verify_dsa(hash, alg, message, signature, key, inherited)
    } else {
        // Ed448 lands here too: "Rusty ASN.1 can't check Ed448 signatures."
        unsupported_alg(alg)
    }
}

// ---------------------------------------------------------------- RSA

/// Decodes a PKCS#1 RSAPublicKey, refusing sizes outside the accepted range
/// before any big-number work.
fn rsa_public_key(spki: &Spki) -> Result<rsa::PublicKey, SigOutcome> {
    use der::Decode;
    let k = rsa::pkcs1::RsaPublicKeyRef::from_der(&spki.key).map_err(|_| SigOutcome::Invalid)?;
    // `UintRef` has already checked the sign and dropped the leading zero byte.
    let n = magnitude(k.modulus.as_bytes()).ok_or(SigOutcome::Invalid)?;
    let e = magnitude(k.public_exponent.as_bytes()).ok_or(SigOutcome::Invalid)?;
    let bits = bit_len(n);
    if bits > RSA_MAX_BITS {
        return Err(SigOutcome::Unsupported(RSA_TOO_LONG.into()));
    }
    if bits < RSA_MIN_BITS {
        return Err(SigOutcome::Unsupported(RSA_TOO_SHORT.into()));
    }
    if bit_len(e) > 64 {
        return Err(SigOutcome::Unsupported(RSA_BIG_EXPONENT.into()));
    }
    let n = BoxedUint::from_be_slice_vartime(n);
    let e = BoxedUint::from_be_slice_vartime(e);
    rsa::PublicKey::new_with_size_limits(n, e, RSA_MIN_BITS..=RSA_MAX_BITS).map_err(|err| match err
    {
        rsa::Error::PublicExponentTooLarge => SigOutcome::Unsupported(RSA_BIG_EXPONENT.into()),
        _ => SigOutcome::Invalid,
    })
}

fn verify_rsa_pkcs1(
    hash: Hash,
    alg: &AlgorithmId,
    message: &[u8],
    signature: &[u8],
    key: &Spki,
) -> SigOutcome {
    use rsa::Pkcs1v15Sign;
    if !null_or_absent(alg.params.as_deref())
        || key.algorithm.oid != oids::RSA_ENCRYPTION
        || !null_or_absent(key.algorithm.params.as_deref())
    {
        return SigOutcome::Invalid;
    }
    let public = match rsa_public_key(key) {
        Ok(k) => k,
        Err(out) => return out,
    };
    let scheme = match hash {
        Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
        Hash::Sha224 => Pkcs1v15Sign::new::<Sha224>(),
        Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        Hash::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
        Hash::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
    };
    outcome(
        public
            .verify(scheme, &hash.digest(message), signature)
            .is_ok(),
    )
}

/// RSASSA-PSS-params, with defaults filled in (RFC 4055 §3.1).
#[derive(Debug, PartialEq, Eq)]
struct PssParams {
    hash: ObjectIdentifier,
    mgf: ObjectIdentifier,
    /// The MGF1 hash; `None` when `mgf` isn't MGF1.
    mgf_hash: Option<ObjectIdentifier>,
    salt: u32,
    trailer: u32,
}

/// A hash AlgorithmIdentifier inside an explicit tag; its parameters must be NULL or absent.
fn tagged_hash(tagged: &der_util::Tlv) -> Option<ObjectIdentifier> {
    let mut r = DerReader::sub(tagged);
    let id = read_algorithm(&r.read().ok()?).ok()?;
    r.expect_end().ok()?;
    null_or_absent(id.params.as_deref()).then_some(id.oid)
}

fn tagged_u32(tagged: &der_util::Tlv) -> Option<u32> {
    let mut r = DerReader::sub(tagged);
    let v = der_util::integer_u32(&r.read().ok()?).ok()?;
    r.expect_end().ok()?;
    Some(v)
}

/// Parses RSASSA-PSS-params; `None` when they are malformed.
fn parse_pss_params(raw: &[u8]) -> Option<PssParams> {
    let mut outer = DerReader::new(raw);
    let seq = outer.read_tag(0x30).ok()?;
    outer.expect_end().ok()?;
    let mut r = DerReader::sub(&seq);
    let hash = match r.read_optional(0xa0).ok()? {
        Some(t) => tagged_hash(&t)?,
        None => oids::SHA1,
    };
    let (mgf, mgf_hash) = match r.read_optional(0xa1).ok()? {
        Some(t) => {
            let mut m = DerReader::sub(&t);
            let id = read_algorithm(&m.read().ok()?).ok()?;
            m.expect_end().ok()?;
            if id.oid == oids::MGF1 {
                let raw = id.params.as_deref()?;
                let mut p = DerReader::new(raw);
                let inner = read_algorithm(&p.read().ok()?).ok()?;
                p.expect_end().ok()?;
                if !null_or_absent(inner.params.as_deref()) {
                    return None;
                }
                (id.oid, Some(inner.oid))
            } else {
                (id.oid, None)
            }
        }
        None => (oids::MGF1, Some(oids::SHA1)),
    };
    let salt = match r.read_optional(0xa2).ok()? {
        Some(t) => tagged_u32(&t)?,
        None => 20,
    };
    let trailer = match r.read_optional(0xa3).ok()? {
        Some(t) => tagged_u32(&t)?,
        None => 1,
    };
    r.expect_end().ok()?;
    Some(PssParams {
        hash,
        mgf,
        mgf_hash,
        salt,
        trailer,
    })
}

fn verify_rsa_pss(alg: &AlgorithmId, message: &[u8], signature: &[u8], key: &Spki) -> SigOutcome {
    use rsa::Pss;
    // The parameters must be present in a signature's AlgorithmIdentifier (RFC 4055 §3.1).
    let Some(params) = alg.params.as_deref().and_then(parse_pss_params) else {
        return SigOutcome::Invalid;
    };
    if params.trailer != 1 {
        return SigOutcome::Invalid;
    }
    if params.mgf != oids::MGF1 {
        return unsupported_alg(alg);
    }
    let Some(hash) = Hash::from_oid(&params.hash) else {
        return unsupported_alg(alg);
    };
    if params.mgf_hash != Some(params.hash) {
        return SigOutcome::Unsupported(PSS_MGF_HASH.into());
    }
    let key_fits = if key.algorithm.oid == oids::RSA_ENCRYPTION {
        null_or_absent(key.algorithm.params.as_deref())
    } else if key.algorithm.oid == oids::RSASSA_PSS {
        // A PSS key's own parameters restrict what it may sign.
        match key.algorithm.params.as_deref() {
            None => true,
            Some(raw) => parse_pss_params(raw).is_some_and(|own| own == params),
        }
    } else {
        false
    };
    if !key_fits {
        return SigOutcome::Invalid;
    }
    let public = match rsa_public_key(key) {
        Ok(k) => k,
        Err(out) => return out,
    };
    // The salt can't be longer than the encoded message.
    let salt = params.salt as usize;
    if salt > RSA_MAX_BITS / 8 {
        return SigOutcome::Invalid;
    }
    let digest = hash.digest(message);
    let result = match hash {
        Hash::Sha1 => public.verify(Pss::<Sha1>::new_with_salt(salt), &digest, signature),
        Hash::Sha224 => public.verify(Pss::<Sha224>::new_with_salt(salt), &digest, signature),
        Hash::Sha256 => public.verify(Pss::<Sha256>::new_with_salt(salt), &digest, signature),
        Hash::Sha384 => public.verify(Pss::<Sha384>::new_with_salt(salt), &digest, signature),
        Hash::Sha512 => public.verify(Pss::<Sha512>::new_with_salt(salt), &digest, signature),
    };
    outcome(result.is_ok())
}

// ---------------------------------------------------------------- ECDSA

/// Checks an ECDSA signature on one curve type. `$normalize` turns a high-S
/// signature into its low-S twin first (for curves whose crate insists on low S).
macro_rules! ecdsa_check {
    ($curve:ty, $key:expr, $sig:expr, $digest:expr, $normalize:expr) => {{
        let Ok(vk) = ecdsa::VerifyingKey::<$curve>::from_sec1_bytes($key) else {
            return SigOutcome::Invalid;
        };
        let Ok(sig) = ecdsa::Signature::<$curve>::from_der($sig) else {
            return SigOutcome::Invalid;
        };
        let sig = if $normalize { sig.normalize_s() } else { sig };
        outcome(vk.verify_prehash($digest, &sig).is_ok())
    }};
}

fn verify_ecdsa(
    hash: Hash,
    alg: &AlgorithmId,
    message: &[u8],
    signature: &[u8],
    key: &Spki,
) -> SigOutcome {
    // ecdsa-with-SHA* AlgorithmIdentifiers have no parameters (RFC 5758 §3.2).
    if alg.params.is_some() || key.algorithm.oid != oids::EC_PUBLIC_KEY {
        return SigOutcome::Invalid;
    }
    let Some(raw) = key.algorithm.params.as_deref() else {
        return SigOutcome::Invalid;
    };
    let mut r = DerReader::new(raw);
    let Ok(t) = r.read() else {
        return SigOutcome::Invalid;
    };
    if r.expect_end().is_err() {
        return SigOutcome::Invalid;
    }
    if t.tag == 0x30 {
        return SigOutcome::Unsupported(EC_EXPLICIT.into());
    }
    let Ok(curve_oid) = der_util::oid(&t) else {
        return SigOutcome::Invalid;
    };
    let curve = Curve::from_oid(&curve_oid);
    let field_bits = match curve {
        Curve::P256 | Curve::Secp256k1 | Curve::BrainpoolP256r1 => 256,
        Curve::P384 | Curve::BrainpoolP384r1 => 384,
        Curve::P521 => 521,
        Curve::P224 | Curve::BrainpoolP512r1 | Curve::Other(_) => {
            return SigOutcome::Unsupported(format!(
                "Rusty ASN.1 can't check signatures on the {} curve.",
                curve.name()
            ));
        }
    };
    if hash.bits() * 2 < field_bits {
        return SigOutcome::Unsupported(format!(
            "{} is too short for {}.",
            hash.name(),
            curve.name()
        ));
    }
    let digest = hash.digest(message);
    let (k, s, d) = (&key.key[..], signature, &digest[..]);
    match curve {
        Curve::P256 => ecdsa_check!(p256::NistP256, k, s, d, false),
        Curve::P384 => ecdsa_check!(p384::NistP384, k, s, d, false),
        Curve::P521 => ecdsa_check!(p521::NistP521, k, s, d, false),
        // X.509 doesn't require low S, but k256 rejects high S.
        Curve::Secp256k1 => ecdsa_check!(k256::Secp256k1, k, s, d, true),
        Curve::BrainpoolP256r1 => ecdsa_check!(bp256::BrainpoolP256r1, k, s, d, false),
        Curve::BrainpoolP384r1 => ecdsa_check!(bp384::BrainpoolP384r1, k, s, d, false),
        Curve::P224 | Curve::BrainpoolP512r1 | Curve::Other(_) => {
            unreachable!("rejected above")
        }
    }
}

// ---------------------------------------------------------------- Ed25519

fn verify_ed25519(alg: &AlgorithmId, message: &[u8], signature: &[u8], key: &Spki) -> SigOutcome {
    // RFC 8410 §3: parameters are absent in both identifiers.
    if alg.params.is_some() || key.algorithm.oid != oids::ED25519 || key.algorithm.params.is_some()
    {
        return SigOutcome::Invalid;
    }
    let Ok(key_bytes) = <&[u8; 32]>::try_from(&key.key[..]) else {
        return SigOutcome::Invalid;
    };
    let Ok(sig_bytes) = <&[u8; 64]>::try_from(signature) else {
        return SigOutcome::Invalid;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(key_bytes) else {
        return SigOutcome::Invalid;
    };
    let sig = ed25519_dalek::Signature::from_bytes(sig_bytes);
    outcome(vk.verify_strict(message, &sig).is_ok())
}

// ---------------------------------------------------------------- DSA

/// A single INTEGER filling `raw`, as a positive magnitude.
fn sole_integer(raw: &[u8]) -> Option<&[u8]> {
    let mut r = DerReader::new(raw);
    let t = r.read_tag(0x02).ok()?;
    r.expect_end().ok()?;
    positive(t.value)
}

/// Dss-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }, as positive magnitudes.
fn dss_sig_value(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer = DerReader::new(raw);
    let seq = outer.read_tag(0x30).ok()?;
    outer.expect_end().ok()?;
    let mut r = DerReader::sub(&seq);
    let a = positive(r.read_tag(0x02).ok()?.value)?;
    let b = positive(r.read_tag(0x02).ok()?.value)?;
    r.expect_end().ok()?;
    Some((a, b))
}

fn verify_dsa(
    hash: Hash,
    alg: &AlgorithmId,
    message: &[u8],
    signature: &[u8],
    key: &Spki,
    inherited: Option<&DsaParams>,
) -> SigOutcome {
    // dsa-with-SHA* AlgorithmIdentifiers have no parameters (RFC 3279 §2.2.2, RFC 5758 §3.1).
    if alg.params.is_some() || key.algorithm.oid != oids::DSA {
        return SigOutcome::Invalid;
    }
    // Parameters the key carries always win; malformed ones are never replaced
    // by inherited ones.
    let params = match &key.algorithm.params {
        Some(_) => match dsa_params(key) {
            Some(p) => p,
            None => return SigOutcome::Invalid,
        },
        None => match inherited {
            Some(p) => p.clone(),
            None => return SigOutcome::Unsupported(DSA_NO_PARAMS.into()),
        },
    };
    let (Some(p), Some(q), Some(g), Some(y)) = (
        positive(&params.p),
        positive(&params.q),
        positive(&params.g),
        sole_integer(&key.key),
    ) else {
        return SigOutcome::Invalid;
    };
    // The standard sizes only; this also bounds the work a crafted key can cause.
    if !matches!(
        (bit_len(p), bit_len(q)),
        (1024, 160) | (2048, 224) | (2048, 256) | (3072, 256)
    ) {
        return SigOutcome::Unsupported(DSA_SIZES.into());
    }
    let Some((r, s)) = dss_sig_value(signature) else {
        return SigOutcome::Invalid;
    };
    let p = BoxedUint::from_be_slice_vartime(p);
    let q = BoxedUint::from_be_slice_vartime(q);
    let (p_bits, q_bits) = (p.bits_precision(), q.bits_precision());
    let (Ok(g), Ok(y), Ok(r), Ok(s)) = (
        BoxedUint::from_be_slice(g, p_bits),
        BoxedUint::from_be_slice(y, p_bits),
        BoxedUint::from_be_slice(r, q_bits),
        BoxedUint::from_be_slice(s, q_bits),
    ) else {
        return SigOutcome::Invalid;
    };
    // y must be reduced: a y ≥ p would verify like y mod p.
    if y >= p {
        return SigOutcome::Invalid;
    }
    let Ok(components) = dsa::Components::from_components(p, q, g) else {
        return SigOutcome::Invalid;
    };
    let Ok(vk) = dsa::VerifyingKey::from_components(components, y) else {
        return SigOutcome::Invalid;
    };
    let Some(sig) = dsa::Signature::from_components(r, s) else {
        return SigOutcome::Invalid;
    };
    outcome(vk.verify_prehash(&hash.digest(message), &sig).is_ok())
}

impl Certificate {
    /// Checks the certificate's signature with its own key (for self-signed roots).
    pub fn verify_self_signature(&self) -> SigOutcome {
        if self.signature_unused_bits != 0 {
            return SigOutcome::Invalid;
        }
        verify(
            &self.signature_alg,
            self.tbs(),
            &self.signature,
            &self.spki,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csr::Csr;
    use crate::der_util::DerReader;
    use crate::oids;
    use crate::test_util::{fixture, fixture_path};
    use const_oid::ObjectIdentifier;

    const ALL: [&str; 11] = [
        "sig-rsa-sha1.pem",
        "sig-rsa-pss.pem",
        "sig-p256.pem",
        "sig-p384.pem",
        "sig-p521.pem",
        "sig-secp256k1.pem",
        "sig-brainpool256.pem",
        "sig-brainpool384.pem",
        "sig-ed25519.pem",
        "sig-dsa.pem",
        "root.pem",
    ];

    fn cert(f: &str) -> Certificate {
        Certificate::from_der(&fixture(f)).unwrap()
    }

    fn self_check(f: &str) -> SigOutcome {
        let c = cert(f);
        verify(&c.signature_alg, c.tbs(), &c.signature, &c.spki, None)
    }

    /// `c`'s own signature checked with a different algorithm identifier.
    fn with_alg(c: &Certificate, alg: &AlgorithmId) -> SigOutcome {
        verify(alg, c.tbs(), &c.signature, &c.spki, None)
    }

    /// `c`'s own signature checked with a different key.
    fn with_key(c: &Certificate, key: &Spki) -> SigOutcome {
        verify(&c.signature_alg, c.tbs(), &c.signature, key, None)
    }

    fn alg(oid: ObjectIdentifier, params: Option<Vec<u8>>) -> AlgorithmId {
        AlgorithmId { oid, params }
    }

    fn unsupported(s: &str) -> SigOutcome {
        SigOutcome::Unsupported(s.into())
    }

    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        let n = c.len();
        if n < 0x80 {
            v.push(n as u8);
        } else if n < 0x100 {
            v.extend([0x81, n as u8]);
        } else {
            v.extend([0x82, (n >> 8) as u8, n as u8]);
        }
        v.extend_from_slice(c);
        v
    }

    fn oid_tlv(oid: &ObjectIdentifier) -> Vec<u8> {
        tlv(0x06, oid.as_bytes())
    }

    /// An AlgorithmIdentifier for a hash, with NULL parameters.
    fn hash_alg(oid: &ObjectIdentifier) -> Vec<u8> {
        tlv(0x30, &[oid_tlv(oid), vec![5, 0]].concat())
    }

    /// RSASSA-PSS-params with every field present.
    fn pss_params(
        hash: &ObjectIdentifier,
        mgf_hash: &ObjectIdentifier,
        salt: u32,
        trailer: u8,
    ) -> Vec<u8> {
        let mgf = tlv(0x30, &[oid_tlv(&oids::MGF1), hash_alg(mgf_hash)].concat());
        pss_params_raw(
            hash_alg(hash),
            mgf,
            tlv(0x02, &uint(&salt.to_be_bytes())),
            trailer,
        )
    }

    /// RSASSA-PSS-params from already encoded hashAlgorithm, maskGenAlgorithm and saltLength.
    fn pss_params_raw(hash: Vec<u8>, mgf: Vec<u8>, salt: Vec<u8>, trailer: u8) -> Vec<u8> {
        tlv(
            0x30,
            &[
                tlv(0xa0, &hash),
                tlv(0xa1, &mgf),
                tlv(0xa2, &salt),
                tlv(0xa3, &tlv(0x02, &[trailer])),
            ]
            .concat(),
        )
    }

    /// INTEGER content octets for an unsigned big-endian number.
    fn uint(be: &[u8]) -> Vec<u8> {
        let mag = magnitude(be).unwrap_or(&[0]);
        if mag[0] & 0x80 != 0 {
            [&[0u8][..], mag].concat()
        } else {
            mag.to_vec()
        }
    }

    fn rsa_spki(key: Vec<u8>) -> Spki {
        Spki {
            der: Vec::new(),
            algorithm: alg(oids::RSA_ENCRYPTION, Some(vec![5, 0])),
            key,
        }
    }

    /// The RSA modulus INTEGER TLV of a certificate's key.
    fn rsa_modulus_tlv(c: &Certificate) -> Vec<u8> {
        let mut r = DerReader::new(&c.spki.key);
        let seq = r.read_tag(0x30).unwrap();
        let mut s = DerReader::sub(&seq);
        s.read_tag(0x02).unwrap().raw.to_vec()
    }

    #[test]
    fn every_supported_algorithm_verifies() {
        for f in ALL {
            assert_eq!(self_check(f), SigOutcome::Valid, "{f}");
        }
    }

    #[test]
    fn tampered_is_invalid_and_ed448_unsupported() {
        let c =
            Certificate::from_der(&std::fs::read(fixture_path("sig-p256-tampered.der")).unwrap())
                .unwrap();
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &c.signature, &c.spki, None),
            SigOutcome::Invalid
        );
        assert_eq!(
            self_check("sig-ed448.pem"),
            unsupported("Rusty ASN.1 can't check Ed448 signatures.")
        );
    }

    #[test]
    fn chain_signatures() {
        let (leaf, int) = (cert("leaf.pem"), cert("int.pem"));
        assert_eq!(
            verify(
                &leaf.signature_alg,
                leaf.tbs(),
                &leaf.signature,
                &int.spki,
                None
            ),
            SigOutcome::Valid
        );
        assert_eq!(
            verify(
                &leaf.signature_alg,
                leaf.tbs(),
                &leaf.signature,
                &leaf.spki,
                None
            ),
            SigOutcome::Invalid
        );
        let root = cert("root.pem");
        assert_eq!(
            verify(
                &int.signature_alg,
                int.tbs(),
                &int.signature,
                &root.spki,
                None
            ),
            SigOutcome::Valid
        );
    }

    #[test]
    fn secp256k1_high_s_accepted() {
        use k256::ecdsa::Signature;
        use k256::elliptic_curve::scalar::IsHigh;
        let c = cert("sig-secp256k1.pem");
        let sig = Signature::from_der(&c.signature).unwrap();
        let (r, s) = sig.split_scalars();
        let flipped = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        // Exactly one of the two forms is high-S, so both forms get checked.
        assert_ne!(
            bool::from(sig.s().is_high()),
            bool::from(flipped.s().is_high())
        );
        let der = flipped.to_der().as_bytes().to_vec();
        assert_ne!(der, c.signature);
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &der, &c.spki, None),
            SigOutcome::Valid
        );
        assert_eq!(self_check("sig-secp256k1.pem"), SigOutcome::Valid);
    }

    #[test]
    fn p256_high_s_accepted() {
        use p256::ecdsa::Signature;
        use p256::elliptic_curve::scalar::IsHigh;
        let c = cert("sig-p256.pem");
        let sig = Signature::from_der(&c.signature).unwrap();
        let (r, s) = sig.split_scalars();
        let flipped = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        assert_ne!(
            bool::from(sig.s().is_high()),
            bool::from(flipped.s().is_high())
        );
        let der = flipped.to_der().as_bytes().to_vec();
        assert_ne!(der, c.signature);
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &der, &c.spki, None),
            SigOutcome::Valid
        );
    }

    /// A DSA signature made in the test with the private key `x` over the
    /// fixture's domain parameters: (y, Dss-Sig-Value).
    fn dsa_sign(params: &DsaParams, x: u64, message: &[u8]) -> (BoxedUint, Vec<u8>) {
        use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
        use crypto_bigint::{NonZero, Odd};
        let big = |b: &[u8]| BoxedUint::from_be_slice(magnitude(b).unwrap(), 2048).unwrap();
        let (p, q, g) = (big(&params.p), big(&params.q), big(&params.g));
        let mont = BoxedMontyParams::new(Odd::new(p).into_option().unwrap());
        let qn = NonZero::new(q).into_option().unwrap();
        let pow = |e: &BoxedUint| BoxedMontyForm::new(g.clone(), &mont).pow(e).retrieve();
        let x = BoxedUint::from_be_slice(&x.to_be_bytes(), 2048).unwrap();
        let k = x.wrapping_add(BoxedUint::from_be_slice(&[0x10, 0x01], 2048).unwrap());
        let y = pow(&x);
        let r = pow(&k).rem(&qn);
        let z = big(&Sha256::digest(message)).rem(&qn);
        let k_inv = k.invert_mod(&qn).into_option().unwrap();
        let s = k_inv.mul_mod(&z.add_mod(&x.mul_mod(&r, &qn), &qn), &qn);
        let int = |v: &BoxedUint| tlv(0x02, &uint(&v.to_be_bytes()));
        (y, tlv(0x30, &[int(&r), int(&s)].concat()))
    }

    #[test]
    fn dsa_unreduced_public_value_is_invalid() {
        let c = cert("sig-dsa.pem");
        let params = crate::key::dsa_params(&c.spki).unwrap();
        let p = BoxedUint::from_be_slice(magnitude(&params.p).unwrap(), 2048).unwrap();
        let message = b"Rusty ASN.1 DSA test";
        // Find a key whose y + p still fits in 2048 bits.
        let (y, sig, y_plus_p) = (2u64..200)
            .find_map(|x| {
                let (y, sig) = dsa_sign(&params, x, message);
                let (sum, carry) = y.carrying_add(&p, crypto_bigint::Limb::ZERO);
                (carry == crypto_bigint::Limb::ZERO).then_some((y, sig, sum))
            })
            .expect("a key with y + p < 2^2048");
        let mut key = c.spki.clone();
        key.algorithm.params = None;
        let alg = alg(oids::DSA_WITH_SHA256, None);
        let check = |key: &Spki, y: &BoxedUint| {
            let mut key = key.clone();
            key.key = tlv(0x02, &uint(&y.to_be_bytes()));
            verify(&alg, message, &sig, &key, Some(&params))
        };
        // The signature is good with y, so only the unreduced encoding fails.
        assert_eq!(check(&key, &y), SigOutcome::Valid);
        assert_eq!(check(&key, &y_plus_p), SigOutcome::Invalid);
    }

    #[test]
    fn dsa_parameter_inheritance() {
        let c = cert("sig-dsa.pem");
        let params = crate::key::dsa_params(&c.spki).unwrap();
        let mut bare = c.spki.clone();
        bare.algorithm.params = None;
        assert_eq!(
            verify(
                &c.signature_alg,
                c.tbs(),
                &c.signature,
                &bare,
                Some(&params)
            ),
            SigOutcome::Valid
        );
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &c.signature, &bare, None),
            unsupported("The DSA key has no parameters and none were inherited from its issuer.")
        );
    }

    #[test]
    fn dsa_own_parameters_win_and_malformed_ones_are_not_replaced() {
        let c = cert("sig-dsa.pem");
        let params = crate::key::dsa_params(&c.spki).unwrap();
        // Wrong inherited parameters are ignored when the key has its own.
        let mut other = params.clone();
        other.g = vec![2];
        assert_eq!(
            verify(
                &c.signature_alg,
                c.tbs(),
                &c.signature,
                &c.spki,
                Some(&other)
            ),
            SigOutcome::Valid
        );
        // Wrong inherited parameters on a bare key don't verify.
        let mut bare = c.spki.clone();
        bare.algorithm.params = None;
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &c.signature, &bare, Some(&other)),
            SigOutcome::Invalid
        );
        // Present but malformed parameters never fall back to inherited ones.
        let mut broken = c.spki.clone();
        broken.algorithm.params = Some(vec![5, 0]);
        assert_eq!(
            verify(
                &c.signature_alg,
                c.tbs(),
                &c.signature,
                &broken,
                Some(&params)
            ),
            SigOutcome::Invalid
        );
    }

    #[test]
    fn dsa_nonstandard_sizes_are_unsupported() {
        let c = cert("sig-dsa.pem");
        let params = crate::key::dsa_params(&c.spki).unwrap();
        let mut bare = c.spki.clone();
        bare.algorithm.params = None;
        let want = unsupported(
            "Rusty ASN.1 can check DSA keys only in the standard sizes \
             (1024/160, 2048/224, 2048/256 and 3072/256 bits).",
        );
        // A 4096-bit p.
        let mut big = params.clone();
        big.p = [&[0u8][..], &[0xff; 512]].concat();
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &c.signature, &bare, Some(&big)),
            want
        );
        // 2048/160: both sizes exist, but not as a pair.
        let mut mixed = params.clone();
        mixed.q = [&[0u8][..], &[0xff; 20]].concat();
        assert_eq!(
            verify(&c.signature_alg, c.tbs(), &c.signature, &bare, Some(&mixed)),
            want
        );
    }

    #[test]
    fn md5_is_unsupported() {
        let root = cert("root.pem");
        for oid in [oids::MD5_WITH_RSA, oids::MD2_WITH_RSA] {
            let out = with_alg(&root, &alg(oid, Some(vec![5, 0])));
            assert_eq!(
                out,
                unsupported(
                    "MD5 and MD2 signatures are broken, so Rusty ASN.1 doesn't accept them."
                )
            );
            let SigOutcome::Unsupported(msg) = out else {
                unreachable!()
            };
            assert!(msg.starts_with("MD5"));
        }
    }

    #[test]
    fn csr_self_signature() {
        assert_eq!(
            Csr::from_der(&fixture("req.csr"))
                .unwrap()
                .verify_self_signature(),
            SigOutcome::Valid
        );
    }

    #[test]
    fn certificate_self_signature() {
        assert_eq!(cert("root.pem").verify_self_signature(), SigOutcome::Valid);
        assert_eq!(
            cert("leaf.pem").verify_self_signature(),
            SigOutcome::Invalid
        );
    }

    #[test]
    fn altered_message_is_invalid_for_every_algorithm() {
        for f in ALL {
            let c = cert(f);
            let mut tbs = c.tbs().to_vec();
            let mid = tbs.len() / 2;
            tbs[mid] ^= 0x01;
            assert_eq!(
                verify(&c.signature_alg, &tbs, &c.signature, &c.spki, None),
                SigOutcome::Invalid,
                "{f}"
            );
        }
    }

    #[test]
    fn altered_or_garbage_signatures_are_invalid() {
        for f in ALL {
            let c = cert(f);
            let mut flipped = c.signature.clone();
            let mid = flipped.len() / 2;
            flipped[mid] ^= 0x40;
            let half = &c.signature[..c.signature.len() / 2];
            let long = [&c.signature[..], &[0]].concat();
            for sig in [&flipped[..], half, &[], &[0x30, 0x00], &long[..]] {
                assert_eq!(
                    verify(&c.signature_alg, c.tbs(), sig, &c.spki, None),
                    SigOutcome::Invalid,
                    "{f}: {sig:02x?}"
                );
            }
        }
    }

    #[test]
    fn key_that_does_not_fit_the_algorithm_is_invalid() {
        let pairs = [
            ("sig-p256.pem", "root.pem"),
            ("sig-rsa-sha1.pem", "sig-p256.pem"),
            ("sig-rsa-pss.pem", "sig-p256.pem"),
            ("sig-ed25519.pem", "sig-dsa.pem"),
            ("sig-dsa.pem", "sig-ed25519.pem"),
            ("sig-p256.pem", "sig-ed25519.pem"),
            ("sig-p256.pem", "sig-secp256k1.pem"),
            ("sig-brainpool256.pem", "sig-p256.pem"),
        ];
        for (signed, key) in pairs {
            assert_eq!(
                with_key(&cert(signed), &cert(key).spki),
                SigOutcome::Invalid,
                "{signed} with the key of {key}"
            );
        }
        // An X25519 or unknown key never verifies anything.
        let c = cert("sig-ed25519.pem");
        let mut x = c.spki.clone();
        x.algorithm.oid = oids::X25519;
        assert_eq!(with_key(&c, &x), SigOutcome::Invalid);
    }

    #[test]
    fn unknown_algorithm_is_unsupported() {
        let c = cert("root.pem");
        assert_eq!(
            with_alg(&c, &alg("1.2.3.4".parse().unwrap(), None)),
            unsupported("Rusty ASN.1 can't check 1.2.3.4 signatures.")
        );
    }

    #[test]
    fn ecdsa_digest_shorter_than_half_the_curve_is_unsupported() {
        let p384 = cert("sig-p384.pem");
        assert_eq!(
            with_alg(&p384, &alg(oids::ECDSA_WITH_SHA1, None)),
            unsupported("SHA-1 is too short for P-384.")
        );
        let p521 = cert("sig-p521.pem");
        assert_eq!(
            with_alg(&p521, &alg(oids::ECDSA_WITH_SHA256, None)),
            unsupported("SHA-256 is too short for P-521.")
        );
        // SHA-1 is long enough for a 256-bit curve: the signature simply doesn't match.
        let p256 = cert("sig-p256.pem");
        assert_eq!(
            with_alg(&p256, &alg(oids::ECDSA_WITH_SHA1, None)),
            SigOutcome::Invalid
        );
    }

    #[test]
    fn other_curves_and_explicit_parameters_are_unsupported() {
        let c = cert("sig-p256.pem");
        for (curve, name) in [
            (oids::CURVE_P224, "P-224"),
            (oids::CURVE_BRAINPOOL_P512R1, "brainpoolP512r1"),
        ] {
            let mut k = c.spki.clone();
            k.algorithm.params = Some(oid_tlv(&curve));
            assert_eq!(
                with_key(&c, &k),
                unsupported(&format!(
                    "Rusty ASN.1 can't check signatures on the {name} curve."
                ))
            );
        }
        let mut explicit = c.spki.clone();
        explicit.algorithm.params = Some(tlv(0x30, &tlv(0x02, &[1])));
        assert_eq!(
            with_key(&c, &explicit),
            unsupported(
                "Rusty ASN.1 can't check signatures by EC keys with explicit curve parameters."
            )
        );
        let mut missing = c.spki.clone();
        missing.algorithm.params = None;
        assert_eq!(with_key(&c, &missing), SigOutcome::Invalid);
    }

    #[test]
    fn algorithm_parameters_must_fit() {
        // PKCS#1 v1.5: NULL or absent parameters only.
        let rsa = cert("sig-rsa-sha1.pem");
        assert_eq!(
            with_alg(&rsa, &alg(oids::SHA1_WITH_RSA, None)),
            SigOutcome::Valid
        );
        assert_eq!(
            with_alg(&rsa, &alg(oids::SHA1_WITH_RSA, Some(vec![4, 0]))),
            SigOutcome::Invalid
        );
        let mut odd_key = rsa.spki.clone();
        odd_key.algorithm.params = Some(vec![4, 0]);
        assert_eq!(with_key(&rsa, &odd_key), SigOutcome::Invalid);
        // ECDSA, Ed25519 and DSA signature algorithms take no parameters.
        for (f, oid) in [
            ("sig-p256.pem", oids::ECDSA_WITH_SHA256),
            ("sig-ed25519.pem", oids::ED25519),
            ("sig-dsa.pem", oids::DSA_WITH_SHA256),
        ] {
            let c = cert(f);
            assert_eq!(with_alg(&c, &alg(oid, None)), SigOutcome::Valid, "{f}");
            assert_eq!(
                with_alg(&c, &alg(oid, Some(vec![5, 0]))),
                SigOutcome::Invalid,
                "{f}"
            );
        }
        // An Ed25519 key takes no parameters either.
        let ed = cert("sig-ed25519.pem");
        let mut k = ed.spki.clone();
        k.algorithm.params = Some(vec![5, 0]);
        assert_eq!(with_key(&ed, &k), SigOutcome::Invalid);
    }

    #[test]
    fn pss_parameters_are_checked() {
        let c = cert("sig-rsa-pss.pem");
        let (sha256, sha1) = (oids::SHA256, oids::SHA1);
        let pss = |p: Vec<u8>| alg(oids::RSASSA_PSS, Some(p));
        // The fixture is SHA-256, MGF1-SHA-256, salt 32; spelled out, it still verifies.
        assert_eq!(
            with_alg(&c, &pss(pss_params(&sha256, &sha256, 32, 1))),
            SigOutcome::Valid
        );
        // A different salt length or hash doesn't verify.
        assert_eq!(
            with_alg(&c, &pss(pss_params(&sha256, &sha256, 20, 1))),
            SigOutcome::Invalid
        );
        assert_eq!(
            with_alg(&c, &pss(pss_params(&oids::SHA384, &oids::SHA384, 32, 1))),
            SigOutcome::Invalid
        );
        // MGF1 with another hash is unsupported.
        assert_eq!(
            with_alg(&c, &pss(pss_params(&sha256, &sha1, 32, 1))),
            unsupported(
                "Rusty ASN.1 can't check RSASSA-PSS signatures whose mask uses a different hash."
            )
        );
        // trailerField must be 1; parameters must be present.
        assert_eq!(
            with_alg(&c, &pss(pss_params(&sha256, &sha256, 32, 2))),
            SigOutcome::Invalid
        );
        assert_eq!(
            with_alg(&c, &alg(oids::RSASSA_PSS, None)),
            SigOutcome::Invalid
        );
        assert_eq!(
            with_alg(&c, &pss(vec![0x30, 0x03, 0x02, 0x01, 0x00])),
            SigOutcome::Invalid
        );
        // An unknown hash is unsupported.
        let md5: ObjectIdentifier = "1.2.840.113549.2.5".parse().unwrap();
        assert_eq!(
            with_alg(&c, &pss(pss_params(&md5, &md5, 32, 1))),
            unsupported("Rusty ASN.1 can't check RSASSA-PSS (1.2.840.113549.2.5) signatures.")
        );
        // MGF1 without its hash parameter is malformed.
        let bare_mgf = tlv(0x30, &oid_tlv(&oids::MGF1));
        let salt = tlv(0x02, &[32]);
        assert_eq!(
            with_alg(
                &c,
                &pss(pss_params_raw(hash_alg(&sha256), bare_mgf, salt.clone(), 1))
            ),
            SigOutcome::Invalid
        );
        // A malformed hashAlgorithm: not a SEQUENCE, or with parameters other than NULL.
        let mgf = tlv(0x30, &[oid_tlv(&oids::MGF1), hash_alg(&sha256)].concat());
        for hash in [
            oid_tlv(&sha256),
            tlv(0x30, &[oid_tlv(&sha256), tlv(0x04, &[1])].concat()),
            [hash_alg(&sha256), vec![5, 0]].concat(),
        ] {
            assert_eq!(
                with_alg(&c, &pss(pss_params_raw(hash, mgf.clone(), salt.clone(), 1))),
                SigOutcome::Invalid
            );
        }
    }

    #[test]
    fn pss_salt_longer_than_any_accepted_key_is_invalid() {
        let c = cert("sig-rsa-pss.pem");
        let sha256 = oids::SHA256;
        for salt in [2049, 4096, u32::MAX] {
            assert_eq!(
                with_alg(
                    &c,
                    &alg(
                        oids::RSASSA_PSS,
                        Some(pss_params(&sha256, &sha256, salt, 1))
                    )
                ),
                SigOutcome::Invalid,
                "salt {salt}"
            );
        }
    }

    #[test]
    fn pss_key_parameters_must_match_the_signature() {
        let c = cert("sig-rsa-pss.pem");
        let mut key = c.spki.clone();
        key.algorithm.oid = oids::RSASSA_PSS;
        key.algorithm.params = None;
        assert_eq!(with_key(&c, &key), SigOutcome::Valid);
        key.algorithm.params = c.signature_alg.params.clone();
        assert_eq!(with_key(&c, &key), SigOutcome::Valid);
        key.algorithm.params = Some(pss_params(&oids::SHA256, &oids::SHA256, 20, 1));
        assert_eq!(with_key(&c, &key), SigOutcome::Invalid);
        key.algorithm.params = Some(vec![5, 0]);
        assert_eq!(with_key(&c, &key), SigOutcome::Invalid);
        // A PSS-only key can't make PKCS#1 v1.5 signatures.
        let rsa = cert("sig-rsa-sha1.pem");
        let mut pss_key = rsa.spki.clone();
        pss_key.algorithm.oid = oids::RSASSA_PSS;
        pss_key.algorithm.params = None;
        assert_eq!(with_key(&rsa, &pss_key), SigOutcome::Invalid);
    }

    #[test]
    fn absurd_rsa_keys_are_refused_before_any_math() {
        let root = cert("root.pem");
        let e = tlv(0x02, &[1, 0, 1]);
        // 16,392-bit modulus.
        let huge_n = tlv(0x02, &[&[0u8][..], &[0xff; 2049]].concat());
        let start = std::time::Instant::now();
        assert_eq!(
            with_key(&root, &rsa_spki(tlv(0x30, &[huge_n, e.clone()].concat()))),
            unsupported("Rusty ASN.1 can't check RSA keys longer than 16384 bits.")
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        // 512-bit modulus.
        let small_n = tlv(0x02, &[&[0u8][..], &[0xff; 64]].concat());
        assert_eq!(
            with_key(&root, &rsa_spki(tlv(0x30, &[small_n, e].concat()))),
            unsupported(
                "RSA keys shorter than 1024 bits are too weak, so Rusty ASN.1 doesn't accept them."
            )
        );
        // A public exponent of 2^40 + 1.
        let big_e = tlv(0x02, &[1, 0, 0, 0, 0, 1]);
        let key = tlv(0x30, &[rsa_modulus_tlv(&root), big_e].concat());
        assert_eq!(
            with_key(&root, &rsa_spki(key)),
            unsupported("Rusty ASN.1 can't check RSA keys with a public exponent this large.")
        );
        // The real key, re-encoded the same way, still verifies.
        let same = tlv(
            0x30,
            &[rsa_modulus_tlv(&root), tlv(0x02, &[1, 0, 1])].concat(),
        );
        assert_eq!(with_key(&root, &rsa_spki(same)), SigOutcome::Valid);
        // Garbage instead of an RSAPublicKey.
        assert_eq!(
            with_key(&root, &rsa_spki(vec![0x30, 0x00])),
            SigOutcome::Invalid
        );
    }

    /// `der` with its signature BIT STRING's unused-bits byte set to `unused`.
    fn with_unused_bits(der: &[u8], unused: u8) -> Vec<u8> {
        let mut r = DerReader::new(der);
        let outer = r.read_tag(0x30).unwrap();
        let mut o = DerReader::sub(&outer);
        o.read().unwrap();
        o.read().unwrap();
        let sig = o.read().unwrap();
        let mut out = der.to_vec();
        out[sig.offset + sig.header_len] = unused;
        out
    }

    #[test]
    fn signature_with_unused_bits_parses_but_never_verifies() {
        let root = fixture("root.pem");
        assert_eq!(cert("root.pem").verify_self_signature(), SigOutcome::Valid);
        let c = Certificate::from_der(&with_unused_bits(&root, 1)).expect("parses");
        assert_ne!(c.verify_self_signature(), SigOutcome::Valid);
        let csr = Csr::from_der(&with_unused_bits(&fixture("req.csr"), 3)).expect("parses");
        assert_ne!(csr.verify_self_signature(), SigOutcome::Valid);
        assert!(crate::crl::Crl::from_der(&with_unused_bits(&fixture("root.crl"), 7)).is_ok());
        // An impossible count is still a parse error.
        assert!(Certificate::from_der(&with_unused_bits(&root, 8)).is_err());
    }
}
