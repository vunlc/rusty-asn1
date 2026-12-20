//! Password-based encryption: PBES2 (PBKDF2 or scrypt), PKCS#12 PBE and the
//! DEK-Info encryption of OpenSSL's traditional PEM keys.

use crate::alg::AlgorithmId;
use crate::der_util::{DerReader, Tlv};
use crate::der_write;
use crate::privkey::KeyError;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{
    BlockCipherDecrypt, BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit, KeyIvInit,
};
use const_oid::ObjectIdentifier;
use der::{Decode, Encode};
use pkcs5::pbes2;
use sha2::Digest;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
/// scrypt's memory use, 128·r·N bytes.
pub const MAX_SCRYPT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SCRYPT_P: u32 = 16;
pub const PBES2_ITERATIONS: u32 = 600_000;

/// The hash a PKCS#12 key derivation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkcs12Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

const fn o(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(s)
}

const PBES2: ObjectIdentifier = o("1.2.840.113549.1.5.13");
const PBE_SHA1_RC4_128: ObjectIdentifier = o("1.2.840.113549.1.12.1.1");
const PBE_SHA1_RC4_40: ObjectIdentifier = o("1.2.840.113549.1.12.1.2");
const PBE_SHA1_3DES: ObjectIdentifier = o("1.2.840.113549.1.12.1.3");
const PBE_SHA1_2DES: ObjectIdentifier = o("1.2.840.113549.1.12.1.4");
const PBE_SHA1_RC2_128: ObjectIdentifier = o("1.2.840.113549.1.12.1.5");
const PBE_SHA1_RC2_40: ObjectIdentifier = o("1.2.840.113549.1.12.1.6");

/// Names for schemes this module can't decrypt, so a refusal can say which.
const UNSUPPORTED_NAMES: [(ObjectIdentifier, &str); 10] = [
    (o("1.2.840.113549.1.5.1"), "pbeWithMD2AndDES-CBC"),
    (o("1.2.840.113549.1.5.3"), "pbeWithMD5AndDES-CBC"),
    (o("1.2.840.113549.1.5.4"), "pbeWithMD2AndRC2-CBC"),
    (o("1.2.840.113549.1.5.6"), "pbeWithMD5AndRC2-CBC"),
    (o("1.2.840.113549.1.5.10"), "pbeWithSHA1AndDES-CBC"),
    (o("1.2.840.113549.1.5.11"), "pbeWithSHA1AndRC2-CBC"),
    (o("1.3.14.3.2.7"), "DES-CBC"),
    (o("1.2.840.113549.3.2"), "RC2-CBC"),
    (o("1.2.840.113549.3.9"), "RC5-CBC"),
    (o("2.16.840.1.101.3.4.1.26"), "AES-192-GCM"),
];

fn cant_read(oid: &ObjectIdentifier) -> KeyError {
    let name = UNSUPPORTED_NAMES
        .iter()
        .find(|(known, _)| known == oid)
        .map_or_else(|| oid.to_string(), |(_, name)| (*name).to_string());
    KeyError::Unsupported(format!(
        "This file is encrypted with {}, which Rusty ASN.1 can't read.",
        crate::escape_text(&name)
    ))
}

const DAMAGED: &str = "its encryption parameters are damaged";

fn damaged() -> KeyError {
    KeyError::Unreadable(DAMAGED.into())
}

fn too_many_rounds(n: impl std::fmt::Display) -> KeyError {
    KeyError::Unsupported(format!(
        "This file asks for {n} key-derivation rounds; Rusty ASN.1 stops at {MAX_PBKDF2_ITERATIONS}."
    ))
}

fn too_much_memory() -> KeyError {
    KeyError::Unsupported(
        "This file asks for more memory to derive its key than Rusty ASN.1 allows (256 MiB)."
            .into(),
    )
}

/// RFC 7292 Appendix B.2. The password is a BMPString with two trailing zero
/// bytes; `iterations` of 0 counts as 1.
pub fn pkcs12_kdf(
    hash: Pkcs12Hash,
    password: &str,
    salt: &[u8],
    id: u8,
    iterations: u32,
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut bmp = Zeroizing::new(Vec::with_capacity(password.len() * 2 + 2));
    for unit in password.encode_utf16() {
        bmp.extend_from_slice(&unit.to_be_bytes());
    }
    bmp.extend_from_slice(&[0, 0]);
    match hash {
        Pkcs12Hash::Sha1 => kdf_with::<sha1::Sha1>(64, &bmp, salt, id, iterations, len),
        Pkcs12Hash::Sha224 => kdf_with::<sha2::Sha224>(64, &bmp, salt, id, iterations, len),
        Pkcs12Hash::Sha256 => kdf_with::<sha2::Sha256>(64, &bmp, salt, id, iterations, len),
        Pkcs12Hash::Sha384 => kdf_with::<sha2::Sha384>(128, &bmp, salt, id, iterations, len),
        Pkcs12Hash::Sha512 => kdf_with::<sha2::Sha512>(128, &bmp, salt, id, iterations, len),
    }
}

/// `src` repeated to fill a whole number of `v`-byte blocks; empty stays empty.
fn fill_blocks(out: &mut Vec<u8>, src: &[u8], v: usize) {
    if !src.is_empty() {
        let n = v * src.len().div_ceil(v);
        out.extend((0..n).map(|i| src[i % src.len()]));
    }
}

fn kdf_with<D: Digest>(
    v: usize,
    password: &[u8],
    salt: &[u8],
    id: u8,
    iterations: u32,
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let u = <D as Digest>::output_size();
    let diversifier = vec![id; v];
    let capacity = v * (salt.len().div_ceil(v) + password.len().div_ceil(v));
    let mut i = Zeroizing::new(Vec::with_capacity(capacity));
    fill_blocks(&mut i, salt, v);
    fill_blocks(&mut i, password, v);
    let mut out = Zeroizing::new(Vec::with_capacity(len + u));
    let mut b = Zeroizing::new(vec![0u8; v]);
    while out.len() < len {
        let mut a = D::new()
            .chain_update(&diversifier)
            .chain_update(&*i)
            .finalize();
        for _ in 1..iterations {
            let next = D::digest(&a);
            a.as_mut_slice().zeroize();
            a = next;
        }
        out.extend_from_slice(&a);
        if out.len() < len {
            // I_j = (I_j + B + 1) mod 2^(8v), B being A repeated to v bytes.
            for (k, byte) in b.iter_mut().enumerate() {
                *byte = a[k % u];
            }
            for block in i.chunks_mut(v) {
                let mut carry = 1u16;
                for (x, y) in block.iter_mut().zip(b.iter()).rev() {
                    let sum = u16::from(*x) + u16::from(*y) + carry;
                    *x = sum as u8;
                    carry = sum >> 8;
                }
            }
        }
        a.as_mut_slice().zeroize();
    }
    out.truncate(len);
    out
}

/// Decrypts data encrypted with a PBES2 or PKCS#12 PBE scheme. Work limits
/// are checked before any key is derived.
pub fn decrypt(
    alg: &AlgorithmId,
    password: &str,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    match alg.oid {
        PBES2 => decrypt_pbes2(alg.params.as_deref(), password, ciphertext),
        PBE_SHA1_RC4_128 | PBE_SHA1_RC4_40 => Err(KeyError::Unsupported(
            "This file is encrypted with RC4, which Rusty ASN.1 can't read.".into(),
        )),
        PBE_SHA1_3DES | PBE_SHA1_2DES | PBE_SHA1_RC2_128 | PBE_SHA1_RC2_40 => {
            decrypt_pkcs12(alg, password, ciphertext)
        }
        other => Err(cant_read(&other)),
    }
}

/// An unsigned INTEGER, saturating at `u128::MAX`.
fn uint_saturating(tlv: &Tlv) -> Result<u128, KeyError> {
    let v = tlv.value;
    if tlv.tag != 0x02 || v.is_empty() || v[0] & 0x80 != 0 {
        return Err(damaged());
    }
    let digits = &v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..];
    if digits.len() > 16 {
        return Ok(u128::MAX);
    }
    Ok(digits.iter().fold(0, |a, &b| (a << 8) | u128::from(b)))
}

/// The two AlgorithmIdentifiers in PBES2 parameters.
fn pbes2_parts(params: Option<&[u8]>) -> Result<(AlgorithmId, AlgorithmId), KeyError> {
    let read = || {
        let mut r = DerReader::new(params?);
        let seq = r.read_tag(0x30).ok()?;
        r.expect_end().ok()?;
        let mut s = DerReader::sub(&seq);
        let kdf = crate::alg::read_algorithm(&s.read().ok()?).ok()?;
        let cipher = crate::alg::read_algorithm(&s.read().ok()?).ok()?;
        s.expect_end().ok()?;
        Some((kdf, cipher))
    };
    read().ok_or_else(damaged)
}

/// Checks a PBES2 cipher before `pkcs5` parses it: the scheme must be one it
/// decrypts and its IV the cipher's size (a short 3DES IV makes `pkcs5` panic).
fn check_pbes2_cipher(cipher: &AlgorithmId) -> Result<(), KeyError> {
    let iv_len = match cipher.oid {
        pbes2::AES_128_CBC_OID | pbes2::AES_192_CBC_OID | pbes2::AES_256_CBC_OID => 16,
        pbes2::AES_128_GCM_OID | pbes2::AES_256_GCM_OID => 12,
        pbes2::DES_EDE3_CBC_OID => 8,
        other => return Err(cant_read(&other)),
    };
    let mut r = DerReader::new(cipher.params.as_deref().ok_or_else(damaged)?);
    let iv = r.read_tag(0x04).map_err(|_| damaged())?;
    if iv.value.len() != iv_len {
        return Err(damaged());
    }
    Ok(())
}

/// Refuses PBKDF2 and scrypt parameters above the work limits, and gives
/// the work they ask for: PBKDF2 rounds, or N·r·p for scrypt.
fn check_pbes2_work(kdf: &AlgorithmId) -> Result<u128, KeyError> {
    let mut r = DerReader::new(kdf.params.as_deref().ok_or_else(damaged)?);
    let seq = r.read_tag(0x30).map_err(|_| damaged())?;
    let mut s = DerReader::sub(&seq);
    s.read().map_err(|_| damaged())?; // salt
    let mut next = || {
        s.read()
            .map_err(|_| damaged())
            .and_then(|t| uint_saturating(&t))
    };
    match kdf.oid {
        pbes2::PBKDF2_OID => {
            let n = next()?;
            if n > u128::from(MAX_PBKDF2_ITERATIONS) {
                return Err(too_many_rounds(n));
            }
            if n == 0 {
                return Err(damaged());
            }
            Ok(n)
        }
        pbes2::SCRYPT_OID => {
            let (n, r, p) = (next()?, next()?, next()?);
            let memory = n.saturating_mul(r).saturating_mul(128);
            if memory > u128::from(MAX_SCRYPT_BYTES) || p > u128::from(MAX_SCRYPT_P) {
                return Err(too_much_memory());
            }
            // scrypt needs N a power of two above 1 (`pkcs5` panics on 0).
            if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
                return Err(damaged());
            }
            Ok(n * r * p)
        }
        other => Err(cant_read(&other)),
    }
}

/// The key-derivation work decrypting with `alg` takes, checked against
/// the per-derivation limits first (the errors are those `decrypt` gives):
/// PBKDF2 rounds, N·r·p for scrypt, and the rounds of the key and the IV
/// for PKCS#12 PBE. Other schemes, which `decrypt` refuses, take none.
pub(crate) fn derivation_work(alg: &AlgorithmId) -> Result<u128, KeyError> {
    match alg.oid {
        PBES2 => {
            let (kdf, cipher) = pbes2_parts(alg.params.as_deref())?;
            let work = check_pbes2_work(&kdf)?;
            check_pbes2_cipher(&cipher)?;
            Ok(work)
        }
        PBE_SHA1_3DES | PBE_SHA1_2DES | PBE_SHA1_RC2_128 | PBE_SHA1_RC2_40 => {
            let (_, iterations) = pkcs12_params(alg.params.as_deref())?;
            Ok(2 * u128::from(iterations.max(1)))
        }
        _ => Ok(0),
    }
}

fn decrypt_pbes2(
    params: Option<&[u8]>,
    password: &str,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let (kdf, cipher) = pbes2_parts(params)?;
    check_pbes2_work(&kdf)?;
    check_pbes2_cipher(&cipher)?;
    let parsed = pbes2::Parameters::from_der(params.ok_or_else(damaged)?).map_err(|_| damaged())?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let len = parsed
        .decrypt_in_place(password.as_bytes(), &mut buf)
        .map_err(|e| match e {
            pkcs5::Error::DecryptFailed => KeyError::WrongPassword,
            pkcs5::Error::UnsupportedAlgorithm { oid } => cant_read(&oid),
            _ => damaged(),
        })?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// PKCS#12 PBE parameters: SEQUENCE { salt OCTET STRING, iterations INTEGER }.
fn pkcs12_params(params: Option<&[u8]>) -> Result<(&[u8], u32), KeyError> {
    let mut r = DerReader::new(params.ok_or_else(damaged)?);
    let seq = r.read_tag(0x30).map_err(|_| damaged())?;
    r.expect_end().map_err(|_| damaged())?;
    let mut s = DerReader::sub(&seq);
    let salt = s.read_tag(0x04).map_err(|_| damaged())?.value;
    let n = uint_saturating(&s.read().map_err(|_| damaged())?)?;
    s.expect_end().map_err(|_| damaged())?;
    if n > u128::from(MAX_PBKDF2_ITERATIONS) {
        return Err(too_many_rounds(n));
    }
    Ok((salt, n as u32))
}

fn cbc_decrypt<C: BlockCipherDecrypt>(
    cipher: C,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let len = cbc::Decryptor::<C>::inner_iv_slice_init(cipher, iv)
        .map_err(|_| damaged())?
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| KeyError::WrongPassword)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn cbc_decrypt_with<C: BlockCipherDecrypt + KeyInit>(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    cbc_decrypt(
        C::new_from_slice(key).map_err(|_| damaged())?,
        iv,
        ciphertext,
    )
}

fn decrypt_pkcs12(
    alg: &AlgorithmId,
    password: &str,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let (salt, iterations) = pkcs12_params(alg.params.as_deref())?;
    let key_len = match alg.oid {
        PBE_SHA1_3DES => 24,
        PBE_SHA1_2DES | PBE_SHA1_RC2_128 => 16,
        _ => 5,
    };
    let key = pkcs12_kdf(Pkcs12Hash::Sha1, password, salt, 1, iterations, key_len);
    let iv = pkcs12_kdf(Pkcs12Hash::Sha1, password, salt, 2, iterations, 8);
    match alg.oid {
        PBE_SHA1_3DES => cbc_decrypt_with::<des::TdesEde3>(&key, &iv, ciphertext),
        PBE_SHA1_2DES => cbc_decrypt_with::<des::TdesEde2>(&key, &iv, ciphertext),
        PBE_SHA1_RC2_128 => cbc_decrypt(rc2::Rc2::new_with_eff_key_len(&key, 128), &iv, ciphertext),
        _ => cbc_decrypt(rc2::Rc2::new_with_eff_key_len(&key, 40), &iv, ciphertext),
    }
}

fn random<const N: usize>() -> Result<[u8; N], KeyError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| KeyError::Rng)?;
    Ok(out)
}

fn check_rounds(iterations: u32) -> Result<(), KeyError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(KeyError::Unsupported(format!(
            "Choose between 1 and {MAX_PBKDF2_ITERATIONS} key-derivation rounds."
        )));
    }
    Ok(())
}

/// PBES2: PBKDF2-HMAC-SHA256 with a 16-byte random salt, then AES-256-CBC
/// with a random IV.
pub fn encrypt_pbes2(
    password: &str,
    plaintext: &[u8],
    iterations: u32,
) -> Result<(AlgorithmId, Vec<u8>), KeyError> {
    check_rounds(iterations)?;
    let salt: [u8; 16] = random()?;
    let params = pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(iterations, &salt, random()?)
        .map_err(|_| KeyError::Unsupported(ENCRYPT_FAILED.into()))?;
    let ciphertext = params
        .encrypt(password.as_bytes(), plaintext)
        .map_err(|_| KeyError::Unsupported(ENCRYPT_FAILED.into()))?;
    let params = params
        .to_der()
        .map_err(|_| KeyError::Unsupported(ENCRYPT_FAILED.into()))?;
    Ok((
        AlgorithmId {
            oid: PBES2,
            params: Some(params),
        },
        ciphertext,
    ))
}

const ENCRYPT_FAILED: &str = "Rusty ASN.1 couldn't encrypt this key.";

/// PKCS#12 pbeWithSHAAnd3-KeyTripleDES-CBC with an 8-byte random salt, for
/// software that reads nothing newer.
pub fn encrypt_pkcs12_3des(
    password: &str,
    plaintext: &[u8],
    iterations: u32,
) -> Result<(AlgorithmId, Vec<u8>), KeyError> {
    check_rounds(iterations)?;
    let salt: [u8; 8] = random()?;
    let key = pkcs12_kdf(Pkcs12Hash::Sha1, password, &salt, 1, iterations, 24);
    let iv = pkcs12_kdf(Pkcs12Hash::Sha1, password, &salt, 2, iterations, 8);
    let ciphertext = cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key, &iv)
        .map_err(|_| KeyError::Unsupported(ENCRYPT_FAILED.into()))?
        .encrypt_padded_vec::<Pkcs7>(plaintext);
    let params = der_write::seq(&[
        &der_write::octet_string(&salt),
        &der_write::uint_u64(u64::from(iterations)),
    ]);
    Ok((
        AlgorithmId {
            oid: PBE_SHA1_3DES,
            params: Some(params),
        },
        ciphertext,
    ))
}

/// OpenSSL's `EVP_BytesToKey` with MD5 and one round:
/// D_i = MD5(D_{i-1} ‖ password ‖ salt), concatenated to `len` bytes.
fn evp_bytes_to_key(password: &str, salt: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 16));
    let mut previous_end = 0;
    while out.len() < len {
        let mut d = md5::Md5::new()
            .chain_update(&out[previous_end..])
            .chain_update(password.as_bytes())
            .chain_update(salt)
            .finalize();
        previous_end = out.len();
        out.extend_from_slice(&d);
        d.as_mut_slice().zeroize();
    }
    out.truncate(len);
    out
}

/// Decrypts the body of a PEM block with `Proc-Type: 4,ENCRYPTED` and this
/// `DEK-Info` header value.
pub fn decrypt_dek_info(
    dek_info: &str,
    password: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let bad = || KeyError::Unreadable("its DEK-Info header is malformed".into());
    let (cipher, iv_hex) = dek_info.split_once(',').ok_or_else(bad)?;
    let cipher = cipher.trim();
    let upper = cipher.to_ascii_uppercase();
    let (key_len, iv_len) = match upper.as_str() {
        "AES-128-CBC" => (16, 16),
        "AES-192-CBC" => (24, 16),
        "AES-256-CBC" => (32, 16),
        "DES-EDE3-CBC" => (24, 8),
        _ => {
            // The cipher name is file text.
            return Err(KeyError::Unsupported(format!(
                "This key is encrypted with {}, which Rusty ASN.1 can't read.",
                crate::escape_text(cipher)
            )));
        }
    };
    let iv = hex::decode(iv_hex.trim()).map_err(|_| bad())?;
    if iv.len() != iv_len {
        return Err(bad());
    }
    let key = evp_bytes_to_key(password, &iv[..8], key_len);
    match upper.as_str() {
        "AES-128-CBC" => cbc_decrypt_with::<aes::Aes128>(&key, &iv, body),
        "AES-192-CBC" => cbc_decrypt_with::<aes::Aes192>(&key, &iv, body),
        "AES-256-CBC" => cbc_decrypt_with::<aes::Aes256>(&key, &iv, body),
        _ => cbc_decrypt_with::<des::TdesEde3>(&key, &iv, body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der_write;
    use const_oid::ObjectIdentifier;
    use std::time::{Duration, Instant};

    /// Text from a file reaches a message escaped exactly once.
    #[test]
    fn messages_escape_file_text_once() {
        let e = decrypt_dek_info(
            "x\\\u{202e}y,00112233445566778899AABBCCDDEEFF",
            "pw",
            &[0; 16],
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            r"This key is encrypted with x\\\E2\80\AEy, which Rusty ASN.1 can't read."
        );
    }

    const SALT: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

    #[test]
    fn pkcs12_kdf_matches_openssl() {
        // `openssl kdf -keylen L -kdfopt digest:H -kdfopt pass:rusty-test
        //  -kdfopt hexsalt:0001020304050607 -kdfopt iter:2048 -kdfopt id:I
        //  PKCS12KDF`. OpenSSL's raw KDF takes `pass` as bytes as given, so
        // these check the derivation on the ASCII bytes.
        let raw = [
            (1, 24, "89511b1178fe934d888f36d574d465c6f0cfebb748e66467"),
            (2, 8, "b9c7b6df160cfcc8"),
        ];
        for (id, len, expected) in raw {
            let key = kdf_with::<sha1::Sha1>(64, b"rusty-test", &SALT, id, 2048, len);
            assert_eq!(hex::encode(&*key), expected, "SHA-1 id {id}");
        }
        let key = kdf_with::<sha2::Sha256>(64, b"rusty-test", &SALT, 3, 2048, 32);
        assert_eq!(
            hex::encode(&*key),
            "17facd49e1578f4c36d70659ab3f0bf29d6846f75dd5b0ee703f88810fc41dc5"
        );

        // The same command with `-kdfopt hexpass:` set to the BMPString
        // (UTF-16BE plus two zero bytes), which is what `pkcs12_kdf` feeds it.
        let cases = [
            (
                Pkcs12Hash::Sha1,
                1,
                24,
                "64490346dad5b3baec5317572462659458ab60cac416fef2",
            ),
            (Pkcs12Hash::Sha1, 2, 8, "6850ccdddddeedf1"),
            (
                Pkcs12Hash::Sha256,
                3,
                32,
                "59a55303bbfe603c6400c27fdb38e76e94669b7a093b79895e21ca543ffbe4bb",
            ),
        ];
        for (hash, id, len, expected) in cases {
            let key = pkcs12_kdf(hash, "rusty-test", &SALT, id, 2048, len);
            assert_eq!(hex::encode(&*key), expected, "{hash:?} id {id}");
        }
    }

    #[test]
    fn pkcs12_kdf_spans_several_blocks() {
        // Longer than one hash output, so the I-block update runs; each
        // prefix must agree with the shorter derivation.
        for hash in [Pkcs12Hash::Sha1, Pkcs12Hash::Sha384, Pkcs12Hash::Sha512] {
            let long = pkcs12_kdf(hash, "pw", &SALT, 1, 3, 150);
            let short = pkcs12_kdf(hash, "pw", &SALT, 1, 3, 20);
            assert_eq!(long.len(), 150);
            assert_eq!(&long[..20], &short[..], "{hash:?}");
        }
    }

    fn alg(oid: &str, params: Option<Vec<u8>>) -> AlgorithmId {
        AlgorithmId {
            oid: ObjectIdentifier::new_unwrap(oid),
            params,
        }
    }

    #[test]
    fn rc4_is_named() {
        for oid in ["1.2.840.113549.1.12.1.1", "1.2.840.113549.1.12.1.2"] {
            assert_eq!(
                decrypt(&alg(oid, None), "pw", &[0; 16]),
                Err(KeyError::Unsupported(
                    "This file is encrypted with RC4, which Rusty ASN.1 can't read.".into()
                ))
            );
        }
    }

    #[test]
    fn other_schemes_are_named() {
        let params = Some(der_write::seq(&[
            &der_write::octet_string(&SALT),
            &der_write::uint_u64(2048),
        ]));
        assert_eq!(
            decrypt(&alg("1.2.840.113549.1.5.3", params), "pw", &[0; 16]),
            Err(KeyError::Unsupported(
                "This file is encrypted with pbeWithMD5AndDES-CBC, which Rusty ASN.1 can't read."
                    .into()
            ))
        );
        assert_eq!(
            decrypt(&alg("1.2.3.4", None), "pw", &[0; 16]),
            Err(KeyError::Unsupported(
                "This file is encrypted with 1.2.3.4, which Rusty ASN.1 can't read.".into()
            ))
        );
    }

    #[test]
    fn pkcs12_3des_round_trip() {
        let (alg, ct) = encrypt_pkcs12_3des("pw", b"hello", 2048).unwrap();
        assert_eq!(alg.oid.to_string(), "1.2.840.113549.1.12.1.3");
        assert_eq!(ct.len(), 8);
        assert_eq!(&*decrypt(&alg, "pw", &ct).unwrap(), b"hello");
        assert_eq!(decrypt(&alg, "nope", &ct), Err(KeyError::WrongPassword));
    }

    #[test]
    fn pbes2_round_trip() {
        let (alg, ct) = encrypt_pbes2("pw", b"hello", 2048).unwrap();
        assert_eq!(alg.oid.to_string(), "1.2.840.113549.1.5.13");
        assert_eq!(&*decrypt(&alg, "pw", &ct).unwrap(), b"hello");
        assert_eq!(decrypt(&alg, "nope", &ct), Err(KeyError::WrongPassword));
        // A fresh salt and IV every time.
        let (alg2, ct2) = encrypt_pbes2("pw", b"hello", 2048).unwrap();
        assert_ne!(alg, alg2);
        assert_ne!(ct, ct2);
    }

    #[test]
    fn pkcs12_iterations_are_capped_before_work() {
        let params = Some(der_write::seq(&[
            &der_write::octet_string(&[7]),
            &der_write::uint_u64(u64::from(u32::MAX) + 1),
        ]));
        let started = Instant::now();
        assert_eq!(
            decrypt(&alg("1.2.840.113549.1.12.1.3", params), "pw", &[0; 16]),
            Err(KeyError::Unsupported(
                "This file asks for 4294967296 key-derivation rounds; Rusty ASN.1 stops at 10000000."
                    .into()
            ))
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn malformed_parameters_never_panic() {
        // A 3DES IV shorter than a block, a zero scrypt cost, and garbage.
        let pbkdf2 = der_write::seq(&[
            &der_write::oid(&ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12")),
            &der_write::seq(&[&der_write::octet_string(&[1]), &der_write::uint_u64(1)]),
        ]);
        let short_iv = der_write::seq(&[
            &pbkdf2,
            &der_write::seq(&[
                &der_write::oid(&ObjectIdentifier::new_unwrap("1.2.840.113549.3.7")),
                &der_write::octet_string(&[1, 2, 3]),
            ]),
        ]);
        let zero_cost = der_write::seq(&[
            &der_write::seq(&[
                &der_write::oid(&ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11591.4.11")),
                &der_write::seq(&[
                    &der_write::octet_string(&[1]),
                    &der_write::uint_u64(0),
                    &der_write::uint_u64(8),
                    &der_write::uint_u64(1),
                ]),
            ]),
            &der_write::seq(&[
                &der_write::oid(&ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42")),
                &der_write::octet_string(&[0; 16]),
            ]),
        ]);
        for params in [short_iv, zero_cost, vec![0x30, 0x00], vec![0xFF]] {
            let e = decrypt(&alg("1.2.840.113549.1.5.13", Some(params)), "pw", &[0; 16]);
            assert!(matches!(e, Err(KeyError::Unreadable(_))), "{e:?}");
        }
        for oid in ["1.2.840.113549.1.12.1.3", "1.2.840.113549.1.12.1.6"] {
            assert!(matches!(
                decrypt(&alg(oid, None), "pw", &[0; 16]),
                Err(KeyError::Unreadable(_))
            ));
        }
    }

    #[test]
    fn pkcs12_ciphers_decrypt_their_own_output() {
        // Each PKCS#12 cipher, fed ciphertext built from the same KDF.
        use cbc::cipher::{BlockModeEncrypt, InnerIvInit, KeyIvInit, block_padding::Pkcs7};
        let salt = [9u8; 8];
        let params = Some(der_write::seq(&[
            &der_write::octet_string(&salt),
            &der_write::uint_u64(5),
        ]));
        let iv = pkcs12_kdf(Pkcs12Hash::Sha1, "pw", &salt, 2, 5, 8);
        let key = |len| pkcs12_kdf(Pkcs12Hash::Sha1, "pw", &salt, 1, 5, len);
        let tdes2 = cbc::Encryptor::<des::TdesEde2>::new_from_slices(&key(16), &iv)
            .unwrap()
            .encrypt_padded_vec::<Pkcs7>(b"two-key");
        let rc2_128 = cbc::Encryptor::<rc2::Rc2>::inner_iv_slice_init(
            rc2::Rc2::new_with_eff_key_len(&key(16), 128),
            &iv,
        )
        .unwrap()
        .encrypt_padded_vec::<Pkcs7>(b"rc2-128");
        let rc2_40 = cbc::Encryptor::<rc2::Rc2>::inner_iv_slice_init(
            rc2::Rc2::new_with_eff_key_len(&key(5), 40),
            &iv,
        )
        .unwrap()
        .encrypt_padded_vec::<Pkcs7>(b"rc2-40");
        for (oid, ct, pt) in [
            ("1.2.840.113549.1.12.1.4", tdes2, &b"two-key"[..]),
            ("1.2.840.113549.1.12.1.5", rc2_128, b"rc2-128"),
            ("1.2.840.113549.1.12.1.6", rc2_40, b"rc2-40"),
        ] {
            let a = alg(oid, params.clone());
            assert_eq!(&*decrypt(&a, "pw", &ct).unwrap(), pt, "{oid}");
        }
    }

    #[test]
    fn dek_info_ciphers() {
        assert_eq!(
            decrypt_dek_info("DES-CBC,0001020304050607", "pw", &[0; 8]),
            Err(KeyError::Unsupported(
                "This key is encrypted with DES-CBC, which Rusty ASN.1 can't read.".into()
            ))
        );
        for bad in ["AES-128-CBC", "AES-128-CBC,zz", "AES-128-CBC,0001"] {
            assert!(
                matches!(
                    decrypt_dek_info(bad, "pw", &[0; 16]),
                    Err(KeyError::Unreadable(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(
            decrypt_dek_info(
                "AES-128-CBC,000102030405060708090a0b0c0d0e0f",
                "pw",
                &[0; 15]
            ),
            Err(KeyError::WrongPassword)
        );
    }

    #[test]
    fn evp_bytes_to_key_matches_openssl() {
        // `openssl enc -aes-256-cbc -pass pass:rusty-test
        //  -S 0001020304050607 -P -md md5`: key, then IV.
        let derived = evp_bytes_to_key("rusty-test", &SALT, 48);
        assert_eq!(
            hex::encode(&*derived),
            "535c961006aeecdf9dc1f6c2a62c7463e87651814681b7e41e07ea09a1210da4\
             b0d9baea2fe00424d1df7695cfa8690e"
        );
    }
}
