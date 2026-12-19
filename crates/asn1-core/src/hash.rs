use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub const ALL: [HashAlg; 5] = [
        HashAlg::Md5,
        HashAlg::Sha1,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            HashAlg::Md5 => "MD5",
            HashAlg::Sha1 => "SHA-1",
            HashAlg::Sha256 => "SHA-256",
            HashAlg::Sha384 => "SHA-384",
            HashAlg::Sha512 => "SHA-512",
        }
    }
}

/// Lowercase hex digest of `data`.
pub fn digest_hex(alg: HashAlg, data: &[u8]) -> String {
    match alg {
        HashAlg::Md5 => hex::encode(Md5::digest(data)),
        HashAlg::Sha1 => hex::encode(Sha1::digest(data)),
        HashAlg::Sha256 => hex::encode(Sha256::digest(data)),
        HashAlg::Sha384 => hex::encode(Sha384::digest(data)),
        HashAlg::Sha512 => hex::encode(Sha512::digest(data)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn digests() {
        assert_eq!(
            digest_hex(HashAlg::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest_hex(HashAlg::Md5, b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
    }
    #[test]
    fn sha1_sha384_sha512_known_answers() {
        assert_eq!(
            digest_hex(HashAlg::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            digest_hex(HashAlg::Sha384, b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            digest_hex(HashAlg::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }
    #[test]
    fn empty_input_md5() {
        assert_eq!(
            digest_hex(HashAlg::Md5, b""),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
    }
    #[test]
    fn names_and_order() {
        let names: Vec<_> = HashAlg::ALL.iter().map(HashAlg::name).collect();
        assert_eq!(names, ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512"]);
    }
}
