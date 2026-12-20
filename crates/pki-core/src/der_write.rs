//! DER encoding helpers. Every function returns a complete TLV.

use asn1_core::encode::encode_length;
use const_oid::ObjectIdentifier;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = encode_length(content.len());
    let mut out = Vec::with_capacity(1 + len.len() + content.len());
    out.push(tag);
    out.extend(len);
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &concat(parts))
}

/// X.690 §11.6: elements ordered bytewise, a shorter one padded with zeros.
pub fn set_of(parts: &[&[u8]]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = parts.to_vec();
    sorted.sort_by(|a, b| {
        let n = a.len().max(b.len());
        let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
        (0..n)
            .map(|i| at(a, i).cmp(&at(b, i)))
            .find(|o| o.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    tlv(0x31, &concat(&sorted))
}

/// An INTEGER from an unsigned big-endian value.
pub fn uint(be: &[u8]) -> Vec<u8> {
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let digits = &be[start..];
    let mut content = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_none_or(|&b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    tlv(0x02, &content)
}

pub fn uint_u64(v: u64) -> Vec<u8> {
    uint(&v.to_be_bytes())
}

pub fn oid(o: &ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, o.as_bytes())
}

pub fn boolean(b: bool) -> Vec<u8> {
    tlv(0x01, &[if b { 0xFF } else { 0x00 }])
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn octet_string(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn bit_string(unused: u8, b: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(b.len() + 1);
    content.push(unused);
    content.extend_from_slice(b);
    tlv(0x03, &content)
}

/// A named-bit BIT STRING; bit `i` is RFC 5280 bit `i` (bit 0 is the most
/// significant bit of the first octet). Trailing zero bits are removed
/// (X.690 §11.2.2).
pub fn named_bits(bits: u16) -> Vec<u8> {
    if bits == 0 {
        return bit_string(0, &[]);
    }
    let highest = 15 - bits.leading_zeros() as usize;
    let nbits = highest + 1;
    let nbytes = nbits.div_ceil(8);
    let mut bytes = vec![0u8; nbytes];
    for i in 0..=highest {
        if bits & (1 << i) != 0 {
            bytes[i / 8] |= 0x80 >> (i % 8);
        }
    }
    bit_string((nbytes * 8 - nbits) as u8, &bytes)
}

pub fn enumerated(v: u8) -> Vec<u8> {
    tlv(0x0A, &[v])
}

pub fn utf8(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

pub fn printable(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn ia5(s: &str) -> Vec<u8> {
    tlv(0x16, s.as_bytes())
}

pub fn bmp(s: &str) -> Vec<u8> {
    let content: Vec<u8> = s.encode_utf16().flat_map(u16::to_be_bytes).collect();
    tlv(0x1E, &content)
}

/// A context-specific tag, `n` ≤ 30.
pub fn context(n: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    debug_assert!(n <= 30);
    tlv(0x80 | if constructed { 0x20 } else { 0 } | n, content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_minimal() {
        assert_eq!(uint(&[0x80]), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(uint(&[0, 0, 1]), [0x02, 0x01, 0x01]);
        assert_eq!(uint(&[]), [0x02, 0x01, 0x00]);
        assert_eq!(uint_u64(256), [0x02, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn set_of_sorts_and_long_lengths() {
        assert_eq!(
            set_of(&[&[0x04, 0x01, 0x02], &[0x04, 0x01, 0x01]]),
            [0x31, 0x06, 0x04, 0x01, 0x01, 0x04, 0x01, 0x02]
        );
        assert_eq!(tlv(0x04, &[0; 200])[..3], [0x04, 0x81, 0xC8]);
    }

    #[test]
    fn named_bits_drop_trailing_zeros() {
        assert_eq!(named_bits(0b110_0000), [0x03, 0x02, 0x01, 0x06]);
        assert_eq!(named_bits(0b1), [0x03, 0x02, 0x07, 0x80]);
        assert_eq!(named_bits(1 << 8), [0x03, 0x03, 0x07, 0x00, 0x80]);
        assert_eq!(named_bits(0), [0x03, 0x01, 0x00]);
    }

    #[test]
    fn small_types() {
        assert_eq!(boolean(true), [0x01, 0x01, 0xFF]);
        assert_eq!(null(), [0x05, 0x00]);
        assert_eq!(enumerated(5), [0x0A, 0x01, 0x05]);
        assert_eq!(context(0, true, &[1]), [0xA0, 0x01, 0x01]);
        assert_eq!(context(2, false, b"a"), [0x82, 0x01, b'a']);
        assert_eq!(bmp("Aé"), [0x1E, 0x04, 0x00, 0x41, 0x00, 0xE9]);
        assert_eq!(utf8("a")[0], 0x0C);
        assert_eq!(printable("a")[0], 0x13);
        assert_eq!(ia5("a")[0], 0x16);
        assert_eq!(
            oid(&const_oid::ObjectIdentifier::new_unwrap("2.5.4.3")),
            [0x06, 0x03, 0x55, 0x04, 0x03]
        );
    }
}
