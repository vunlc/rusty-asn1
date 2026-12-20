//! BER to DER, for files other tools write with indefinite lengths or
//! constructed strings (PKCS#12 from Java and Windows, PKCS#7 from many).

use std::ops::Deref;

use crate::ParseError;
use crate::der_util::DerReader;
use asn1_core::encode::encode_length;
use asn1_core::input::MAX_INPUT_BYTES;
use zeroize::Zeroizing;

/// The deepest nesting read; the outermost element is level 0.
const MAX_DEPTH: usize = 64;

const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const CONSTRUCTED: u8 = 0x20;

fn err(detail: impl Into<String>) -> ParseError {
    ParseError {
        what: "BER data",
        detail: detail.into(),
    }
}

fn cut_off() -> ParseError {
    err("it is cut off")
}

/// Rewrites one BER element as DER: indefinite lengths become definite,
/// constructed OCTET STRINGs and BIT STRINGs become primitive with their
/// chunks' contents concatenated, and every length is minimal. SETs are not
/// sorted and no content octets change. Zero bytes after the element are
/// padding and are dropped. Nesting is limited to 64 levels and the input to
/// 16 MiB.
pub fn to_der(bytes: &[u8]) -> Result<Vec<u8>, ParseError> {
    // The buffer is moved out, so nothing is left behind to wipe.
    to_der_zeroizing(bytes).map(|mut der| std::mem::take(&mut *der))
}

/// `to_der` for data that may hold key material: every buffer it builds,
/// the result included, is sized exactly up front (so no reallocation leaves
/// a copy behind) and wiped when dropped.
pub(crate) fn to_der_zeroizing(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ParseError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(err("it is larger than 16 MiB"));
    }
    let mut r = Reader {
        buf: bytes,
        pos: 0,
        end: bytes.len(),
    };
    let (tag, content) = r.element(0)?;
    if bytes[r.pos..].iter().any(|&b| b != 0) {
        return Err(err("it has data after its end"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(tlv_len(content.len())));
    push_tlv(&mut out, tag, &content);
    Ok(out)
}

/// `bytes` is one element that `to_der` would return unchanged, checked
/// without copying (so decrypted data needn't be copied to be checked).
pub(crate) fn is_der(bytes: &[u8]) -> bool {
    fn walk(buf: &[u8], depth: usize) -> bool {
        let mut r = DerReader::new(buf);
        while !r.is_empty() {
            let Ok(t) = r.read() else {
                return false;
            };
            let minimal = t.header_len == 1 + encode_length(t.value.len()).len();
            if depth > MAX_DEPTH || !minimal || t.tag & !CONSTRUCTED == 0 {
                return false;
            }
            if t.is_constructed()
                && (matches!(t.tag & !CONSTRUCTED, OCTET_STRING | BIT_STRING)
                    || !walk(t.value, depth + 1))
            {
                return false;
            }
        }
        true
    }
    bytes.len() <= MAX_INPUT_BYTES
        && DerReader::new(bytes)
            .read()
            .is_ok_and(|t| t.raw.len() == bytes.len())
        && walk(bytes, 0)
}

/// An element's DER content: the input's own bytes when they need no
/// rewriting, else a buffer that is wiped when dropped.
enum Content<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl Deref for Content<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Content::Borrowed(b) => b,
            Content::Owned(v) => v,
        }
    }
}

/// An element's DER tag and content.
type Element<'a> = (u8, Content<'a>);

/// The size of a TLV with `len` content bytes.
fn tlv_len(len: usize) -> usize {
    1 + encode_length(len).len() + len
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&encode_length(content.len()));
    out.extend_from_slice(content);
}

/// An empty buffer that holds `len` bytes without reallocating.
fn buffer(len: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(len))
}

enum Length {
    Definite(usize),
    Indefinite,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Where the innermost definite-length element being read ends.
    end: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, ParseError> {
        if self.pos >= self.end {
            return Err(cut_off());
        }
        self.pos += 1;
        Ok(self.buf[self.pos - 1])
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        if n > self.end - self.pos {
            return Err(cut_off());
        }
        self.pos += n;
        Ok(&self.buf[self.pos - n..self.pos])
    }

    /// The end-of-contents marker `00 00` is next.
    fn at_end_of_contents(&self) -> bool {
        self.buf.get(self.pos..self.end.min(self.pos + 2)) == Some(&[0, 0][..])
    }

    fn header(&mut self) -> Result<(u8, Length), ParseError> {
        let tag = self.byte()?;
        if tag & 0x1f == 0x1f {
            return Err(err(
                "it uses a multi-byte tag, which this reader does not support",
            ));
        }
        if tag & !CONSTRUCTED == 0 {
            return Err(err("an end-of-contents marker is out of place"));
        }
        let length = match self.byte()? {
            0x80 if tag & CONSTRUCTED == 0 => {
                return Err(err("a primitive element has an indefinite length"));
            }
            0x80 => Length::Indefinite,
            0xff => return Err(err("it uses a reserved length form")),
            short if short < 0x80 => Length::Definite(usize::from(short)),
            long => {
                let n = usize::from(long & 0x7f);
                if n > 8 {
                    return Err(err("it has a length field longer than 8 bytes"));
                }
                let len = self
                    .take(n)?
                    .iter()
                    .fold(0u64, |a, &b| (a << 8) | u64::from(b));
                Length::Definite(usize::try_from(len).map_err(|_| cut_off())?)
            }
        };
        if let Length::Definite(len) = length
            && len > self.end - self.pos
        {
            return Err(cut_off());
        }
        Ok((tag, length))
    }

    /// The next element as its DER tag and content.
    fn element(&mut self, depth: usize) -> Result<Element<'a>, ParseError> {
        if depth > MAX_DEPTH {
            return Err(err("it is nested more than 64 levels deep"));
        }
        let (tag, length) = self.header()?;
        if tag & CONSTRUCTED == 0 {
            let Length::Definite(len) = length else {
                unreachable!("refused by header()")
            };
            return Ok((tag, Content::Borrowed(self.take(len)?)));
        }
        let children = self.children(length, depth)?;
        let content = match tag & !CONSTRUCTED {
            OCTET_STRING => return octet_chunks(&children).map(|c| (OCTET_STRING, c)),
            BIT_STRING => return bit_chunks(&children).map(|c| (BIT_STRING, c)),
            _ => {
                let mut content = buffer(children.iter().map(|(_, c)| tlv_len(c.len())).sum());
                for (t, c) in &children {
                    push_tlv(&mut content, *t, c);
                }
                content
            }
        };
        Ok((tag, Content::Owned(content)))
    }

    /// The elements inside a constructed element, through its end.
    fn children(&mut self, length: Length, depth: usize) -> Result<Vec<Element<'a>>, ParseError> {
        let mut out = Vec::new();
        match length {
            Length::Definite(len) => {
                let outer_end = self.end;
                self.end = self.pos + len;
                while self.pos < self.end {
                    out.push(self.element(depth + 1)?);
                }
                self.end = outer_end;
            }
            Length::Indefinite => loop {
                if self.at_end_of_contents() {
                    self.pos += 2;
                    break;
                }
                out.push(self.element(depth + 1)?);
            },
        }
        Ok(out)
    }
}

/// The contents of a constructed OCTET STRING's chunks, concatenated.
fn octet_chunks<'a>(chunks: &[Element]) -> Result<Content<'a>, ParseError> {
    if chunks.iter().any(|(tag, _)| *tag != OCTET_STRING) {
        return Err(err(
            "a constructed OCTET STRING holds something other than OCTET STRINGs",
        ));
    }
    let mut out = buffer(chunks.iter().map(|(_, c)| c.len()).sum());
    for (_, content) in chunks {
        out.extend_from_slice(content);
    }
    Ok(Content::Owned(out))
}

/// A constructed BIT STRING's chunks as one: only the last chunk may have
/// unused bits.
fn bit_chunks<'a>(chunks: &[Element]) -> Result<Content<'a>, ParseError> {
    let bad = || err("a constructed BIT STRING is malformed");
    let last = chunks.len().saturating_sub(1);
    let mut unused_bits = 0;
    for (i, (tag, content)) in chunks.iter().enumerate() {
        let (&unused, bits) = content.split_first().ok_or_else(bad)?;
        if *tag != BIT_STRING || unused > 7 || (unused != 0 && (i != last || bits.is_empty())) {
            return Err(bad());
        }
        unused_bits = unused;
    }
    // Each chunk is at least its unused-bits byte, checked above.
    let mut out = buffer(1 + chunks.iter().map(|(_, c)| c.len() - 1).sum::<usize>());
    out.push(unused_bits);
    for (_, content) in chunks {
        out.extend_from_slice(&content[1..]);
    }
    Ok(Content::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der_util::DerReader;
    use crate::test_util::{indefinite_pfx, raw_fixture};

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn ber_der_input_is_unchanged() {
        for name in ["m3/int.p12", "m3/certs-only.p12"] {
            let der = raw_fixture(name);
            assert_eq!(to_der(&der).unwrap(), der, "{name}");
        }
    }

    #[test]
    fn ber_indefinite_lengths_become_definite() {
        assert_eq!(
            to_der(&hex("30 80 02 01 05 30 80 05 00 00 00 00 00")).unwrap(),
            hex("30 07 02 01 05 30 02 05 00")
        );
    }

    #[test]
    fn ber_constructed_strings_become_primitive() {
        // Nested chunks of an OCTET STRING, one of them itself constructed.
        assert_eq!(
            to_der(&hex("24 80 04 02 01 02 24 03 04 01 03 04 00 00 00")).unwrap(),
            hex("04 03 01 02 03")
        );
        assert_eq!(to_der(&hex("24 00")).unwrap(), hex("04 00"));
        // BIT STRING chunks: only the last may have unused bits.
        assert_eq!(
            to_der(&hex("23 09 03 02 00 0A 03 03 04 0B C0")).unwrap(),
            hex("03 04 04 0A 0B C0")
        );
        assert_eq!(to_der(&hex("23 00")).unwrap(), hex("03 01 00"));
        assert!(to_der(&hex("23 08 03 02 04 A0 03 02 00 0B")).is_err());
        // A constructed OCTET STRING may hold only OCTET STRINGs.
        assert!(to_der(&hex("24 03 02 01 05")).is_err());
    }

    #[test]
    fn ber_lengths_become_minimal() {
        assert_eq!(
            to_der(&hex("30 84 00 00 00 04 04 81 01 07")).unwrap(),
            hex("30 03 04 01 07")
        );
        let long = [&hex("04 82 00 C8")[..], &[7u8; 200]].concat();
        assert_eq!(to_der(&long).unwrap()[..3], hex("04 81 C8")[..]);
    }

    #[test]
    fn ber_set_order_and_contents_are_kept() {
        let set = hex("31 80 04 01 02 04 01 01 00 00");
        assert_eq!(to_der(&set).unwrap(), hex("31 06 04 01 02 04 01 01"));
    }

    #[test]
    fn ber_refuses_malformed_input() {
        for bad in [
            "",
            "30",
            "30 05 02 01",
            "04 80 01 00 00",                   // indefinite primitive
            "30 80 02 01 05",                   // no end-of-contents
            "30 04 00 00 02 00",                // end-of-contents in a definite element
            "00 00",                            // end-of-contents alone
            "1F 81 00 00",                      // multi-byte tag
            "30 FF",                            // reserved length
            "30 00 01",                         // data after the element
            "30 89 01 00 00 00 00 00 00 00 00", // absurd length
        ] {
            let e = to_der(&hex(bad)).unwrap_err();
            assert_eq!(e.what, "BER data", "{bad}");
        }
        // Trailing zero bytes are padding.
        assert_eq!(to_der(&hex("30 00 00 00")).unwrap(), hex("30 00"));
    }

    #[test]
    fn ber_nesting_is_limited() {
        let nested = |depth: usize| {
            let mut v = [0x30, 0x80].repeat(depth);
            v.extend([0x00, 0x00].repeat(depth));
            v
        };
        assert!(to_der(&nested(65)).is_ok());
        let e = to_der(&nested(66)).unwrap_err();
        assert!(e.detail.contains("64"), "{e}");
    }

    #[test]
    fn ber_large_input_is_refused() {
        let mut big = vec![0x04, 0x84, 0x01, 0x00, 0x00, 0x01];
        big.resize(asn1_core::input::MAX_INPUT_BYTES + 7, 0);
        assert!(to_der(&big).unwrap_err().detail.contains("16 MiB"));
    }

    #[test]
    fn ber_indefinite_pfx_matches_der() {
        let der = raw_fixture("m3/int.p12");
        let ber = indefinite_pfx(&der);
        assert_ne!(ber, der);
        assert_eq!(to_der(&ber).unwrap(), der);
    }

    /// Every element of `buf`, read recursively, with nothing left over.
    fn reads_fully(buf: &[u8]) -> bool {
        let mut r = DerReader::new(buf);
        while !r.is_empty() {
            match r.read() {
                Ok(t) if t.is_constructed() && !reads_fully(t.value) => return false,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        true
    }

    fn check(input: &[u8]) {
        let out = to_der(input);
        if let Ok(out) = &out {
            assert_eq!(to_der(out).as_ref(), Ok(out));
            assert!(reads_fully(out));
            assert!(is_der(out));
        }
        assert_eq!(is_der(input), out.as_deref() == Ok(input), "{input:02x?}");
    }

    #[test]
    fn ber_to_der_never_panics() {
        let ber = indefinite_pfx(&raw_fixture("m3/int.p12"));
        for cut in 0..ber.len() {
            assert!(to_der(&ber[..cut]).is_err(), "prefix of {cut} bytes");
            assert!(!is_der(&ber[..cut]));
        }
        let der = raw_fixture("m3/int.p12");
        assert!(is_der(&der) && !is_der(&ber));
        let mut flipped = der.clone();
        for i in 0..der.len() {
            flipped[i] ^= 0x80;
            check(&flipped);
            flipped[i] ^= 0x80;
        }
        let mut flipped = ber.clone();
        for i in 0..ber.len() {
            for mask in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF] {
                flipped[i] ^= mask;
                check(&flipped);
                flipped[i] ^= mask;
            }
        }
    }
}
