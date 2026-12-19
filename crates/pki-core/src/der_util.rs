//! A minimal DER TLV reader that keeps absolute byte offsets.

use crate::ParseError;
use const_oid::ObjectIdentifier;

fn err(detail: impl Into<String>) -> ParseError {
    ParseError {
        what: "DER data",
        detail: detail.into(),
    }
}

/// One tag-length-value element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// Offset of the tag byte within the buffer the reader was created on.
    pub offset: usize,
    pub header_len: usize,
    pub value: &'a [u8],
    /// Header and value together.
    pub raw: &'a [u8],
}

impl Tlv<'_> {
    pub fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    /// Offset just past this element.
    pub fn end(&self) -> usize {
        self.offset + self.raw.len()
    }
}

/// Reads consecutive TLVs from a buffer.
#[derive(Debug, Clone)]
pub struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
    /// Absolute offset of `buf[0]`.
    base: usize,
}

impl<'a> DerReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        DerReader {
            buf,
            pos: 0,
            base: 0,
        }
    }

    /// A reader over the value of `tlv`, keeping absolute offsets.
    pub fn sub(tlv: &Tlv<'a>) -> Self {
        DerReader {
            buf: tlv.value,
            pos: 0,
            base: tlv.offset + tlv.header_len,
        }
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>, ParseError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let tag = *rest.first().ok_or_else(|| err("it is cut off"))?;
        if tag & 0x1f == 0x1f {
            return Err(err(
                "it uses a multi-byte tag, which this reader does not support",
            ));
        }
        let first = *rest.get(1).ok_or_else(|| err("it is cut off"))?;
        let (len, header_len) = if first < 0x80 {
            (usize::from(first), 2)
        } else if first == 0x80 {
            return Err(err("it uses an indefinite length"));
        } else {
            let n = usize::from(first & 0x7f);
            if n > 4 {
                return Err(err("it has a length field longer than 4 bytes"));
            }
            let bytes = rest.get(2..2 + n).ok_or_else(|| err("it is cut off"))?;
            let len = bytes.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b));
            (len, 2 + n)
        };
        let total = header_len
            .checked_add(len)
            .ok_or_else(|| err("it is cut off"))?;
        let raw = rest.get(..total).ok_or_else(|| err("it is cut off"))?;
        let value = raw.get(header_len..).ok_or_else(|| err("it is cut off"))?;
        let offset = self.base + self.pos;
        self.pos += total;
        Ok(Tlv {
            tag,
            offset,
            header_len,
            value,
            raw,
        })
    }

    pub fn read_tag(&mut self, tag: u8) -> Result<Tlv<'a>, ParseError> {
        match self.peek_tag() {
            Some(t) if t == tag => self.read(),
            Some(t) => Err(err(format!(
                "it has tag 0x{t:02x} where 0x{tag:02x} was expected"
            ))),
            None => Err(err(format!("it ends where tag 0x{tag:02x} was expected"))),
        }
    }

    pub fn read_optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, ParseError> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn expect_end(&self) -> Result<(), ParseError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(err("it has unexpected extra data after its last field"))
        }
    }
}

/// An INTEGER that fits in a `u32` (non-negative).
pub fn integer_u32(tlv: &Tlv) -> Result<u32, ParseError> {
    if tlv.tag != 0x02 {
        return Err(err("an INTEGER was expected"));
    }
    let v = tlv.value;
    if v.is_empty() {
        return Err(err("an INTEGER is empty"));
    }
    if v[0] & 0x80 != 0 {
        return Err(err("an INTEGER is negative where it must not be"));
    }
    let v = if v[0] == 0 { &v[1..] } else { v };
    if v.len() > 4 {
        return Err(err("an INTEGER is too large"));
    }
    Ok(v.iter().fold(0u32, |a, &b| (a << 8) | u32::from(b)))
}

pub fn oid(tlv: &Tlv) -> Result<ObjectIdentifier, ParseError> {
    if tlv.tag != 0x06 {
        return Err(err("an OBJECT IDENTIFIER was expected"));
    }
    ObjectIdentifier::from_bytes(tlv.value).map_err(|_| err("an OBJECT IDENTIFIER is malformed"))
}

/// A BIT STRING as (unused bits, bytes).
pub fn bit_string<'a>(tlv: &Tlv<'a>) -> Result<(u8, &'a [u8]), ParseError> {
    if tlv.tag != 0x03 {
        return Err(err("a BIT STRING was expected"));
    }
    let (&unused, bytes) = tlv
        .value
        .split_first()
        .ok_or_else(|| err("a BIT STRING is empty"))?;
    if unused > 7 || (bytes.is_empty() && unused != 0) {
        return Err(err("a BIT STRING has an invalid unused-bits count"));
    }
    // DER requires the unused padding bits to be zero. Reading them as data
    // would let two parsers disagree about a flag.
    if let Some(&last) = bytes.last()
        && last & ((1u16 << unused) - 1) as u8 != 0
    {
        return Err(err("a BIT STRING has padding bits that are not zero"));
    }
    Ok((unused, bytes))
}

/// A BOOLEAN; any non-zero byte is true.
pub fn boolean(tlv: &Tlv) -> Result<bool, ParseError> {
    if tlv.tag != 0x01 {
        return Err(err("a BOOLEAN was expected"));
    }
    match tlv.value {
        [b] => Ok(*b != 0),
        _ => Err(err("a BOOLEAN must be one byte")),
    }
}
