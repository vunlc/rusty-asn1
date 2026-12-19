//! DER encoding primitives and typed value encoding for the editors.

use crate::oid::{decode_oid, encode_oid};
use crate::tag::{Tag, TagClass};
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use num_bigint::BigInt;

/// Longest INTEGER content shown as decimal by `value_input_for`.
const MAX_DECIMAL_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    #[error("INTEGER must be a decimal number (optionally negative) or 0x followed by hex digits")]
    InvalidInteger,
    #[error("OBJECT IDENTIFIER: {0}")]
    Oid(String),
    #[error("PrintableString allows A–Z, a–z, 0–9, space and ' ( ) + , - . / : = ?")]
    Printable,
    #[error("IA5String allows ASCII characters only (0x00–0x7F)")]
    Ia5,
    #[error("NumericString allows digits 0–9 and space only")]
    Numeric,
    #[error("VisibleString allows printable ASCII only (0x20–0x7E)")]
    Visible,
    #[error("BMPString allows characters in the Basic Multilingual Plane only (U+0000–U+FFFF)")]
    Bmp,
    #[error("UTCTime allows years 1950–2049 only")]
    UtcTimeYear,
    #[error("GeneralizedTime allows years 0000–9999 only")]
    GeneralizedTimeYear,
    #[error("BIT STRING unused bits must be 0–7")]
    BitStringUnused,
    #[error("BIT STRING with no bytes must have 0 unused bits")]
    BitStringEmptyUnused,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ValueInput {
    Integer(String),
    Boolean(bool),
    Oid(String),
    Utf8(String),
    Printable(String),
    Ia5(String),
    Bmp(String),
    Visible(String),
    Numeric(String),
    UtcTime(NaiveDateTime),
    GeneralizedTime(NaiveDateTime),
    BitString { unused: u8, bytes: Vec<u8> },
    Raw(Vec<u8>),
    Null,
}

/// DER minimal-form length octets.
pub fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let mut out = vec![0x80 | (bytes.len() - skip) as u8];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// Identifier octets, including the high-tag-number form.
pub fn encode_tag(tag: &Tag) -> Vec<u8> {
    let class = match tag.class {
        TagClass::Universal => 0x00,
        TagClass::Application => 0x40,
        TagClass::Context => 0x80,
        TagClass::Private => 0xC0,
    };
    let first = class | if tag.constructed { 0x20 } else { 0 };
    if tag.number < 31 {
        return vec![first | tag.number as u8];
    }
    let mut groups = Vec::new();
    let mut n = tag.number;
    while n > 0 {
        groups.push((n & 0x7F) as u8);
        n >>= 7;
    }
    groups.reverse();
    let last = groups.len() - 1;
    for g in &mut groups[..last] {
        *g |= 0x80;
    }
    let mut out = vec![first | 0x1F];
    out.extend(groups);
    out
}

pub fn encode_tlv(tag: &Tag, content: &[u8]) -> Vec<u8> {
    let mut out = encode_tag(tag);
    out.extend(encode_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn encode_integer(text: &str) -> Result<Vec<u8>, EncodeError> {
    let t = text.trim();
    if let Some(hex_digits) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex_digits.is_empty() || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EncodeError::InvalidInteger);
        }
        let padded;
        let digits = if hex_digits.len() % 2 == 1 {
            padded = format!("0{hex_digits}");
            padded.as_str()
        } else {
            hex_digits
        };
        return hex::decode(digits).map_err(|_| EncodeError::InvalidInteger);
    }
    let body = t.strip_prefix(['-', '+']).unwrap_or(t);
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EncodeError::InvalidInteger);
    }
    let n: BigInt = t.parse().map_err(|_| EncodeError::InvalidInteger)?;
    Ok(n.to_signed_bytes_be())
}

fn check_chars(
    s: &str,
    ok: impl Fn(char) -> bool,
    err: EncodeError,
) -> Result<Vec<u8>, EncodeError> {
    if s.chars().all(ok) {
        Ok(s.as_bytes().to_vec())
    } else {
        Err(err)
    }
}

fn is_printable(c: char) -> bool {
    c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c)
}

pub fn encode_value(v: &ValueInput) -> Result<Vec<u8>, EncodeError> {
    match v {
        ValueInput::Integer(s) => encode_integer(s),
        ValueInput::Boolean(b) => Ok(vec![if *b { 0xFF } else { 0x00 }]),
        ValueInput::Oid(s) => encode_oid(s).map_err(|e| EncodeError::Oid(e.to_string())),
        ValueInput::Utf8(s) => Ok(s.as_bytes().to_vec()),
        ValueInput::Printable(s) => check_chars(s, is_printable, EncodeError::Printable),
        ValueInput::Ia5(s) => check_chars(s, |c| c.is_ascii(), EncodeError::Ia5),
        ValueInput::Numeric(s) => {
            check_chars(s, |c| c.is_ascii_digit() || c == ' ', EncodeError::Numeric)
        }
        ValueInput::Visible(s) => {
            check_chars(s, |c| ('\x20'..='\x7E').contains(&c), EncodeError::Visible)
        }
        ValueInput::Bmp(s) => {
            let mut out = Vec::with_capacity(s.len() * 2);
            for c in s.chars() {
                let cp = c as u32;
                if cp > 0xFFFF {
                    return Err(EncodeError::Bmp);
                }
                out.extend_from_slice(&(cp as u16).to_be_bytes());
            }
            Ok(out)
        }
        ValueInput::UtcTime(dt) => {
            if !(1950..=2049).contains(&dt.year()) {
                return Err(EncodeError::UtcTimeYear);
            }
            Ok(dt.format("%y%m%d%H%M%SZ").to_string().into_bytes())
        }
        ValueInput::GeneralizedTime(dt) => {
            if !(0..=9999).contains(&dt.year()) {
                return Err(EncodeError::GeneralizedTimeYear);
            }
            Ok(dt.format("%Y%m%d%H%M%SZ").to_string().into_bytes())
        }
        ValueInput::BitString { unused, bytes } => {
            if *unused > 7 {
                return Err(EncodeError::BitStringUnused);
            }
            if bytes.is_empty() && *unused != 0 {
                return Err(EncodeError::BitStringEmptyUnused);
            }
            let mut out = Vec::with_capacity(bytes.len() + 1);
            out.push(*unused);
            out.extend_from_slice(bytes);
            Ok(out)
        }
        ValueInput::Raw(b) => Ok(b.clone()),
        ValueInput::Null => Ok(Vec::new()),
    }
}

fn digits(s: &str, from: usize, n: usize) -> Option<u32> {
    let part = s.get(from..from + n)?;
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// Parse `YYMMDDHHMMSSZ` (UTC, 1950–2049) or `YYYYMMDDHHMMSSZ`.
fn parse_time(text: &str, utc: bool) -> Option<NaiveDateTime> {
    let (ylen, want) = if utc { (2, 13) } else { (4, 15) };
    if text.len() != want || !text.ends_with('Z') {
        return None;
    }
    let mut year = digits(text, 0, ylen)? as i32;
    if utc {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let p = ylen;
    NaiveDate::from_ymd_opt(year, digits(text, p, 2)?, digits(text, p + 2, 2)?)?.and_hms_opt(
        digits(text, p + 4, 2)?,
        digits(text, p + 6, 2)?,
        digits(text, p + 8, 2)?,
    )
}

fn structured(tag: &Tag, content: &[u8]) -> Option<ValueInput> {
    let text = || std::str::from_utf8(content).ok().map(str::to_owned);
    Some(match tag.number {
        1 => match content {
            [0x00] => ValueInput::Boolean(false),
            [0xFF] => ValueInput::Boolean(true),
            _ => return None,
        },
        2 | 10 => {
            if content.is_empty() {
                return None;
            }
            let canonical = {
                let n = BigInt::from_signed_bytes_be(content);
                n.to_signed_bytes_be() == content
            };
            if content.len() <= MAX_DECIMAL_BYTES && canonical {
                ValueInput::Integer(BigInt::from_signed_bytes_be(content).to_string())
            } else {
                ValueInput::Integer(format!("0x{}", hex::encode(content)))
            }
        }
        3 => {
            let (&unused, bytes) = content.split_first()?;
            ValueInput::BitString {
                unused,
                bytes: bytes.to_vec(),
            }
        }
        5 => ValueInput::Null,
        6 => ValueInput::Oid(decode_oid(content).ok()?),
        12 => ValueInput::Utf8(text()?),
        18 => ValueInput::Numeric(text()?),
        19 => ValueInput::Printable(text()?),
        22 => ValueInput::Ia5(text()?),
        26 => ValueInput::Visible(text()?),
        30 => {
            if !content.len().is_multiple_of(2) {
                return None;
            }
            let units = content.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            let s: Result<String, _> = char::decode_utf16(units).collect();
            ValueInput::Bmp(s.ok()?)
        }
        23 => ValueInput::UtcTime(parse_time(&text()?, true)?),
        24 => ValueInput::GeneralizedTime(parse_time(&text()?, false)?),
        _ => return None,
    })
}

/// The editor's starting value for an existing node; anything that does not
/// decode cleanly (and re-encode to the same bytes) becomes `Raw`.
pub fn value_input_for(tag: &Tag, content: &[u8]) -> ValueInput {
    if tag.class != TagClass::Universal || tag.constructed {
        return ValueInput::Raw(content.to_vec());
    }
    match structured(tag, content) {
        Some(v) if encode_value(&v).is_ok_and(|b| b == content) => v,
        _ => ValueInput::Raw(content.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utag(number: u32) -> Tag {
        Tag {
            class: TagClass::Universal,
            constructed: false,
            number,
        }
    }
    fn int(s: &str) -> Vec<u8> {
        encode_value(&ValueInput::Integer(s.into())).unwrap()
    }

    #[test]
    fn lengths() {
        assert_eq!(encode_length(0), vec![0x00]);
        assert_eq!(encode_length(0x7F), vec![0x7F]);
        assert_eq!(encode_length(0x80), vec![0x81, 0x80]);
        assert_eq!(encode_length(0x100), vec![0x82, 0x01, 0x00]);
        assert_eq!(encode_length(0x10000), vec![0x83, 1, 0, 0]);
    }

    #[test]
    fn high_tag_number() {
        let t = Tag {
            class: TagClass::Context,
            constructed: true,
            number: 701,
        };
        assert_eq!(encode_tag(&t), vec![0xBF, 0x85, 0x3D]);
        assert_eq!(encode_tag(&utag(2)), vec![0x02]);
        let t = Tag {
            class: TagClass::Application,
            constructed: false,
            number: 31,
        };
        assert_eq!(encode_tag(&t), vec![0x5F, 0x1F]);
    }

    #[test]
    fn tlv() {
        assert_eq!(encode_tlv(&utag(4), &[1, 2]), vec![0x04, 0x02, 1, 2]);
    }

    #[test]
    fn integers() {
        assert_eq!(int("127"), vec![0x7F]);
        assert_eq!(int("128"), vec![0x00, 0x80]);
        assert_eq!(int("-129"), vec![0xFF, 0x7F]);
        assert_eq!(int("0x00FF"), vec![0x00, 0xFF]);
        assert_eq!(int("0"), vec![0x00]);
        assert_eq!(int("-1"), vec![0xFF]);
        assert_eq!(int("-128"), vec![0x80]);
        assert_eq!(int("0xABC"), vec![0x0A, 0xBC]);
        let huge = format!("1{}", "0".repeat(60));
        let bytes = int(&huge);
        assert!(bytes.len() > 20 && bytes[0] < 0x80);
    }

    #[test]
    fn validation_errors() {
        assert!(encode_value(&ValueInput::Printable("a@b".into())).is_err());
        assert!(
            encode_value(&ValueInput::BitString {
                unused: 8,
                bytes: vec![0]
            })
            .is_err()
        );
        let d = NaiveDate::from_ymd_opt(2050, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        assert!(encode_value(&ValueInput::UtcTime(d)).is_err());
    }

    #[test]
    fn each_validation_error() {
        let e = |v| encode_value(&v).unwrap_err();
        assert_eq!(
            e(ValueInput::Integer("abc".into())),
            EncodeError::InvalidInteger
        );
        assert_eq!(
            e(ValueInput::Integer("".into())),
            EncodeError::InvalidInteger
        );
        assert_eq!(
            e(ValueInput::Integer("0x".into())),
            EncodeError::InvalidInteger
        );
        assert_eq!(
            e(ValueInput::Integer("0xZZ".into())),
            EncodeError::InvalidInteger
        );
        assert!(matches!(
            e(ValueInput::Oid("1".into())),
            EncodeError::Oid(_)
        ));
        assert_eq!(e(ValueInput::Ia5("é".into())), EncodeError::Ia5);
        assert_eq!(e(ValueInput::Numeric("12a".into())), EncodeError::Numeric);
        assert_eq!(e(ValueInput::Visible("a\tb".into())), EncodeError::Visible);
        assert_eq!(e(ValueInput::Bmp("😀".into())), EncodeError::Bmp);
        assert_eq!(
            e(ValueInput::BitString {
                unused: 3,
                bytes: vec![]
            }),
            EncodeError::BitStringEmptyUnused
        );
        let old = NaiveDate::from_ymd_opt(1949, 12, 31)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        assert_eq!(e(ValueInput::UtcTime(old)), EncodeError::UtcTimeYear);
        assert!(
            e(ValueInput::Printable("a@b".into()))
                .to_string()
                .contains("A–Z")
        );
    }

    #[test]
    fn valid_encodings() {
        assert_eq!(
            encode_value(&ValueInput::Boolean(true)).unwrap(),
            vec![0xFF]
        );
        assert_eq!(encode_value(&ValueInput::Null).unwrap(), Vec::<u8>::new());
        assert_eq!(
            encode_value(&ValueInput::Bmp("Aé".into())).unwrap(),
            vec![0, 0x41, 0, 0xE9]
        );
        let d = NaiveDate::from_ymd_opt(2049, 12, 31)
            .unwrap()
            .and_hms_opt(23, 59, 58)
            .unwrap();
        assert_eq!(
            encode_value(&ValueInput::UtcTime(d)).unwrap(),
            b"491231235958Z"
        );
        assert_eq!(
            encode_value(&ValueInput::GeneralizedTime(d)).unwrap(),
            b"20491231235958Z"
        );
        let d = NaiveDate::from_ymd_opt(1950, 1, 2)
            .unwrap()
            .and_hms_opt(3, 4, 5)
            .unwrap();
        assert_eq!(
            encode_value(&ValueInput::UtcTime(d)).unwrap(),
            b"500102030405Z"
        );
    }

    #[test]
    fn value_input_roundtrip() {
        let cases: Vec<(u32, Vec<u8>)> = vec![
            (2, vec![0x00, 0x80]),
            (2, vec![0xFF]),
            (10, vec![0x05]),
            (1, vec![0xFF]),
            (1, vec![0x00]),
            (5, vec![]),
            (6, vec![0x2A, 0x86, 0x48]),
            (12, "héllo".as_bytes().to_vec()),
            (19, b"Hello, World".to_vec()),
            (22, b"a@b.c".to_vec()),
            (18, b"12 34".to_vec()),
            (26, b"visible".to_vec()),
            (30, vec![0, 0x41, 0, 0xE9]),
            (23, b"500102030405Z".to_vec()),
            (24, b"20491231235958Z".to_vec()),
            (3, vec![0x04, 0xF0]),
            (3, vec![0x00]),
            (4, vec![1, 2, 3]),
        ];
        for (n, c) in cases {
            let v = value_input_for(&utag(n), &c);
            assert_eq!(encode_value(&v).unwrap(), c, "tag {n}: {v:?}");
        }
        assert_eq!(
            value_input_for(&utag(2), &[0x00, 0x80]),
            ValueInput::Integer("128".into())
        );
    }

    #[test]
    fn value_input_fallbacks() {
        assert!(matches!(
            value_input_for(&utag(19), b"a@b"),
            ValueInput::Raw(_)
        ));
        assert!(matches!(
            value_input_for(&utag(6), &[0x80]),
            ValueInput::Raw(_)
        ));
        assert!(matches!(
            value_input_for(&utag(23), b"nonsense"),
            ValueInput::Raw(_)
        ));
        assert!(matches!(
            value_input_for(&utag(1), &[0x01]),
            ValueInput::Raw(_)
        ));
        assert!(matches!(
            value_input_for(&utag(3), &[0x09, 0]),
            ValueInput::Raw(_)
        ));
        // non-minimal integer stays byte-exact via hex
        assert_eq!(
            value_input_for(&utag(2), &[0x00, 0x01]),
            ValueInput::Integer("0x0001".into())
        );
        // long integer is hex
        let long = vec![0x01; 100];
        assert!(
            matches!(value_input_for(&utag(2), &long), ValueInput::Integer(s) if s.starts_with("0x"))
        );
        let ctx = Tag {
            class: TagClass::Context,
            constructed: false,
            number: 2,
        };
        assert_eq!(value_input_for(&ctx, &[1]), ValueInput::Raw(vec![1]));
    }
}
